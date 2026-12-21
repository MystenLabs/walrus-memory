//! Automatic background checkpoint scheduler for embedded Tidepool stores
//! (WALM-1148 Use Case 1).
//!
//! Tracks dirty `(owner, namespace)` stores written locally and triggers
//! Seal-encrypted Walrus checkpoints automatically when:
//! - a namespace accumulates `checkpoint_every_turns` dirty turns,
//! - a dirty namespace has been idle for `checkpoint_idle_secs`, or
//! - the server enters graceful shutdown (flushing pending dirty namespaces
//!   before the sidecar stops).
//!
//! Dirty-turn accounting is snapshot-safe: `checkpoint_namespace` captures
//! `current_dirty_turns(key)` under `publication_lock` before packing the local
//! store, and subtracts only that count after Postgres CAS succeeds. Any writes
//! arriving while an upload is in flight remain dirty for the next checkpoint.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{watch, Notify, Semaphore};
use tokio::task::JoinSet;

use super::service::TidepoolService;
use super::StoreKey;
use crate::types::AppError;

/// Default cap on concurrent background checkpoint uploads so a burst of dirty
/// namespaces cannot overwhelm the Seal/Walrus sidecar.
pub const DEFAULT_AUTO_CHECKPOINT_CONCURRENCY: usize = 4;

/// Default idle poll cadence when `checkpoint_idle_secs > 0`.
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Initial exponential backoff after a transient background checkpoint error.
const TRANSIENT_BACKOFF_BASE: Duration = Duration::from_secs(5);

/// Initial exponential backoff after a non-transient error (`Conflict` / `QuotaExceeded`).
const CONFLICT_OR_QUOTA_BACKOFF_BASE: Duration = Duration::from_secs(30);

/// Upper cap for exponential backoff between failed background checkpoint retries.
const MAX_BACKOFF: Duration = Duration::from_secs(300);

/// Summary returned by [`TidepoolService::flush_dirty_checkpoints`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlushSummary {
    pub attempted: usize,
    pub succeeded: usize,
    pub failed: usize,
}

#[derive(Debug, Clone)]
struct DirtyNamespace {
    account_id: String,
    dirty_turns: usize,
    last_write: Instant,
    in_flight: bool,
    retry_after: Option<Instant>,
    consecutive_failures: u32,
}

#[derive(Debug, Clone)]
pub(crate) struct ClaimedCheckpoint {
    pub key: StoreKey,
    pub account_id: String,
}

/// Lock-light dirty-namespace tracker shared between request handlers,
/// `TidepoolService` lifecycle operations, and the background worker task.
pub(crate) struct AutoCheckpointTracker {
    entries: Mutex<HashMap<StoreKey, DirtyNamespace>>,
    notify: Notify,
}

impl Default for AutoCheckpointTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl AutoCheckpointTracker {
    pub(crate) fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            notify: Notify::new(),
        }
    }

    /// Record `turns` local writes against `key` and wake the background worker
    /// immediately if `checkpoint_every_turns` has been reached.
    pub(crate) fn mark_dirty(
        &self,
        key: &StoreKey,
        account_id: &str,
        turns: usize,
        checkpoint_every_turns: usize,
    ) {
        if turns == 0 {
            return;
        }
        let now = Instant::now();
        let should_notify = {
            let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            let entry = map
                .entry(key.clone())
                .or_insert_with(|| DirtyNamespace {
                    account_id: account_id.to_owned(),
                    dirty_turns: 0,
                    last_write: now,
                    in_flight: false,
                    retry_after: None,
                    consecutive_failures: 0,
                });
            if !account_id.is_empty() {
                entry.account_id = account_id.to_owned();
            }
            entry.dirty_turns = entry.dirty_turns.saturating_add(turns);
            entry.last_write = now;
            !entry.in_flight
                && checkpoint_every_turns > 0
                && entry.dirty_turns >= checkpoint_every_turns
                && entry.retry_after.map_or(true, |until| now >= until)
        };
        if should_notify {
            self.notify.notify_one();
        }
    }

    /// Read the current dirty-turn count for `key` (captured under
    /// `publication_lock` right before packing a checkpoint snapshot).
    pub(crate) fn current_dirty_turns(&self, key: &StoreKey) -> usize {
        let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        map.get(key).map_or(0, |e| e.dirty_turns)
    }

    /// Subtract `committed_turns` after a checkpoint or compacted checkpoint
    /// has durably committed to Walrus and Postgres.
    ///
    /// Preserves any turns recorded while the snapshot was uploading.
    pub(crate) fn consume_dirty_turns(&self, key: &StoreKey, committed_turns: usize) {
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let remove = if let Some(entry) = map.get_mut(key) {
            entry.dirty_turns = entry.dirty_turns.saturating_sub(committed_turns);
            entry.retry_after = None;
            entry.consecutive_failures = 0;
            entry.dirty_turns == 0 && !entry.in_flight
        } else {
            false
        };
        if remove {
            map.remove(key);
        }
    }

    /// Clear all dirty tracking for `key` (called under `lifecycle_lock.write()`
    /// on `/api/forget` reset or Walrus checkpoint hydration).
    pub(crate) fn clear_namespace(&self, key: &StoreKey) {
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(key);
    }

    /// Number of namespaces currently tracked with pending dirty turns.
    #[cfg(test)]
    pub(crate) fn dirty_namespace_count(&self) -> usize {
        let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        map.values().filter(|e| e.dirty_turns > 0).count()
    }

    /// Claim up to `max_claims` due namespaces for background checkpointing.
    pub(crate) fn claim_due(
        &self,
        checkpoint_every_turns: usize,
        idle_duration: Option<Duration>,
        force_flush: bool,
        max_claims: usize,
    ) -> Vec<ClaimedCheckpoint> {
        if max_claims == 0 {
            return Vec::new();
        }
        let now = Instant::now();
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let mut claimed = Vec::new();

        for (key, entry) in map.iter_mut() {
            if claimed.len() >= max_claims {
                break;
            }
            if entry.in_flight || entry.dirty_turns == 0 {
                continue;
            }
            if let Some(until) = entry.retry_after {
                if now < until {
                    continue;
                }
            }
            let turn_due = checkpoint_every_turns > 0 && entry.dirty_turns >= checkpoint_every_turns;
            let idle_due = idle_duration
                .is_some_and(|idle| now.saturating_duration_since(entry.last_write) >= idle);
            if force_flush || turn_due || idle_due {
                entry.in_flight = true;
                claimed.push(ClaimedCheckpoint {
                    key: key.clone(),
                    account_id: entry.account_id.clone(),
                });
            }
        }
        claimed
    }

    /// Mark a claimed background attempt as completed cleanly.
    ///
    /// Note: `consume_dirty_turns` has already run inside `checkpoint_namespace`.
    /// This only clears `in_flight`, removes clean entries, and wakes the worker
    /// immediately if concurrent post-snapshot writes already reached the turn threshold.
    pub(crate) fn finish_succeeded(&self, key: &StoreKey, checkpoint_every_turns: usize) {
        let should_notify = {
            let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            let mut notify_again = false;
            let remove = if let Some(entry) = map.get_mut(key) {
                entry.in_flight = false;
                entry.retry_after = None;
                entry.consecutive_failures = 0;
                if entry.dirty_turns == 0 {
                    true
                } else {
                    notify_again =
                        checkpoint_every_turns > 0 && entry.dirty_turns >= checkpoint_every_turns;
                    false
                }
            } else {
                false
            };
            if remove {
                map.remove(key);
            }
            notify_again
        };
        if should_notify {
            self.notify.notify_one();
        }
    }

    /// Mark a claimed background attempt as failed and apply exponential backoff
    /// so `Conflict`, `QuotaExceeded`, or sidecar outages never spin-loop.
    ///
    /// If the entry was already removed (e.g. by `/api/forget` reset), this is a no-op
    /// and never resurrects the cleared namespace.
    pub(crate) fn finish_failed(&self, key: &StoreKey, err: &AppError) -> Option<Duration> {
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map.get_mut(key)?;
        entry.in_flight = false;
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        let base = match err {
            AppError::Conflict(_) | AppError::QuotaExceeded(_) => CONFLICT_OR_QUOTA_BACKOFF_BASE,
            _ => TRANSIENT_BACKOFF_BASE,
        };
        let shift = entry.consecutive_failures.saturating_sub(1).min(6);
        let factor = 1u32 << shift;
        let backoff = base.saturating_mul(factor).min(MAX_BACKOFF);
        entry.retry_after = Some(Instant::now() + backoff);
        Some(backoff)
    }

    /// Release `in_flight` without advancing backoff if a spawned task was aborted
    /// or panicked before reporting its outcome.
    pub(crate) fn release_aborted(&self, key: &StoreKey) {
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let remove = if let Some(entry) = map.get_mut(key) {
            entry.in_flight = false;
            entry.dirty_turns == 0
        } else {
            false
        };
        if remove {
            map.remove(key);
        }
    }

    pub(crate) async fn notified(&self) {
        self.notify.notified().await;
    }
}

/// Drop guard ensuring `in_flight` is always released even if a background
/// checkpoint task is cancelled or panics.
struct InFlightGuard {
    service: Arc<TidepoolService>,
    key: StoreKey,
    completed: bool,
}

impl InFlightGuard {
    fn new(service: Arc<TidepoolService>, key: StoreKey) -> Self {
        Self {
            service,
            key,
            completed: false,
        }
    }

    fn disarm(&mut self) {
        self.completed = true;
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if !self.completed {
            self.service.auto_checkpoint.release_aborted(&self.key);
        }
    }
}

/// Run a single claimed background checkpoint job inside a `JoinSet`.
fn spawn_claimed_job(
    join_set: &mut JoinSet<Result<(), ()>>,
    service: Arc<TidepoolService>,
    semaphore: Arc<Semaphore>,
    claim: ClaimedCheckpoint,
) {
    join_set.spawn(async move {
        let mut guard = InFlightGuard::new(Arc::clone(&service), claim.key.clone());
        let Ok(_permit) = semaphore.acquire_owned().await else {
            return Err(());
        };
        let res = service
            .checkpoint_namespace(&claim.key, &claim.account_id, None)
            .await;
        match res {
            Ok(summary) => {
                service
                    .auto_checkpoint
                    .finish_succeeded(&claim.key, service.config().checkpoint_every_turns);
                guard.disarm();
                tracing::info!(
                    owner = %claim.key.owner,
                    namespace = %claim.key.namespace,
                    blob_id = %summary.checkpoint_blob_id,
                    head_pos = summary.head_pos,
                    gzip_bytes = summary.gzip_bytes,
                    ciphertext_bytes = summary.ciphertext_bytes,
                    "tidepool background checkpoint complete"
                );
                Ok(())
            }
            Err(err) => {
                let backoff = service.auto_checkpoint.finish_failed(&claim.key, &err);
                guard.disarm();
                tracing::warn!(
                    owner = %claim.key.owner,
                    namespace = %claim.key.namespace,
                    backoff_secs = backoff.map(|d| d.as_secs()),
                    error = %err,
                    "tidepool background checkpoint failed; backing off"
                );
                Err(())
            }
        }
    });
}

/// Compute the background idle poll cadence from `checkpoint_idle_secs`.
fn poll_interval_for(idle_secs: u64) -> Duration {
    if idle_secs == 0 {
        // Still wake periodically to retry backed-off turn-threshold namespaces.
        Duration::from_secs(15)
    } else {
        Duration::from_secs(idle_secs.clamp(1, DEFAULT_POLL_INTERVAL.as_secs()))
    }
}

/// Spawn the background checkpointer loop for `service`.
///
/// The task reacts immediately when a namespace reaches `checkpoint_every_turns`,
/// polls for idle namespaces on a bounded interval, respects `WRITES_PAUSED`, and
/// flushes remaining dirty namespaces when `shutdown_rx` signals `true`.
pub(crate) fn spawn_background_checkpointer(
    service: Arc<TidepoolService>,
    shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<FlushSummary> {
    spawn_background_checkpointer_with_poll(
        Arc::clone(&service),
        shutdown_rx,
        poll_interval_for(service.config().checkpoint_idle_secs),
    )
}

/// Configurable-poll variant used by unit tests to exercise idle timers quickly.
pub(crate) fn spawn_background_checkpointer_with_poll(
    service: Arc<TidepoolService>,
    mut shutdown_rx: watch::Receiver<bool>,
    poll_interval: Duration,
) -> tokio::task::JoinHandle<FlushSummary> {
    tokio::spawn(async move {
        let semaphore = Arc::new(Semaphore::new(DEFAULT_AUTO_CHECKPOINT_CONCURRENCY));
        let mut join_set: JoinSet<Result<(), ()>> = JoinSet::new();
        let mut interval = tokio::time::interval(poll_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let dispatch_due = |join_set: &mut JoinSet<Result<(), ()>>, force_flush: bool| {
            if service.is_writes_paused() {
                return;
            }
            let cfg = service.config();
            let idle = (cfg.checkpoint_idle_secs > 0)
                .then(|| Duration::from_secs(cfg.checkpoint_idle_secs));
            let available = DEFAULT_AUTO_CHECKPOINT_CONCURRENCY.saturating_sub(join_set.len());
            if available == 0 {
                return;
            }
            let claims = service.auto_checkpoint.claim_due(
                cfg.checkpoint_every_turns,
                idle,
                force_flush,
                available,
            );
            for claim in claims {
                spawn_claimed_job(
                    join_set,
                    Arc::clone(&service),
                    Arc::clone(&semaphore),
                    claim,
                );
            }
        };

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            dispatch_due(&mut join_set, false);

            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = service.auto_checkpoint.notified() => {}
                _ = interval.tick() => {}
                Some(_) = join_set.join_next(), if !join_set.is_empty() => {}
            }
        }

        // Graceful shutdown: drain already-in-flight jobs and flush any remaining
        // dirty namespaces that are not in error backoff.
        let mut summary = FlushSummary::default();
        loop {
            if !service.is_writes_paused() {
                let claims = service.auto_checkpoint.claim_due(
                    service.config().checkpoint_every_turns,
                    None,
                    true,
                    DEFAULT_AUTO_CHECKPOINT_CONCURRENCY,
                );
                for claim in claims {
                    spawn_claimed_job(
                        &mut join_set,
                        Arc::clone(&service),
                        Arc::clone(&semaphore),
                        claim,
                    );
                }
            }
            let Some(joined) = join_set.join_next().await else {
                break;
            };
            summary.attempted += 1;
            match joined {
                Ok(Ok(())) => summary.succeeded += 1,
                _ => summary.failed += 1,
            }
        }

        if summary.attempted > 0 {
            tracing::info!(
                attempted = summary.attempted,
                succeeded = summary.succeeded,
                failed = summary.failed,
                "tidepool graceful shutdown checkpoint flush finished"
            );
        }
        summary
    })
}

/// Immediately flush all dirty namespaces not currently in backoff.
/// Useful for explicit shutdown hooks and tests.
pub(crate) async fn flush_dirty_checkpoints(service: &Arc<TidepoolService>) -> FlushSummary {
    if service.is_writes_paused() {
        return FlushSummary::default();
    }
    let semaphore = Arc::new(Semaphore::new(DEFAULT_AUTO_CHECKPOINT_CONCURRENCY));
    let mut join_set: JoinSet<Result<(), ()>> = JoinSet::new();
    let mut summary = FlushSummary::default();

    loop {
        let claims = service.auto_checkpoint.claim_due(
            service.config().checkpoint_every_turns,
            None,
            true,
            DEFAULT_AUTO_CHECKPOINT_CONCURRENCY,
        );
        for claim in claims {
            spawn_claimed_job(
                &mut join_set,
                Arc::clone(service),
                Arc::clone(&semaphore),
                claim,
            );
        }
        let Some(joined) = join_set.join_next().await else {
            break;
        };
        summary.attempted += 1;
        match joined {
            Ok(Ok(())) => summary.succeeded += 1,
            _ => summary.failed += 1,
        }
    }

    summary
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;

    use crate::tidepool::transport::{DownloadedBlob, InMemoryWalrusTransport, UploadedBlob, WalrusBlobTransport};
    use crate::tidepool::{EncoderKind, RankingKind, TidepoolConfig};
    use crate::types::AuthInfo;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "memwal-tp-sched-{label}-{}",
                uuid::Uuid::new_v4()
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct CountingTransport {
        inner: InMemoryWalrusTransport,
        uploads: AtomicUsize,
        fail_with_quota: bool,
    }

    impl CountingTransport {
        fn new() -> Self {
            Self {
                inner: InMemoryWalrusTransport::new(),
                uploads: AtomicUsize::new(0),
                fail_with_quota: false,
            }
        }

        fn failing_quota() -> Self {
            Self {
                inner: InMemoryWalrusTransport::new(),
                uploads: AtomicUsize::new(0),
                fail_with_quota: true,
            }
        }

        fn upload_count(&self) -> usize {
            self.uploads.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl WalrusBlobTransport for CountingTransport {
        async fn encrypt_and_upload(
            &self,
            owner: &str,
            account_id: &str,
            namespace: &str,
            plaintext: &[u8],
        ) -> Result<UploadedBlob, AppError> {
            self.uploads.fetch_add(1, Ordering::SeqCst);
            if self.fail_with_quota {
                return Err(AppError::QuotaExceeded("quota exceeded".into()));
            }
            self.inner
                .encrypt_and_upload(owner, account_id, namespace, plaintext)
                .await
        }

        async fn download_and_decrypt(
            &self,
            owner: &str,
            blob_id: &str,
            auth: &AuthInfo,
        ) -> Result<DownloadedBlob, AppError> {
            self.inner.download_and_decrypt(owner, blob_id, auth).await
        }
    }

    struct PausingTransport {
        inner: InMemoryWalrusTransport,
        uploads: AtomicUsize,
        entered: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }

    impl PausingTransport {
        fn new() -> Self {
            Self {
                inner: InMemoryWalrusTransport::new(),
                uploads: AtomicUsize::new(0),
                entered: tokio::sync::Notify::new(),
                release: tokio::sync::Notify::new(),
            }
        }
    }

    #[async_trait]
    impl WalrusBlobTransport for PausingTransport {
        async fn encrypt_and_upload(
            &self,
            owner: &str,
            account_id: &str,
            namespace: &str,
            plaintext: &[u8],
        ) -> Result<UploadedBlob, AppError> {
            let n = self.uploads.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                self.entered.notify_one();
                self.release.notified().await;
            }
            self.inner
                .encrypt_and_upload(owner, account_id, namespace, plaintext)
                .await
        }

        async fn download_and_decrypt(
            &self,
            owner: &str,
            blob_id: &str,
            auth: &AuthInfo,
        ) -> Result<DownloadedBlob, AppError> {
            self.inner.download_and_decrypt(owner, blob_id, auth).await
        }
    }

    fn make_service(
        dir: &std::path::Path,
        every_turns: usize,
        idle_secs: u64,
        transport: Arc<dyn WalrusBlobTransport>,
        writes_paused: bool,
    ) -> Arc<TidepoolService> {
        let cfg = TidepoolConfig {
            enabled: true,
            data_dir: dir.to_path_buf(),
            encoder: EncoderKind::HashedTrigrams,
            ranking: RankingKind::Hybrid,
            walrus_checkpoint_enabled: true,
            checkpoint_every_turns: every_turns,
            checkpoint_idle_secs: idle_secs,
            checkpoint_include_f16: false,
            ..TidepoolConfig::default()
        };
        Arc::new(
            TidepoolService::new(cfg, None, reqwest::Client::new(), None)
                .with_walrus(transport, None)
                .with_writes_paused(writes_paused),
        )
    }

    async fn wait_for_uploads(counter: &AtomicUsize, expected: usize, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if counter.load(Ordering::SeqCst) >= expected {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!(
            "timed out waiting for {expected} uploads (saw {})",
            counter.load(Ordering::SeqCst)
        );
    }

    #[tokio::test]
    async fn background_checkpointer_triggers_on_turn_threshold_and_coalesces() {
        let tmp = TempDir::new("turns");
        let transport = Arc::new(CountingTransport::new());
        let svc = make_service(&tmp.0, 3, 0, transport.clone(), false);
        let key = StoreKey::new("0xalice", "default");

        let (tx, rx) = watch::channel(false);
        let handle = spawn_background_checkpointer_with_poll(
            Arc::clone(&svc),
            rx,
            Duration::from_millis(50),
        );

        for i in 1..=2 {
            svc.record_text(&key, "0xalice", &format!("turn {i}"), None, None)
                .await
                .unwrap();
            svc.mark_dirty(&key, "0xacct", 1);
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(transport.upload_count(), 0, "below turn threshold must not upload");
        assert_eq!(svc.auto_checkpoint.current_dirty_turns(&key), 2);

        svc.record_text(&key, "0xalice", "turn 3", None, None)
            .await
            .unwrap();
        svc.mark_dirty(&key, "0xacct", 1);

        wait_for_uploads(&transport.uploads, 1, Duration::from_secs(3)).await;
        // Allow finish_succeeded to clear entry.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(transport.upload_count(), 1, "must coalesce into a single checkpoint");
        assert_eq!(svc.auto_checkpoint.dirty_namespace_count(), 0);

        let _ = tx.send(true);
        let summary = handle.await.unwrap();
        assert_eq!(summary, FlushSummary::default());
    }

    #[tokio::test]
    async fn background_checkpointer_triggers_on_idle_timeout() {
        let tmp = TempDir::new("idle");
        let transport = Arc::new(CountingTransport::new());
        let svc = make_service(&tmp.0, 50, 1, transport.clone(), false);
        let key = StoreKey::new("0xbob", "work");

        let (tx, rx) = watch::channel(false);
        let handle = spawn_background_checkpointer_with_poll(
            Arc::clone(&svc),
            rx,
            Duration::from_millis(50),
        );

        svc.record_text(&key, "0xbob", "idle memory fact", None, None)
            .await
            .unwrap();
        svc.mark_dirty(&key, "0xacct-bob", 1);

        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(transport.upload_count(), 0, "must wait for idle duration");

        wait_for_uploads(&transport.uploads, 1, Duration::from_secs(3)).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(transport.upload_count(), 1);
        assert_eq!(svc.auto_checkpoint.dirty_namespace_count(), 0);

        let _ = tx.send(true);
        let _ = handle.await.unwrap();
    }

    #[tokio::test]
    async fn background_checkpointer_preserves_writes_arriving_during_in_flight_upload() {
        let tmp = TempDir::new("inflight");
        let transport = Arc::new(PausingTransport::new());
        let svc = make_service(&tmp.0, 2, 0, transport.clone(), false);
        let key = StoreKey::new("0xcarol", "default");

        let (tx, rx) = watch::channel(false);
        let handle = spawn_background_checkpointer_with_poll(
            Arc::clone(&svc),
            rx,
            Duration::from_millis(50),
        );

        for i in 1..=2 {
            svc.record_text(&key, "0xcarol", &format!("batch1-{i}"), None, None)
                .await
                .unwrap();
            svc.mark_dirty(&key, "0xacct-carol", 1);
        }

        // Wait until upload #1 is paused inside `upload_blob`.
        tokio::time::timeout(Duration::from_secs(3), transport.entered.notified())
            .await
            .expect("upload #1 should start");

        // Record a new write WHILE upload #1 is in flight.
        svc.record_text(&key, "0xcarol", "concurrent-turn-3", None, None)
            .await
            .unwrap();
        svc.mark_dirty(&key, "0xacct-carol", 1);

        // Release upload #1.
        transport.release.notify_one();

        // Wait briefly for upload #1 to complete; dirty count MUST retain the concurrent write (1).
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if svc.auto_checkpoint.current_dirty_turns(&key) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            svc.auto_checkpoint.current_dirty_turns(&key),
            1,
            "write arriving during in-flight checkpoint must stay dirty"
        );
        assert_eq!(transport.uploads.load(Ordering::SeqCst), 1);

        // Graceful shutdown flushes the remaining turn #3 as upload #2.
        let _ = tx.send(true);
        let flush = handle.await.unwrap();
        assert_eq!(flush.succeeded, 1);
        assert_eq!(flush.failed, 0);
        assert_eq!(transport.uploads.load(Ordering::SeqCst), 2);
        assert_eq!(svc.auto_checkpoint.dirty_namespace_count(), 0);
    }

    #[tokio::test]
    async fn background_checkpointer_flushes_dirty_namespaces_on_graceful_shutdown() {
        let tmp = TempDir::new("shutdown");
        let transport = Arc::new(CountingTransport::new());
        let svc = make_service(&tmp.0, 50, 3600, transport.clone(), false);
        let k1 = StoreKey::new("0xalice", "ns1");
        let k2 = StoreKey::new("0xalice", "ns2");

        let (tx, rx) = watch::channel(false);
        let handle = spawn_background_checkpointer_with_poll(
            Arc::clone(&svc),
            rx,
            Duration::from_millis(50),
        );

        svc.record_text(&k1, "0xalice", "ns1 memory", None, None)
            .await
            .unwrap();
        svc.mark_dirty(&k1, "0xacct", 1);
        svc.record_text(&k2, "0xalice", "ns2 memory", None, None)
            .await
            .unwrap();
        svc.mark_dirty(&k2, "0xacct", 1);

        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(transport.upload_count(), 0);

        let _ = tx.send(true);
        let summary = handle.await.unwrap();
        assert_eq!(
            summary,
            FlushSummary {
                attempted: 2,
                succeeded: 2,
                failed: 0,
            }
        );
        assert_eq!(transport.upload_count(), 2);
        assert_eq!(svc.auto_checkpoint.dirty_namespace_count(), 0);
    }

    #[tokio::test]
    async fn explicit_checkpoint_and_reset_clear_dirty_state() {
        let tmp = TempDir::new("clear");
        let transport = Arc::new(CountingTransport::new());
        let svc = make_service(&tmp.0, 3, 0, transport.clone(), false);
        let key = StoreKey::new("0xdave", "default");
        let forgotten = StoreKey::new("0xdave", "ephemeral");

        for i in 1..=2 {
            svc.record_text(&key, "0xdave", &format!("fact {i}"), None, None)
                .await
                .unwrap();
            svc.mark_dirty(&key, "0xacct", 1);
        }
        svc.checkpoint_namespace(&key, "0xacct", Some(false))
            .await
            .unwrap();
        assert_eq!(svc.auto_checkpoint.current_dirty_turns(&key), 0);
        assert_eq!(transport.upload_count(), 1);

        // One more write after explicit checkpoint brings dirty count to 1 (< 3).
        svc.record_text(&key, "0xdave", "fact 3", None, None)
            .await
            .unwrap();
        svc.mark_dirty(&key, "0xacct", 1);
        assert_eq!(svc.auto_checkpoint.current_dirty_turns(&key), 1);

        // Forgotten namespace must NEVER be flushed after reset_namespace.
        svc.record_text(&forgotten, "0xdave", "secret to forget", None, None)
            .await
            .unwrap();
        svc.mark_dirty(&forgotten, "0xacct", 1);
        svc.reset_namespace(&forgotten).await.unwrap();
        assert_eq!(svc.auto_checkpoint.current_dirty_turns(&forgotten), 0);

        let flush = svc.flush_dirty_checkpoints().await;
        assert_eq!(flush.attempted, 1, "only non-forgotten namespace should flush");
        assert_eq!(flush.succeeded, 1);
        assert_eq!(transport.upload_count(), 2);
    }

    #[tokio::test]
    async fn background_checkpointer_backs_off_on_quota_and_respects_writes_paused() {
        let tmp_q = TempDir::new("quota-backoff");
        let transport_q = Arc::new(CountingTransport::failing_quota());
        let svc_q = make_service(&tmp_q.0, 1, 0, transport_q.clone(), false);
        let key_q = StoreKey::new("0xeve", "default");

        let (tx_q, rx_q) = watch::channel(false);
        let handle_q = spawn_background_checkpointer_with_poll(
            Arc::clone(&svc_q),
            rx_q,
            Duration::from_millis(30),
        );

        svc_q
            .record_text(&key_q, "0xeve", "over quota fact", None, None)
            .await
            .unwrap();
        svc_q.mark_dirty(&key_q, "0xacct", 1);

        wait_for_uploads(&transport_q.uploads, 1, Duration::from_secs(3)).await;
        // Multiple poll ticks + another write MUST NOT spin-loop while in 30s backoff.
        svc_q.mark_dirty(&key_q, "0xacct", 1);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            transport_q.upload_count(),
            1,
            "quota error must back off instead of spin-looping"
        );
        let _ = tx_q.send(true);
        let flush_q = handle_q.await.unwrap();
        assert_eq!(flush_q.attempted, 0, "backed-off namespace skipped on shutdown");

        // WRITES_PAUSED=true must block automatic background checkpointing.
        let tmp_p = TempDir::new("writes-paused");
        let transport_p = Arc::new(CountingTransport::new());
        let svc_p = make_service(&tmp_p.0, 1, 0, transport_p.clone(), true);
        let key_p = StoreKey::new("0xfrank", "default");
        svc_p
            .record_text(&key_p, "0xfrank", "paused fact", None, None)
            .await
            .unwrap();
        svc_p.mark_dirty(&key_p, "0xacct", 1);
        let flush_p = svc_p.flush_dirty_checkpoints().await;
        assert_eq!(flush_p, FlushSummary::default());
        assert_eq!(transport_p.upload_count(), 0);
    }
}
