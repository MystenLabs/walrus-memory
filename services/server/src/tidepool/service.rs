//! High-level async service wrapping `TidepoolStorePool`, `BridgeEncoder`,
//! schema compilation, stateless recall, and Walrus blob pruning.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use tidepool_compiler::context::WriteContext;
use tidepool_memory::assertion::{Channel, Principal};
use tidepool_memory::encoder::Encoder;
use tidepool_memory::graph::{Graph, Liveness, Visibility};
use tidepool_memory::id::NodeId;
use tidepool_memory::lattice::{Class, Tier};
use tidepool_memory::node::{BlobKind, Node, NodeKind};
use tidepool_memory::reader::Reader;
use tidepool_memory::render;
use tidepool_memory::store::OpError;
use tidepool_query::recall::{Content, Query};
use tidepool_schema::Schema;

use super::brain::{
    accept_downloaded_brain, download_brain_bundle, prepare_brain_offer, upload_prepared_brain,
    ImportedBrain, PublishedBrain,
};
use super::checkpoint::{
    download_checkpoint_to_staging, pack_store_checkpoint_with_state, read_checkpoint_state,
    rollback_swap_backup, swap_staging_preserving_backup, upload_packed_checkpoint,
    write_checkpoint_state, CheckpointSummary, HydrationSummary, LocalCheckpointState,
};
use super::compact::{
    compact_store_into_staging, swap_compacted_preserving_backup, CompactionSummary,
};
use super::encoder::{pre_embed_texts, BridgeEncoder};
use super::extractor::{
    collect_candidate_texts, compile_rich_graph_to_schema, compile_unified_to_schema,
    extract_graph_schema_llm, extract_raw_l0_llm, extract_rich_graph_llm, extract_unified_llm,
    infer_speaker_subject, schema_from_flat_facts, unified_to_extracted_facts,
    RichGraphExtraction, UnifiedFact,
};
use super::pool::{peek_cached_encoder_id, TidepoolStorePool};
use super::provenance::{
    fetch_offloaded_provenance, parse_stub_ref, prepare_provenance_offload,
    upload_prepared_provenance, FetchedProvenance, OffloadedProvenance,
};
use super::registry::{PublishedBrainRecord, TidepoolWalrusRegistry};
use super::scheduler::{self, AutoCheckpointTracker, FlushSummary};
use super::transport::WalrusBlobTransport;
use super::{
    chrono_to_jiff, EncoderKind, ExtractMode, StoreKey, TidepoolConfig, TidepoolIngestSummary,
    TidepoolRecallHit, TidepoolStoreStats,
};
use crate::rate_limit::StorageQuotaEnforcer;
use crate::services::embedder::{Embedder, EMBEDDING_DIMS, EMBEDDING_MODEL};
use crate::services::extractor::ExtractedFact;
use crate::types::{AppError, AuthInfo, Config};

#[derive(Debug, Clone)]
pub enum PreparedPayload {
    Unified(Vec<UnifiedFact>),
    RichGraph(RichGraphExtraction),
    RawL0 {
        schema: Schema,
        edge_kinds: Vec<String>,
    },
}

/// Result of a single-pass unified LLM extraction before committing to
/// `MemoryEngine` and Tidepool.
#[derive(Debug, Clone)]
pub struct UnifiedPreparedTurn {
    pub extracted_facts: Vec<ExtractedFact>,
    pub payload: PreparedPayload,
    pub prior_ids: Vec<String>,
    pub shown_ids: Vec<NodeId>,
    pub retries_used: usize,
    pub extract_mode: ExtractMode,
    pub reset_epoch: Option<i64>,
}

/// Conservative Seal IBE envelope overhead added to gzipped payloads when reserving
/// storage quota before encryption (measured 292 B across devstack E2E/bench runs).
const SEAL_ENVELOPE_OVERHEAD_BYTES: usize = 320;

/// Async facade over per-tenant embedded Tidepool stores.
pub struct TidepoolService {
    config: TidepoolConfig,
    pool: TidepoolStorePool,
    embedder: Option<Arc<dyn Embedder>>,
    http_client: reqwest::Client,
    server_config: Option<Arc<Config>>,
    encoder_model_id: String,
    cached_dims: AtomicUsize,
    walrus_transport: Option<Arc<dyn WalrusBlobTransport>>,
    walrus_registry: Option<TidepoolWalrusRegistry>,
    quota: Option<StorageQuotaEnforcer>,
    writes_paused_override: Option<bool>,
    pub(crate) auto_checkpoint: AutoCheckpointTracker,
}

impl TidepoolService {
    pub fn new(
        config: TidepoolConfig,
        embedder: Option<Arc<dyn Embedder>>,
        http_client: reqwest::Client,
        server_config: Option<Arc<Config>>,
    ) -> Self {
        let pool = TidepoolStorePool::new(config.data_dir.clone(), config.max_open_stores);
        Self {
            config,
            pool,
            embedder,
            http_client,
            server_config,
            encoder_model_id: EMBEDDING_MODEL.to_string(),
            cached_dims: AtomicUsize::new(0),
            walrus_transport: None,
            walrus_registry: None,
            quota: None,
            writes_paused_override: None,
            auto_checkpoint: AutoCheckpointTracker::new(),
        }
    }

    /// Attach a Seal + Walrus binary transport and optional Postgres checkpoint registry.
    pub fn with_walrus(
        mut self,
        transport: Arc<dyn WalrusBlobTransport>,
        registry: Option<TidepoolWalrusRegistry>,
    ) -> Self {
        self.walrus_transport = Some(transport);
        self.walrus_registry = registry;
        self
    }

    /// Attach per-owner storage quota enforcement for all paid Walrus write operations.
    pub fn with_quota(mut self, quota: StorageQuotaEnforcer) -> Self {
        self.quota = Some(quota);
        self
    }

    async fn reserve_walrus_quota(
        &self,
        owner: &str,
        kind: &str,
        gzip_bytes: usize,
    ) -> Result<Option<String>, AppError> {
        let Some(quota) = self.quota.as_ref().filter(|q| q.is_enabled()) else {
            return Ok(None);
        };
        let estimated = gzip_bytes
            .saturating_add(SEAL_ENVELOPE_OVERHEAD_BYTES)
            .min(i64::MAX as usize) as i64;
        let id = format!("tp:{kind}:{}", uuid::Uuid::new_v4());
        quota.reserve_one(owner, id.clone(), estimated).await?;
        Ok(Some(id))
    }

    async fn release_walrus_quota(&self, reservation_id: Option<String>) {
        if let (Some(quota), Some(id)) = (self.quota.as_ref(), reservation_id) {
            quota.release_one(&id).await;
        }
    }

    fn require_walrus_transport(&self) -> Result<&dyn WalrusBlobTransport, AppError> {
        self.walrus_transport.as_deref().ok_or_else(|| {
            AppError::Internal(
                "Tidepool Walrus transport is not configured on this server instance".into(),
            )
        })
    }

    pub fn config(&self) -> &TidepoolConfig {
        &self.config
    }

    /// True when automatic background checkpointing is enabled and configured
    /// with a Walrus transport and at least one trigger (turn count or idle timer).
    pub fn auto_checkpoint_enabled(&self) -> bool {
        self.config.walrus_checkpoint_enabled
            && self.walrus_transport.is_some()
            && (self.config.checkpoint_every_turns > 0 || self.config.checkpoint_idle_secs > 0)
    }

    #[cfg(test)]
    pub(crate) fn with_writes_paused(mut self, paused: bool) -> Self {
        self.writes_paused_override = Some(paused);
        self
    }

    pub(crate) fn is_writes_paused(&self) -> bool {
        if let Some(paused) = self.writes_paused_override {
            return paused;
        }
        self.server_config
            .as_deref()
            .is_some_and(|c| c.writes_paused)
    }

    /// Mark `key` dirty with `turns` newly written local turns so the background
    /// checkpointer can upload a Seal-encrypted Walrus checkpoint once the turn
    /// threshold, idle timeout, or graceful shutdown triggers.
    ///
    /// No-op when `TIDEPOOL_WALRUS_CHECKPOINT_ENABLED` is false or no Walrus
    /// transport is attached.
    pub fn mark_dirty(&self, key: &StoreKey, account_id: &str, turns: usize) {
        if !self.config.walrus_checkpoint_enabled || self.walrus_transport.is_none() {
            return;
        }
        self.auto_checkpoint
            .mark_dirty(key, account_id, turns, self.config.checkpoint_every_turns);
    }

    /// Spawn the automatic background checkpoint loop when enabled.
    ///
    /// Send `true` on the matching `watch::Sender<bool>` after HTTP drain (and
    /// before stopping the Walrus/Seal sidecar) to flush remaining dirty namespaces.
    pub fn spawn_background_checkpointer(
        self: &Arc<Self>,
        shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) -> Option<tokio::task::JoinHandle<FlushSummary>> {
        if !self.auto_checkpoint_enabled() {
            return None;
        }
        Some(scheduler::spawn_background_checkpointer(
            Arc::clone(self),
            shutdown_rx,
        ))
    }

    /// Synchronously flush all currently dirty namespaces (not in error backoff)
    /// to Walrus.
    pub async fn flush_dirty_checkpoints(self: &Arc<Self>) -> FlushSummary {
        if !self.config.walrus_checkpoint_enabled || self.walrus_transport.is_none() {
            return FlushSummary::default();
        }
        scheduler::flush_dirty_checkpoints(self).await
    }

    /// Build an encoder populated with async pre-embeddings for `texts` when in
    /// `CachedOpenAi` mode, or `HashedTrigrams` otherwise.
    async fn build_encoder_for_texts(
        &self,
        store_dir: &Path,
        texts: &[String],
    ) -> Result<BridgeEncoder, AppError> {
        match self.config.encoder {
            EncoderKind::HashedTrigrams => Ok(BridgeEncoder::trigrams()),
            EncoderKind::CachedOpenAi => {
                let embedder = self.embedder.as_deref().ok_or_else(|| {
                    AppError::Internal(
                        "Tidepool CachedOpenAi encoder configured without an Embedder".into(),
                    )
                })?;
                let vectors = pre_embed_texts(embedder, texts).await?;
                let dims = if let Some(first) = vectors.values().next() {
                    let d = first.len().max(1);
                    self.cached_dims.store(d, Ordering::Relaxed);
                    d
                } else {
                    self.infer_dims(store_dir)
                };
                Ok(BridgeEncoder::cached(
                    self.encoder_model_id.clone(),
                    dims,
                    vectors,
                ))
            }
        }
    }

    /// Build a zero-I/O encoder matching any existing cached `graph.json` encoder ID,
    /// used when opening a store without embedding new texts (`stats`, `forget`, graph peek).
    fn build_open_encoder(&self, store_dir: &Path) -> BridgeEncoder {
        match self.config.encoder {
            EncoderKind::HashedTrigrams => BridgeEncoder::trigrams(),
            EncoderKind::CachedOpenAi => {
                if let Some(stamp) = peek_cached_encoder_id(store_dir) {
                    if let Some((model, dims_str)) = stamp.rsplit_once('/') {
                        if let Ok(dims) = dims_str.parse::<usize>() {
                            if dims > 0 {
                                self.cached_dims.store(dims, Ordering::Relaxed);
                                return BridgeEncoder::cached(
                                    model.to_owned(),
                                    dims,
                                    HashMap::new(),
                                );
                            }
                        }
                    }
                }
                BridgeEncoder::cached(
                    self.encoder_model_id.clone(),
                    self.infer_dims(store_dir),
                    HashMap::new(),
                )
            }
        }
    }

    fn infer_dims(&self, store_dir: &Path) -> usize {
        let recorded = self.cached_dims.load(Ordering::Relaxed);
        if recorded > 0 {
            return recorded;
        }
        if let Some(stamp) = peek_cached_encoder_id(store_dir) {
            if let Some((_, dims_str)) = stamp.rsplit_once('/') {
                if let Ok(dims) = dims_str.parse::<usize>() {
                    if dims > 0 {
                        self.cached_dims.store(dims, Ordering::Relaxed);
                        return dims;
                    }
                }
            }
        }
        EMBEDDING_DIMS
    }

    /// Centralized cross-pod `reset_epoch` check: when `walrus_registry` is attached,
    /// compares any existing local store's `reset_epoch` (treating epochless pre-reset
    /// journals as epoch `1`) against Postgres `tidepool_namespace_epochs.reset_epoch`.
    /// If stale (`local < remote`), evicts and deletes the local store under `.write()`.
    /// Returns `Ok(Some(remote_epoch))` when registry is attached, or `Ok(None)` without one.
    async fn enforce_namespace_epoch(&self, key: &StoreKey) -> Result<Option<i64>, AppError> {
        let Some(registry) = self.walrus_registry.as_ref() else {
            return Ok(None);
        };
        let remote_ep = registry.get_namespace_epoch(&key.owner, &key.namespace).await?;
        let dir = self.pool.store_dir(key);
        if self.pool.has_local_journal(key) {
            let effective_local_ep = read_checkpoint_state(&dir).reset_epoch.unwrap_or(1);
            if effective_local_ep < remote_ep {
                let lock = self.pool.lifecycle_lock(key).await;
                let _guard = lock.write().await;
                if self.pool.has_local_journal(key) {
                    let recheck_ep = read_checkpoint_state(&dir).reset_epoch.unwrap_or(1);
                    if recheck_ep < remote_ep {
                        self.pool.reset(key).await?;
                    }
                }
            }
        }
        Ok(Some(remote_ep))
    }

    fn bind_local_epoch_if_unset(dir: &Path, epoch: i64) -> Result<(), AppError> {
        let mut st = read_checkpoint_state(dir);
        if st.reset_epoch.is_none() {
            st.reset_epoch = Some(epoch);
            write_checkpoint_state(dir, &st)?;
        }
        Ok(())
    }

    /// Must be called WHILE holding `lifecycle_lock.read()` right BEFORE opening/mutating
    /// a store. Re-verifies Postgres `reset_epoch == expected_epoch` AND verifies any
    /// existing local store's `reset_epoch` matches `expected_epoch`, rejecting delayed
    /// pre-forget writes with `409 Conflict` even if a fresh post-forget store already exists.
    async fn verify_write_epoch_under_lock(
        &self,
        key: &StoreKey,
        expected_epoch: Option<i64>,
    ) -> Result<(), AppError> {
        let (Some(registry), Some(expected_ep)) = (self.walrus_registry.as_ref(), expected_epoch)
        else {
            return Ok(());
        };
        let live_ep = registry.get_namespace_epoch(&key.owner, &key.namespace).await?;
        if live_ep != expected_ep {
            return Err(AppError::Conflict(format!(
                "namespace {:?} was reset during write (epoch {expected_ep} -> {live_ep})",
                key.namespace
            )));
        }
        if self.pool.has_local_journal(key) {
            let local_ep = read_checkpoint_state(&self.pool.store_dir(key))
                .reset_epoch
                .unwrap_or(1);
            if local_ep != expected_ep {
                return Err(AppError::Conflict(format!(
                    "local store reset_epoch ({local_ep}) does not match write epoch ({expected_ep}) for namespace {:?}",
                    key.namespace
                )));
            }
        }
        Ok(())
    }

    /// Record raw text as a `BlobKind::TranscriptSpan` on `Channel::Operator`
    /// under `Principal::new(owner, Tier::Trusted)`.
    pub async fn record_text(
        &self,
        key: &StoreKey,
        owner: &str,
        text: &str,
        walrus_blob_id: Option<&str>,
        occurred_at: Option<DateTime<Utc>>,
    ) -> Result<TidepoolIngestSummary, AppError> {
        self.record_text_with_epoch(key, owner, text, walrus_blob_id, occurred_at, None)
            .await
    }

    async fn record_text_with_epoch(
        &self,
        key: &StoreKey,
        owner: &str,
        text: &str,
        walrus_blob_id: Option<&str>,
        occurred_at: Option<DateTime<Utc>>,
        pinned_epoch: Option<i64>,
    ) -> Result<TidepoolIngestSummary, AppError> {
        let at = occurred_at
            .map(chrono_to_jiff)
            .transpose()?
            .unwrap_or_else(jiff::Timestamp::now);
        let enforced_epoch = self.enforce_namespace_epoch(key).await?;
        let write_epoch = pinned_epoch.or(enforced_epoch);
        let dir = self.pool.store_dir(key);
        let rendered = format!("{}: {text}", BlobKind::TranscriptSpan);
        let encoder = self.build_encoder_for_texts(&dir, &[rendered]).await?;

        let lc = self.pool.lifecycle_lock(key).await;
        let _lc_guard = lc.read().await;
        self.verify_write_epoch_under_lock(key, write_epoch).await?;
        if self.config.walrus_checkpoint_enabled && !self.pool.has_local_journal(key) {
            if let Some(registry) = self.walrus_registry.as_ref() {
                if registry
                    .get_checkpoint(&key.owner, &key.namespace)
                    .await?
                    .is_some()
                {
                    return Err(AppError::Conflict(format!(
                        "namespace {:?} has an existing Walrus checkpoint and no local journal; hydrate before writing",
                        key.namespace
                    )));
                }
            }
        }

        let entry_arc = self.pool.get_or_open(key, &encoder).await?;
        let mut entry = entry_arc.lock().await;
        if let Some(ep) = write_epoch {
            Self::bind_local_epoch_if_unset(&dir, ep)?;
        }

        let ctx = WriteContext::new(Principal::new(owner, Tier::Trusted), "memwal", at)
            .on_channel(Channel::Operator)
            .at_clearance(Class::Private);

        let outcome =
            tidepool_compiler::record(&mut entry.store, ctx, BlobKind::TranscriptSpan, text, &encoder)
                .map_err(|e| AppError::Internal(format!("tidepool record failed: {e}")))?;

        entry
            .store
            .flush()
            .map_err(|e| AppError::Internal(format!("tidepool flush after record failed: {e}")))?;

        let source_node = outcome
            .delta
            .new_nodes
            .first()
            .or_else(|| outcome.delta.reasserted.first())
            .copied();

        if let (Some(node_id), Some(blob_id)) = (source_node, walrus_blob_id) {
            entry.record_walrus_ref(&node_id.to_string(), blob_id)?;
        }

        let asserted_node_ids = outcome
            .delta
            .new_nodes
            .iter()
            .chain(outcome.delta.reasserted.iter())
            .map(ToString::to_string)
            .collect();

        Ok(TidepoolIngestSummary {
            source_node_id: source_node.map(|id| id.to_string()),
            asserted_node_ids,
            diagnostics: outcome.diagnostics.iter().map(ToString::to_string).collect(),
            used_fallback: false,
            encoder_cache_misses: encoder.cache_misses(),
        })
    }

    /// Lower-level helper to compile and commit an explicit Tidepool L0 `Schema`.
    ///
    /// When `writer_tier == Tier::Trusted`, binds `Channel::Operator` so the
    /// asserted nodes carry `Tier::Trusted` integrity even without citing a prior
    /// span; non-Trusted writers remain model/agent assertions whose integrity is
    /// bounded by `meet(writer_tier, citations)`.
    #[allow(clippy::too_many_arguments)]
    pub async fn ingest_schema(
        &self,
        key: &StoreKey,
        writer_id: &str,
        writer_tier: Tier,
        schema: Schema,
        shown_ids: Vec<NodeId>,
        walrus_blob_id: Option<&str>,
        at: Option<DateTime<Utc>>,
    ) -> Result<TidepoolIngestSummary, AppError> {
        let enforced_epoch = self.enforce_namespace_epoch(key).await?;
        let ts = at
            .map(chrono_to_jiff)
            .transpose()?
            .unwrap_or_else(jiff::Timestamp::now);
        let dir = self.pool.store_dir(key);

        // Collect candidate texts against the existing graph without holding the
        // store lock across async embedding calls.
        let candidate_texts = {
            let lc = self.pool.lifecycle_lock(key).await;
            let _lc_guard = lc.read().await;
            let open_encoder = self.build_open_encoder(&dir);
            if let Some(entry_arc) = self.pool.get_if_exists(key, &open_encoder).await? {
                let entry = entry_arc.lock().await;
                collect_candidate_texts(&schema, entry.store.graph())
            } else {
                Vec::new()
            }
        };

        let encoder = self.build_encoder_for_texts(&dir, &candidate_texts).await?;
        let lc = self.pool.lifecycle_lock(key).await;
        let _lc_guard = lc.read().await;
        self.verify_write_epoch_under_lock(key, enforced_epoch).await?;
        let entry_arc = self.pool.get_or_open(key, &encoder).await?;
        let mut entry = entry_arc.lock().await;
        if let Some(ep) = enforced_epoch {
            Self::bind_local_epoch_if_unset(&dir, ep)?;
        }

        let mut ctx = WriteContext::new(Principal::new(writer_id, writer_tier), "memwal", ts)
            .at_clearance(Class::Private)
            .shown(Class::Private, shown_ids);
        if writer_tier == Tier::Trusted {
            ctx = ctx.on_channel(Channel::Operator);
        }

        let outcome = tidepool_compiler::commit(&mut entry.store, ctx, schema, &encoder)
            .map_err(|e| AppError::Internal(format!("tidepool commit failed: {e}")))?;

        entry
            .store
            .flush()
            .map_err(|e| AppError::Internal(format!("tidepool flush after commit failed: {e}")))?;

        let all_asserted: Vec<NodeId> = outcome
            .delta
            .new_nodes
            .iter()
            .chain(outcome.delta.reasserted.iter())
            .copied()
            .collect();

        if let Some(blob_id) = walrus_blob_id {
            // Link Fact and Blob nodes (not shared Entities, so forgetting one blob
            // never retires a shared subject/predicate entity used by other facts).
            let linkable: Vec<NodeId> = all_asserted
                .iter()
                .copied()
                .filter(|id| {
                    entry.store.graph().record(*id).is_some_and(|rec| {
                        matches!(rec.node.kind(), NodeKind::Fact | NodeKind::Blob)
                    })
                })
                .collect();
            let to_link = if linkable.is_empty() {
                &all_asserted
            } else {
                &linkable
            };
            for id in to_link {
                entry.record_walrus_ref(&id.to_string(), blob_id)?;
            }
        }

        Ok(TidepoolIngestSummary {
            source_node_id: None,
            asserted_node_ids: all_asserted.iter().map(ToString::to_string).collect(),
            diagnostics: outcome.diagnostics.iter().map(ToString::to_string).collect(),
            used_fallback: false,
            encoder_cache_misses: encoder.cache_misses(),
        })
    }

    /// Dual-write an analyzed MemWal turn into Tidepool:
    /// 1. Records `raw_text` as a `TranscriptSpan` under `owner` (`Tier::Trusted`).
    /// 2. Extracts a Tidepool `Schema` via LLM (when `config.llm_extract` is true
    ///    and an API key is configured, falling back to `flat_facts` on failure)
    ///    or deterministically from `flat_facts` (`&[(fact_text, walrus_blob_id)]`).
    /// 3. Commits the schema under `Principal::new(delegate_pk, Tier::Agent)` with
    ///    `shown_ids` containing the source blob and any recalled prior facts.
    /// 4. Persists `walrus_blob_id` links for the asserted nodes.
    pub async fn ingest_analyzed(
        &self,
        key: &StoreKey,
        owner: &str,
        delegate_pk: &str,
        raw_text: &str,
        flat_facts: &[(String, String)],
        occurred_at: Option<DateTime<Utc>>,
    ) -> Result<TidepoolIngestSummary, AppError> {
        let distinct_blobs: HashSet<&str> = flat_facts
            .iter()
            .map(|(_, blob_id)| blob_id.as_str())
            .filter(|b| !b.trim().is_empty())
            .collect();
        // If all flat facts share one Walrus blob ID, link the source TranscriptSpan
        // to it as well so forgetting that blob hides both the fact and its span.
        let shared_source_blob = if distinct_blobs.len() == 1 {
            distinct_blobs.iter().next().copied()
        } else {
            None
        };

        let expected_epoch = self.enforce_namespace_epoch(key).await?;
        let record_summary = self
            .record_text_with_epoch(key, owner, raw_text, shared_source_blob, occurred_at, expected_epoch)
            .await?;
        let source_node_hex = record_summary.source_node_id.clone();
        let mut shown_ids: Vec<NodeId> = Vec::new();
        if let Some(hex) = &source_node_hex {
            if let Ok(id) = hex.parse::<NodeId>() {
                shown_ids.push(id);
            }
        }

        let fact_texts: Vec<String> = flat_facts.iter().map(|(text, _)| text.clone()).collect();
        let mut used_fallback = false;
        let mut used_llm = false;

        let llm_server_cfg = if self.config.llm_extract {
            self.server_config
                .as_deref()
                .filter(|cfg| cfg.openai_api_key.as_deref().is_some_and(|k| !k.is_empty()))
        } else {
            None
        };

        let schema = if let Some(server_cfg) = llm_server_cfg {
            let prior_hits = self
                .recall(key, owner, raw_text, 10, None)
                .await
                .unwrap_or_default();
            let mut prior_facts = Vec::with_capacity(prior_hits.len() + 15);
            let mut seen_prior: HashSet<NodeId> = HashSet::new();
            for hit in prior_hits {
                if hit.node_kind != "fact" {
                    continue;
                }
                if let Ok(id) = hit.node_id.parse::<NodeId>() {
                    if seen_prior.insert(id) {
                        shown_ids.push(id);
                        prior_facts.push((hit.node_id, hit.text));
                    }
                }
            }
            // Supplement similarity-recalled priors with the most recent live
            // visible Fact nodes in this namespace. Under stateless HTTP
            // `/api/analyze`, qualifying or superseding turns ("I went
            // vegetarian" -> "favorite_restaurant Peter Luger") often have low
            // cosine similarity to the target fact; without including recent
            // live facts in `prior_facts` and `shown_ids`, Tidepool's I10 check
            // prevents any edge targeting them.
            let recent_facts = {
                let lc = self.pool.lifecycle_lock(key).await;
                let _lc_guard = lc.read().await;
                let dir = self.pool.store_dir(key);
                let open_encoder = self.build_open_encoder(&dir);
                if let Some(entry_arc) = self.pool.get_if_exists(key, &open_encoder).await? {
                    let entry = entry_arc.lock().await;
                    let reader = Reader::new(owner, Class::Private);
                    collect_recent_live_facts(entry.store.graph(), &reader, 15)
                } else {
                    Vec::new()
                }
            };
            for (id, text) in recent_facts {
                if seen_prior.insert(id) {
                    shown_ids.push(id);
                    prior_facts.push((id.to_string(), text));
                }
            }
            match extract_graph_schema_llm(
                &self.http_client,
                server_cfg,
                raw_text,
                &fact_texts,
                &prior_facts,
                source_node_hex.as_deref(),
                occurred_at,
            )
            .await
            {
                Ok(schema) if !schema.ops.is_empty() => {
                    used_llm = true;
                    schema
                }
                Ok(_) => {
                    tracing::warn!("Tidepool LLM extractor returned empty ops; falling back to flat facts");
                    used_fallback = true;
                    schema_from_flat_facts(
                        owner,
                        &fact_texts,
                        source_node_hex.as_deref(),
                        occurred_at,
                    )?
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "Tidepool LLM extraction failed; falling back to flat facts"
                    );
                    used_fallback = true;
                    schema_from_flat_facts(
                        owner,
                        &fact_texts,
                        source_node_hex.as_deref(),
                        occurred_at,
                    )?
                }
            }
        } else {
            schema_from_flat_facts(
                owner,
                &fact_texts,
                source_node_hex.as_deref(),
                occurred_at,
            )?
        };

        let ts = occurred_at
            .map(chrono_to_jiff)
            .transpose()?
            .unwrap_or_else(jiff::Timestamp::now);
        let dir = self.pool.store_dir(key);

        let candidate_texts = {
            let lc = self.pool.lifecycle_lock(key).await;
            let _lc_guard = lc.read().await;
            let open_encoder = self.build_open_encoder(&dir);
            if let Some(entry_arc) = self.pool.get_if_exists(key, &open_encoder).await? {
                let entry = entry_arc.lock().await;
                collect_candidate_texts(&schema, entry.store.graph())
            } else {
                Vec::new()
            }
        };

        let encoder = self.build_encoder_for_texts(&dir, &candidate_texts).await?;
        let lc = self.pool.lifecycle_lock(key).await;
        let _lc_guard = lc.read().await;
        self.verify_write_epoch_under_lock(key, expected_epoch).await?;
        let entry_arc = self.pool.get_or_open(key, &encoder).await?;
        let mut entry = entry_arc.lock().await;
        if let Some(ep) = expected_epoch {
            Self::bind_local_epoch_if_unset(&dir, ep)?;
        }

        let ctx = WriteContext::new(Principal::new(delegate_pk, Tier::Agent), "memwal", ts)
            .at_clearance(Class::Private)
            .shown(Class::Private, shown_ids);

        let outcome = tidepool_compiler::commit(&mut entry.store, ctx, schema, &encoder)
            .map_err(|e| AppError::Internal(format!("tidepool ingest commit failed: {e}")))?;

        entry
            .store
            .flush()
            .map_err(|e| AppError::Internal(format!("tidepool flush after ingest failed: {e}")))?;

        if used_llm {
            if let Some(primary_blob) = flat_facts
                .first()
                .map(|(_, b)| b.as_str())
                .filter(|b| !b.trim().is_empty())
            {
                for id in outcome
                    .delta
                    .new_nodes
                    .iter()
                    .chain(outcome.delta.reasserted.iter())
                {
                    let is_fact_or_blob = entry.store.graph().record(*id).is_some_and(|rec| {
                        matches!(rec.node.kind(), NodeKind::Fact | NodeKind::Blob)
                    });
                    if is_fact_or_blob {
                        entry.record_walrus_ref(&id.to_string(), primary_blob)?;
                    }
                }
            }
        } else {
            for (idx, (fact_text, blob_id)) in flat_facts.iter().enumerate() {
                if fact_text.trim().is_empty() || blob_id.trim().is_empty() {
                    continue;
                }
                let label = format!("f{idx}");
                if let Some(node_id) = outcome.delta.labelled.get(&label) {
                    entry.record_walrus_ref(&node_id.to_string(), blob_id)?;
                }
            }
        }

        let mut asserted_node_ids = record_summary.asserted_node_ids;
        for id in outcome
            .delta
            .new_nodes
            .iter()
            .chain(outcome.delta.reasserted.iter())
        {
            let hex = id.to_string();
            if !asserted_node_ids.contains(&hex) {
                asserted_node_ids.push(hex);
            }
        }

        let mut diagnostics = record_summary.diagnostics;
        diagnostics.extend(outcome.diagnostics.iter().map(ToString::to_string));

        Ok(TidepoolIngestSummary {
            source_node_id: source_node_hex,
            asserted_node_ids,
            diagnostics,
            used_fallback,
            encoder_cache_misses: record_summary.encoder_cache_misses + encoder.cache_misses(),
        })
    }

    /// Stage 1 of unified single-pass extraction: gather prior live Tidepool
    /// `Fact` nodes (similarity + top-15 recent) and invoke `extract_unified_llm`
    /// once to produce both Walrus Memory `ExtractedFact` rows and typed
    /// `UnifiedFact` records for deterministic L0 compilation.
    pub async fn extract_unified(
        &self,
        key: &StoreKey,
        owner: &str,
        raw_text: &str,
        occurred_at: Option<DateTime<Utc>>,
    ) -> Result<UnifiedPreparedTurn, AppError> {
        let server_cfg = self.server_config.as_deref().ok_or_else(|| {
            AppError::Internal("server config not wired for unified Tidepool extraction".into())
        })?;
        let reset_epoch = self.enforce_namespace_epoch(key).await?;

        let mut shown_ids: Vec<NodeId> = Vec::new();
        let mut seen_prior: HashSet<NodeId> = HashSet::new();
        let mut prior_facts: Vec<(String, String)> = Vec::new();

        for hit in self.recall(key, owner, raw_text, 8, occurred_at).await? {
            if hit.node_kind != "fact" {
                continue;
            }
            if let Ok(id) = hit.node_id.parse::<NodeId>() {
                if seen_prior.insert(id) {
                    shown_ids.push(id);
                    prior_facts.push((hit.node_id, hit.text));
                }
            }
        }

        let recent_facts = {
            let lc = self.pool.lifecycle_lock(key).await;
            let _lc_guard = lc.read().await;
            let dir = self.pool.store_dir(key);
            let open_encoder = self.build_open_encoder(&dir);
            if let Some(entry_arc) = self.pool.get_if_exists(key, &open_encoder).await? {
                let entry = entry_arc.lock().await;
                let reader = Reader::new(owner, Class::Private);
                collect_recent_live_facts(entry.store.graph(), &reader, 15)
            } else {
                Vec::new()
            }
        };
        for (id, text) in recent_facts {
            if seen_prior.insert(id) {
                shown_ids.push(id);
                prior_facts.push((id.to_string(), text));
            }
        }

        let max_retries = self.config.extract_retries;
        let extract_mode = self.config.extract_mode;
        let (extracted_facts, payload, retries_used) = match extract_mode {
            ExtractMode::Unified => {
                let (extraction, retries) = extract_unified_llm(
                    &self.http_client,
                    server_cfg,
                    &self.config.extract_model,
                    raw_text,
                    &prior_facts,
                    occurred_at,
                    max_retries,
                )
                .await?;
                let ef = unified_to_extracted_facts(&extraction.facts);
                (ef, PreparedPayload::Unified(extraction.facts), retries)
            }
            ExtractMode::RichGraph => {
                let (extraction, retries) = extract_rich_graph_llm(
                    &self.http_client,
                    server_cfg,
                    &self.config.extract_model,
                    raw_text,
                    &prior_facts,
                    occurred_at,
                    max_retries,
                )
                .await?;
                let ef = unified_to_extracted_facts(&extraction.facts);
                (ef, PreparedPayload::RichGraph(extraction), retries)
            }
            ExtractMode::RawL0 => {
                let ((schema, ef, edge_kinds), retries) = extract_raw_l0_llm(
                    &self.http_client,
                    server_cfg,
                    &self.config.extract_model,
                    raw_text,
                    &prior_facts,
                    None,
                    occurred_at,
                    max_retries,
                )
                .await?;
                (ef, PreparedPayload::RawL0 { schema, edge_kinds }, retries)
            }
        };

        let prior_ids = prior_facts.into_iter().map(|(id, _)| id).collect();

        Ok(UnifiedPreparedTurn {
            extracted_facts,
            payload,
            prior_ids,
            shown_ids,
            retries_used,
            extract_mode,
            reset_epoch,
        })
    }

    /// Stage 2 of unified single-pass extraction: record the raw `TranscriptSpan`,
    /// compile `prepared.payload` into Tidepool L0 ops, commit under `delegate_pk`,
    /// and link every `f<idx>` fact to its Walrus ID. Returns `(summary, edge_kinds)`.
    #[allow(clippy::too_many_arguments)]
    pub async fn commit_unified(
        &self,
        key: &StoreKey,
        owner: &str,
        delegate_pk: &str,
        raw_text: &str,
        prepared: &UnifiedPreparedTurn,
        stored_pairs: &[(String, String)],
        occurred_at: Option<DateTime<Utc>>,
    ) -> Result<(TidepoolIngestSummary, Vec<String>), AppError> {
        let primary_blob = stored_pairs.first().map(|(_, b)| b.as_str());
        let expected_epoch = match prepared.reset_epoch {
            Some(ep) => Some(ep),
            None => self.enforce_namespace_epoch(key).await?,
        };
        let record_summary = self
            .record_text_with_epoch(key, owner, raw_text, primary_blob, occurred_at, expected_epoch)
            .await?;

        let source_node_hex = record_summary.source_node_id.clone();
        let mut shown_ids = prepared.shown_ids.clone();
        if let Some(id) = source_node_hex
            .as_deref()
            .and_then(|h| h.parse::<NodeId>().ok())
        {
            if !shown_ids.contains(&id) {
                shown_ids.push(id);
            }
        }

        let fallback_subject = infer_speaker_subject(raw_text);
        let (schema, edge_kinds) = match &prepared.payload {
            PreparedPayload::Unified(facts) => {
                let s = compile_unified_to_schema(
                    facts,
                    &fallback_subject,
                    &prepared.prior_ids,
                    source_node_hex.as_deref(),
                    occurred_at,
                );
                let ek: Vec<String> = s
                    .ops
                    .iter()
                    .filter(|o| o.get("op").and_then(|v| v.as_str()) == Some("edge"))
                    .filter_map(|o| o.get("kind").and_then(|v| v.as_str()).map(str::to_owned))
                    .collect();
                (s, ek)
            }
            PreparedPayload::RichGraph(rich) => compile_rich_graph_to_schema(
                rich,
                &fallback_subject,
                &prepared.prior_ids,
                source_node_hex.as_deref(),
                occurred_at,
            ),
            PreparedPayload::RawL0 { schema, edge_kinds } => {
                let mut cloned = schema.clone();
                if let Some(hex) = source_node_hex.as_deref().filter(|s| !s.trim().is_empty()) {
                    for op in &mut cloned.ops {
                        if let Some(map) = op.as_object_mut() {
                            map.insert(
                                "cites".into(),
                                serde_json::Value::Array(vec![serde_json::Value::String(
                                    hex.to_owned(),
                                )]),
                            );
                        }
                    }
                }
                (cloned, edge_kinds.clone())
            }
        };

        let ts = occurred_at
            .map(chrono_to_jiff)
            .transpose()?
            .unwrap_or_else(jiff::Timestamp::now);
        let dir = self.pool.store_dir(key);

        let candidate_texts = {
            let lc = self.pool.lifecycle_lock(key).await;
            let _lc_guard = lc.read().await;
            let open_encoder = self.build_open_encoder(&dir);
            if let Some(entry_arc) = self.pool.get_if_exists(key, &open_encoder).await? {
                let entry = entry_arc.lock().await;
                collect_candidate_texts(&schema, entry.store.graph())
            } else {
                Vec::new()
            }
        };

        let encoder = self.build_encoder_for_texts(&dir, &candidate_texts).await?;
        let lc = self.pool.lifecycle_lock(key).await;
        let _lc_guard = lc.read().await;
        self.verify_write_epoch_under_lock(key, expected_epoch).await?;
        let entry_arc = self.pool.get_or_open(key, &encoder).await?;
        let mut entry = entry_arc.lock().await;
        if let Some(ep) = expected_epoch {
            Self::bind_local_epoch_if_unset(&dir, ep)?;
        }

        let ctx = WriteContext::new(Principal::new(delegate_pk, Tier::Agent), "memwal", ts)
            .at_clearance(Class::Private)
            .shown(Class::Private, shown_ids);

        let outcome = tidepool_compiler::commit(&mut entry.store, ctx, schema, &encoder)
            .map_err(|e| AppError::Internal(format!("tidepool unified commit failed: {e}")))?;

        entry
            .store
            .flush()
            .map_err(|e| AppError::Internal(format!("tidepool flush after unified commit failed: {e}")))?;

        for (idx, (_, blob_id)) in stored_pairs.iter().enumerate() {
            if blob_id.trim().is_empty() {
                continue;
            }
            let label = format!("f{idx}");
            if let Some(node_id) = outcome.delta.labelled.get(&label) {
                entry.record_walrus_ref(&node_id.to_string(), blob_id)?;
            }
        }

        let mut asserted_node_ids = record_summary.asserted_node_ids;
        for id in outcome
            .delta
            .new_nodes
            .iter()
            .chain(outcome.delta.reasserted.iter())
        {
            let hex = id.to_string();
            if !asserted_node_ids.contains(&hex) {
                asserted_node_ids.push(hex);
            }
        }

        let mut diagnostics = record_summary.diagnostics;
        diagnostics.extend(outcome.diagnostics.iter().map(ToString::to_string));

        Ok((
            TidepoolIngestSummary {
                source_node_id: source_node_hex,
                asserted_node_ids,
                diagnostics,
                used_fallback: false,
                encoder_cache_misses: record_summary.encoder_cache_misses + encoder.cache_misses(),
            },
            edge_kinds,
        ))
    }

    /// Stateless recall over a `(owner, namespace)` store.
    ///
    /// Does NOT call `Store::deliver`, so repeated identical queries return
    /// matching results rather than an empty page-table delta.
    pub async fn recall(
        &self,
        key: &StoreKey,
        owner: &str,
        query: &str,
        limit: usize,
        as_of: Option<DateTime<Utc>>,
    ) -> Result<Vec<TidepoolRecallHit>, AppError> {
        if limit == 0 || query.trim().is_empty() {
            return Ok(Vec::new());
        }
        self.enforce_namespace_epoch(key).await?;
        if !self.pool.has_local_journal(key) {
            return Ok(Vec::new());
        }
        let dir = self.pool.store_dir(key);
        let encoder = self
            .build_encoder_for_texts(&dir, &[query.to_owned()])
            .await?;

        let lc = self.pool.lifecycle_lock(key).await;
        let _lc_guard = lc.read().await;
        let Some(entry_arc) = self.pool.get_if_exists(key, &encoder).await? else {
            return Ok(Vec::new());
        };
        let entry = entry_arc.lock().await;
        let graph = entry.store.graph();

        let mut reader = Reader::new(owner, Class::Private);
        if let Some(dt) = as_of {
            reader = reader.as_of(chrono_to_jiff(dt)?);
        }

        let mut q = Query::text(query, self.config.default_budget);
        q.depth = self.config.default_depth;
        q.seeds = self.config.default_seeds;

        let view = tidepool_query::recall::with_ranking(
            graph,
            &reader,
            &encoder,
            &q,
            self.config.ranking.to_tidepool(),
        )
        .map_err(|e| AppError::Internal(format!("tidepool recall failed: {e}")))?;

        let names = |id: NodeId| match graph.record(id).map(|r| &r.node) {
            Some(Node::Entity { name }) => Some(name.to_string()),
            _ => None,
        };

        // Precompute query vector once so we can break Tidepool's distance-0
        // relevance=1.0 ties deterministically by cosine similarity (TP-11 wrapper fix).
        let query_embedding = encoder.encode(query);

        let mut primary_hits: Vec<(u8, f32, TidepoolRecallHit)> = Vec::new();
        let mut entity_hits: Vec<(f32, TidepoolRecallHit)> = Vec::new();

        for returned in view.nodes {
            if returned.content != Content::Full {
                continue;
            }
            let Some(record) = graph.record(returned.id) else {
                continue;
            };
            // Workaround for Tidepool TP-10 (`tidepool-query/src/recall.rs:167-177`):
            // `from_spans` expands live TranscriptSpan seeds to citing dependents
            // without checking `record.liveness == Liveness::Live`, resurrecting
            // superseded/retired facts at distance 0.
            if record.liveness != Liveness::Live {
                continue;
            }
            let node_id = returned.id.to_string();
            let blob_id = entry
                .blob_id_for(&node_id)
                .map(str::to_owned)
                .unwrap_or_else(|| node_id.clone());
            let mut text = render::full(&record.node, &names);
            // Wrapper fix for TP-13: `render::full` omits assertion `valid.from`,
            // so temporal facts lose their resolved date unless we surface it.
            if returned.kind == NodeKind::Fact {
                if let Some(date_prefix) = latest_valid_from_date(graph, returned.id, &reader) {
                    if !text.contains(&date_prefix) {
                        text = format!("[{date_prefix}] {text}");
                    }
                }
            }
            let cosine_sim = graph
                .embedding(returned.id)
                .map(|emb| query_embedding.cosine(emb).clamp(0.0, 1.0))
                .unwrap_or(0.0);
            let distance = if cosine_sim > 0.0 {
                (1.0 - f64::from(cosine_sim)).clamp(0.0, 1.0)
            } else {
                (1.0 - f64::from(returned.relevance)).clamp(0.0, 1.0)
            };
            let hit = TidepoolRecallHit {
                node_id,
                blob_id,
                text,
                relevance: returned.relevance,
                distance,
                node_kind: returned.kind.to_string(),
                cost: returned.cost,
            };

            match returned.kind {
                NodeKind::Fact => primary_hits.push((0, cosine_sim, hit)),
                NodeKind::Blob => primary_hits.push((1, cosine_sim, hit)),
                NodeKind::Entity => {
                    if !graph.is_vocabulary_for(returned.id, &reader) {
                        entity_hits.push((cosine_sim, hit));
                    }
                }
            }
        }

        let mut results: Vec<TidepoolRecallHit> = if !primary_hits.is_empty() {
            primary_hits.sort_by(|(rank_a, sim_a, a), (rank_b, sim_b, b)| {
                rank_a
                    .cmp(rank_b)
                    .then_with(|| b.relevance.total_cmp(&a.relevance))
                    .then_with(|| sim_b.total_cmp(sim_a))
                    .then_with(|| a.cost.cmp(&b.cost))
                    .then_with(|| a.node_id.cmp(&b.node_id))
            });
            primary_hits.into_iter().map(|(_, _, hit)| hit).collect()
        } else {
            entity_hits.sort_by(|(sim_a, a), (sim_b, b)| {
                b.relevance
                    .total_cmp(&a.relevance)
                    .then_with(|| sim_b.total_cmp(sim_a))
                    .then_with(|| a.cost.cmp(&b.cost))
                    .then_with(|| a.node_id.cmp(&b.node_id))
            });
            entity_hits.into_iter().map(|(_, hit)| hit).collect()
        };

        results.truncate(limit);
        Ok(results)
    }

    /// Prune every node linked to `blob_id` under `Principal::new(owner, Tier::Trusted)`.
    ///
    /// Returns the number of newly retired nodes (already-retired nodes are skipped).
    pub async fn forget_by_blob_id(
        &self,
        key: &StoreKey,
        owner: &str,
        blob_id: &str,
        reason: &str,
    ) -> Result<usize, AppError> {
        self.enforce_namespace_epoch(key).await?;
        let lc = self.pool.lifecycle_lock(key).await;
        let _lc_guard = lc.read().await;
        self.forget_by_blob_id_locked(key, owner, blob_id, reason, true)
            .await
    }

    async fn forget_by_blob_id_locked(
        &self,
        key: &StoreKey,
        owner: &str,
        blob_id: &str,
        reason: &str,
        delete_registry_provenance: bool,
    ) -> Result<usize, AppError> {
        let dir = self.pool.store_dir(key);
        let encoder = self.build_open_encoder(&dir);
        let mut pruned = 0usize;

        if let Some(entry_arc) = self.pool.get_if_exists(key, &encoder).await? {
            let mut entry = entry_arc.lock().await;
            let node_ids = entry.nodes_for_blob(blob_id);
            let by = Principal::new(owner, Tier::Trusted);

            for node_id in node_ids {
                match entry.store.prune(&by, node_id, reason) {
                    Ok(_) => pruned += 1,
                    Err(OpError::LivenessUnchanged(_)) => {}
                    Err(e) => {
                        return Err(AppError::Internal(format!(
                            "tidepool prune failed for {node_id}: {e}"
                        )));
                    }
                }
            }

            if pruned > 0 {
                entry.store.flush().map_err(|e| {
                    AppError::Internal(format!("tidepool flush after prune failed: {e}"))
                })?;
            }
        }

        if delete_registry_provenance {
            if let Some(registry) = self.walrus_registry.as_ref() {
                registry
                    .delete_provenance_by_blob(&key.owner, &key.namespace, blob_id)
                    .await?;
            }
        }

        Ok(pruned)
    }

    /// Evict and delete the on-disk Tidepool store AND any Postgres Walrus checkpoint
    /// and provenance rows for `key` (so `/api/forget` never resurrects forgotten data
    /// via cold auto-hydration or provenance node lookup).
    pub async fn reset_namespace(&self, key: &StoreKey) -> Result<(), AppError> {
        let lc = self.pool.lifecycle_lock(key).await;
        let _lc_guard = lc.write().await;
        self.auto_checkpoint.clear_namespace(key);
        self.pool.reset(key).await?;
        if let Some(registry) = self.walrus_registry.as_ref() {
            registry
                .delete_namespace_state(&key.owner, &key.namespace)
                .await?;
        }
        Ok(())
    }

    /// Read store statistics for `key` without creating an empty local store if none exists.
    pub async fn stats(&self, key: &StoreKey) -> Result<TidepoolStoreStats, AppError> {
        self.enforce_namespace_epoch(key).await?;
        let lc = self.pool.lifecycle_lock(key).await;
        let _lc_guard = lc.read().await;
        let dir = self.pool.store_dir(key);
        let encoder = self.build_open_encoder(&dir);
        let Some(entry_arc) = self.pool.get_if_exists(key, &encoder).await? else {
            return Ok(TidepoolStoreStats {
                total_nodes: 0,
                live_nodes: 0,
                journal_len: 0,
                walrus_ref_count: 0,
            });
        };
        let entry = entry_arc.lock().await;
        let graph = entry.store.graph();

        let mut total_nodes = 0usize;
        let mut live_nodes = 0usize;
        for id in graph.node_ids() {
            total_nodes += 1;
            if graph
                .record(id)
                .is_some_and(|rec| rec.liveness == Liveness::Live)
            {
                live_nodes += 1;
            }
        }

        Ok(TidepoolStoreStats {
            total_nodes,
            live_nodes,
            journal_len: entry.store.journal().len() as u64,
            walrus_ref_count: entry.refs_by_node.len(),
        })
    }

    // =========================================================================
    // WALM-1148 Walrus × Tidepool Use Cases (Checkpoints, Provenance, Brains, Compaction)
    // =========================================================================

    /// Automatically invalidate a stale local store after a cross-pod `/api/forget`
    /// (`local reset_epoch < remote reset_epoch`), and hydrate `(owner, namespace)`
    /// from its latest Walrus checkpoint when local `TIDEPOOL_DATA_DIR` has no
    /// `journal.jsonl` yet (stateless pod / TEE boot).
    pub async fn ensure_hydrated_if_missing(
        &self,
        key: &StoreKey,
        auth: &AuthInfo,
    ) -> Result<Option<HydrationSummary>, AppError> {
        let Some(registry) = self.walrus_registry.as_ref() else {
            return Ok(None);
        };
        self.enforce_namespace_epoch(key).await?;

        if self.pool.has_local_journal(key) || !self.config.walrus_checkpoint_enabled {
            return Ok(None);
        }
        let lock = self.pool.lifecycle_lock(key).await;
        let _guard = lock.write().await;
        if self.pool.has_local_journal(key) {
            return Ok(None);
        }
        let Some(rec) = registry.get_checkpoint(&key.owner, &key.namespace).await? else {
            return Ok(None);
        };
        let summary = self
            .hydrate_namespace_locked(
                key,
                Some(&rec.checkpoint_blob_id),
                Some(&rec.payload_sha256),
                Some(rec.generation),
                true,
                auth,
            )
            .await?;
        Ok(Some(summary))
    }

    /// Use Case 1: Flush `(owner, namespace)`, pack `key` + `config.json` +
    /// `journal.jsonl` (+ optional `walrus_refs.jsonl`, `checkpoint_state.json`, and
    /// binary `f16` vectors) under a shared `.read()` lifecycle guard + store lock for
    /// snapshot consistency, then release BOTH locks before Seal-encrypting, uploading
    /// to Walrus, and CAS-updating Postgres on `(generation, base_blob_id, head_pos)`.
    pub async fn checkpoint_namespace(
        &self,
        key: &StoreKey,
        account_id: &str,
        include_f16_override: Option<bool>,
    ) -> Result<CheckpointSummary, AppError> {
        let pub_lock = self.pool.publication_lock(key).await;
        let _pub_guard = pub_lock.lock().await;

        let transport = self.require_walrus_transport()?;
        let dir = self.pool.store_dir(key);
        let include_f16 = include_f16_override.unwrap_or(self.config.checkpoint_include_f16);

        let (remote_rec, remote_epoch) = if let Some(registry) = self.walrus_registry.as_ref() {
            let rec = registry.get_checkpoint(&key.owner, &key.namespace).await?;
            let epoch = registry.get_namespace_epoch(&key.owner, &key.namespace).await?;
            (rec, epoch)
        } else {
            (None, 1)
        };

        // Capture dirty turn count BEFORE taking the local store snapshot so any writes
        // arriving while the archive uploads remain dirty for the next checkpoint.
        let pre_snapshot_dirty_turns = self.auto_checkpoint.current_dirty_turns(key);

        // Snapshot phase: hold shared lifecycle `.read()` + store mutex ONLY while flushing & packing.
        let (state, expected_epoch, new_generation, head_pos, packed, snapshot_address_key) = {
            let lock = self.pool.lifecycle_lock(key).await;
            let _read_guard = lock.read().await;

            if !self.pool.has_local_journal(key) && remote_rec.is_some() {
                return Err(AppError::Conflict(format!(
                    "namespace {:?} has an existing Walrus checkpoint and no local journal; hydrate before checkpointing",
                    key.namespace
                )));
            }

            let state = read_checkpoint_state(&dir);
            let expected_epoch = if self.pool.has_local_journal(key) {
                state.reset_epoch.unwrap_or(1)
            } else {
                remote_epoch
            };
            if expected_epoch != remote_epoch {
                return Err(AppError::Conflict(format!(
                    "local store reset_epoch ({expected_epoch}) does not match current namespace reset_epoch ({remote_epoch}) for namespace {:?}",
                    key.namespace
                )));
            }
            if let Some(rec) = &remote_rec {
                if state.generation != rec.generation
                    || state.base_blob_id.as_deref() != Some(rec.checkpoint_blob_id.as_str())
                {
                    return Err(AppError::Conflict(format!(
                        "local store lineage (generation={}, base_blob={:?}) does not match remote checkpoint (generation={}, blob={}) for namespace {:?}; hydrate before checkpointing",
                        state.generation,
                        state.base_blob_id,
                        rec.generation,
                        rec.checkpoint_blob_id,
                        key.namespace
                    )));
                }
            }

            let encoder = self.build_open_encoder(&dir);
            let entry_arc = self.pool.get_or_open(key, &encoder).await?;
            let mut entry = entry_arc.lock().await;
            entry
                .store
                .flush()
                .map_err(|e| AppError::Internal(format!("flush store before checkpoint: {e}")))?;
            let pos = entry.store.journal().next_pos().0;
            let snapshot_key = std::fs::read(dir.join("key"))
                .map_err(|e| AppError::Internal(format!("read store key before checkpoint: {e}")))?;
            let new_gen = if state.pending_compaction {
                state.generation + 1
            } else {
                state.generation
            };
            // Pack the advanced generation + reset_epoch into the archive without mutating disk before CAS.
            let packed_state = LocalCheckpointState {
                generation: new_gen,
                reset_epoch: Some(expected_epoch),
                base_blob_id: state.base_blob_id.clone(),
                pending_compaction: false,
                pending_pruned_blobs: Vec::new(),
                pending_remapped_nodes: Vec::new(),
            };
            let packed = pack_store_checkpoint_with_state(&dir, include_f16, Some(&packed_state))?;
            (state, expected_epoch, new_gen, pos, packed, snapshot_key)
        };

        // Network phase: reserve storage quota BEFORE Seal-encrypting & uploading to Walrus
        // (ZERO store or lifecycle locks held during upload; reservation released AFTER commit or on error).
        let reservation_id = self
            .reserve_walrus_quota(&key.owner, "checkpoint", packed.gzip_bytes.len())
            .await?;
        let upload_and_commit: Result<CheckpointSummary, AppError> = async {
            let summary = upload_packed_checkpoint(
                packed,
                head_pos,
                transport,
                &key.owner,
                account_id,
                &key.namespace,
            )
            .await?;

            if let Some(registry) = self.walrus_registry.as_ref() {
                if state.pending_compaction {
                    registry
                        .commit_compaction_and_sync_provenance(
                            &key.owner,
                            &key.namespace,
                            &summary.checkpoint_blob_id,
                            summary.head_pos,
                            summary.raw_bytes,
                            summary.gzip_bytes,
                            summary.ciphertext_bytes,
                            &summary.payload_sha256,
                            summary.includes_f16,
                            expected_epoch,
                            state.generation,
                            state.base_blob_id.as_deref(),
                            new_generation,
                            &state.pending_pruned_blobs,
                            &state.pending_remapped_nodes,
                        )
                        .await?;
                } else {
                    registry
                        .upsert_checkpoint(
                            &key.owner,
                            &key.namespace,
                            &summary.checkpoint_blob_id,
                            summary.head_pos,
                            summary.raw_bytes,
                            summary.gzip_bytes,
                            summary.ciphertext_bytes,
                            &summary.payload_sha256,
                            summary.includes_f16,
                            expected_epoch,
                            state.generation,
                            state.base_blob_id.as_deref(),
                            new_generation,
                        )
                        .await?;
                }
            }
            Ok(summary)
        }
        .await;
        self.release_walrus_quota(reservation_id).await;
        let summary = upload_and_commit?;

        // Advance local checkpoint lineage AFTER Postgres CAS succeeds ONLY IF the local
        // store identity (`key` + `checkpoint_state.json`) was NOT replaced while uploading.
        {
            let lock = self.pool.lifecycle_lock(key).await;
            let _write_guard = lock.write().await;
            let same_store = self.pool.has_local_journal(key)
                && std::fs::read(dir.join("key")).ok().as_deref()
                    == Some(snapshot_address_key.as_slice())
                && read_checkpoint_state(&dir) == state;
            if same_store {
                write_checkpoint_state(
                    &dir,
                    &LocalCheckpointState {
                        generation: new_generation,
                        reset_epoch: Some(expected_epoch),
                        base_blob_id: Some(summary.checkpoint_blob_id.clone()),
                        pending_compaction: false,
                        pending_pruned_blobs: Vec::new(),
                        pending_remapped_nodes: Vec::new(),
                    },
                )?;
                self.auto_checkpoint
                    .consume_dirty_turns(key, pre_snapshot_dirty_turns);
            }
        }

        Ok(summary)
    }

    /// Use Case 1: Download, Seal-decrypt, verify, and unpack a Walrus checkpoint
    /// into a staging directory BEFORE evicting the live store, then atomically swap
    /// with rollback protection if reopening via `Store::open` fails.
    pub async fn hydrate_namespace(
        &self,
        key: &StoreKey,
        blob_id_override: Option<&str>,
        expected_sha256_override: Option<&str>,
        auth: &AuthInfo,
    ) -> Result<HydrationSummary, AppError> {
        let lock = self.pool.lifecycle_lock(key).await;
        let _guard = lock.write().await;
        self.hydrate_namespace_locked(
            key,
            blob_id_override,
            expected_sha256_override,
            None,
            blob_id_override.is_none(),
            auth,
        )
        .await
    }

    async fn hydrate_namespace_locked(
        &self,
        key: &StoreKey,
        blob_id_override: Option<&str>,
        expected_sha256_override: Option<&str>,
        generation_override: Option<i64>,
        verify_registry_pointer: bool,
        auth: &AuthInfo,
    ) -> Result<HydrationSummary, AppError> {
        let transport = self.require_walrus_transport()?;
        let pre_epoch = if let Some(registry) = self.walrus_registry.as_ref() {
            Some(registry.get_namespace_epoch(&key.owner, &key.namespace).await?)
        } else {
            None
        };
        let (blob_id, expected_sha256, remote_generation) = match blob_id_override {
            Some(id) => (
                id.to_owned(),
                expected_sha256_override.map(str::to_owned),
                generation_override,
            ),
            None => {
                let registry = self.walrus_registry.as_ref().ok_or_else(|| {
                    AppError::BadRequest(
                        "blob_id is required when no Postgres checkpoint registry is attached"
                            .into(),
                    )
                })?;
                let rec = registry
                    .get_checkpoint(&key.owner, &key.namespace)
                    .await?
                    .ok_or_else(|| {
                        AppError::BlobNotFound(format!(
                            "no Walrus checkpoint registered for namespace {:?}",
                            key.namespace
                        ))
                    })?;
                (
                    rec.checkpoint_blob_id,
                    Some(rec.payload_sha256),
                    Some(rec.generation),
                )
            }
        };

        let dir = self.pool.store_dir(key);
        // Download, decrypt, verify SHA-256, and unpack into staging BEFORE evicting live store.
        let (staging, mut summary) = download_checkpoint_to_staging(
            &dir,
            &blob_id,
            expected_sha256.as_deref(),
            transport,
            &key.owner,
            &key.namespace,
            auth,
        )
        .await?;

        let staged_state = read_checkpoint_state(&staging);
        // Re-validate durable `reset_epoch` (and registry checkpoint identity when applicable)
        // BEFORE installing `staging`, so a concurrent `/api/forget` during download can never
        // have a pre-forget checkpoint stamped with the post-forget epoch!
        if let (Some(registry), Some(expected_ep)) = (self.walrus_registry.as_ref(), pre_epoch) {
            if let Some(archive_ep) = staged_state.reset_epoch {
                if archive_ep != expected_ep {
                    let _ = std::fs::remove_dir_all(&staging);
                    return Err(AppError::Conflict(format!(
                        "checkpoint archive reset_epoch ({archive_ep}) does not match current namespace reset_epoch ({expected_ep}) for namespace {:?}",
                        key.namespace
                    )));
                }
            }
            let post_ep = registry.get_namespace_epoch(&key.owner, &key.namespace).await?;
            if post_ep != expected_ep {
                let _ = std::fs::remove_dir_all(&staging);
                return Err(AppError::Conflict(format!(
                    "namespace {:?} was reset during hydration (epoch {expected_ep} -> {post_ep})",
                    key.namespace
                )));
            }
            if verify_registry_pointer {
                let current_rec = registry.get_checkpoint(&key.owner, &key.namespace).await?;
                if current_rec
                    .as_ref()
                    .map(|r| r.checkpoint_blob_id.as_str())
                    != Some(blob_id.as_str())
                {
                    let _ = std::fs::remove_dir_all(&staging);
                    return Err(AppError::Conflict(format!(
                        "checkpoint pointer changed during hydration for namespace {:?}",
                        key.namespace
                    )));
                }
            }
        }

        let effective_generation = remote_generation.unwrap_or(staged_state.generation);
        write_checkpoint_state(
            &staging,
            &LocalCheckpointState {
                generation: effective_generation,
                reset_epoch: pre_epoch.or(staged_state.reset_epoch),
                base_blob_id: Some(blob_id.clone()),
                pending_compaction: false,
                pending_pruned_blobs: Vec::new(),
                pending_remapped_nodes: Vec::new(),
            },
        )?;

        self.pool.evict(key).await;
        let backup = swap_staging_preserving_backup(&dir, &staging)?;

        let t_open = std::time::Instant::now();
        let encoder = self.build_open_encoder(&dir);
        let entry_arc = match self.pool.get_or_open(key, &encoder).await {
            Ok(arc) => {
                if let Some(bak) = backup {
                    let _ = std::fs::remove_dir_all(bak);
                }
                arc
            }
            Err(err) => {
                if let Err(rb_err) = rollback_swap_backup(&dir, backup.as_deref()) {
                    return Err(AppError::Internal(format!(
                        "hydrate reopen failed ({err}); rollback also failed ({rb_err})"
                    )));
                }
                return Err(err);
            }
        };
        let restored_nodes = {
            let entry = entry_arc.lock().await;
            entry.store.graph().node_ids().count()
        };
        summary.rust_open_ms = t_open.elapsed().as_millis() as u64;
        summary.restored_nodes = restored_nodes;
        self.auto_checkpoint.clear_namespace(key);
        Ok(summary)
    }

    /// Use Case 2 (wrapper for TP-7): Offload raw text `>= provenance_offload_bytes`
    /// onto a gzipped Seal-encrypted Walrus blob and record only a compact searchable
    /// `[walrus-ref:walrus://<blob_id> ...] <preview>` stub in Tidepool's hot journal.
    pub async fn record_with_provenance_offload(
        &self,
        key: &StoreKey,
        account_id: &str,
        text: &str,
        force_offload: bool,
        occurred_at: Option<DateTime<Utc>>,
    ) -> Result<(TidepoolIngestSummary, Option<OffloadedProvenance>), AppError> {
        let should_offload = force_offload
            || (self.config.provenance_offload_bytes > 0
                && text.len() >= self.config.provenance_offload_bytes);

        if should_offload {
            let transport = self.require_walrus_transport()?;
            let expected_epoch = self.enforce_namespace_epoch(key).await?.unwrap_or(1);
            let prepared = prepare_provenance_offload(text)?;
            let reservation_id = self
                .reserve_walrus_quota(&key.owner, "provenance", prepared.gzip_bytes.len())
                .await?;
            let offload_and_commit: Result<(TidepoolIngestSummary, OffloadedProvenance), AppError> =
                async {
                    let offloaded = upload_prepared_provenance(
                        prepared,
                        transport,
                        &key.owner,
                        account_id,
                        &key.namespace,
                    )
                    .await?;

                    let summary = self
                        .record_text_with_epoch(
                            key,
                            &key.owner,
                            &offloaded.stub_text,
                            Some(&offloaded.walrus_blob_id),
                            occurred_at,
                            Some(expected_epoch),
                        )
                        .await?;
                    if let (Some(registry), Some(node_id)) = (
                        self.walrus_registry.as_ref(),
                        summary.source_node_id.as_deref(),
                    ) {
                        if let Err(err) = registry
                            .upsert_provenance_blob(
                                &key.owner,
                                &key.namespace,
                                node_id,
                                &offloaded.walrus_blob_id,
                                &offloaded.content_sha256,
                                offloaded.raw_bytes,
                                offloaded.gzip_bytes,
                                offloaded.ciphertext_bytes,
                                &offloaded.preview_text,
                                expected_epoch,
                            )
                            .await
                        {
                            // If `/api/forget` raced between `record_text` and `upsert_provenance_blob`,
                            // erase the stale local store so the forgotten preview cannot survive locally.
                            if matches!(err, AppError::Conflict(_)) {
                                let lc = self.pool.lifecycle_lock(key).await;
                                let _guard = lc.write().await;
                                let cur_ep =
                                    read_checkpoint_state(&self.pool.store_dir(key)).reset_epoch;
                                if cur_ep.is_none() || cur_ep == Some(expected_epoch) {
                                    self.pool.reset(key).await?;
                                }
                            }
                            return Err(err);
                        }
                    }
                    Ok((summary, offloaded))
                }
                .await;
            self.release_walrus_quota(reservation_id).await;
            let (summary, offloaded) = offload_and_commit?;
            self.mark_dirty(key, account_id, 1);
            return Ok((summary, Some(offloaded)));
        }

        let summary = self
            .record_text(key, &key.owner, text, None, occurred_at)
            .await?;
        self.mark_dirty(key, account_id, 1);
        Ok((summary, None))
    }

    /// Use Case 2: Lazily fetch, Seal-decrypt, gunzip, and SHA-256 verify an
    /// offloaded provenance blob by Tidepool `node_id` or direct `walrus_blob_id`.
    pub async fn fetch_provenance(
        &self,
        key: &StoreKey,
        node_id: Option<&str>,
        blob_id: Option<&str>,
        auth: &AuthInfo,
    ) -> Result<FetchedProvenance, AppError> {
        let transport = self.require_walrus_transport()?;
        let (resolved_blob_id, expected_sha256) = if let Some(bid) = blob_id {
            (bid.to_owned(), None)
        } else if let Some(nid) = node_id {
            self.enforce_namespace_epoch(key).await?;
            let local_state = read_checkpoint_state(&self.pool.store_dir(key));
            if local_state.pending_compaction {
                // Local store has an unpublished compaction; enforce live-only post-compaction
                // lookup first so pruned nodes return 404 immediately while pending.
                self.resolve_stub_from_store(key, nid).await?
            } else if let Some(registry) = self.walrus_registry.as_ref() {
                if let Some(rec) = registry
                    .get_provenance_by_node(&key.owner, &key.namespace, nid)
                    .await?
                {
                    if local_state
                        .pending_pruned_blobs
                        .iter()
                        .any(|b| b == &rec.walrus_blob_id)
                    {
                        return Err(AppError::BlobNotFound(format!(
                            "node {nid} has been pruned"
                        )));
                    }
                    (rec.walrus_blob_id, Some(rec.content_sha256))
                } else {
                    self.resolve_stub_from_store(key, nid).await?
                }
            } else {
                self.resolve_stub_from_store(key, nid).await?
            }
        } else {
            return Err(AppError::BadRequest(
                "either node_id or blob_id is required to fetch provenance".into(),
            ));
        };

        fetch_offloaded_provenance(
            transport,
            &key.owner,
            &resolved_blob_id,
            expected_sha256.as_deref(),
            auth,
        )
        .await
    }

    async fn resolve_stub_from_store(
        &self,
        key: &StoreKey,
        node_id_hex: &str,
    ) -> Result<(String, Option<String>), AppError> {
        let nid: NodeId = node_id_hex
            .parse()
            .map_err(|_| AppError::BadRequest(format!("invalid node_id {node_id_hex:?}")))?;
        let lc = self.pool.lifecycle_lock(key).await;
        let _lc_guard = lc.read().await;
        let dir = self.pool.store_dir(key);
        let encoder = self.build_open_encoder(&dir);
        // Never create/bootstrap an empty local store on a cold read-miss.
        let Some(entry_arc) = self.pool.get_if_exists(key, &encoder).await? else {
            return Err(AppError::BlobNotFound(format!(
                "node {node_id_hex} not found"
            )));
        };
        let entry = entry_arc.lock().await;
        let rec = entry
            .store
            .graph()
            .record(nid)
            .ok_or_else(|| AppError::BlobNotFound(format!("node {node_id_hex} not found")))?;
        if rec.liveness != Liveness::Live {
            return Err(AppError::BlobNotFound(format!(
                "node {node_id_hex} has been retired"
            )));
        }
        if let Node::Blob { bytes, .. } = &rec.node {
            let text = String::from_utf8_lossy(bytes);
            if let Some((bid, sha, _bytes)) = parse_stub_ref(&text) {
                return Ok((bid, Some(sha)));
            }
        }
        Err(AppError::BlobNotFound(format!(
            "node {node_id_hex} has no offloaded Walrus provenance reference"
        )))
    }

    /// Use Case 3: Publish a policy-bounded `tidepool-brain` portable `Bundle`
    /// from `(owner, namespace)` as a gzipped Seal-encrypted Walrus blob.
    /// Releases the store lock BEFORE Seal encryption and Walrus upload I/O.
    pub async fn publish_brain(
        &self,
        key: &StoreKey,
        account_id: &str,
        topic: &str,
        title: &str,
        max_class: Class,
        include_evidence: bool,
    ) -> Result<PublishedBrain, AppError> {
        let transport = self.require_walrus_transport()?;
        self.enforce_namespace_epoch(key).await?;
        let dir = self.pool.store_dir(key);
        let encoder = self
            .build_encoder_for_texts(&dir, &[topic.to_owned()])
            .await?;
        let prepared = {
            let lc = self.pool.lifecycle_lock(key).await;
            let _lc_guard = lc.read().await;
            let Some(entry_arc) = self.pool.get_if_exists(key, &encoder).await? else {
                return Err(AppError::BlobNotFound(format!(
                    "no local Tidepool store exists for namespace {:?}",
                    key.namespace
                )));
            };
            let entry = entry_arc.lock().await;
            prepare_brain_offer(
                &entry.store,
                &encoder,
                &key.owner,
                topic,
                title,
                max_class,
                include_evidence,
            )?
        };
        let reservation_id = self
            .reserve_walrus_quota(&key.owner, "brain", prepared.gzip_bytes.len())
            .await?;
        let publish_and_commit: Result<PublishedBrain, AppError> = async {
            let published = upload_prepared_brain(
                prepared,
                transport,
                &key.owner,
                account_id,
                &key.namespace,
            )
            .await?;
            if let Some(registry) = self.walrus_registry.as_ref() {
                registry
                    .insert_brain(
                        &published.brain_id,
                        &key.owner,
                        &key.namespace,
                        &published.topic,
                        &published.title,
                        &published.walrus_blob_id,
                        &published.fingerprint,
                        published.node_count,
                        published.edge_count,
                        published.raw_bytes,
                        published.gzip_bytes,
                        published.ciphertext_bytes,
                        &published.payload_sha256,
                    )
                    .await?;
            }
            Ok(published)
        }
        .await;
        self.release_walrus_quota(reservation_id).await;
        publish_and_commit
    }

    /// Use Case 3: Download, Seal-decrypt, review, and additively accept a
    /// `tidepool-brain` pack from Walrus into `target_key`.
    /// Performs Walrus download and Seal decryption BEFORE acquiring the store lock.
    pub async fn import_brain(
        &self,
        target_key: &StoreKey,
        brain_id: Option<&str>,
        walrus_blob_id: Option<&str>,
        max_class: Class,
        auth: &AuthInfo,
    ) -> Result<ImportedBrain, AppError> {
        let transport = self.require_walrus_transport()?;
        let (blob_id, expected_sha256) = if let Some(bid) = walrus_blob_id {
            (bid.to_owned(), None)
        } else if let Some(id) = brain_id {
            let registry = self.walrus_registry.as_ref().ok_or_else(|| {
                AppError::BadRequest(
                    "walrus_blob_id is required when no Postgres brain registry is attached".into(),
                )
            })?;
            let rec = registry
                .get_brain(&target_key.owner, id)
                .await?
                .ok_or_else(|| AppError::BlobNotFound(format!("brain {id} not found")))?;
            (rec.walrus_blob_id, Some(rec.payload_sha256))
        } else {
            return Err(AppError::BadRequest(
                "either brain_id or walrus_blob_id is required".into(),
            ));
        };

        let enforced_epoch = self.enforce_namespace_epoch(target_key).await?;
        let downloaded = download_brain_bundle(
            transport,
            &target_key.owner,
            &blob_id,
            expected_sha256.as_deref(),
            auth,
        )
        .await?;

        let lc = self.pool.lifecycle_lock(target_key).await;
        let _lc_guard = lc.read().await;
        self.verify_write_epoch_under_lock(target_key, enforced_epoch)
            .await?;
        let dir = self.pool.store_dir(target_key);
        let encoder = self.build_open_encoder(&dir);
        let entry_arc = self.pool.get_or_open(target_key, &encoder).await?;
        let mut entry = entry_arc.lock().await;
        if let Some(ep) = enforced_epoch {
            Self::bind_local_epoch_if_unset(&dir, ep)?;
        }
        let imported =
            accept_downloaded_brain(&mut entry.store, &encoder, downloaded, max_class)?;
        if imported.new_nodes > 0 || imported.new_edges > 0 {
            self.mark_dirty(target_key, &auth.account_id, 1);
        }
        Ok(imported)
    }

    /// Use Case 3: List published `tidepool-brain` packs for `owner`.
    pub async fn list_published_brains(
        &self,
        owner: &str,
    ) -> Result<Vec<PublishedBrainRecord>, AppError> {
        let Some(registry) = self.walrus_registry.as_ref() else {
            return Ok(Vec::new());
        };
        registry.list_brains(owner).await
    }

    /// Use Case 4 (wrapper for TP-4): Rebuild `(owner, namespace)` with ONLY
    /// `Liveness::Live` nodes and edges so retired/forgotten plaintext is
    /// physically erased from `journal.jsonl` and `tidepool_provenance_blobs`,
    /// then optionally upload a fresh Seal-encrypted compacted checkpoint to Walrus
    /// with an incremented monotonic `generation` fenced on `(generation, base_blob_id)`.
    ///
    /// Publication order: verify base lineage -> stage & verify compacted store ->
    /// upload compacted checkpoint (when requested) -> commit ONE atomic Postgres CAS +
    /// provenance-sync transaction -> swap local store -> advance local lineage.
    /// If `upload_checkpoint = false`, local lineage stays at `generation` with
    /// `pending_compaction = true` so the next `checkpoint_namespace` cleanly CAS-advances
    /// `(generation, base_blob_id) -> (generation + 1, new_blob_id)`.
    pub async fn compact_namespace(
        &self,
        key: &StoreKey,
        auth: &AuthInfo,
        prune_blob_ids: &[String],
        upload_checkpoint: bool,
    ) -> Result<CompactionSummary, AppError> {
        let pub_lock = self.pool.publication_lock(key).await;
        let _pub_guard = pub_lock.lock().await;
        let lock = self.pool.lifecycle_lock(key).await;
        let _guard = lock.write().await;
        let pre_snapshot_dirty_turns = self.auto_checkpoint.current_dirty_turns(key);

        if !self.pool.has_local_journal(key) {
            if let Some(registry) = self.walrus_registry.as_ref() {
                if let Some(rec) = registry.get_checkpoint(&key.owner, &key.namespace).await? {
                    if self.config.walrus_checkpoint_enabled {
                        self.hydrate_namespace_locked(
                            key,
                            Some(&rec.checkpoint_blob_id),
                            Some(&rec.payload_sha256),
                            Some(rec.generation),
                            true,
                            auth,
                        )
                        .await?;
                    } else {
                        return Err(AppError::Conflict(format!(
                            "namespace {:?} has an existing Walrus checkpoint and no local journal; hydrate before compacting",
                            key.namespace
                        )));
                    }
                }
            }
        }

        let dir = self.pool.store_dir(key);
        let state = read_checkpoint_state(&dir);
        let (old_checkpoint_rec, remote_epoch) = if let Some(registry) = self.walrus_registry.as_ref() {
            let rec = registry.get_checkpoint(&key.owner, &key.namespace).await?;
            let epoch = registry.get_namespace_epoch(&key.owner, &key.namespace).await?;
            (rec, epoch)
        } else {
            (None, 1)
        };
        let expected_epoch = if self.pool.has_local_journal(key) {
            state.reset_epoch.unwrap_or(1)
        } else {
            remote_epoch
        };
        if expected_epoch != remote_epoch {
            return Err(AppError::Conflict(format!(
                "local store reset_epoch ({expected_epoch}) does not match current namespace reset_epoch ({remote_epoch}) for namespace {:?}",
                key.namespace
            )));
        }
        if let Some(rec) = &old_checkpoint_rec {
            if state.generation != rec.generation
                || state.base_blob_id.as_deref() != Some(rec.checkpoint_blob_id.as_str())
            {
                return Err(AppError::Conflict(format!(
                    "local store lineage (generation={}, base_blob={:?}) does not match remote checkpoint (generation={}, blob={}) for namespace {:?}; hydrate before compacting",
                    state.generation,
                    state.base_blob_id,
                    rec.generation,
                    rec.checkpoint_blob_id,
                    key.namespace
                )));
            }
        }

        // Stage compaction READ-ONLY against the live store (passing `prune_blob_ids`
        // as an exclusion filter) so a failed upload or rejected Postgres CAS leaves the
        // live local store and Postgres provenance 100% unmodified!
        let encoder = self.build_open_encoder(&dir);
        let entry_arc = self.pool.get_or_open(key, &encoder).await?;

        let parent = dir
            .parent()
            .ok_or_else(|| AppError::Internal("store_dir has no parent".into()))?;
        let staging = parent.join(format!(
            ".compact-staging-{}",
            uuid::Uuid::new_v4().simple()
        ));

        let staged = {
            let mut entry = entry_arc.lock().await;
            entry
                .store
                .flush()
                .map_err(|e| AppError::Internal(format!("flush before compact: {e}")))?;
            compact_store_into_staging(&entry, &staging, &key.owner, &encoder, prune_blob_ids)?
        };
        drop(entry_arc);

        // Merge any previously deferred pruned blobs / remaps from an earlier no-upload compact.
        let mut combined_pruned_blobs = state.pending_pruned_blobs.clone();
        for b in &staged.pruned_walrus_blobs {
            if !combined_pruned_blobs.contains(b) {
                combined_pruned_blobs.push(b.clone());
            }
        }
        let mut combined_remapped = state.pending_remapped_nodes.clone();
        combined_remapped.extend(staged.remapped_node_ids.iter().cloned());

        // Verify staged compacted store opens cleanly BEFORE uploading or swapping live `dir`.
        let staged_head_pos = {
            let verify_encoder = self.build_open_encoder(&staging);
            let verified = match tidepool_memory::store::Store::open(
                &staging,
                tidepool_memory::graph::Config::default(),
                &verify_encoder,
            ) {
                Ok(store) => store,
                Err(e) => {
                    let _ = std::fs::remove_dir_all(&staging);
                    return Err(AppError::Internal(format!(
                        "verify compacted staging store: {e}"
                    )));
                }
            };
            verified.journal().next_pos().0
        };

        let clear_after_remote_commit = |committed_blob: &str, phase: &str, err: AppError, paths: &[&Path]| -> AppError {
            let mut cleanup_errs = Vec::new();
            for p in paths {
                if p.exists() {
                    if let Err(ce) = std::fs::remove_dir_all(p) {
                        cleanup_errs.push(format!("{}: {ce}", p.display()));
                    }
                }
            }
            if cleanup_errs.is_empty() {
                AppError::Internal(format!(
                    "compaction committed remote checkpoint {committed_blob} but {phase} failed ({err}); local cache cleared for re-hydration"
                ))
            } else {
                AppError::Internal(format!(
                    "compaction committed remote checkpoint {committed_blob} but {phase} failed ({err}) and local cleanup failed ({})",
                    cleanup_errs.join("; ")
                ))
            }
        };

        let new_checkpoint_blob_id = if upload_checkpoint && self.walrus_transport.is_some() {
            let transport = self.require_walrus_transport()?;
            let new_generation = state.generation + 1;
            let pre_upload_state = LocalCheckpointState {
                generation: new_generation,
                reset_epoch: Some(expected_epoch),
                base_blob_id: state.base_blob_id.clone(),
                pending_compaction: false,
                pending_pruned_blobs: Vec::new(),
                pending_remapped_nodes: Vec::new(),
            };
            let packed = match pack_store_checkpoint_with_state(
                &staging,
                self.config.checkpoint_include_f16,
                Some(&pre_upload_state),
            ) {
                Ok(p) => p,
                Err(e) => {
                    let _ = std::fs::remove_dir_all(&staging);
                    return Err(e);
                }
            };
            let reservation_id = match self
                .reserve_walrus_quota(&key.owner, "compact", packed.gzip_bytes.len())
                .await
            {
                Ok(id) => id,
                Err(e) => {
                    let _ = std::fs::remove_dir_all(&staging);
                    return Err(e);
                }
            };
            let upload_and_commit: Result<CheckpointSummary, AppError> = async {
                let ckpt = upload_packed_checkpoint(
                    packed,
                    staged_head_pos,
                    transport,
                    &key.owner,
                    &auth.account_id,
                    &key.namespace,
                )
                .await?;

                // Atomically CAS-advance Postgres checkpoint pointer AND sync provenance in ONE tx.
                // If CAS fails (e.g. concurrent reset/write/compaction), `staging` is discarded and
                // BOTH local `dir` and Postgres provenance remain 100% untouched!
                if let Some(registry) = self.walrus_registry.as_ref() {
                    registry
                        .commit_compaction_and_sync_provenance(
                            &key.owner,
                            &key.namespace,
                            &ckpt.checkpoint_blob_id,
                            ckpt.head_pos,
                            ckpt.raw_bytes,
                            ckpt.gzip_bytes,
                            ckpt.ciphertext_bytes,
                            &ckpt.payload_sha256,
                            ckpt.includes_f16,
                            expected_epoch,
                            state.generation,
                            state.base_blob_id.as_deref(),
                            new_generation,
                            &combined_pruned_blobs,
                            &combined_remapped,
                        )
                        .await?;
                }
                Ok(ckpt)
            }
            .await;
            self.release_walrus_quota(reservation_id).await;
            let ckpt = match upload_and_commit {
                Ok(c) => c,
                Err(e) => {
                    let _ = std::fs::remove_dir_all(&staging);
                    return Err(e);
                }
            };

            if let Err(err) = write_checkpoint_state(
                &staging,
                &LocalCheckpointState {
                    generation: new_generation,
                    reset_epoch: Some(expected_epoch),
                    base_blob_id: Some(ckpt.checkpoint_blob_id.clone()),
                    pending_compaction: false,
                    pending_pruned_blobs: Vec::new(),
                    pending_remapped_nodes: Vec::new(),
                },
            ) {
                self.pool.evict(key).await;
                return Err(clear_after_remote_commit(
                    &ckpt.checkpoint_blob_id,
                    "writing staged checkpoint state",
                    err,
                    &[&dir, &staging],
                ));
            }
            Some(ckpt.checkpoint_blob_id)
        } else {
            // Keep local lineage at `state.generation` + `state.base_blob_id` with
            // `pending_compaction = true` and deferred prune/remap lists when a remote
            // checkpoint exists so the next `POST /api/tidepool/checkpoint` cleanly
            // CAS-advances `(G, base_blob) -> (G+1, new_blob)` and syncs Postgres.
            let is_pending = old_checkpoint_rec.is_some();
            if let Err(err) = write_checkpoint_state(
                &staging,
                &LocalCheckpointState {
                    generation: state.generation,
                    reset_epoch: Some(expected_epoch),
                    base_blob_id: state.base_blob_id.clone(),
                    pending_compaction: is_pending,
                    pending_pruned_blobs: if is_pending {
                        combined_pruned_blobs.clone()
                    } else {
                        Vec::new()
                    },
                    pending_remapped_nodes: if is_pending {
                        combined_remapped.clone()
                    } else {
                        Vec::new()
                    },
                },
            ) {
                let _ = std::fs::remove_dir_all(&staging);
                return Err(err);
            }
            None
        };

        self.pool.evict(key).await;
        let (old_journal_bytes, new_journal_bytes, backup) =
            match swap_compacted_preserving_backup(&dir, &staging) {
                Ok(res) => res,
                Err(err) => {
                    if let Some(committed_blob) = &new_checkpoint_blob_id {
                        return Err(clear_after_remote_commit(
                            committed_blob,
                            "local swap",
                            err,
                            &[&dir, &staging],
                        ));
                    }
                    return Err(err);
                }
            };

        let reopen_encoder = self.build_open_encoder(&dir);
        match self.pool.get_or_open(key, &reopen_encoder).await {
            Ok(_) => {
                std::fs::remove_dir_all(&backup).map_err(|e| {
                    AppError::Internal(format!(
                        "compacted store reopened but failed to erase pre-compaction backup {}: {e}",
                        backup.display()
                    ))
                })?;
            }
            Err(err) => {
                if let Some(committed_blob) = &new_checkpoint_blob_id {
                    return Err(clear_after_remote_commit(
                        committed_blob,
                        "local reopen",
                        err,
                        &[&dir, &backup],
                    ));
                }
                if let Err(rb_err) = rollback_swap_backup(&dir, Some(&backup)) {
                    return Err(AppError::Internal(format!(
                        "compaction reopen failed ({err}); rollback also failed ({rb_err})"
                    )));
                }
                return Err(err);
            }
        }

        // If no remote checkpoint exists and upload was skipped, sync local provenance rows directly.
        if new_checkpoint_blob_id.is_none() && old_checkpoint_rec.is_none() {
            if let Some(registry) = self.walrus_registry.as_ref() {
                registry
                    .sync_provenance_after_compaction(
                        &key.owner,
                        &key.namespace,
                        &combined_pruned_blobs,
                        &combined_remapped,
                    )
                    .await?;
            }
        }

        if new_checkpoint_blob_id.is_some() {
            self.auto_checkpoint
                .consume_dirty_turns(key, pre_snapshot_dirty_turns);
        } else {
            self.mark_dirty(key, &auth.account_id, 1);
        }

        let old_checkpoint_blob_id = old_checkpoint_rec.map(|r| r.checkpoint_blob_id);

        Ok(CompactionSummary {
            owner: key.owner.clone(),
            namespace: key.namespace.clone(),
            old_total_nodes: staged.old_total_nodes,
            surviving_live_nodes: staged.surviving_live_nodes,
            pruned_nodes: staged.pruned_nodes,
            surviving_edges: staged.surviving_edges,
            old_journal_bytes,
            new_journal_bytes,
            old_checkpoint_blob_id,
            new_checkpoint_blob_id,
        })
    }
}

/// Return up to `limit` most recent live, non-vocabulary `Fact` nodes visible
/// in full to `reader`, ordered by latest visible assertion journal position.
fn collect_recent_live_facts(
    graph: &Graph,
    reader: &Reader,
    limit: usize,
) -> Vec<(NodeId, String)> {
    let names = |id: NodeId| match graph.record(id).map(|r| &r.node) {
        Some(Node::Entity { name }) => Some(name.to_string()),
        _ => None,
    };
    let mut items: Vec<(u64, NodeId, String)> = Vec::new();
    for id in graph.node_ids() {
        let Some(rec) = graph.record(id) else {
            continue;
        };
        if rec.liveness != Liveness::Live || rec.node.kind() != NodeKind::Fact {
            continue;
        }
        if graph.is_vocabulary_for(id, reader)
            || graph.effective_visibility(id, reader) != Some(Visibility::Full)
        {
            continue;
        }
        let latest_pos = graph
            .visible_assertions(id, reader)
            .into_iter()
            .map(|s| s.at.0)
            .max()
            .unwrap_or(0);
        let rendered = render::full(&rec.node, &names);
        items.push((latest_pos, id, rendered));
    }
    items.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    items
        .into_iter()
        .take(limit)
        .map(|(_, id, text)| (id, text))
        .collect()
}

/// Extract the most recent visible `valid.from` YYYY-MM-DD date for `id`, if present.
fn latest_valid_from_date(graph: &Graph, id: NodeId, reader: &Reader) -> Option<String> {
    let ts = graph
        .visible_assertions(id, reader)
        .into_iter()
        .filter_map(|stored| stored.assertion.valid.as_ref().and_then(|v| v.from))
        .max()?;
    let iso = ts.to_string();
    (iso.len() >= 10).then(|| iso[..10].to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tidepool::RankingKind;
    use async_trait::async_trait;
    use serde_json::json;
    use std::path::PathBuf;
    use tidepool_memory::encoder::{Encoder, HashedTrigrams};

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("memwal-tidepool-{label}-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn make_service(dir: &Path, encoder: EncoderKind, ranking: RankingKind) -> TidepoolService {
        let cfg = TidepoolConfig {
            enabled: true,
            data_dir: dir.to_path_buf(),
            encoder,
            ranking,
            ..TidepoolConfig::default()
        };
        TidepoolService::new(cfg, None, reqwest::Client::new(), None)
    }

    fn utc(rfc3339: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(rfc3339)
            .expect("valid timestamp")
            .with_timezone(&Utc)
    }

    #[tokio::test]
    async fn multi_tenant_isolation() {
        let tmp = TempDir::new("isolation");
        let svc = make_service(&tmp.path, EncoderKind::HashedTrigrams, RankingKind::Hybrid);

        let alice_default = StoreKey::new("0xalice", "default");
        let alice_work = StoreKey::new("0xalice", "work");
        let bob_default = StoreKey::new("0xbob", "default");

        svc.ingest_analyzed(
            &alice_default,
            "0xalice",
            "delegate-alice",
            "My secret hobby is astrophotography.",
            &[(
                "Alice loves astrophotography".to_string(),
                "blob-alice-default".to_string(),
            )],
            None,
        )
        .await
        .unwrap();

        svc.ingest_analyzed(
            &alice_work,
            "0xalice",
            "delegate-alice",
            "We deploy Rust microservices on Kubernetes.",
            &[(
                "Alice deploys Rust microservices".to_string(),
                "blob-alice-work".to_string(),
            )],
            None,
        )
        .await
        .unwrap();

        svc.ingest_analyzed(
            &bob_default,
            "0xbob",
            "delegate-bob",
            "Bob enjoys scuba diving in Okinawa.",
            &[(
                "Bob enjoys scuba diving".to_string(),
                "blob-bob-default".to_string(),
            )],
            None,
        )
        .await
        .unwrap();

        let hits_alice = svc
            .recall(&alice_default, "0xalice", "astrophotography", 10, None)
            .await
            .unwrap();
        assert!(hits_alice.iter().any(|h| h.text.contains("astrophotography")));
        assert!(!hits_alice.iter().any(|h| h.text.contains("scuba")));
        assert!(!hits_alice.iter().any(|h| h.text.contains("Kubernetes")));

        let hits_alice_work_for_astro = svc
            .recall(&alice_work, "0xalice", "astrophotography", 10, None)
            .await
            .unwrap();
        assert!(!hits_alice_work_for_astro
            .iter()
            .any(|h| h.text.contains("astrophotography")));

        let hits_bob_for_astro = svc
            .recall(&bob_default, "0xbob", "astrophotography", 10, None)
            .await
            .unwrap();
        assert!(!hits_bob_for_astro
            .iter()
            .any(|h| h.text.contains("astrophotography")));

        let hits_bob = svc
            .recall(&bob_default, "0xbob", "scuba diving", 10, None)
            .await
            .unwrap();
        assert!(hits_bob.iter().any(|h| h.text.contains("scuba diving")));
    }

    #[tokio::test]
    async fn multi_hop_qualifies_edge_recall() {
        let tmp = TempDir::new("qualifies");
        let cfg = TidepoolConfig {
            enabled: true,
            data_dir: tmp.path.clone(),
            encoder: EncoderKind::HashedTrigrams,
            ranking: RankingKind::Hybrid,
            default_depth: 4,
            ..TidepoolConfig::default()
        };
        let svc = TidepoolService::new(cfg, None, reqwest::Client::new(), None);
        let key = StoreKey::new("cameron", "default");

        let span1 = svc
            .record_text(
                &key,
                "cameron",
                "My favourite restaurant is Peter Luger steakhouse.",
                Some("blob-span-1"),
                Some(utc("2026-03-01T10:00:00Z")),
            )
            .await
            .unwrap();
        let span1_hex = span1.source_node_id.unwrap();
        let span1_id: NodeId = span1_hex.parse().unwrap();

        let schema1: Schema = serde_json::from_value(json!({
            "ops": [
                {"op": "entity", "as": "cam", "name": "Cameron", "cites": [span1_hex]},
                {"op": "entity", "as": "pl", "name": "Peter Luger", "cites": [span1_hex]},
                {"op": "fact", "as": "pref", "subject": {"ref": "cam"}, "predicate": "favorite_restaurant", "object": {"ref": "pl"}, "cites": [span1_hex]},
                {"op": "edge", "kind": "about", "from": {"ref": "pref"}, "to": {"ref": "pl"}, "cites": [span1_hex]},
                {"op": "edge", "kind": "isa", "from": {"ref": "pl"}, "to": "steakhouse", "cites": [span1_hex]},
                {"op": "edge", "kind": "isa", "from": "steakhouse", "to": "restaurant", "cites": [span1_hex]}
            ]
        }))
        .unwrap();

        let commit1 = svc
            .ingest_schema(
                &key,
                "delegate-1",
                Tier::Agent,
                schema1,
                vec![span1_id],
                Some("blob-pref"),
                Some(utc("2026-03-01T11:00:00Z")),
            )
            .await
            .unwrap();
        assert!(commit1.diagnostics.is_empty(), "{:?}", commit1.diagnostics);

        let initial_hits = svc.recall(&key, "cameron", "Peter Luger", 10, None).await.unwrap();
        let pref_hit = initial_hits
            .iter()
            .find(|h| h.text.contains("favorite_restaurant") && h.text.contains("Peter Luger"))
            .expect("favorite_restaurant fact should be recallable");
        let pref_id: NodeId = pref_hit.node_id.parse().unwrap();

        let span2 = svc
            .record_text(
                &key,
                "cameron",
                "I went vegetarian in January, by the way.",
                Some("blob-span-2"),
                Some(utc("2026-03-20T09:00:00Z")),
            )
            .await
            .unwrap();
        let span2_hex = span2.source_node_id.unwrap();
        let span2_id: NodeId = span2_hex.parse().unwrap();

        let schema2: Schema = serde_json::from_value(json!({
            "ops": [
                {"op": "fact", "as": "diet", "subject": "Cameron", "predicate": "diet", "object": {"name": "vegetarian"}, "cites": [span2_hex], "valid": {"from": "2026-01-01T00:00:00Z"}},
                {"op": "edge", "kind": "qualifies", "from": {"ref": "diet"}, "to": {"id": pref_hit.node_id}, "cites": [span2_hex]}
            ]
        }))
        .unwrap();

        let commit2 = svc
            .ingest_schema(
                &key,
                "delegate-1",
                Tier::Agent,
                schema2,
                vec![span2_id, pref_id],
                Some("blob-diet"),
                Some(utc("2026-03-20T10:00:00Z")),
            )
            .await
            .unwrap();
        assert!(commit2.diagnostics.is_empty(), "{:?}", commit2.diagnostics);

        let hits = svc
            .recall(&key, "cameron", "restaurant", 10, None)
            .await
            .unwrap();
        assert!(
            hits.iter()
                .any(|h| h.text.contains("favorite_restaurant") && h.text.contains("Peter Luger")),
            "expected favorite_restaurant fact in hits: {hits:?}"
        );
        assert!(
            hits.iter()
                .any(|h| h.text.contains("diet") && h.text.contains("vegetarian")),
            "expected qualifying vegetarian diet fact in hits: {hits:?}"
        );
    }

    #[tokio::test]
    async fn temporal_valid_time_as_of() {
        let tmp = TempDir::new("temporal");
        let svc = make_service(&tmp.path, EncoderKind::HashedTrigrams, RankingKind::Hybrid);
        let key = StoreKey::new("cameron", "default");

        let span = svc
            .record_text(
                &key,
                "cameron",
                "I went vegetarian on January 1st 2026.",
                Some("blob-span-veg"),
                Some(utc("2026-03-20T09:00:00Z")),
            )
            .await
            .unwrap();
        let span_hex = span.source_node_id.unwrap();
        let span_id: NodeId = span_hex.parse().unwrap();

        let schema: Schema = serde_json::from_value(json!({
            "ops": [
                {
                    "op": "fact",
                    "as": "diet",
                    "subject": "Cameron",
                    "predicate": "diet",
                    "object": {"name": "vegetarian"},
                    "cites": [span_hex],
                    "valid": {"from": "2026-01-01T00:00:00Z"}
                }
            ]
        }))
        .unwrap();

        svc.ingest_schema(
            &key,
            "delegate-1",
            Tier::Agent,
            schema,
            vec![span_id],
            Some("blob-diet-temporal"),
            Some(utc("2026-03-20T10:00:00Z")),
        )
        .await
        .unwrap();

        let feb_hits = svc
            .recall(
                &key,
                "cameron",
                "Cameron diet vegetarian",
                10,
                Some(utc("2026-02-15T00:00:00Z")),
            )
            .await
            .unwrap();
        assert!(
            feb_hits
                .iter()
                .any(|h| h.node_kind == "fact" && h.text.contains("vegetarian")),
            "expected diet fact valid in Feb 2026: {feb_hits:?}"
        );

        let dec_hits = svc
            .recall(
                &key,
                "cameron",
                "Cameron diet vegetarian",
                10,
                Some(utc("2025-12-15T00:00:00Z")),
            )
            .await
            .unwrap();
        assert!(
            !dec_hits
                .iter()
                .any(|h| h.node_kind == "fact" && h.text.contains("vegetarian")),
            "expected diet fact excluded before 2026-01-01: {dec_hits:?}"
        );
    }

    #[tokio::test]
    async fn authority_tier_supersedes_behavior() {
        let tmp = TempDir::new("authority");
        let svc = make_service(&tmp.path, EncoderKind::HashedTrigrams, RankingKind::Hybrid);
        let key = StoreKey::new("owner", "default");

        // Trusted fact asserted directly by owner on Channel::Operator.
        let trusted_schema: Schema = serde_json::from_value(json!({
            "ops": [
                {
                    "op": "fact",
                    "as": "trusted_emp",
                    "subject": "Owner",
                    "predicate": "employer",
                    "object": {"name": "MystenLabs"}
                }
            ]
        }))
        .unwrap();
        svc.ingest_schema(
            &key,
            "owner",
            Tier::Trusted,
            trusted_schema,
            vec![],
            Some("blob-trusted"),
            None,
        )
        .await
        .unwrap();

        let trusted_hits = svc
            .recall(&key, "owner", "Owner employer MystenLabs", 10, None)
            .await
            .unwrap();
        let trusted_fact = trusted_hits
            .iter()
            .find(|h| h.node_kind == "fact" && h.text.contains("MystenLabs"))
            .expect("trusted fact should exist");
        let trusted_id: NodeId = trusted_fact.node_id.parse().unwrap();

        // Source span so Agent assertions achieve Tier::Agent integrity.
        let span = svc
            .record_text(
                &key,
                "owner",
                "Agent observed employer notes",
                Some("blob-agent-span"),
                None,
            )
            .await
            .unwrap();
        let span_hex = span.source_node_id.unwrap();
        let span_id: NodeId = span_hex.parse().unwrap();

        // Agent tries to supersede the Trusted fact -> MUST be refused by Tidepool gate!
        let attempt_supersede_trusted: Schema = serde_json::from_value(json!({
            "ops": [
                {
                    "op": "fact",
                    "as": "fake_emp",
                    "subject": "Owner",
                    "predicate": "employer",
                    "object": {"name": "FakeCorp"},
                    "cites": [span_hex]
                },
                {
                    "op": "edge",
                    "kind": "supersedes",
                    "from": {"ref": "fake_emp"},
                    "to": {"id": trusted_fact.node_id},
                    "cites": [span_hex]
                }
            ]
        }))
        .unwrap();
        let denied_summary = svc
            .ingest_schema(
                &key,
                "agent-delegate",
                Tier::Agent,
                attempt_supersede_trusted,
                vec![span_id, trusted_id],
                Some("blob-fake"),
                None,
            )
            .await
            .unwrap();
        assert!(
            !denied_summary.diagnostics.is_empty(),
            "expected gate-denied diagnostic when Agent supersedes Trusted fact"
        );

        let after_denied = svc
            .recall(&key, "owner", "MystenLabs", 10, None)
            .await
            .unwrap();
        assert!(
            after_denied
                .iter()
                .any(|h| h.node_kind == "fact" && h.text.contains("MystenLabs")),
            "Trusted fact must remain live after Agent supersede attempt: {after_denied:?}"
        );

        // Agent asserts its own Agent-tier fact, then supersedes it -> MUST succeed!
        let agent_old_schema: Schema = serde_json::from_value(json!({
            "ops": [
                {
                    "op": "fact",
                    "as": "old_loc",
                    "subject": "Owner",
                    "predicate": "location",
                    "object": {"name": "Seattle"},
                    "cites": [span_hex]
                }
            ]
        }))
        .unwrap();
        svc.ingest_schema(
            &key,
            "agent-delegate",
            Tier::Agent,
            agent_old_schema,
            vec![span_id],
            Some("blob-old-loc"),
            None,
        )
        .await
        .unwrap();

        let old_loc_hits = svc
            .recall(&key, "owner", "Owner location Seattle", 10, None)
            .await
            .unwrap();
        let old_loc = old_loc_hits
            .iter()
            .find(|h| h.node_kind == "fact" && h.text.contains("Seattle"))
            .expect("agent old location fact should exist");
        let old_loc_id: NodeId = old_loc.node_id.parse().unwrap();

        let agent_new_schema: Schema = serde_json::from_value(json!({
            "ops": [
                {
                    "op": "fact",
                    "as": "new_loc",
                    "subject": "Owner",
                    "predicate": "location",
                    "object": {"name": "Tokyo"},
                    "cites": [span_hex]
                },
                {
                    "op": "edge",
                    "kind": "supersedes",
                    "from": {"ref": "new_loc"},
                    "to": {"id": old_loc.node_id},
                    "cites": [span_hex]
                }
            ]
        }))
        .unwrap();
        let ok_summary = svc
            .ingest_schema(
                &key,
                "agent-delegate",
                Tier::Agent,
                agent_new_schema,
                vec![span_id, old_loc_id],
                Some("blob-new-loc"),
                None,
            )
            .await
            .unwrap();
        assert!(
            ok_summary.diagnostics.is_empty(),
            "Agent superseding Agent fact should succeed cleanly: {:?}",
            ok_summary.diagnostics
        );

        let after_supersede_old = svc
            .recall(&key, "owner", "Seattle", 10, None)
            .await
            .unwrap();
        assert!(
            !after_supersede_old
                .iter()
                .any(|h| h.node_kind == "fact" && h.text.contains("Seattle")),
            "superseded Agent fact must no longer be recalled: {after_supersede_old:?}"
        );

        let after_supersede_new = svc
            .recall(&key, "owner", "Tokyo", 10, None)
            .await
            .unwrap();
        assert!(
            after_supersede_new
                .iter()
                .any(|h| h.node_kind == "fact" && h.text.contains("Tokyo")),
            "replacement Agent fact must be recalled: {after_supersede_new:?}"
        );
    }

    #[tokio::test]
    async fn stateless_repeat_recall_returns_results() {
        let tmp = TempDir::new("stateless");
        let svc = make_service(&tmp.path, EncoderKind::HashedTrigrams, RankingKind::Hybrid);
        let key = StoreKey::new("alice", "default");

        svc.ingest_analyzed(
            &key,
            "alice",
            "delegate-1",
            "Alice prefers pour-over Ethiopian coffee every morning.",
            &[(
                "Prefers pour-over Ethiopian coffee".to_string(),
                "blob-coffee".to_string(),
            )],
            None,
        )
        .await
        .unwrap();

        let first = svc
            .recall(&key, "alice", "Ethiopian coffee", 5, None)
            .await
            .unwrap();
        let second = svc
            .recall(&key, "alice", "Ethiopian coffee", 5, None)
            .await
            .unwrap();

        assert!(!first.is_empty());
        assert_eq!(first.len(), second.len());
        assert_eq!(first[0].node_id, second[0].node_id);
        assert_eq!(first[0].text, second[0].text);
    }

    #[tokio::test]
    async fn forget_prunes_from_recall_while_journal_retains_history() {
        let tmp = TempDir::new("forget");
        let svc = make_service(&tmp.path, EncoderKind::HashedTrigrams, RankingKind::Hybrid);
        let key = StoreKey::new("alice", "default");

        svc.ingest_analyzed(
            &key,
            "alice",
            "delegate-1",
            "Alice keeps spare keys under the terracotta flowerpot.",
            &[(
                "Spare keys under the terracotta flowerpot".to_string(),
                "blob-secret-keys".to_string(),
            )],
            None,
        )
        .await
        .unwrap();

        let before = svc
            .recall(&key, "alice", "terracotta flowerpot", 10, None)
            .await
            .unwrap();
        assert!(before
            .iter()
            .any(|h| h.text.contains("terracotta flowerpot")));

        let stats_before = svc.stats(&key).await.unwrap();
        let pruned = svc
            .forget_by_blob_id(&key, "alice", "blob-secret-keys", "user requested forget")
            .await
            .unwrap();
        assert!(pruned >= 1);

        let after = svc
            .recall(&key, "alice", "terracotta flowerpot", 10, None)
            .await
            .unwrap();
        assert!(
            !after
                .iter()
                .any(|h| h.text.contains("terracotta flowerpot")),
            "pruned memory must be absent from recall: {after:?}"
        );

        let stats_after = svc.stats(&key).await.unwrap();
        assert!(stats_after.journal_len > stats_before.journal_len);
        assert!(stats_after.live_nodes < stats_before.live_nodes);

        let journal_path = key.store_dir(&tmp.path).join("journal.jsonl");
        let journal_text = std::fs::read_to_string(&journal_path).unwrap();
        assert!(journal_text.contains("terracotta flowerpot"));
        assert!(journal_text.contains("user requested forget"));
    }

    struct SemanticMockEmbedder;

    #[async_trait]
    impl Embedder for SemanticMockEmbedder {
        async fn embed(&self, text: &str) -> Result<Vec<f32>, AppError> {
            let lower = text.to_ascii_lowercase();
            let mut v = vec![0.0_f32; 16];
            if lower.contains("automobile") || lower.contains("sedan") || lower.contains("vehicle") {
                v[0] = 1.0;
                v[1] = 0.2;
            } else if lower.contains("feline") || lower.contains("kitty") {
                v[4] = 1.0;
            } else if lower.contains("sourdough") || lower.contains("baking") {
                v[8] = 1.0;
            } else {
                v[12] = 1.0;
            }
            Ok(v)
        }
    }

    #[tokio::test]
    async fn cached_openai_bridge_encoder_with_mock_embedder() {
        let tmp_ai = TempDir::new("openai-bridge");
        let cfg_ai = TidepoolConfig {
            enabled: true,
            data_dir: tmp_ai.path.clone(),
            encoder: EncoderKind::CachedOpenAi,
            ranking: RankingKind::Dense,
            ..TidepoolConfig::default()
        };
        let svc_ai = TidepoolService::new(
            cfg_ai.clone(),
            Some(Arc::new(SemanticMockEmbedder)),
            reqwest::Client::new(),
            None,
        );

        let tmp_tri = TempDir::new("trigrams-baseline");
        let svc_tri = make_service(&tmp_tri.path, EncoderKind::HashedTrigrams, RankingKind::Dense);

        let key = StoreKey::new("alice", "default");
        let facts = vec![
            ("sedan".to_string(), "blob-car".to_string()),
            ("sourdough baking".to_string(), "blob-bread".to_string()),
            ("feline kitty".to_string(), "blob-cat".to_string()),
        ];

        let summary = svc_ai
            .ingest_analyzed(
                &key,
                "alice",
                "delegate-1",
                "Daily notes on sedan, sourdough baking, and feline kitty.",
                &facts,
                None,
            )
            .await
            .unwrap();
        assert!(summary.source_node_id.is_some());
        // First ingest bootstraps Tidepool's default vocabulary (uncached by design -> misses > 0).
        assert!(
            summary.encoder_cache_misses > 0,
            "initial bootstrap should report uncached vocabulary misses"
        );

        // Second ingest into the already-bootstrapped store must hit 0 cache misses
        // because collect_candidate_texts matches render::full exactly.
        let second_summary = svc_ai
            .ingest_analyzed(
                &key,
                "alice",
                "delegate-1",
                "Picked up a vehicle today.",
                &[("vehicle".to_string(), "blob-vehicle".to_string())],
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            second_summary.encoder_cache_misses, 0,
            "pre-embedded candidate texts should achieve zero cache misses after bootstrap"
        );

        svc_tri
            .ingest_analyzed(
                &key,
                "alice",
                "delegate-1",
                "Daily notes on sedan, sourdough baking, and feline kitty.",
                &facts,
                None,
            )
            .await
            .unwrap();

        let ai_hits = svc_ai
            .recall(&key, "alice", "automobile", 5, None)
            .await
            .unwrap();
        assert!(
            ai_hits.iter().any(|h| h.text.contains("sedan") && h.blob_id == "blob-car"),
            "CachedOpenAi should retrieve semantic synonym \"sedan\" for \"automobile\": {ai_hits:?}"
        );

        // Confirm HashedTrigrams misses the synonym ("automobile" vs "sedan" have no shared trigrams).
        let trigrams = HashedTrigrams::default();
        let trigram_sim = trigrams
            .encode("automobile")
            .cosine(&trigrams.encode("alice memory \"sedan\""));
        let tri_hits = svc_tri
            .recall(&key, "alice", "automobile", 5, None)
            .await
            .unwrap();
        assert!(
            trigram_sim < 0.25 && !tri_hits.first().is_some_and(|h| h.text.contains("sedan")),
            "HashedTrigrams baseline should not rank synonym \"sedan\" #1 for \"automobile\" (sim={trigram_sim}): {tri_hits:?}"
        );

        // Reopen pool in CachedOpenAi mode and verify graph.json preserves pre-embedded vectors.
        drop(svc_ai);
        let reopened_ai = TidepoolService::new(
            cfg_ai,
            Some(Arc::new(SemanticMockEmbedder)),
            reqwest::Client::new(),
            None,
        );
        let reopened_hits = reopened_ai
            .recall(&key, "alice", "automobile", 5, None)
            .await
            .unwrap();
        assert!(
            reopened_hits
                .iter()
                .any(|h| h.text.contains("sedan") && h.blob_id == "blob-car"),
            "CachedOpenAi embeddings must survive pool reopen via graph.json: {reopened_hits:?}"
        );

        // Verify BridgeEncoder accurately reports cache misses on uncached strings.
        let bridge = BridgeEncoder::cached("mock-embed".into(), 16, HashMap::new());
        let missed_vec = bridge.encode("uncached-vocab-token");
        assert!(missed_vec.as_slice().iter().all(|&x| x == 0.0));
        assert_eq!(bridge.cache_misses(), 1);
        assert_eq!(bridge.missed_samples(), vec!["uncached-vocab-token".to_string()]);
    }

    #[tokio::test]
    async fn persistence_survives_pool_reopen() {
        let tmp = TempDir::new("persist");
        let key = StoreKey::new("0xowner", "prod");

        {
            let svc = make_service(&tmp.path, EncoderKind::HashedTrigrams, RankingKind::Hybrid);
            svc.ingest_analyzed(
                &key,
                "0xowner",
                "delegate-1",
                "Our mainnet package was published in March.",
                &[(
                    "Mainnet package published in March".to_string(),
                    "walrus-blob-mainnet-99".to_string(),
                )],
                None,
            )
            .await
            .unwrap();
        }

        // Open a brand-new service + store pool on the same data_dir.
        let reopened = make_service(&tmp.path, EncoderKind::HashedTrigrams, RankingKind::Hybrid);
        let hits = reopened
            .recall(&key, "0xowner", "mainnet package March", 5, None)
            .await
            .unwrap();
        assert!(
            hits.iter().any(|h| {
                h.blob_id == "walrus-blob-mainnet-99"
                    && h.text.contains("Mainnet package published in March")
            }),
            "expected persisted blob_id and fact text after pool reopen: {hits:?}"
        );

        let stats = reopened.stats(&key).await.unwrap();
        assert!(stats.walrus_ref_count >= 1);
        assert!(stats.live_nodes >= 1);
    }

    #[tokio::test]
    async fn recall_prepends_valid_from_date_and_reranks_by_cosine_similarity() {
        let tmp = TempDir::new("rerank-date");
        let key = StoreKey::new("0x5ad4f60b123fa1c7f791b30c5bc08e915f59f612015c54e011139d7a0943c672", "default");
        let svc = make_service(&tmp.path, EncoderKind::HashedTrigrams, RankingKind::Hybrid);

        let dt = DateTime::parse_from_rfc3339("2023-05-07T14:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        svc.ingest_analyzed(
            &key,
            "0x5ad4f60b123fa1c7f791b30c5bc08e915f59f612015c54e011139d7a0943c672",
            "delegate-1",
            "Caroline went to the LGBTQ support group yesterday.",
            &[
                ("Caroline attended the LGBTQ support group".to_string(), "blob-lgbtq".to_string()),
                ("Caroline likes hiking in the mountains".to_string(), "blob-hike".to_string()),
            ],
            Some(dt),
        )
        .await
        .unwrap();

        let hits = svc
            .recall(
                &key,
                "0x5ad4f60b123fa1c7f791b30c5bc08e915f59f612015c54e011139d7a0943c672",
                "LGBTQ support group",
                5,
                None,
            )
            .await
            .unwrap();
        assert!(!hits.is_empty());
        assert!(
            hits[0].text.starts_with("[2023-05-07] user memory"),
            "expected short user alias + valid.from prefix at rank #1, got: {:?}",
            hits[0].text
        );
        assert!(hits[0].text.contains("LGBTQ support group"));
        assert!(!hits[0].text.contains("0x5ad4"));
    }

    #[tokio::test]
    async fn failed_hydrate_preserves_existing_live_store() {
        let tmp = TempDir::new("hydrate-rollback");
        let key = StoreKey::new("0xowner", "default");
        let transport = Arc::new(crate::tidepool::transport::InMemoryWalrusTransport::new());
        let svc = make_service(&tmp.path, EncoderKind::HashedTrigrams, RankingKind::Hybrid)
            .with_walrus(transport, None);

        svc.record_text(&key, "0xowner", "live local memory before hydrate", None, None)
            .await
            .unwrap();

        let ckpt = svc
            .checkpoint_namespace(&key, "0xacct", Some(false))
            .await
            .unwrap();
        let auth = AuthInfo {
            owner: "0xowner".into(),
            account_id: "0xacct".into(),
            public_key: "pk".into(),
            delegate_key: None,
            seal_session: None,
        };

        // Attempt hydrate with wrong SHA-256: must fail WITHOUT evicting or corrupting live store.
        let err = svc
            .hydrate_namespace(&key, Some(&ckpt.checkpoint_blob_id), Some("0000badsha"), &auth)
            .await;
        assert!(err.is_err());

        let hits = svc
            .recall(&key, "0xowner", "live local memory", 5, None)
            .await
            .unwrap();
        assert!(
            hits.iter().any(|h| h.text.contains("live local memory before hydrate")),
            "live store must remain readable after failed hydrate: {hits:?}"
        );
    }

    #[tokio::test]
    async fn hydrate_rollback_restores_live_store_when_open_fails_after_swap() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;

        let tmp = TempDir::new("hydrate-post-swap-rollback");
        let key = StoreKey::new("0xowner", "default");
        let transport = Arc::new(crate::tidepool::transport::InMemoryWalrusTransport::new());
        let svc = make_service(&tmp.path, EncoderKind::HashedTrigrams, RankingKind::Hybrid)
            .with_walrus(transport.clone(), None);

        svc.record_text(&key, "0xowner", "precious original live memory", None, None)
            .await
            .unwrap();

        // Build a syntactically valid checkpoint archive whose `journal.jsonl` is corrupt JSON
        // so download + decrypt + SHA-256 + unpack + swap ALL succeed, and ONLY `Store::open` fails!
        let parts: Vec<(&str, &[u8])> = vec![
            ("key", b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
            ("config.json", b"{}"),
            ("journal.jsonl", b"{not valid json\n"),
        ];
        let meta: Vec<serde_json::Value> = parts
            .iter()
            .map(|(n, b)| serde_json::json!({ "name": n, "bytes": b.len() }))
            .collect();
        let header = serde_json::to_vec(&meta).unwrap();
        let mut raw = Vec::new();
        raw.extend_from_slice(&((header.len() + 1) as u32).to_le_bytes());
        raw.extend_from_slice(&header);
        raw.push(b'\n');
        for (_, b) in &parts {
            raw.extend_from_slice(b);
        }
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(&raw).unwrap();
        let gz_bytes = gz.finish().unwrap();

        let uploaded = transport
            .encrypt_and_upload("0xowner", "0xacct", "default", &gz_bytes)
            .await
            .unwrap();
        let auth = AuthInfo {
            owner: "0xowner".into(),
            account_id: "0xacct".into(),
            public_key: "pk".into(),
            delegate_key: None,
            seal_session: None,
        };

        let err = svc
            .hydrate_namespace(&key, Some(&uploaded.blob_id), None, &auth)
            .await;
        assert!(err.is_err(), "corrupt journal must fail Store::open");

        let hits = svc
            .recall(&key, "0xowner", "precious original live memory", 5, None)
            .await
            .unwrap();
        assert!(
            hits.iter().any(|h| h.text.contains("precious original live memory")),
            "post-swap rollback must restore original live store: {hits:?}"
        );
    }

    #[tokio::test]
    async fn cold_provenance_miss_does_not_bootstrap_empty_journal() {
        let tmp = TempDir::new("cold-miss-no-bootstrap");
        let key = StoreKey::new("0xowner", "cold-ns");
        let transport = Arc::new(crate::tidepool::transport::InMemoryWalrusTransport::new());
        let svc = make_service(&tmp.path, EncoderKind::HashedTrigrams, RankingKind::Hybrid)
            .with_walrus(transport, None);
        let auth = AuthInfo {
            owner: "0xowner".into(),
            account_id: "0xacct".into(),
            public_key: "pk".into(),
            delegate_key: None,
            seal_session: None,
        };

        let fake_node = "0000000000000000000000000000000000000000000000000000000000000000";
        let res = svc.fetch_provenance(&key, Some(fake_node), None, &auth).await;
        assert!(matches!(res, Err(AppError::BlobNotFound(_))));
        assert!(
            !svc.pool.has_local_journal(&key),
            "cold provenance 404 must NOT create or bootstrap an empty local journal.jsonl"
        );
        let st = svc.stats(&key).await.unwrap();
        assert_eq!(st.total_nodes, 0);
        assert!(
            !svc.pool.has_local_journal(&key),
            "cold stats() must NOT create or bootstrap an empty local journal.jsonl"
        );
    }

    #[tokio::test]
    async fn fetch_provenance_rejects_retired_stub_immediately_after_forget() {
        let tmp = TempDir::new("retired-stub-404");
        let key = StoreKey::new("0xowner", "default");
        let transport = Arc::new(crate::tidepool::transport::InMemoryWalrusTransport::new());
        let svc = make_service(&tmp.path, EncoderKind::HashedTrigrams, RankingKind::Hybrid)
            .with_walrus(transport, None);
        let auth = AuthInfo {
            owner: "0xowner".into(),
            account_id: "0xacct".into(),
            public_key: "pk".into(),
            delegate_key: None,
            seal_session: None,
        };

        let (ingest, offloaded) = svc
            .record_with_provenance_offload(
                &key,
                "0xacct",
                "sensitive offloaded evidence payload to forget",
                true,
                None,
            )
            .await
            .unwrap();
        let node_id = ingest.source_node_id.expect("offloaded stub node_id");
        let blob_id = offloaded.expect("offloaded blob").walrus_blob_id;

        // Before forget: fetching by node_id succeeds.
        let fetched = svc
            .fetch_provenance(&key, Some(&node_id), None, &auth)
            .await
            .unwrap();
        assert_eq!(fetched.content, "sensitive offloaded evidence payload to forget");

        // Immediately after forget (even before compaction!): node_id fetch MUST return 404.
        let pruned = svc
            .forget_by_blob_id(&key, "0xowner", &blob_id, "user forget")
            .await
            .unwrap();
        assert_eq!(pruned, 1);
        let after = svc.fetch_provenance(&key, Some(&node_id), None, &auth).await;
        assert!(
            matches!(after, Err(AppError::BlobNotFound(_))),
            "retired provenance stub must return BlobNotFound after forget: {after:?}"
        );
    }

    #[tokio::test]
    async fn compact_without_upload_keeps_local_lineage_recoverable_for_next_checkpoint() {
        let tmp = TempDir::new("compact-no-upload-lineage");
        let key = StoreKey::new("0xowner", "default");
        let transport = Arc::new(crate::tidepool::transport::InMemoryWalrusTransport::new());
        let svc = make_service(&tmp.path, EncoderKind::HashedTrigrams, RankingKind::Hybrid)
            .with_walrus(transport, None);
        let auth = AuthInfo {
            owner: "0xowner".into(),
            account_id: "0xacct".into(),
            public_key: "pk".into(),
            delegate_key: None,
            seal_session: None,
        };

        svc.record_text(&key, "0xowner", "keep this live fact", None, None)
            .await
            .unwrap();
        let ckpt1 = svc
            .checkpoint_namespace(&key, "0xacct", Some(false))
            .await
            .unwrap();
        let st1 = read_checkpoint_state(&svc.pool.store_dir(&key));
        assert_eq!(st1.generation, 1);
        assert_eq!(st1.base_blob_id.as_deref(), Some(ckpt1.checkpoint_blob_id.as_str()));

        // Compact WITHOUT uploading: local lineage MUST stay at generation 1 with same base_blob_id
        // so the subsequent checkpoint can cleanly advance it.
        let comp = svc.compact_namespace(&key, &auth, &[], false).await.unwrap();
        assert!(comp.new_checkpoint_blob_id.is_none());
        let st_mid = read_checkpoint_state(&svc.pool.store_dir(&key));
        assert_eq!(st_mid.generation, 1);
        assert_eq!(
            st_mid.base_blob_id.as_deref(),
            Some(ckpt1.checkpoint_blob_id.as_str())
        );

        let ckpt2 = svc
            .checkpoint_namespace(&key, "0xacct", Some(false))
            .await
            .unwrap();
        let st2 = read_checkpoint_state(&svc.pool.store_dir(&key));
        assert_eq!(st2.base_blob_id.as_deref(), Some(ckpt2.checkpoint_blob_id.as_str()));
        assert!(!st2.pending_compaction);
    }

    #[tokio::test]
    async fn registry_backed_reset_and_deferred_compaction_and_stale_cas_fencing() {
        let db_url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "postgresql://memwal:memwal_secret@127.0.0.1:5432/memwal".into());
        let Ok(pg_pool) = sqlx::PgPool::connect(&db_url).await else {
            // Skip cleanly in environments without a running Postgres instance.
            return;
        };
        let registry = Arc::new(TidepoolWalrusRegistry::new(pg_pool));
        let tmp = TempDir::new("pg-registry-fencing");
        let ns = format!("test-pg-fence-{}", uuid::Uuid::new_v4().simple());
        let key = StoreKey::new("0xpgowner", &ns);
        let transport = Arc::new(crate::tidepool::transport::InMemoryWalrusTransport::new());
        let mut cfg = TidepoolConfig {
            enabled: true,
            data_dir: tmp.path.clone(),
            encoder: EncoderKind::HashedTrigrams,
            ranking: RankingKind::Hybrid,
            walrus_checkpoint_enabled: true,
            ..Default::default()
        };
        cfg.provenance_offload_bytes = 16;
        let svc = TidepoolService::new(cfg, None, reqwest::Client::new(), None)
            .with_walrus(transport.clone(), Some((*registry).clone()));
        let auth = AuthInfo {
            owner: "0xpgowner".into(),
            account_id: "0xacct".into(),
            public_key: "pk".into(),
            delegate_key: None,
            seal_session: None,
        };

        // 1. Ingest two offloaded provenance blobs + initial checkpoint at generation 1.
        let (ing_keep, off_keep) = svc
            .record_with_provenance_offload(&key, "0xacct", "KEEP_PG_LIVE_PROVENANCE_PAYLOAD", true, None)
            .await
            .unwrap();
        let (ing_del, off_del) = svc
            .record_with_provenance_offload(&key, "0xacct", "DELETE_PG_SECRET_PROVENANCE_PAYLOAD", true, None)
            .await
            .unwrap();
        let keep_node_old = ing_keep.source_node_id.unwrap();
        let del_node_id = ing_del.source_node_id.unwrap();
        let del_blob_id = off_del.unwrap().walrus_blob_id;
        let keep_blob_id = off_keep.unwrap().walrus_blob_id;

        let ckpt1 = svc.checkpoint_namespace(&key, "0xacct", Some(false)).await.unwrap();
        let rec1 = registry.get_checkpoint("0xpgowner", &ns).await.unwrap().unwrap();
        assert_eq!(rec1.generation, 1);
        assert_eq!(rec1.checkpoint_blob_id, ckpt1.checkpoint_blob_id);

        // 2. Compact with upload_checkpoint = false: pending_compaction MUST be true,
        // pruned node MUST return 404 immediately, and deferred checkpoint MUST advance to gen 2
        // while purging ONLY del_blob_id and remapping keep_blob_id!
        let comp = svc
            .compact_namespace(&key, &auth, &[del_blob_id.clone()], false)
            .await
            .unwrap();
        assert!(comp.new_checkpoint_blob_id.is_none());
        let st_pending = read_checkpoint_state(&svc.pool.store_dir(&key));
        assert!(st_pending.pending_compaction);
        assert_eq!(st_pending.generation, 1);
        assert!(st_pending.pending_pruned_blobs.contains(&del_blob_id));
        assert!(matches!(
            svc.fetch_provenance(&key, Some(&del_node_id), None, &auth).await,
            Err(AppError::BlobNotFound(_))
        ));

        // Simulate a concurrent new provenance insert in Postgres before deferred checkpoint runs.
        let epoch_before_reset = registry.get_namespace_epoch("0xpgowner", &ns).await.unwrap();
        registry
            .upsert_provenance_blob(
                "0xpgowner",
                &ns,
                "concurrent_new_node_id",
                "concurrent_new_blob_id",
                "deadbeef",
                42,
                20,
                312,
                "concurrent preview",
                epoch_before_reset,
            )
            .await
            .unwrap();

        let ckpt2 = svc.checkpoint_namespace(&key, "0xacct", Some(false)).await.unwrap();
        let rec2 = registry.get_checkpoint("0xpgowner", &ns).await.unwrap().unwrap();
        assert_eq!(rec2.generation, 2);
        assert_eq!(rec2.checkpoint_blob_id, ckpt2.checkpoint_blob_id);
        // Pruned secret row is deleted from Postgres, concurrent insert is preserved, keep row remapped!
        assert!(registry.get_provenance_by_node("0xpgowner", &ns, &del_node_id).await.unwrap().is_none());
        assert!(registry.get_provenance_by_node("0xpgowner", &ns, "concurrent_new_node_id").await.unwrap().is_some());
        assert!(registry.get_provenance_by_node("0xpgowner", &ns, &keep_node_old).await.unwrap().is_none());
        let keep_new_node = st_pending
            .pending_remapped_nodes
            .iter()
            .find(|(old, _)| old == &keep_node_old)
            .map(|(_, new)| new.clone())
            .expect("keep node remap recorded");
        let keep_rec = registry
            .get_provenance_by_node("0xpgowner", &ns, &keep_new_node)
            .await
            .unwrap()
            .expect("keep provenance row remapped in Postgres");
        assert_eq!(keep_rec.walrus_blob_id, keep_blob_id);

        // 3. Stale pod with old generation=1 / old base_blob_id MUST be rejected with 409 Conflict.
        let stale_err = registry
            .upsert_checkpoint(
                "0xpgowner",
                &ns,
                "stale_blob_from_gen1",
                999_999,
                100,
                50,
                80,
                "abc",
                false,
                epoch_before_reset,
                1,
                Some(&ckpt1.checkpoint_blob_id),
                1,
            )
            .await;
        assert!(matches!(stale_err, Err(AppError::Conflict(_))));

        // 4. `/api/forget` -> `reset_namespace` MUST clear BOTH local store AND Postgres state
        // AND bump durable `reset_epoch` so in-flight checkpoint / provenance uploads from before
        // the reset CANNOT re-insert rows and resurrect forgotten data!
        svc.reset_namespace(&key).await.unwrap();
        assert!(registry.get_checkpoint("0xpgowner", &ns).await.unwrap().is_none());
        assert!(registry.get_provenance_by_node("0xpgowner", &ns, &keep_new_node).await.unwrap().is_none());
        let epoch_after_reset = registry.get_namespace_epoch("0xpgowner", &ns).await.unwrap();
        assert!(epoch_after_reset > epoch_before_reset);

        // Paused-upload reset regression: both an in-flight checkpoint finishing after reset AND
        // a delayed provenance upsert from `epoch_before_reset` MUST fail with 409 Conflict!
        let inflight_ckpt_err = registry
            .upsert_checkpoint(
                "0xpgowner",
                &ns,
                "inflight_blob_after_reset",
                1234,
                100,
                50,
                80,
                "def",
                false,
                epoch_before_reset,
                2,
                Some(&ckpt2.checkpoint_blob_id),
                2,
            )
            .await;
        assert!(
            matches!(inflight_ckpt_err, Err(AppError::Conflict(_))),
            "in-flight checkpoint from pre-reset epoch must be rejected with 409: {inflight_ckpt_err:?}"
        );
        let inflight_prov_err = registry
            .upsert_provenance_blob(
                "0xpgowner",
                &ns,
                "delayed_node_id",
                "delayed_blob_id",
                "deadbeef",
                42,
                20,
                312,
                "delayed secret preview",
                epoch_before_reset,
            )
            .await;
        assert!(
            matches!(inflight_prov_err, Err(AppError::Conflict(_))),
            "delayed provenance upsert from pre-reset epoch must be rejected with 409: {inflight_prov_err:?}"
        );

        assert!(registry.get_checkpoint("0xpgowner", &ns).await.unwrap().is_none());
        assert!(registry.get_provenance_by_node("0xpgowner", &ns, "delayed_node_id").await.unwrap().is_none());
        assert!(svc.ensure_hydrated_if_missing(&key, &auth).await.unwrap().is_none());
        assert!(matches!(
            svc.fetch_provenance(&key, Some(&keep_new_node), None, &auth).await,
            Err(AppError::BlobNotFound(_))
        ));
    }

    #[tokio::test]
    async fn real_paused_service_uploads_fenced_by_concurrent_reset_and_warm_pod_invalidation() {
        use crate::tidepool::transport::{DownloadedBlob, UploadedBlob};

        struct PausedUploadTransport {
            inner: crate::tidepool::transport::InMemoryWalrusTransport,
            entered: Arc<tokio::sync::Notify>,
            resume: Arc<tokio::sync::Notify>,
        }

        #[async_trait::async_trait]
        impl WalrusBlobTransport for PausedUploadTransport {
            async fn encrypt_and_upload(
                &self,
                owner: &str,
                account_id: &str,
                namespace: &str,
                plaintext: &[u8],
            ) -> Result<UploadedBlob, AppError> {
                self.entered.notify_one();
                self.resume.notified().await;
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

        let db_url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "postgresql://memwal:memwal_secret@127.0.0.1:5432/memwal".into());
        let Ok(pg_pool) = sqlx::PgPool::connect(&db_url).await else {
            return;
        };
        let registry = TidepoolWalrusRegistry::new(pg_pool);
        let auth = AuthInfo {
            owner: "0xpauseowner".into(),
            account_id: "0xacct".into(),
            public_key: "pk".into(),
            delegate_key: None,
            seal_session: None,
        };

        // Case A: Pause `checkpoint_namespace` mid-upload while `reset_namespace` executes!
        let ns_ckpt = format!("test-pause-ckpt-{}", uuid::Uuid::new_v4().simple());
        let key_ckpt = StoreKey::new("0xpauseowner", &ns_ckpt);
        let tmp_a = TempDir::new("pause-ckpt-pod-a");
        let tmp_b = TempDir::new("pause-ckpt-pod-b");
        let entered_a = Arc::new(tokio::sync::Notify::new());
        let resume_a = Arc::new(tokio::sync::Notify::new());
        let paused_a = Arc::new(PausedUploadTransport {
            inner: crate::tidepool::transport::InMemoryWalrusTransport::new(),
            entered: entered_a.clone(),
            resume: resume_a.clone(),
        });
        let make_cfg = |p: &Path| TidepoolConfig {
            enabled: true,
            data_dir: p.to_path_buf(),
            encoder: EncoderKind::HashedTrigrams,
            ranking: RankingKind::Hybrid,
            walrus_checkpoint_enabled: true,
            provenance_offload_bytes: 16,
            ..Default::default()
        };
        let svc_a = Arc::new(
            TidepoolService::new(make_cfg(&tmp_a.path), None, reqwest::Client::new(), None)
                .with_walrus(paused_a, Some(registry.clone())),
        );
        let svc_b = Arc::new(
            TidepoolService::new(make_cfg(&tmp_b.path), None, reqwest::Client::new(), None)
                .with_walrus(
                    Arc::new(crate::tidepool::transport::InMemoryWalrusTransport::new()),
                    Some(registry.clone()),
                ),
        );

        // Seed both Pod A and Pod B in epoch 1.
        svc_a
            .record_text(&key_ckpt, "0xpauseowner", "secret before forget", None, None)
            .await
            .unwrap();
        svc_b
            .record_text(&key_ckpt, "0xpauseowner", "warm pod b cached secret", None, None)
            .await
            .unwrap();

        let svc_a_task = svc_a.clone();
        let key_ckpt_task = key_ckpt.clone();
        let ckpt_handle = tokio::spawn(async move {
            svc_a_task
                .checkpoint_namespace(&key_ckpt_task, "0xacct", Some(false))
                .await
        });

        // Wait until Pod A has packed the store and is paused mid-Walrus-upload.
        entered_a.notified().await;
        // Run real `/api/forget` (`reset_namespace`) while Pod A's upload is paused!
        svc_a.reset_namespace(&key_ckpt).await.unwrap();
        // Resume Pod A's paused upload: Postgres epoch fencing MUST reject it with 409!
        resume_a.notify_one();
        let ckpt_res = ckpt_handle.await.unwrap();
        assert!(
            matches!(ckpt_res, Err(AppError::Conflict(_))),
            "paused checkpoint finishing after reset must return 409 Conflict: {ckpt_res:?}"
        );
        assert!(registry.get_checkpoint("0xpauseowner", &ns_ckpt).await.unwrap().is_none());
        assert!(!svc_a.pool.has_local_journal(&key_ckpt));

        // Warm Pod B MUST detect the cross-pod reset_epoch bump on `ensure_hydrated_if_missing`
        // and wipe its stale local store instead of serving forgotten data!
        assert!(svc_b.pool.has_local_journal(&key_ckpt));
        svc_b.ensure_hydrated_if_missing(&key_ckpt, &auth).await.unwrap();
        assert!(
            !svc_b.pool.has_local_journal(&key_ckpt),
            "warm pod must evict & clear stale local store after cross-pod reset_epoch bump"
        );

        // Case B: Pause `record_with_provenance_offload` mid-upload while `reset_namespace` executes!
        let ns_prov = format!("test-pause-prov-{}", uuid::Uuid::new_v4().simple());
        let key_prov = StoreKey::new("0xpauseowner", &ns_prov);
        let tmp_p = TempDir::new("pause-prov-pod");
        let entered_p = Arc::new(tokio::sync::Notify::new());
        let resume_p = Arc::new(tokio::sync::Notify::new());
        let paused_p = Arc::new(PausedUploadTransport {
            inner: crate::tidepool::transport::InMemoryWalrusTransport::new(),
            entered: entered_p.clone(),
            resume: resume_p.clone(),
        });
        let svc_p = Arc::new(
            TidepoolService::new(make_cfg(&tmp_p.path), None, reqwest::Client::new(), None)
                .with_walrus(paused_p, Some(registry.clone())),
        );
        let svc_p_task = svc_p.clone();
        let key_prov_task = key_prov.clone();
        let prov_handle = tokio::spawn(async move {
            svc_p_task
                .record_with_provenance_offload(
                    &key_prov_task,
                    "0xacct",
                    "TOP_SECRET_PAUSED_OFFLOAD_PAYLOAD",
                    true,
                    None,
                )
                .await
        });
        entered_p.notified().await;
        svc_p.reset_namespace(&key_prov).await.unwrap();
        resume_p.notify_one();
        let prov_res = prov_handle.await.unwrap();
        assert!(
            matches!(prov_res, Err(AppError::Conflict(_))),
            "paused provenance offload finishing after reset must return 409 Conflict: {prov_res:?}"
        );
        assert!(
            !svc_p.pool.has_local_journal(&key_prov),
            "paused provenance offload rejected after reset must NOT recreate a local journal"
        );

        // Case C: Post-forget empty recall -> write -> recall MUST NOT lose the new write,
        // three INDEPENDENT warm pods prove `recall`, `fetch_provenance`, and `publish_brain`
        // each invalidate stale state on their own, AND epochless pre-reset journals fail with 409!
        let ns_post = format!("test-post-forget-{}", uuid::Uuid::new_v4().simple());
        let key_post = StoreKey::new("0xpauseowner", &ns_post);
        let tmp_c1 = TempDir::new("post-forget-pod-1");
        let tmp_c2a = TempDir::new("post-forget-pod-2a");
        let tmp_c2b = TempDir::new("post-forget-pod-2b");
        let tmp_c2c = TempDir::new("post-forget-pod-2c");
        let make_pod = |p: &Path| {
            TidepoolService::new(make_cfg(p), None, reqwest::Client::new(), None).with_walrus(
                Arc::new(crate::tidepool::transport::InMemoryWalrusTransport::new()),
                Some(registry.clone()),
            )
        };
        let svc_c1 = make_pod(&tmp_c1.path);
        let svc_c2_recall = make_pod(&tmp_c2a.path);
        let svc_c2_prov = make_pod(&tmp_c2b.path);
        let svc_c2_brain = make_pod(&tmp_c2c.path);

        // Seed all 3 independent warm pods at epoch 1, then run forget on Pod 1 (epoch 2).
        svc_c2_recall
            .record_text(&key_post, "0xpauseowner", "STALE_POD2A_SECRET_MEMORY", None, None)
            .await
            .unwrap();
        let (ing_c2b, _) = svc_c2_prov
            .record_with_provenance_offload(
                &key_post,
                "0xacct",
                "STALE_POD2B_SECRET_PROVENANCE_BEFORE_FORGET",
                true,
                None,
            )
            .await
            .unwrap();
        let stale_node_c2b = ing_c2b.source_node_id.unwrap();
        svc_c2_brain
            .record_text(&key_post, "0xpauseowner", "STALE_POD2C_SECRET_BRAIN_TOPIC", None, None)
            .await
            .unwrap();
        svc_c1.reset_namespace(&key_post).await.unwrap();

        // Each independent warm pod invalidates its own stale store on first access:
        let stale_recall = svc_c2_recall
            .recall(&key_post, "0xpauseowner", "STALE_POD2A_SECRET", 5, None)
            .await
            .unwrap();
        assert!(stale_recall.is_empty(), "warm pod recall after cross-pod forget must be empty");
        assert!(!svc_c2_recall.pool.has_local_journal(&key_post));

        assert!(matches!(
            svc_c2_prov.fetch_provenance(&key_post, Some(&stale_node_c2b), None, &auth).await,
            Err(AppError::BlobNotFound(_))
        ));
        assert!(!svc_c2_prov.pool.has_local_journal(&key_post));

        assert!(matches!(
            svc_c2_brain
                .publish_brain(&key_post, "0xacct", "STALE_POD2C", "Stale", Class::Private, true)
                .await,
            Err(AppError::BlobNotFound(_))
        ));
        assert!(!svc_c2_brain.pool.has_local_journal(&key_post));

        // On Pod 1 (at epoch 2): empty recall must NOT bootstrap an epochless journal,
        // subsequent `record_text` binds to epoch 2, and following recall keeps the new write!
        let empty_hits = svc_c1
            .recall(&key_post, "0xpauseowner", "anything", 5, None)
            .await
            .unwrap();
        assert!(empty_hits.is_empty());
        assert!(
            !svc_c1.pool.has_local_journal(&key_post),
            "empty recall after forget must NOT create an epochless journal"
        );
        svc_c1
            .record_text(&key_post, "0xpauseowner", "FRESH_EPOCH2_WRITE_MUST_SURVIVE", None, None)
            .await
            .unwrap();
        assert_eq!(
            read_checkpoint_state(&svc_c1.pool.store_dir(&key_post)).reset_epoch,
            Some(2)
        );
        svc_c1.ensure_hydrated_if_missing(&key_post, &auth).await.unwrap();
        let survived = svc_c1
            .recall(&key_post, "0xpauseowner", "FRESH_EPOCH2_WRITE_MUST_SURVIVE", 5, None)
            .await
            .unwrap();
        assert!(
            survived.iter().any(|h| h.text.contains("FRESH_EPOCH2_WRITE_MUST_SURVIVE")),
            "post-forget write must survive subsequent ensure_hydrated_if_missing + recall: {survived:?}"
        );

        // Epochless pre-reset journal on disk at epoch 2 MUST be rejected by checkpoint & compact (409)!
        let _ = std::fs::remove_file(svc_c1.pool.store_dir(&key_post).join("checkpoint_state.json"));
        assert!(matches!(
            svc_c1.checkpoint_namespace(&key_post, "0xacct", Some(false)).await,
            Err(AppError::Conflict(_))
        ));
        assert!(matches!(
            svc_c1.compact_namespace(&key_post, &auth, &[], true).await,
            Err(AppError::Conflict(_))
        ));

        // Case D: Delayed ordinary write paused mid-embedding at epoch 1 MUST return 409 Conflict
        // after reset + a fresh epoch-2 write (never appending pre-forget text to the epoch-2 store)!
        struct PausedEmbedder {
            entered: Arc<tokio::sync::Notify>,
            resume: Arc<tokio::sync::Notify>,
            pause_once: std::sync::atomic::AtomicBool,
        }
        #[async_trait::async_trait]
        impl Embedder for PausedEmbedder {
            async fn embed(&self, _text: &str) -> Result<Vec<f32>, AppError> {
                if self.pause_once.swap(false, Ordering::SeqCst) {
                    self.entered.notify_one();
                    self.resume.notified().await;
                }
                Ok(vec![0.1; 16])
            }
        }

        let ns_emb = format!("test-pause-embed-{}", uuid::Uuid::new_v4().simple());
        let key_emb = StoreKey::new("0xpauseowner", &ns_emb);
        let tmp_d = TempDir::new("pause-embed-pod");
        let emb_entered = Arc::new(tokio::sync::Notify::new());
        let emb_resume = Arc::new(tokio::sync::Notify::new());
        let emb_cfg = TidepoolConfig {
            enabled: true,
            data_dir: tmp_d.path.clone(),
            encoder: EncoderKind::CachedOpenAi,
            ranking: RankingKind::Hybrid,
            walrus_checkpoint_enabled: true,
            ..Default::default()
        };
        let paused_embedder: Arc<dyn Embedder> = Arc::new(PausedEmbedder {
            entered: emb_entered.clone(),
            resume: emb_resume.clone(),
            pause_once: std::sync::atomic::AtomicBool::new(true),
        });
        let svc_d = Arc::new(
            TidepoolService::new(emb_cfg, Some(paused_embedder), reqwest::Client::new(), None)
                .with_walrus(
                    Arc::new(crate::tidepool::transport::InMemoryWalrusTransport::new()),
                    Some(registry.clone()),
                ),
        );

        let svc_d_task = svc_d.clone();
        let key_emb_task = key_emb.clone();
        let delayed_write = tokio::spawn(async move {
            svc_d_task
                .record_text(&key_emb_task, "0xpauseowner", "STALE_EPOCH1_PRE_FORGET_TEXT", None, None)
                .await
        });
        emb_entered.notified().await;

        // While epoch-1 write is paused mid-embedding: run forget (epoch 2) AND commit a fresh epoch-2 write!
        svc_d.reset_namespace(&key_emb).await.unwrap();
        svc_d
            .record_text(&key_emb, "0xpauseowner", "FRESH_EPOCH2_CLEAN_TEXT", None, None)
            .await
            .unwrap();

        // Resume paused epoch-1 write: MUST be rejected with 409 Conflict and NOT corrupt epoch-2 store!
        emb_resume.notify_one();
        let delayed_res = delayed_write.await.unwrap();
        assert!(
            matches!(delayed_res, Err(AppError::Conflict(_))),
            "delayed ordinary write paused across reset+recreate must return 409 Conflict: {delayed_res:?}"
        );
        let journal_d =
            std::fs::read_to_string(svc_d.pool.store_dir(&key_emb).join("journal.jsonl")).unwrap();
        let stale_bytes = serde_json::to_string(b"STALE_EPOCH1_PRE_FORGET_TEXT".as_slice())
            .unwrap();
        assert!(
            !journal_d.contains(stale_bytes.trim_matches(|c| c == '[' || c == ']')),
            "stale epoch-1 text must never be written to epoch-2 journal"
        );
    }

    #[tokio::test]
    async fn walrus_upload_quota_enforced_across_all_four_write_paths() {
        let db_url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "postgresql://memwal:memwal_secret@127.0.0.1:5432/memwal".into());
        let Ok(pg_pool) = sqlx::PgPool::connect(&db_url).await else {
            return;
        };
        let db = Arc::new(crate::storage::db::VectorDb::from_pool(pg_pool));
        let registry = TidepoolWalrusRegistry::new(db.pool().clone());
        let owner = format!("0xquotaowner{}", uuid::Uuid::new_v4().simple());
        let ns = "quota-ns";
        let key = StoreKey::new(&owner, ns);
        let auth = AuthInfo {
            owner: owner.clone(),
            account_id: "0xacct".into(),
            public_key: "pk".into(),
            delegate_key: None,
            seal_session: None,
        };

        // 1. Tight quota (100 bytes): EVERY paid Walrus write path MUST return 402 QuotaExceeded
        //    BEFORE calling WalrusBlobTransport::encrypt_and_upload (0 uploaded blobs, 0 leaked reservations)!
        let tmp_tight = TempDir::new("quota-tight");
        let transport_tight = Arc::new(crate::tidepool::transport::InMemoryWalrusTransport::new());
        let cfg_tight = TidepoolConfig {
            enabled: true,
            data_dir: tmp_tight.path.clone(),
            encoder: EncoderKind::HashedTrigrams,
            ranking: RankingKind::Hybrid,
            walrus_checkpoint_enabled: true,
            provenance_offload_bytes: 16,
            ..Default::default()
        };
        let svc_tight = TidepoolService::new(cfg_tight, None, reqwest::Client::new(), None)
            .with_walrus(transport_tight.clone(), Some(registry.clone()))
            .with_quota(StorageQuotaEnforcer::new(db.clone(), 100));

        // Seed inline local text (no Walrus upload) so checkpoint/brain/compact have a store.
        svc_tight
            .record_text(&key, &owner, "Alice studies Rust and Move semantics", None, None)
            .await
            .unwrap();

        assert!(matches!(
            svc_tight.checkpoint_namespace(&key, "0xacct", Some(false)).await,
            Err(AppError::QuotaExceeded(_))
        ));
        assert!(matches!(
            svc_tight
                .record_with_provenance_offload(&key, "0xacct", "heavy provenance payload", true, None)
                .await,
            Err(AppError::QuotaExceeded(_))
        ));
        assert!(matches!(
            svc_tight
                .publish_brain(&key, "0xacct", "Alice", "Alice Brain", Class::Private, true)
                .await,
            Err(AppError::QuotaExceeded(_))
        ));
        assert!(matches!(
            svc_tight.compact_namespace(&key, &auth, &[], true).await,
            Err(AppError::QuotaExceeded(_))
        ));
        // Local-only compaction (upload_checkpoint = false) makes ZERO Walrus uploads and still works!
        svc_tight.compact_namespace(&key, &auth, &[], false).await.unwrap();
        assert_eq!(
            transport_tight.blob_count().await,
            0,
            "over-quota rejections must NEVER invoke Walrus upload"
        );
        let leaked_tight: (i64,) = sqlx::query_as(
            "SELECT COUNT(*)::BIGINT FROM storage_reservations WHERE owner = $1",
        )
        .bind(&owner)
        .fetch_one(db.pool())
        .await
        .unwrap();
        assert_eq!(leaked_tight.0, 0, "no quota reservations may leak after rejections");
        drop(svc_tight);

        // 2. Generous-for-one-upload quota: admit provenance + checkpoint, then verify committed
        //    ciphertext bytes block another upload AND `/api/forget` frees quota cleanly!
        let svc_fit = TidepoolService::new(
            TidepoolConfig {
                enabled: true,
                data_dir: tmp_tight.path.clone(),
                encoder: EncoderKind::HashedTrigrams,
                ranking: RankingKind::Hybrid,
                walrus_checkpoint_enabled: true,
                provenance_offload_bytes: 16,
                ..Default::default()
            },
            None,
            reqwest::Client::new(),
            None,
        )
        .with_walrus(transport_tight.clone(), Some(registry.clone()))
        .with_quota(StorageQuotaEnforcer::new(db.clone(), 8_192));

        let (_, off) = svc_fit
            .record_with_provenance_offload(
                &key,
                "0xacct",
                "offloaded provenance entry counted in storage quota",
                true,
                None,
            )
            .await
            .unwrap();
        assert!(off.is_some());
        let ckpt = svc_fit
            .checkpoint_namespace(&key, "0xacct", Some(false))
            .await
            .unwrap();
        assert!(ckpt.ciphertext_bytes > 0);

        // With committed checkpoint + provenance bytes already consuming most of a tight cap,
        // a second service configured at `committed + 200` bytes MUST reject a new Brain publish!
        let used_after_commit: (i64,) = sqlx::query_as(
            "SELECT
                (SELECT COALESCE(SUM(ciphertext_bytes)::BIGINT, 0) FROM tidepool_checkpoints WHERE owner = $1)
              + (SELECT COALESCE(SUM(GREATEST(ciphertext_bytes, gzip_bytes))::BIGINT, 0) FROM tidepool_provenance_blobs WHERE owner = $1)",
        )
        .bind(&owner)
        .fetch_one(db.pool())
        .await
        .unwrap();
        assert!(used_after_commit.0 > 0);
        drop(svc_fit);

        let svc_cap = TidepoolService::new(
            TidepoolConfig {
                enabled: true,
                data_dir: tmp_tight.path.clone(),
                encoder: EncoderKind::HashedTrigrams,
                ranking: RankingKind::Hybrid,
                walrus_checkpoint_enabled: true,
                provenance_offload_bytes: 16,
                ..Default::default()
            },
            None,
            reqwest::Client::new(),
            None,
        )
        .with_walrus(transport_tight.clone(), Some(registry.clone()))
        .with_quota(StorageQuotaEnforcer::new(db.clone(), used_after_commit.0 + 200));

        assert!(matches!(
            svc_cap
                .publish_brain(&key, "0xacct", "Alice", "Alice Brain", Class::Private, true)
                .await,
            Err(AppError::QuotaExceeded(_))
        ));

        // Reset namespace (`/api/forget`) frees committed checkpoint & provenance bytes!
        svc_cap.reset_namespace(&key).await.unwrap();
        svc_cap
            .record_text(&key, &owner, "Fresh memory after forget frees quota", None, None)
            .await
            .unwrap();
        svc_cap
            .publish_brain(&key, "0xacct", "Fresh", "Fresh Brain", Class::Private, true)
            .await
            .unwrap();

        let leaked_end: (i64,) = sqlx::query_as(
            "SELECT COUNT(*)::BIGINT FROM storage_reservations WHERE owner = $1",
        )
        .bind(&owner)
        .fetch_one(db.pool())
        .await
        .unwrap();
        assert_eq!(leaked_end.0, 0, "all reservations must be released after commits");

        // Clean up test brain row in Postgres.
        let _ = sqlx::query("DELETE FROM tidepool_brains WHERE owner = $1")
            .bind(&owner)
            .execute(db.pool())
            .await;
        let _ = sqlx::query("DELETE FROM tidepool_namespace_epochs WHERE owner = $1")
            .bind(&owner)
            .execute(db.pool())
            .await;
    }
}
