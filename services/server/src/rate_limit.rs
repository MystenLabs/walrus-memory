use axum::{
    extract::{Request, State},
    http::StatusCode,
    middleware::Next,
    response::Response,
};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

use crate::{
    storage::db::{StorageAdmission, StorageReservationRequest},
    types::{AppError, AppState, AuthInfo, McpRateLimitConfig},
};

// ============================================================
// Sponsor Rate Limit Result
// ============================================================

/// Result of a per-sender (or per-IP / global) sponsor rate limit check.
#[derive(Debug, PartialEq)]
pub enum SponsorRlResult {
    /// Request is within limits — proceed.
    Allowed,
    /// Per-minute bucket exhausted.
    MinuteLimitExceeded,
    /// Per-hour bucket exhausted.
    HourLimitExceeded,
    /// Per-day cumulative bucket exhausted.
    DayLimitExceeded,
}

// ============================================================
// Rate Limit Configuration
// ============================================================

#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    // --- Per-account burst window ---
    /// Maximum weighted requests per minute per user (default: 60)
    pub max_requests_per_minute: i64,

    // --- Per-account sustained window ---
    /// Maximum weighted requests per hour per user (default: 500)
    pub max_requests_per_hour: i64,

    // --- Per-delegate-key window ---
    /// Maximum weighted requests per minute per delegate key (default: 30)
    pub max_requests_per_delegate_key: i64,

    // --- Storage quota ---
    /// Maximum storage per user in bytes (default: 1 GB)
    pub max_storage_bytes: i64,

    /// Redis URL (default: redis://localhost:6379)
    pub redis_url: String,

    /// Bypass all request-rate buckets (per-key, per-account burst/sustained,
    /// sponsor IP+sender) when set. Storage quota and auth still apply.
    /// Off unless `RATE_LIMIT_DISABLED=1` (or `true`) is set; intended only
    /// for localhost benchmarks. Logs a loud warning at startup when on.
    pub bench_bypass_enabled: bool,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            max_requests_per_minute: 60,
            max_requests_per_hour: 500,
            max_requests_per_delegate_key: 30,
            max_storage_bytes: 1_073_741_824, // 1 GB
            redis_url: "redis://127.0.0.1:6379".to_string(),
            bench_bypass_enabled: false,
        }
    }
}

impl RateLimitConfig {
    pub fn from_env() -> Self {
        let mut config = Self::default();

        if let Ok(val) = std::env::var("RATE_LIMIT_REQUESTS_PER_MINUTE") {
            if let Ok(n) = val.parse::<i64>() {
                config.max_requests_per_minute = n;
            }
        }

        if let Ok(val) = std::env::var("RATE_LIMIT_REQUESTS_PER_HOUR") {
            if let Ok(n) = val.parse::<i64>() {
                config.max_requests_per_hour = n;
            }
        }

        if let Ok(val) = std::env::var("RATE_LIMIT_DELEGATE_KEY_PER_MINUTE") {
            if let Ok(n) = val.parse::<i64>() {
                config.max_requests_per_delegate_key = n;
            }
        }

        if let Ok(val) = std::env::var("RATE_LIMIT_STORAGE_BYTES") {
            if let Ok(n) = val.parse::<i64>() {
                config.max_storage_bytes = n;
            }
        }

        if let Ok(val) = std::env::var("REDIS_URL") {
            config.redis_url = val;
        }

        // Accepted: "1" or "true" (case-insensitive). Anything else,
        // including unset, leaves the limiter active.
        if let Ok(val) = std::env::var("RATE_LIMIT_DISABLED") {
            config.bench_bypass_enabled = val == "1" || val.eq_ignore_ascii_case("true");
        }

        config
    }
}

/// Sliding-window lower bounds shared by the live limiter and post-hoc
/// `charge_explicit_weight`. Passing `now` as `window_start` would prune
/// every in-window Redis member before inserting the extra charge.
fn sliding_window_starts(now: f64) -> (f64, f64, f64) {
    (now - 60_000.0, now - 60_000.0, now - 3_600_000.0)
}

// ============================================================
// Cost Weights — per endpoint
// ============================================================

/// Get the cost weight for a given API path.
///
/// Expensive endpoints (embedding + encrypt + Walrus upload + LLM)
/// consume more of the rate limit budget than cheap read endpoints.
///
/// Endpoint weight normalization:
///   1. Percent-decode the path to neutralise URL-encoded variants
///      (e.g. `/api/anal%79ze` → `/api/analyze`).
///   2. Strip any trailing slash so `/api/analyze/` == `/api/analyze`.
///      Both transforms are applied before the match, so no variant can
///      slip through with a cost of 1 instead of its true weight.
fn normalize_rate_limit_path(path: &str) -> String {
    // Step 1 — percent-decode (e.g. "%2F" → "/", "%79" → "y")
    // Use lossy decoding: malformed sequences are replaced with U+FFFD
    // and will not match any known route, falling through to weight 1.
    let decoded = percent_decode_str(path).decode_utf8_lossy();

    // Step 2 — strip trailing slash
    decoded.trim_end_matches('/').to_string()
}

fn endpoint_weight_normalized(path: &str) -> i64 {
    match path {
        "/api/analyze" => 5,         // LLM extract + N × (1 pt per fact)
        "/api/remember" => 5,        // embed + SEAL encrypt + Walrus upload
        "/api/remember/bulk" => 10,  // N × embed/encrypt/upload in one request
        "/api/remember/manual" => 3, // Walrus upload only (client did embed/encrypt)
        "/api/restore" => 3,         // download + decrypt + re-embed
        "/api/ask" => 2,             // recall + LLM
        "/api/embed" => 2,           // embedding API only
        // Owner-scoped read API — {owner} is a variable path segment, so
        // match by prefix/suffix like the observability route_label()
        // normalization does for the same three routes.
        _ if path.starts_with("/v1/owners/") && path.ends_with("/agents") => 2, // live sui_getObject RPC call, weighted like /api/ask's recall+LLM call
        _ if path.starts_with("/v1/owners/") && path.ends_with("/namespaces") => 1, // DB read only
        _ if path.starts_with("/v1/owners/") && path.ends_with("/memories") => 1, // DB read only
        _ => 1, // recall, recall/manual, etc.
    }
}

/// True iff this normalized route can refund its per-delegate-key rate-limit
/// charge on terminal infrastructure failure. Read/poll endpoints wrapped by
/// `rate_limit_middleware` never extract `DelegateKeyRateLimitCharge` and must
/// not occupy process-global fallback refund tracking slots.
fn is_refundable_write_path_normalized(path: &str) -> bool {
    matches!(
        path,
        "/api/remember" | "/api/remember/bulk" | "/api/remember/manual" | "/api/analyze"
    )
}

fn endpoint_weight(path: &str) -> i64 {
    let normalized = normalize_rate_limit_path(path);
    endpoint_weight_normalized(&normalized)
}

fn is_refundable_write_request(method: &axum::http::Method, normalized_path: &str) -> bool {
    *method == axum::http::Method::POST && is_refundable_write_path_normalized(normalized_path)
}

#[cfg(test)]
fn is_refundable_write_path(path: &str) -> bool {
    let normalized = normalize_rate_limit_path(path);
    is_refundable_write_path_normalized(&normalized)
}

// ============================================================
// Redis Client
// ============================================================

/// Reconnect so a dropped Redis connection does not fail-close
/// unauthenticated limiters for the process lifetime.
pub async fn create_redis_client(redis_url: &str) -> Result<redis::aio::ConnectionManager, String> {
    let client = redis::Client::open(redis_url)
        .map_err(|e| format!("Failed to create Redis client: {}", e))?;

    // Bound reconnect so a dead Redis still 503s promptly instead of
    // stalling fail-closed routes.
    let config = redis::aio::ConnectionManagerConfig::new()
        .set_connection_timeout(Duration::from_secs(2))
        .set_response_timeout(Duration::from_secs(2))
        .set_max_delay(2_000)
        .set_number_of_retries(3);
    redis::aio::ConnectionManager::new_with_config(client, config)
        .await
        .map_err(|e| format!("Failed to connect to Redis: {}", e))
}

// ============================================================
// Sliding Window Helpers — Atomic Lua Script
// ============================================================

/// Lua script that atomically:
///   1. Removes stale entries older than `window_start`.
///   2. Counts current entries in the window.
///   3. If count < limit: adds `weight` new timestamped entries and refreshes TTL.
///   4. Returns 1 (allowed) or 0 (denied).
///
/// This replaces the previous two-step check_window + record_in_window
/// pattern which had a TOCTOU race where concurrent requests could both pass the
/// check then both record, collectively exceeding the limit.
/// A Lua script runs atomically on the Redis server — no other command can execute
/// between steps, eliminating the race window entirely.
const SLIDING_WINDOW_LUA: &str = r#"
local key          = KEYS[1]
local window_start = tonumber(ARGV[1])
local now          = tonumber(ARGV[2])
local limit        = tonumber(ARGV[3])
local weight       = tonumber(ARGV[4])
local ttl          = tonumber(ARGV[5])
local request_id   = ARGV[6]

-- 1. Prune entries outside the window
redis.call('ZREMRANGEBYSCORE', key, '-inf', window_start)

-- 2. Count remaining entries
local count = redis.call('ZCARD', key)

-- 3. Check and conditionally record
if count + weight > limit then
    return 0  -- denied
end

for i = 0, weight - 1 do
    -- ZSET members, unlike scores, must be unique. A timestamp-only member
    -- collapses concurrent requests that arrive in the same millisecond.
    local member = request_id .. ':' .. tostring(i)
    redis.call('ZADD', key, now, member)
end
redis.call('EXPIRE', key, ttl)

return 1  -- allowed
"#;

/// Result of an atomic sliding-window check-and-record.
#[derive(Debug, PartialEq)]
enum WindowCheckResult {
    /// Request is within limit — entries have been recorded.
    Allowed,
    /// Limit exceeded — no entries were recorded.
    Denied,
}

/// Atomically check the sliding window and record entries if within limit.
///
/// Replaces the separate check_window + record_in_window calls.
/// The Lua script executes as a single atomic Redis operation, preventing the
/// TOCTOU race where two concurrent requests could both pass the check before
/// either records, then both record and collectively exceed the limit.
async fn check_and_record_window<C>(
    redis: &mut C,
    key: &str,
    window_start: f64,
    now: f64,
    limit: i64,
    weight: i64,
    ttl_seconds: i64,
) -> Result<WindowCheckResult, redis::RedisError>
where
    C: redis::aio::ConnectionLike,
{
    // The UUID keeps members distinct across concurrent requests, processes,
    // and replicas even when they share an identical millisecond timestamp.
    let request_id = Uuid::new_v4().to_string();
    check_and_record_window_with_id(
        redis,
        key,
        window_start,
        now,
        limit,
        weight,
        ttl_seconds,
        &request_id,
    )
    .await
}

/// Atomically check the sliding window and record `weight` entries tagged with
/// a caller-supplied `request_id` (`{request_id}:0 .. {request_id}:{weight-1}`).
///
/// Sharing `request_id` across a multi-layer check allows a later layer's denial
/// to roll back the exact ZSET members recorded by earlier layers via
/// [`rollback_window_entries`] without disturbing concurrent requests.
async fn check_and_record_window_with_id<C>(
    redis: &mut C,
    key: &str,
    window_start: f64,
    now: f64,
    limit: i64,
    weight: i64,
    ttl_seconds: i64,
    request_id: &str,
) -> Result<WindowCheckResult, redis::RedisError>
where
    C: redis::aio::ConnectionLike,
{
    let result: i64 = redis::Script::new(SLIDING_WINDOW_LUA)
        .key(key)
        .arg(window_start)
        .arg(now)
        .arg(limit)
        .arg(weight)
        .arg(ttl_seconds)
        .arg(request_id)
        .invoke_async(redis)
        .await?;

    if result == 1 {
        Ok(WindowCheckResult::Allowed)
    } else {
        Ok(WindowCheckResult::Denied)
    }
}

/// Remove the `weight` ZSET members (`{request_id}:{member_offset} .. {request_id}:{member_offset + weight - 1}`)
/// previously recorded in `key`. Returns the number of entries actually removed.
async fn rollback_window_entries_range<C>(
    redis: &mut C,
    key: &str,
    request_id: &str,
    member_offset: i64,
    weight: i64,
) -> Result<i64, redis::RedisError>
where
    C: redis::aio::ConnectionLike,
{
    if weight <= 0 || member_offset < 0 {
        return Ok(0);
    }
    let Some(end) = member_offset.checked_add(weight) else {
        return Ok(0);
    };
    let mut cmd = redis::cmd("ZREM");
    cmd.arg(key);
    for i in member_offset..end {
        cmd.arg(format!("{request_id}:{i}"));
    }
    cmd.query_async(redis).await
}

/// Remove the `weight` ZSET members (`{request_id}:0 .. {request_id}:{weight-1}`)
/// previously recorded in `key` when a subsequent rate-limit layer denies or errors.
async fn rollback_window_entries<C>(
    redis: &mut C,
    key: &str,
    request_id: &str,
    weight: i64,
) -> Result<(), redis::RedisError>
where
    C: redis::aio::ConnectionLike,
{
    rollback_window_entries_range(redis, key, request_id, 0, weight).await?;
    Ok(())
}

// ============================================================
// Delegate-Key Rate-Limit Refund Tracking
// ============================================================

/// Tracks the per-delegate-key rate-limit entries charged for an authenticated
/// write request so they can be refunded if the write fails terminally due to
/// relayer or upstream infrastructure failure.
///
/// Only the per-delegate-key bucket (`rate:dk:{public_key}`) is refunded —
/// per-account burst and sustained buckets remain untouched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegateKeyRateLimitCharge {
    pub request_id: String,
    pub public_key: String,
    pub owner: String,
    pub weight: i64,
    #[serde(default)]
    pub member_offset: i64,
    #[serde(default)]
    pub charged_in_fallback: bool,
    /// Optional companion charge refunded alongside this slice when a job fails
    /// terminally (used by `/api/analyze` to pair each fact's per-fact charge
    /// with its disjoint share of the base `/api/analyze` weight, even when
    /// the two charges differ in `request_id` or `charged_in_fallback`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_charge: Option<Box<DelegateKeyRateLimitCharge>>,
}

impl DelegateKeyRateLimitCharge {
    /// Pair two disjoint charges so both are refunded together on terminal
    /// failure. Preserves each charge's own `request_id`, `member_offset`,
    /// `weight`, and `charged_in_fallback`.
    pub fn combine(primary: Option<Self>, secondary: Option<Self>) -> Option<Self> {
        match (primary, secondary) {
            (Some(mut a), Some(b)) => {
                let mut tail = &mut a.extra_charge;
                while let Some(existing) = tail {
                    tail = &mut existing.extra_charge;
                }
                *tail = Some(Box::new(b));
                Some(a)
            }
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// Return a disjoint sub-slice covering `[offset, offset + weight)` within
    /// this charge, or `None` if out of bounds or empty.
    pub fn slice(&self, offset: i64, weight: i64) -> Option<Self> {
        debug_assert!(
            self.extra_charge.is_none(),
            "slice() must not be called on a chained DelegateKeyRateLimitCharge"
        );
        if offset < 0 || weight <= 0 || self.member_offset < 0 || self.weight <= 0 {
            return None;
        }
        let end = offset.checked_add(weight)?;
        if end > self.weight {
            return None;
        }
        let member_offset = self.member_offset.checked_add(offset)?;
        member_offset.checked_add(weight)?;
        Some(Self {
            request_id: self.request_id.clone(),
            public_key: self.public_key.clone(),
            owner: self.owner.clone(),
            weight,
            member_offset,
            charged_in_fallback: self.charged_in_fallback,
            extra_charge: None,
        })
    }

    /// Partition this charge into pairwise-disjoint child slices for the
    /// `pending_count` newly-scheduled items of a bulk request of size
    /// `total_requested`.
    ///
    /// Guarantees:
    /// - Total weight across all returned slices never exceeds `self.weight`.
    /// - When some items collapsed idempotently (`pending_count < total_requested`),
    ///   the refundable share scales proportionally so failing a small subset of
    ///   pending items cannot refund budget spent by collapsed items.
    /// - Every non-`None` slice covers distinct ZSET member offsets.
    pub fn split_for_bulk(
        &self,
        total_requested: usize,
        pending_count: usize,
    ) -> Vec<Option<Self>> {
        if pending_count == 0 {
            return Vec::new();
        }
        if total_requested == 0 || self.weight <= 0 || self.member_offset < 0 {
            return vec![None; pending_count];
        }
        let total_weight = self.weight as usize;
        let refundable_budget = if pending_count >= total_requested {
            total_weight
        } else {
            let scaled = (total_weight as u128).saturating_mul(pending_count as u128)
                / (total_requested as u128);
            scaled.clamp(1, total_weight as u128) as usize
        };
        let base = refundable_budget / pending_count;
        let rem = refundable_budget % pending_count;
        let mut cursor: i64 = 0;
        let mut out = Vec::with_capacity(pending_count);
        for i in 0..pending_count {
            let item_weight = (base + usize::from(i < rem)) as i64;
            if item_weight > 0 {
                out.push(self.slice(cursor, item_weight));
                cursor += item_weight;
            } else {
                out.push(None);
            }
        }
        out
    }
}

/// Refund a single `DelegateKeyRateLimitCharge` (ignoring `extra_charge`).
async fn refund_single_delegate_key_rate_limit(
    state: &AppState,
    charge: &DelegateKeyRateLimitCharge,
) -> i64 {
    if state.config.rate_limit.bench_bypass_enabled
        || charge.weight <= 0
        || charge.member_offset < 0
    {
        return 0;
    }

    let dk_key = format!("rate:dk:{}", charge.public_key);
    if !charge.charged_in_fallback {
        let mut redis = state.redis.clone();
        match rollback_window_entries_range(
            &mut redis,
            &dk_key,
            &charge.request_id,
            charge.member_offset,
            charge.weight,
        )
        .await
        {
            Ok(removed) => {
                if removed > 0 {
                    tracing::info!(
                        "rate limit [delegate-key]: refunded {} unit(s) for key={}... request_id={}",
                        removed,
                        &charge.public_key[..16.min(charge.public_key.len())],
                        charge.request_id,
                    );
                }
                return removed;
            }
            Err(e) => {
                tracing::warn!(
                    "rate limit [delegate-key]: Redis refund failed for key={}... request_id={}: {}",
                    &charge.public_key[..16.min(charge.public_key.len())],
                    charge.request_id,
                    e,
                );
                return 0;
            }
        }
    }

    let refunded = {
        let mut fallback = state.fallback_rate_limit.lock().await;
        fallback.refund_delegate_key_charge(
            &dk_key,
            &charge.request_id,
            charge.member_offset,
            charge.weight,
        )
    };
    if refunded > 0 {
        tracing::info!(
            "rate limit [delegate-key]: refunded {} fallback unit(s) for key={}... request_id={}",
            refunded,
            &charge.public_key[..16.min(charge.public_key.len())],
            charge.request_id,
        );
    }
    refunded
}

/// Refund the per-delegate-key rate-limit budget for a charge (and any chained
/// `extra_charge`) whose write failed terminally due to infrastructure failure.
///
/// - Redis-charged requests remove only the exact `{request_id}:{offset..}`
///   ZSET members from `rate:dk:{public_key}` via `ZREM`, which is naturally
///   idempotent, bounded to the live 60-second window, and never touches the
///   in-memory fallback window.
/// - Fallback-charged requests remove only active (<60s), unrefunded slots for
///   that exact same-process charge from `state.fallback_rate_limit`'s 60s
///   sliding window (matching Redis `ZSET` semantics, with zero time-refill
///   double-crediting).
///
/// Best-effort and infallible: refund failures are logged and never disrupt
/// terminal job error handling.
pub async fn refund_delegate_key_rate_limit(
    state: &AppState,
    charge: &DelegateKeyRateLimitCharge,
) -> i64 {
    let mut total = 0i64;
    let mut current = Some(charge);
    while let Some(c) = current {
        total = total.saturating_add(refund_single_delegate_key_rate_limit(state, c).await);
        current = c.extra_charge.as_deref();
    }
    total
}

// ============================================================
// In-Memory Fallback (60s Sliding Window for dk_key + Token Bucket for burst/hourly)
// ============================================================

const FALLBACK_DELEGATE_KEY_WINDOW: Duration = Duration::from_secs(60);
const MAX_TRACKED_FALLBACK_CHARGES: usize = 8_192;

struct FallbackDelegateKeyWindowEntry {
    charged_at: std::time::Instant,
    /// Present only for refundable write requests whose charge is tracked for
    /// slice-level refund; `None` for non-refundable read/poll traffic or when
    /// `MAX_TRACKED_FALLBACK_CHARGES` is saturated.
    request_id: Option<String>,
    /// Active (unrefunded) weighted slots currently occupying the 60s window.
    active_slots: i64,
    /// Per-slot refund bitmap for tracked refundable write charges.
    refunded: Option<Vec<bool>>,
}

#[derive(Default)]
pub struct InMemoryFallback {
    pub buckets: std::collections::HashMap<String, TokenBucket>,
    pub cleanup_counter: usize,
    dk_windows: std::collections::HashMap<
        String,
        std::collections::VecDeque<FallbackDelegateKeyWindowEntry>,
    >,
    tracked_refundable_charges: usize,
}

impl InMemoryFallback {
    fn prune_dk_window_at(&mut self, dk_key: &str, now: std::time::Instant) {
        let mut removed_tracked = 0usize;
        let remove_key = if let Some(entries) = self.dk_windows.get_mut(dk_key) {
            entries.retain(|entry| {
                let keep = now.duration_since(entry.charged_at) < FALLBACK_DELEGATE_KEY_WINDOW
                    && entry.active_slots > 0;
                if !keep && entry.refunded.is_some() {
                    removed_tracked += 1;
                }
                keep
            });
            entries.is_empty()
        } else {
            false
        };
        if removed_tracked > 0 {
            self.tracked_refundable_charges = self
                .tracked_refundable_charges
                .saturating_sub(removed_tracked);
        }
        if remove_key {
            self.dk_windows.remove(dk_key);
        }
    }

    fn prune_all_dk_windows_at(&mut self, now: std::time::Instant) {
        let mut live_tracked = 0usize;
        self.dk_windows.retain(|_, entries| {
            entries.retain(|entry| {
                now.duration_since(entry.charged_at) < FALLBACK_DELEGATE_KEY_WINDOW
                    && entry.active_slots > 0
            });
            live_tracked += entries.iter().filter(|e| e.refunded.is_some()).count();
            !entries.is_empty()
        });
        self.tracked_refundable_charges = live_tracked;
    }

    /// Check whether `dk_key` has room for `weight` units in its true 60s
    /// sliding window under `limit` (matching Redis `ZSET` semantics).
    pub fn can_consume_delegate_key(&mut self, dk_key: &str, weight: i64, limit: i64) -> bool {
        self.can_consume_delegate_key_at(dk_key, weight, limit, std::time::Instant::now())
    }

    pub(crate) fn can_consume_delegate_key_at(
        &mut self,
        dk_key: &str,
        weight: i64,
        limit: i64,
        now: std::time::Instant,
    ) -> bool {
        if weight <= 0 {
            return true;
        }
        if limit <= 0 {
            return false;
        }
        self.prune_dk_window_at(dk_key, now);
        let used: i64 = self
            .dk_windows
            .get(dk_key)
            .map(|entries| entries.iter().map(|e| e.active_slots).sum())
            .unwrap_or(0);
        used.checked_add(weight).is_some_and(|total| total <= limit)
    }

    /// Record `weight` units in `dk_key`'s 60s sliding window. When
    /// `track_for_refund` is `true` (refundable write routes only) and the
    /// process-wide tracked charge cap allows it, retains per-slot refund
    /// state keyed by `request_id`; otherwise records window occupancy only.
    pub fn consume_delegate_key(
        &mut self,
        dk_key: &str,
        request_id: &str,
        weight: i64,
        track_for_refund: bool,
    ) {
        self.consume_delegate_key_at(
            dk_key,
            request_id,
            weight,
            track_for_refund,
            std::time::Instant::now(),
        );
    }

    pub(crate) fn consume_delegate_key_at(
        &mut self,
        dk_key: &str,
        request_id: &str,
        weight: i64,
        track_for_refund: bool,
        now: std::time::Instant,
    ) {
        let Ok(len) = usize::try_from(weight) else {
            return;
        };
        if len == 0 {
            return;
        }
        self.prune_dk_window_at(dk_key, now);

        let track = if track_for_refund {
            if self.tracked_refundable_charges >= MAX_TRACKED_FALLBACK_CHARGES {
                self.prune_all_dk_windows_at(now);
            }
            self.tracked_refundable_charges < MAX_TRACKED_FALLBACK_CHARGES
        } else {
            false
        };

        let entry = FallbackDelegateKeyWindowEntry {
            charged_at: now,
            request_id: track.then(|| request_id.to_string()),
            active_slots: weight,
            refunded: track.then(|| vec![false; len]),
        };
        if track {
            self.tracked_refundable_charges += 1;
        }
        self.dk_windows
            .entry(dk_key.to_string())
            .or_default()
            .push_back(entry);
    }

    /// Refund the unrefunded portion of `[member_offset, member_offset + weight)`
    /// for a live (<60s) same-process fallback delegate-key charge by removing
    /// only those active slots from the 60s sliding window.
    ///
    /// Returns the exact number of active slots removed.
    pub fn refund_delegate_key_charge(
        &mut self,
        dk_key: &str,
        request_id: &str,
        member_offset: i64,
        weight: i64,
    ) -> i64 {
        self.refund_delegate_key_charge_at(
            dk_key,
            request_id,
            member_offset,
            weight,
            std::time::Instant::now(),
        )
    }

    pub(crate) fn refund_delegate_key_charge_at(
        &mut self,
        dk_key: &str,
        request_id: &str,
        member_offset: i64,
        weight: i64,
        now: std::time::Instant,
    ) -> i64 {
        if weight <= 0 || member_offset < 0 {
            return 0;
        }
        let Some(end) = member_offset.checked_add(weight) else {
            return 0;
        };
        let (Ok(start_idx), Ok(end_idx)) = (usize::try_from(member_offset), usize::try_from(end))
        else {
            return 0;
        };

        self.prune_dk_window_at(dk_key, now);

        let mut refunded_count = 0i64;
        let mut removed_tracked = false;
        let remove_key = if let Some(entries) = self.dk_windows.get_mut(dk_key) {
            if let Some(pos) = entries
                .iter()
                .position(|e| e.request_id.as_deref() == Some(request_id))
            {
                let remove_entry = {
                    let entry = &mut entries[pos];
                    if let Some(ref mut bitmap) = entry.refunded {
                        let capped_end = end_idx.min(bitmap.len());
                        let mut count = 0i64;
                        for slot in &mut bitmap[start_idx.min(capped_end)..capped_end] {
                            if !*slot {
                                *slot = true;
                                count += 1;
                            }
                        }
                        entry.active_slots = entry.active_slots.saturating_sub(count);
                        refunded_count = count;
                        entry.active_slots == 0
                    } else {
                        false
                    }
                };
                if remove_entry {
                    if let Some(removed) = entries.remove(pos) {
                        if removed.refunded.is_some() {
                            removed_tracked = true;
                        }
                    }
                }
            }
            entries.is_empty()
        } else {
            false
        };

        if removed_tracked {
            self.tracked_refundable_charges = self.tracked_refundable_charges.saturating_sub(1);
        }
        if remove_key {
            self.dk_windows.remove(dk_key);
        }
        refunded_count
    }

    pub fn can_consume(
        &mut self,
        key: &str,
        weight: f64,
        capacity: f64,
        refill_duration_secs: f64,
    ) -> bool {
        let refill_rate = capacity / refill_duration_secs;
        let bucket = self
            .buckets
            .entry(key.to_string())
            .or_insert_with(|| TokenBucket::new(capacity));
        bucket.peek(weight, capacity, refill_rate)
    }

    pub fn consume(&mut self, key: &str, weight: f64, capacity: f64, refill_duration_secs: f64) {
        let refill_rate = capacity / refill_duration_secs;
        if let Some(bucket) = self.buckets.get_mut(key) {
            bucket.consume(weight, capacity, refill_rate);
        }

        self.cleanup_counter += 1;
        if self.cleanup_counter >= 1000 {
            self.cleanup_counter = 0;
            let now = std::time::Instant::now();
            self.buckets
                .retain(|_, b| now.duration_since(b.last_update).as_secs_f64() < 7200.0);
            self.prune_all_dk_windows_at(now);
        }
    }
}

pub struct TokenBucket {
    pub tokens: f64,
    pub last_update: std::time::Instant,
}

impl TokenBucket {
    pub fn new(capacity: f64) -> Self {
        Self {
            tokens: capacity,
            last_update: std::time::Instant::now(),
        }
    }

    pub fn peek(&self, weight: f64, capacity: f64, refill_rate_per_sec: f64) -> bool {
        let now = std::time::Instant::now();
        let elapsed = now.duration_since(self.last_update).as_secs_f64();
        let projected = (self.tokens + elapsed * refill_rate_per_sec).min(capacity);
        projected >= weight
    }

    pub fn consume(&mut self, weight: f64, capacity: f64, refill_rate_per_sec: f64) {
        let now = std::time::Instant::now();
        let elapsed = now.duration_since(self.last_update).as_secs_f64();
        let projected = (self.tokens + elapsed * refill_rate_per_sec).min(capacity);
        self.tokens = projected - weight;
        self.last_update = now;
    }
}

// ============================================================
// Rate Limit Response
// ============================================================

/// Build a 429 response with JSON body and Retry-After header.
fn rate_limit_response(layer: &str, limit: i64, window: &str, retry_after: u64) -> Response {
    crate::observability::record_rate_limit_denial(layer);
    let body = serde_json::json!({
        "error": "Rate limit exceeded",
        "layer": layer,
        "limit": format!("{} weighted-requests/{}", limit, window),
        "retry_after_seconds": retry_after,
    });

    axum::response::Response::builder()
        .status(StatusCode::TOO_MANY_REQUESTS)
        .header("Content-Type", "application/json")
        .header("Retry-After", retry_after.to_string())
        .body(axum::body::Body::from(
            serde_json::to_string(&body).unwrap(),
        ))
        .unwrap()
}

/// Build a 503 response when Redis is completely unreachable and the
/// in-memory fallback also cannot be used (e.g., lock poisoned).
/// previously Redis errors silently allowed requests through.
fn rate_limiter_unavailable_response() -> Response {
    crate::observability::record_app_error("rate_limiter_unavailable");
    let body = serde_json::json!({
        "error": "Rate limiter temporarily unavailable",
        "retry_after_seconds": 30,
    });

    axum::response::Response::builder()
        .status(StatusCode::SERVICE_UNAVAILABLE)
        .header("Content-Type", "application/json")
        .header("Retry-After", "30")
        .body(axum::body::Body::from(
            serde_json::to_string(&body).unwrap(),
        ))
        .unwrap()
}

// ============================================================
// Rate Limit Middleware
// ============================================================

// Keep only the three request budgets on the hot path. In particular, do not
// clone the Redis URL or carry storage/bypass settings into owner overrides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RequestBudgets {
    pub(crate) max_requests_per_minute: i64,
    pub(crate) max_requests_per_hour: i64,
    pub(crate) max_requests_per_delegate_key: i64,
}

impl From<&RateLimitConfig> for RequestBudgets {
    fn from(c: &RateLimitConfig) -> Self {
        Self {
            max_requests_per_minute: c.max_requests_per_minute,
            max_requests_per_hour: c.max_requests_per_hour,
            max_requests_per_delegate_key: c.max_requests_per_delegate_key,
        }
    }
}

fn effective_owner_budgets(
    defaults: &RateLimitConfig,
    policy: Option<&crate::owner_rate_limits::OwnerRateLimit>,
    now: chrono::DateTime<chrono::Utc>,
) -> RequestBudgets {
    match policy.filter(|policy| policy.active_at(now)) {
        Some(policy) => RequestBudgets {
            max_requests_per_minute: policy.requests_per_minute,
            max_requests_per_hour: policy.requests_per_hour,
            max_requests_per_delegate_key: policy.delegate_key_per_minute,
        },
        None => RequestBudgets {
            max_requests_per_minute: defaults.max_requests_per_minute,
            max_requests_per_hour: defaults.max_requests_per_hour,
            max_requests_per_delegate_key: defaults.max_requests_per_delegate_key,
        },
    }
}

/// Which layer of the 3-layer authenticated write rate limiter denied a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriteRateLimitDenial {
    DelegateKey,
    AccountBurst,
    AccountSustained,
}

/// Check and record across all three write-path sliding windows
/// (`rate:dk:{public_key}`, `rate:{owner}`, `rate:hr:{owner}`), rolling back
/// any earlier layer's recorded ZSET members via `ZREM` if a later layer
/// denies or encounters a Redis error.
#[cfg(test)]
pub(crate) async fn check_write_rate_limit_windows<C, B>(
    redis: &mut C,
    dk_key: &str,
    burst_key: &str,
    hourly_key: &str,
    now: f64,
    budgets: B,
    weight: i64,
) -> Result<Option<WriteRateLimitDenial>, redis::RedisError>
where
    C: redis::aio::ConnectionLike,
    B: Into<RequestBudgets>,
{
    let request_id = Uuid::new_v4().to_string();
    check_write_rate_limit_windows_with_id(
        redis,
        dk_key,
        burst_key,
        hourly_key,
        now,
        budgets,
        weight,
        &request_id,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn check_write_rate_limit_windows_with_id<C, B>(
    redis: &mut C,
    dk_key: &str,
    burst_key: &str,
    hourly_key: &str,
    now: f64,
    budgets: B,
    weight: i64,
    request_id: &str,
) -> Result<Option<WriteRateLimitDenial>, redis::RedisError>
where
    C: redis::aio::ConnectionLike,
    B: Into<RequestBudgets>,
{
    let budgets = budgets.into();
    let (dk_window_start, burst_window_start, hourly_window_start) = sliding_window_starts(now);

    // Layer 1: Per-delegate-key (burst) — atomic check + record
    match check_and_record_window_with_id(
        redis,
        dk_key,
        dk_window_start,
        now,
        budgets.max_requests_per_delegate_key,
        weight,
        120, // TTL 2 min
        request_id,
    )
    .await
    {
        Ok(WindowCheckResult::Denied) => return Ok(Some(WriteRateLimitDenial::DelegateKey)),
        Err(e) => {
            tracing::warn!("rate limit [delegate-key] Redis error: {}", e);
            return Err(e);
        }
        Ok(WindowCheckResult::Allowed) => {}
    }

    // Layer 2: Per-account burst — atomic check + record
    match check_and_record_window_with_id(
        redis,
        burst_key,
        burst_window_start,
        now + 0.1, // slight timestamp offset to avoid member collision
        budgets.max_requests_per_minute,
        weight,
        120, // TTL 2 min
        request_id,
    )
    .await
    {
        Ok(WindowCheckResult::Denied) => {
            // Roll back the delegate-key window entries recorded by Layer 1 so
            // an account-burst denial never spends per-delegate-key budget.
            if let Err(e) = rollback_window_entries(redis, dk_key, request_id, weight).await {
                tracing::warn!(
                    "rate limit [burst] rollback of delegate-key entry failed: {}",
                    e
                );
            }
            return Ok(Some(WriteRateLimitDenial::AccountBurst));
        }
        Err(e) => {
            tracing::warn!("rate limit [burst] Redis error: {}", e);
            let _ = rollback_window_entries(redis, dk_key, request_id, weight).await;
            return Err(e);
        }
        Ok(WindowCheckResult::Allowed) => {}
    }

    // Layer 3: Per-account sustained — atomic check + record
    match check_and_record_window_with_id(
        redis,
        hourly_key,
        hourly_window_start,
        now + 0.2, // slight timestamp offset to avoid member collision
        budgets.max_requests_per_hour,
        weight,
        3700, // TTL ~1hr + buffer
        request_id,
    )
    .await
    {
        Ok(WindowCheckResult::Denied) => {
            // Roll back both the delegate-key and account-burst entries recorded
            // by Layers 1 and 2 so an hourly denial never spends minute budgets.
            if let Err(e) = rollback_window_entries(redis, dk_key, request_id, weight).await {
                tracing::warn!(
                    "rate limit [sustained] rollback of delegate-key entry failed: {}",
                    e
                );
            }
            if let Err(e) = rollback_window_entries(redis, burst_key, request_id, weight).await {
                tracing::warn!(
                    "rate limit [sustained] rollback of account-burst entry failed: {}",
                    e
                );
            }
            return Ok(Some(WriteRateLimitDenial::AccountSustained));
        }
        Err(e) => {
            tracing::warn!("rate limit [sustained] Redis error: {}", e);
            let _ = rollback_window_entries(redis, dk_key, request_id, weight).await;
            let _ = rollback_window_entries(redis, burst_key, request_id, weight).await;
            return Err(e);
        }
        Ok(WindowCheckResult::Allowed) => {}
    }

    Ok(None)
}

/// Multi-layer rate limiting middleware for the write-path authenticated
/// routes (`/api/*`, mounted on `protected_routes` in `main.rs`).
///
/// The owner-scoped read API (`/v1/owners/{owner}/{namespaces,memories,agents}`)
/// does NOT run through this middleware — it has its own
/// dedicated single-layer budget (`read_api_rate_limit_middleware`, below)
/// so routine read pagination can never spend the write path's budget or
/// vice versa.
///
/// Checks 3 layers (all must pass):
/// 1. Per-delegate-key: 30 weighted-req/min (prevents compromised key abuse)
/// 2. Per-account burst: 60 weighted-req/min (prevents spam)
/// 3. Per-account sustained: 500 weighted-req/hour (prevents slow-burn)
///
/// Endpoints are cost-weighted:
///   remember/bulk=10, analyze=5 (+1/fact), remember=5, remember/manual=3,
///   restore=3, ask=2, embed=2, recall=1
///
/// Returns 429 Too Many Requests with JSON body if any layer exceeds its limit.
///
/// Unavailable or stale owner policy snapshots fail closed with 503; Redis outages use the existing
/// in-memory fallback with the same effective owner limits.
///
/// Normalizes trailing slash in path before cost weight lookup.
pub async fn rate_limit_middleware(
    State(state): State<Arc<AppState>>,
    mut request: Request,
    next: Next,
) -> Response {
    // RATE_LIMIT_DISABLED=1 — see RateLimitConfig::bench_bypass_enabled.
    if state.config.rate_limit.bench_bypass_enabled {
        return next.run(request).await;
    }

    // Extract auth info (set by auth middleware)
    let auth_info = request
        .extensions()
        .get::<crate::types::AuthInfo>()
        .cloned();

    let auth = match auth_info {
        Some(a) => a,
        None => {
            // No auth info = not an authenticated route, skip rate limiting
            return next.run(request).await;
        }
    };

    // No database/Redis lookup for policy resolution on the request path.
    // Unknown owners use defaults; an uninitialized/stale snapshot fails closed.
    let policy = match state.owner_policies.policy_for(&auth.owner) {
        Ok(policy) => policy,
        Err(_) => return rate_limiter_unavailable_response(),
    };
    let now = chrono::Utc::now();
    let config = effective_owner_budgets(&state.config.rate_limit, policy.as_ref(), now);
    let mut redis = state.redis.clone();
    let now = now.timestamp_millis() as f64;

    // Normalize path once for both cost weight lookup and refundable-write gating.
    let normalized_path = normalize_rate_limit_path(request.uri().path());
    let weight = endpoint_weight_normalized(&normalized_path);
    let refundable_write = is_refundable_write_request(request.method(), &normalized_path);

    // --- Key definitions for all three rate-limit buckets ---
    let dk_key = format!("rate:dk:{}", auth.public_key);
    let burst_key = format!("rate:{}", auth.owner);
    let hourly_key = format!("rate:hr:{}", auth.owner);
    let request_id = Uuid::new_v4().to_string();

    // --- Atomic check-and-record via Lua script for all 3 layers ---
    // Each layer is checked+recorded atomically, and any earlier layer's
    // recorded entries are rolled back via ZREM if a later layer denies or
    // errors. If Redis is unavailable, we fall through to the in-memory
    // token-bucket fallback.

    let redis_down = match check_write_rate_limit_windows_with_id(
        &mut redis,
        &dk_key,
        &burst_key,
        &hourly_key,
        now,
        config,
        weight,
        &request_id,
    )
    .await
    {
        Ok(None) => false,
        Ok(Some(WriteRateLimitDenial::DelegateKey)) => {
            tracing::warn!(
                "rate limit [delegate-key]: key={}... denied (limit={})",
                &auth.public_key[..16.min(auth.public_key.len())],
                config.max_requests_per_delegate_key
            );
            return rate_limit_response(
                "delegate_key",
                config.max_requests_per_delegate_key,
                "min",
                60,
            );
        }
        Ok(Some(WriteRateLimitDenial::AccountBurst)) => {
            tracing::warn!(
                "rate limit [burst]: owner={} denied (limit={})",
                auth.owner,
                config.max_requests_per_minute
            );
            return rate_limit_response("account_burst", config.max_requests_per_minute, "min", 60);
        }
        Ok(Some(WriteRateLimitDenial::AccountSustained)) => {
            tracing::warn!(
                "rate limit [sustained]: owner={} denied (limit={})",
                auth.owner,
                config.max_requests_per_hour
            );
            return rate_limit_response(
                "account_sustained",
                config.max_requests_per_hour,
                "hour",
                300,
            );
        }
        Err(_) => true,
    };

    // --- Fallback path: Redis unreachable — use in-memory fallback ---
    if redis_down {
        tracing::warn!("rate limit: Redis is unreachable, using in-memory fallback");
        crate::observability::record_rate_limit_fallback("authenticated");
        {
            let mut fallback = state.fallback_rate_limit.lock().await;

            if !fallback.can_consume_delegate_key(
                &dk_key,
                weight,
                config.max_requests_per_delegate_key,
            ) {
                return rate_limit_response(
                    "delegate_key",
                    config.max_requests_per_delegate_key,
                    "min",
                    60,
                );
            }
            if !fallback.can_consume(
                &burst_key,
                weight as f64,
                config.max_requests_per_minute as f64,
                60.0,
            ) {
                return rate_limit_response(
                    "account_burst",
                    config.max_requests_per_minute,
                    "min",
                    60,
                );
            }
            if !fallback.can_consume(
                &hourly_key,
                weight as f64,
                config.max_requests_per_hour as f64,
                3600.0,
            ) {
                return rate_limit_response(
                    "account_sustained",
                    config.max_requests_per_hour,
                    "hour",
                    300,
                );
            }

            fallback.consume_delegate_key(&dk_key, &request_id, weight, refundable_write);
            fallback.consume(
                &burst_key,
                weight as f64,
                config.max_requests_per_minute as f64,
                60.0,
            );
            fallback.consume(
                &hourly_key,
                weight as f64,
                config.max_requests_per_hour as f64,
                3600.0,
            );
        }

        if refundable_write && weight > 0 {
            request.extensions_mut().insert(DelegateKeyRateLimitCharge {
                request_id,
                public_key: auth.public_key.clone(),
                owner: auth.owner.clone(),
                weight,
                member_offset: 0,
                charged_in_fallback: true,
                extra_charge: None,
            });
        }
        return next.run(request).await;
    }

    if refundable_write && weight > 0 {
        request.extensions_mut().insert(DelegateKeyRateLimitCharge {
            request_id,
            public_key: auth.public_key.clone(),
            owner: auth.owner.clone(),
            weight,
            member_offset: 0,
            charged_in_fallback: false,
            extra_charge: None,
        });
    }
    next.run(request).await
}

// ============================================================
// Read API Rate Limit Middleware
// ============================================================

/// Rate limiting middleware for the owner-scoped read API
/// (`GET /v1/owners/{owner}/{namespaces,memories,agents}`).
///
/// These routes used to sit in the same `protected_routes` router as every
/// write endpoint, behind `rate_limit_middleware`, so they
/// spent the same 30/min per-delegate-key budget that exists to bound the
/// write path's spend-risk (Walrus upload, LLM calls, gas). A single
/// dedicated budget is enough here — reads don't carry that risk, so there's
/// no need for the write path's extra account-level burst/sustained layers.
///
/// Checks ONE dedicated sliding-window layer, keyed by delegate key under
/// its own Redis prefix (`rate:read:dk:{public_key}`) so it cannot share or
/// contend with the write path's `rate:dk:{public_key}` bucket. Endpoint
/// weight is looked up via the same `endpoint_weight()` table the write path
/// uses (namespaces=1, memories=1, agents=2).
///
/// Returns 429 with the same JSON shape as `rate_limit_middleware`
/// (`layer: "read_delegate_key"`) on exceed, and fails closed to 503 if
/// Redis is unreachable — no in-memory fallback, matching every other
/// rate limiter in this file except the deliberately-fallback-enabled
/// authenticated write path.
pub async fn read_api_rate_limit_middleware(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    // RATE_LIMIT_DISABLED=1 — see RateLimitConfig::bench_bypass_enabled.
    if state.config.rate_limit.bench_bypass_enabled {
        return next.run(request).await;
    }

    let auth_info = request
        .extensions()
        .get::<crate::types::AuthInfo>()
        .cloned();

    let auth = match auth_info {
        Some(a) => a,
        None => {
            // No auth info = auth middleware didn't run ahead of this one;
            // nothing to key the bucket on, so skip rather than 500.
            return next.run(request).await;
        }
    };

    let config = &state.config.read_api_rate_limit;
    let mut redis = state.redis.clone();
    let now = chrono::Utc::now().timestamp_millis() as f64;

    let weight = endpoint_weight(request.uri().path());
    let dk_key = format!("rate:read:dk:{}", auth.public_key);
    let window_start = now - 60_000.0; // 1-min window (ms)

    match check_and_record_window(
        &mut redis,
        &dk_key,
        window_start,
        now,
        config.per_delegate_key_per_minute,
        weight,
        120, // TTL 2 min
    )
    .await
    {
        Ok(WindowCheckResult::Denied) => {
            tracing::warn!(
                "rate limit [read-delegate-key]: key={}... denied (limit={})",
                &auth.public_key[..16.min(auth.public_key.len())],
                config.per_delegate_key_per_minute
            );
            rate_limit_response(
                "read_delegate_key",
                config.per_delegate_key_per_minute,
                "min",
                60,
            )
        }
        Err(e) => {
            tracing::warn!("rate limit [read-delegate-key] Redis error: {}", e);
            rate_limiter_unavailable_response()
        }
        Ok(WindowCheckResult::Allowed) => next.run(request).await,
    }
}

// ============================================================
// Storage Quota Check (called from routes, not middleware)
// ============================================================

/// Check if a user has enough storage quota for a new blob.
///
/// Storage tracking still uses PostgreSQL (it's per-row in vector_entries).
/// Returns `Ok(())` if within quota, `Err(AppError::QuotaExceeded)` if not.
///
/// How long an unreleased storage reservation keeps counting against quota.
///
/// This is the backstop for a release that never happens: process killed
/// between admission and insert, task cancelled, job lost. It must be longer
/// than any window in which the write could still legitimately land, or a slow
/// upload would have its reservation expire while the row is still coming and
/// a concurrent burst could slip past the quota.
///
/// The longest such window is bounded by `main::STALE_REMEMBER_JOB_AFTER`
/// (10 minutes), after which the sweeper marks the job failed and releases the
/// reservation anyway. 15 minutes leaves margin over that without letting a
/// leak sit around long. Over-counting for at most this long is the intended
/// failure mode; an account is never permanently stranded.
pub const STORAGE_RESERVATION_TTL: Duration = Duration::from_secs(15 * 60);

/// Atomically admit pending writes against the owner's storage quota.
///
/// Replaces the old `check_storage_quota`, which was not atomic: it read usage
/// under a `pg_advisory_xact_lock`, committed (releasing the lock, because xact
/// locks are transaction scoped), compared outside any lock, and left the
/// caller to insert later still. Concurrent requests from one owner all read
/// the same pre-insert total, all passed, and all inserted (GH #532 /
/// WALM-359).
///
/// Admission now records the intent to write inside the locked transaction, so
/// a later request in the same burst sees the earlier one's bytes even though
/// no row exists yet. Callers must release once the row lands or the write is
/// known to be dead — see `release_storage_quota`.
///
/// Admission is all-or-nothing across `reservations`, preserving the existing
/// behaviour where a bulk request lands whole or is rejected whole, and the
/// `402` / "Storage quota exceeded" response shape is unchanged.
pub async fn reserve_storage_quota(
    state: &AppState,
    owner: &str,
    reservations: &[StorageReservationRequest],
) -> Result<(), AppError> {
    let max_bytes = state.config.rate_limit.max_storage_bytes;

    // 0 or negative means unlimited
    if max_bytes <= 0 {
        return Ok(());
    }

    if reservations.is_empty() {
        return Ok(());
    }

    // Stable hash of the owner string as the per-owner advisory lock key.
    let lock_key = stable_hash_i64(owner);
    let requested: i64 = reservations.iter().map(|r| r.bytes).sum();

    let admission = state
        .db
        .admit_storage_reservations(
            owner,
            lock_key,
            max_bytes,
            reservations,
            STORAGE_RESERVATION_TTL,
        )
        .await?;

    match admission {
        StorageAdmission::Admitted => Ok(()),
        StorageAdmission::Rejected { used } => {
            let used_mb = used as f64 / 1_048_576.0;
            let max_mb = max_bytes as f64 / 1_048_576.0;
            tracing::warn!(
                "storage quota exceeded: owner={} used={:.1}MB + {:.1}MB > max={:.1}MB",
                owner,
                used_mb,
                requested as f64 / 1_048_576.0,
                max_mb
            );
            Err(AppError::QuotaExceeded(format!(
                "Storage quota exceeded: {:.1}MB used of {:.1}MB allowed",
                used_mb, max_mb
            )))
        }
    }
}

/// Convenience wrapper for the single-write call sites.
pub async fn reserve_storage_quota_one(
    state: &AppState,
    owner: &str,
    id: String,
    bytes: i64,
) -> Result<(), AppError> {
    reserve_storage_quota(state, owner, &[StorageReservationRequest { id, bytes }]).await
}

/// Release reservations after the bytes are committed as rows, or after the
/// write that reserved them is known to be dead.
///
/// Deliberately infallible: a failed release is recovered by
/// `STORAGE_RESERVATION_TTL`, and must never turn a successful write into a
/// failed request.
pub async fn release_storage_quota(state: &AppState, ids: &[String]) {
    if state.config.rate_limit.max_storage_bytes <= 0 {
        return;
    }
    state.db.release_storage_reservations(ids).await;
}

/// Release a single reservation. See `release_storage_quota`.
pub async fn release_storage_quota_one(state: &AppState, id: &str) {
    let ids = [id.to_string()];
    release_storage_quota(state, &ids).await;
}

/// Reusable storage quota gate backed by `VectorDb` and `max_storage_bytes`.
/// Allows services outside Axum route handlers (such as `TidepoolService`) to
/// enforce the exact same atomic admission & release contract as `/api/remember`.
#[cfg_attr(not(feature = "tidepool"), allow(dead_code))]
#[derive(Clone)]
pub struct StorageQuotaEnforcer {
    db: std::sync::Arc<crate::storage::db::VectorDb>,
    max_storage_bytes: i64,
}

#[cfg_attr(not(feature = "tidepool"), allow(dead_code))]
impl StorageQuotaEnforcer {
    pub fn new(db: std::sync::Arc<crate::storage::db::VectorDb>, max_storage_bytes: i64) -> Self {
        Self {
            db,
            max_storage_bytes,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.max_storage_bytes > 0
    }

    pub async fn reserve_one(&self, owner: &str, id: String, bytes: i64) -> Result<(), AppError> {
        if self.max_storage_bytes <= 0 || bytes <= 0 {
            return Ok(());
        }
        let lock_key = stable_hash_i64(owner);
        let req = [StorageReservationRequest { id, bytes }];
        match self
            .db
            .admit_storage_reservations(
                owner,
                lock_key,
                self.max_storage_bytes,
                &req,
                STORAGE_RESERVATION_TTL,
            )
            .await?
        {
            StorageAdmission::Admitted => Ok(()),
            StorageAdmission::Rejected { used } => {
                let used_mb = used as f64 / 1_048_576.0;
                let max_mb = self.max_storage_bytes as f64 / 1_048_576.0;
                tracing::warn!(
                    "storage quota exceeded: owner={} used={:.1}MB + {:.1}MB > max={:.1}MB",
                    owner,
                    used_mb,
                    bytes as f64 / 1_048_576.0,
                    max_mb
                );
                Err(AppError::QuotaExceeded(format!(
                    "Storage quota exceeded: {:.1}MB used of {:.1}MB allowed",
                    used_mb, max_mb
                )))
            }
        }
    }

    pub async fn release_one(&self, id: &str) {
        if self.max_storage_bytes <= 0 {
            return;
        }
        let ids = [id.to_string()];
        self.db.release_storage_reservations(&ids).await;
    }
}

/// Compute a stable i64 hash of a string for use as PG advisory lock key.
/// Uses FNV-1a (no external dependency needed).
pub(crate) fn stable_hash_i64(s: &str) -> i64 {
    const FNV_OFFSET: u64 = 14_695_981_039_346_656_037;
    const FNV_PRIME: u64 = 1_099_511_628_211;

    let hash = s
        .bytes()
        .fold(FNV_OFFSET, |acc, b| acc.wrapping_mul(FNV_PRIME) ^ b as u64);

    // Fold into i64 range (XOR high and low 32 bits)
    ((hash >> 32) ^ (hash & 0xFFFF_FFFF)) as i64
}

// ============================================================
// Restore — owner-scoped call-frequency guard (GH #501 / WALM-299)
// ============================================================

/// Bound how often a single owner can call `/api/restore`.
///
/// `/api/restore` already rides the generic weighted account limiter
/// (`rate_limit_middleware`, weight 3), but that budget is shared across
/// every endpoint and flat regardless of per-call blob volume — it does not
/// specifically bound "attacker keeps transferring a fresh junk blob_id,
/// costing one new first-time-discovery download+decrypt per call". This is
/// a dedicated, owner-keyed guard on top, reusing the same atomic
/// sliding-window primitive the account limiter already uses.
///
/// Deliberately keyed only by `owner` + call frequency — this guard itself
/// does not inspect, record, or reason about who created/uploaded/relayed
/// any blob (see GH #501: Henry explicitly rejected an uploader/relayer
/// allowlist as *this* guard's fix direction). A separate mechanism,
/// `findBlobCreationSender` in the sidecar's `walrus-query.ts`, checks
/// immutable creation provenance upstream of this — see that function's
/// doc-comment for why it exists independently of the decision made here.
///
/// Fails OPEN (logs a warning and allows the call) on a Redis error,
/// consistent with `rate_limit_middleware`'s graceful-degrade philosophy for
/// authenticated routes — `restore()` runs after auth, so an unreachable
/// Redis should not lock a legitimate user out of their own memories.
/// (Contrast with `sponsor_rate_limit_middleware`, which fails closed
/// because it guards the unauthenticated, deployment-wide sponsor budget.)
///
/// Shared "single-window, per-key" wrapper around `check_and_record_window`:
/// classifies the result, records the denial metric, logs, and fails open on
/// a Redis error. Factored out so a caller like
/// `check_restore_call_rate_limit` doesn't hand-copy the
/// check/log/fail-open boilerplate that already exists inline in
/// `rate_limit_middleware`'s per-account layer and in the global
/// sponsor/account limiters below.
async fn check_owner_window_limit<C>(
    redis: &mut C,
    scope: &str,
    key: &str,
    window_start: f64,
    now: f64,
    limit: i64,
    weight: i64,
    ttl_seconds: i64,
    owner: &str,
    deny_message: impl FnOnce() -> String,
) -> Result<(), AppError>
where
    C: redis::aio::ConnectionLike,
{
    match check_and_record_window(redis, key, window_start, now, limit, weight, ttl_seconds).await {
        Ok(WindowCheckResult::Denied) => {
            crate::observability::record_rate_limit_denial(scope);
            tracing::warn!(
                "rate limit [{}]: owner={} denied (limit={}/min)",
                scope,
                owner,
                limit
            );
            Err(AppError::RateLimited(deny_message()))
        }
        Ok(WindowCheckResult::Allowed) => Ok(()),
        Err(e) => {
            tracing::warn!("rate limit [{}] Redis error, failing open: {}", scope, e);
            Ok(())
        }
    }
}

/// `restore_requests_per_owner_per_minute == 0` disables the guard.
pub(crate) async fn check_restore_call_rate_limit(
    state: &crate::types::AppState,
    owner: &str,
) -> Result<(), AppError> {
    let limit = state.config.restore_requests_per_owner_per_minute;
    if limit == 0 {
        return Ok(());
    }

    let mut redis = state.redis.clone();
    let now = chrono::Utc::now().timestamp_millis() as f64;
    let key = format!("rate:restore-call:{owner}");
    let window_start = now - 60_000.0; // 1-min window (ms)

    check_owner_window_limit(
        &mut redis,
        "restore_call",
        &key,
        window_start,
        now,
        limit as i64,
        1,   // weight = 1 per restore() call
        120, // TTL 2 min
        owner,
        || {
            format!(
                "restore called too frequently; limit is {} calls/min",
                limit
            )
        },
    )
    .await
}

// ============================================================
// Sponsor — deployment-wide budget limit
// ============================================================

pub const SPONSOR_GLOBAL_MIN_KEY: &str = "rate:sponsor:global:min";
pub const SPONSOR_GLOBAL_HR_KEY: &str = "rate:sponsor:global:hr";
pub const SPONSOR_GLOBAL_DAY_KEY: &str = "rate:sponsor:global:day";

pub const SPONSOR_MIN_WINDOW_MS: f64 = 60_000.0;
pub const SPONSOR_HR_WINDOW_MS: f64 = 3_600_000.0;
pub const SPONSOR_DAY_WINDOW_MS: f64 = 86_400_000.0;

pub const SPONSOR_MIN_TTL_SECS: i64 = 120;
pub const SPONSOR_HR_TTL_SECS: i64 = 3_700;
pub const SPONSOR_DAY_TTL_SECS: i64 = 86_500;

/// Check whether the deployment has exceeded its sponsor budget limits.
///
/// Uses a sliding-window counter in Redis just like the authenticated route
/// middleware, but keyed by fixed server-controlled identifiers. Unlike a
/// caller-supplied sender address, these keys cannot be rotated by an attacker.
///
/// Enforces three global tiers:
/// - `rate:sponsor:global:min` (60s rolling window)
/// - `rate:sponsor:global:hr` (3,600s rolling window)
/// - `rate:sponsor:global:day` (86,400s rolling window) — prevents multi-IP
///   rotation from sustaining the hourly ceiling across consecutive hours.
///
/// Returns `SponsorRlResult::Allowed` when the request can proceed, or the
/// appropriate `MinuteLimitExceeded` / `HourLimitExceeded` / `DayLimitExceeded`
/// variant otherwise.
///
/// Returns `Err(())` on Redis failure so callers can fail closed. A per-process
/// fallback would not enforce a deployment-wide cap across replicas.
pub async fn check_global_sponsor_rate_limit(
    state: &crate::types::AppState,
    per_minute: i64,
    per_hour: i64,
    per_day: i64,
) -> Result<SponsorRlResult, ()> {
    let now = chrono::Utc::now().timestamp_millis() as f64;
    let mut redis = state.redis.clone();

    let min_window_start = now - SPONSOR_MIN_WINDOW_MS;
    let hr_window_start = now - SPONSOR_HR_WINDOW_MS;
    let day_window_start = now - SPONSOR_DAY_WINDOW_MS;

    // --- Atomic check-and-record for minute bucket ---
    match check_and_record_window(
        &mut redis,
        SPONSOR_GLOBAL_MIN_KEY,
        min_window_start,
        now,
        per_minute,
        1, // weight = 1 per sponsor request
        SPONSOR_MIN_TTL_SECS,
    )
    .await
    {
        Ok(WindowCheckResult::Denied) => {
            crate::observability::record_rate_limit_denial("sponsor_global_burst");
            return Ok(SponsorRlResult::MinuteLimitExceeded);
        }
        Err(e) => {
            tracing::error!(
                "check_global_sponsor_rate_limit: Redis error (minute): {}",
                e
            );
            return Err(());
        }
        Ok(WindowCheckResult::Allowed) => {}
    }

    // --- Atomic check-and-record for hour bucket ---
    match check_and_record_window(
        &mut redis,
        SPONSOR_GLOBAL_HR_KEY,
        hr_window_start,
        now + 0.1,
        per_hour,
        1, // weight = 1 per sponsor request
        SPONSOR_HR_TTL_SECS,
    )
    .await
    {
        Ok(WindowCheckResult::Denied) => {
            crate::observability::record_rate_limit_denial("sponsor_global_sustained");
            return Ok(SponsorRlResult::HourLimitExceeded);
        }
        Err(e) => {
            tracing::error!("check_global_sponsor_rate_limit: Redis error (hour): {}", e);
            return Err(());
        }
        Ok(WindowCheckResult::Allowed) => {}
    }

    // --- Atomic check-and-record for rolling 24-hour bucket ---
    match check_and_record_window(
        &mut redis,
        SPONSOR_GLOBAL_DAY_KEY,
        day_window_start,
        now + 0.2,
        per_day,
        1, // weight = 1 per sponsor request
        SPONSOR_DAY_TTL_SECS,
    )
    .await
    {
        Ok(WindowCheckResult::Denied) => {
            crate::observability::record_rate_limit_denial("sponsor_global_daily");
            return Ok(SponsorRlResult::DayLimitExceeded);
        }
        Err(e) => {
            tracing::error!("check_global_sponsor_rate_limit: Redis error (day): {}", e);
            return Err(());
        }
        Ok(WindowCheckResult::Allowed) => {}
    }

    Ok(SponsorRlResult::Allowed)
}

// ============================================================
// Analyze — explicit weight helpers (called from routes)
// ============================================================

/// Cost of the /api/analyze endpoint already reserved by the middleware
/// for the first (LLM extraction) step. The weight value must match
/// `endpoint_weight("/api/analyze")` = 5.
#[allow(dead_code)]
const ANALYZE_BASE_WEIGHT: i64 = 5;

/// Additional weight to charge after fact-count is known.
///
/// Each stored fact costs 1 point. The formula is:
///
///   additional = fact_count
///
/// This ensures the total cost of an analyze call is proportional to the
/// number of facts produced, and caps at 5 + 20 = 25 points.
pub fn analyze_additional_weight(fact_count: usize) -> i64 {
    fact_count as i64
}

/// Total effective weight of an `/api/analyze` call given `fact_count`.
#[allow(dead_code)]
pub fn analyze_total_weight(fact_count: usize) -> i64 {
    ANALYZE_BASE_WEIGHT + analyze_additional_weight(fact_count)
}

/// Charge an explicit extra weight against all rate-limit buckets for an
/// authenticated user. Called by `/api/analyze` after fact-count is known.
///
/// If `weight` is zero or rate limiting is bypassed, this is a no-op returning
/// `Ok(None)`. Otherwise returns `Ok(Some(charge))` describing the recorded
/// Redis or in-memory fallback delegate-key charge (we prefer not to block the
/// request when Redis is unavailable after the expensive work is already done).
pub async fn charge_explicit_weight(
    state: &AppState,
    auth: &AuthInfo,
    weight: i64,
    _path: &str,
) -> Result<Option<DelegateKeyRateLimitCharge>, AppError> {
    if state.config.rate_limit.bench_bypass_enabled || weight <= 0 {
        return Ok(None);
    }

    let mut redis = state.redis.clone();
    let now = chrono::Utc::now().timestamp_millis() as f64;
    let (dk_window_start, burst_window_start, hourly_window_start) = sliding_window_starts(now);
    let request_id = Uuid::new_v4().to_string();

    let dk_key = format!("rate:dk:{}", auth.public_key);
    let burst_key = format!("rate:{}", auth.owner);
    let hr_key = format!("rate:hr:{}", auth.owner);

    // Same sliding windows as the live limiter so this post-hoc charge
    // cannot prune in-window history. Limit is i64::MAX — we never deny
    // after the work is already done.
    let dk_recorded = matches!(
        check_and_record_window_with_id(
            &mut redis,
            &dk_key,
            dk_window_start,
            now,
            i64::MAX,
            weight,
            120,
            &request_id,
        )
        .await,
        Ok(WindowCheckResult::Allowed)
    );
    let _ = check_and_record_window_with_id(
        &mut redis,
        &burst_key,
        burst_window_start,
        now,
        i64::MAX,
        weight,
        120,
        &request_id,
    )
    .await;
    let _ = check_and_record_window_with_id(
        &mut redis,
        &hr_key,
        hourly_window_start,
        now,
        i64::MAX,
        weight,
        3700,
        &request_id,
    )
    .await;

    Ok(dk_recorded.then(|| DelegateKeyRateLimitCharge {
        request_id,
        public_key: auth.public_key.clone(),
        owner: auth.owner.clone(),
        weight,
        member_offset: 0,
        charged_in_fallback: false,
        extra_charge: None,
    }))
}

// ============================================================
// Client IP for unauthenticated IP limiters
// ============================================================

/// Resolve the rate-limit client IP. Missing `ConnectInfo` uses `0.0.0.0`
/// so hops=0 still shares one unknown bucket and hops>0 still read XFF.
pub(crate) fn rate_limit_peer_addr(
    request: &Request,
    client_ip_source: &crate::client_ip::ClientIpSource,
) -> std::net::IpAddr {
    let peer = request
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|ci| ci.0)
        .unwrap_or_else(|| std::net::SocketAddr::from(([0, 0, 0, 0], 0)));
    crate::client_ip::canonical_client_ip(request.headers(), peer, client_ip_source)
}

// ============================================================
// Sponsor Rate Limit Middleware (IP-based, unauthenticated)
// ============================================================

/// Pre-authentication rate limiting middleware for the public `/sponsor` routes.
///
/// Enforces a per-IP sliding-window limit using the same Redis counters as
/// the authenticated middleware. Defaults: 10 req/min, 30 req/hr per IP, plus
/// deployment-wide caps of 100/min, 1000/hr, and 2000/day.
///
/// Redis errors return 503. A local fallback cannot provide consistent abuse
/// protection across replicas, so the sponsor path intentionally fails closed.
pub async fn sponsor_rate_limit_middleware(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    // RATE_LIMIT_DISABLED=1 — see RateLimitConfig::bench_bypass_enabled.
    // Covers the IP+sender sponsor bucket too so benches can hit /sponsor.
    if state.config.rate_limit.bench_bypass_enabled {
        return next.run(request).await;
    }

    // XFF is ignored by default. Only walk back through the explicitly
    // configured number of trusted proxy hops, using the same resolver as
    // the MCP proxy path.
    let ip = rate_limit_peer_addr(&request, &state.config.client_ip).to_string();

    let config = &state.config.sponsor_rate_limit;
    let mut redis = state.redis.clone();
    let now = chrono::Utc::now().timestamp_millis() as f64;

    let min_key = format!("rate:sponsor:ip:min:{}", ip);
    let hr_key = format!("rate:sponsor:ip:hr:{}", ip);
    let min_window_start = now - SPONSOR_MIN_WINDOW_MS;
    let hr_window_start = now - SPONSOR_HR_WINDOW_MS;

    // --- Atomic check-and-record for minute bucket (IP-based) ---
    match check_and_record_window(
        &mut redis,
        &min_key,
        min_window_start,
        now,
        config.per_minute,
        1,
        SPONSOR_MIN_TTL_SECS,
    )
    .await
    {
        Ok(WindowCheckResult::Denied) => {
            tracing::warn!(
                "sponsor rate limit [IP/min]: ip={} denied (limit={})",
                ip,
                config.per_minute
            );
            return rate_limit_response("sponsor_ip_burst", config.per_minute, "min", 60);
        }
        Err(e) => {
            tracing::error!(
                "sponsor_rate_limit_middleware: Redis error (minute bucket): {}",
                e
            );
            return rate_limiter_unavailable_response();
        }
        Ok(WindowCheckResult::Allowed) => {}
    }

    // --- Atomic check-and-record for hour bucket (IP-based) ---
    match check_and_record_window(
        &mut redis,
        &hr_key,
        hr_window_start,
        now + 0.1,
        config.per_hour,
        1,
        SPONSOR_HR_TTL_SECS,
    )
    .await
    {
        Ok(WindowCheckResult::Denied) => {
            tracing::warn!(
                "sponsor rate limit [IP/hr]: ip={} denied (limit={})",
                ip,
                config.per_hour
            );
            return rate_limit_response("sponsor_ip_sustained", config.per_hour, "hour", 300);
        }
        Err(e) => {
            tracing::error!(
                "sponsor_rate_limit_middleware: Redis error (hour bucket): {}",
                e
            );
            return rate_limiter_unavailable_response();
        }
        Ok(WindowCheckResult::Allowed) => {}
    }

    match check_global_sponsor_rate_limit(
        &state,
        config.global_per_minute,
        config.global_per_hour,
        config.global_per_day,
    )
    .await
    {
        Ok(SponsorRlResult::MinuteLimitExceeded) => {
            return rate_limit_response(
                "sponsor_global_burst",
                config.global_per_minute,
                "min",
                60,
            );
        }
        Ok(SponsorRlResult::HourLimitExceeded) => {
            return rate_limit_response(
                "sponsor_global_sustained",
                config.global_per_hour,
                "hour",
                300,
            );
        }
        Ok(SponsorRlResult::DayLimitExceeded) => {
            tracing::warn!(
                "sponsor rate limit [global/day]: ip={} denied (limit={})",
                ip,
                config.global_per_day
            );
            return rate_limit_response("sponsor_global_daily", config.global_per_day, "day", 3600);
        }
        Ok(SponsorRlResult::Allowed) => {}
        Err(()) => return rate_limiter_unavailable_response(),
    }

    next.run(request).await
}

// ============================================================
// Accounts — deployment-wide budget limit
// ============================================================

/// Check whether the deployment has exceeded its accounts-exists budget
/// limits.
///
/// Uses a sliding-window counter in Redis just like
/// `check_global_sponsor_rate_limit`, but keyed by fixed server-controlled
/// identifiers so IP rotation cannot bypass an aggregate ceiling on this
/// anonymous, enumeration-risk endpoint.
///
/// Returns `Err(())` on Redis failure so callers can fail closed. A
/// per-process fallback would not enforce a deployment-wide cap across
/// replicas.
pub async fn check_global_accounts_rate_limit(
    state: &crate::types::AppState,
    per_minute: i64,
    per_hour: i64,
) -> Result<SponsorRlResult, ()> {
    let now = chrono::Utc::now().timestamp_millis() as f64;
    let mut redis = state.redis.clone();

    let min_key = "rate:accounts:global:min";
    let hr_key = "rate:accounts:global:hr";
    let min_window_start = now - 60_000.0;
    let hr_window_start = now - 3_600_000.0;

    // --- Atomic check-and-record for minute bucket ---
    match check_and_record_window(
        &mut redis,
        min_key,
        min_window_start,
        now,
        per_minute,
        1, // weight = 1 per accounts-exists request
        120,
    )
    .await
    {
        Ok(WindowCheckResult::Denied) => {
            crate::observability::record_rate_limit_denial("accounts_global_burst");
            return Ok(SponsorRlResult::MinuteLimitExceeded);
        }
        Err(e) => {
            tracing::error!(
                "check_global_accounts_rate_limit: Redis error (minute): {}",
                e
            );
            return Err(());
        }
        Ok(WindowCheckResult::Allowed) => {}
    }

    // --- Atomic check-and-record for hour bucket ---
    match check_and_record_window(
        &mut redis,
        hr_key,
        hr_window_start,
        now + 0.1,
        per_hour,
        1, // weight = 1 per accounts-exists request
        3700,
    )
    .await
    {
        Ok(WindowCheckResult::Denied) => {
            crate::observability::record_rate_limit_denial("accounts_global_sustained");
            return Ok(SponsorRlResult::HourLimitExceeded);
        }
        Err(e) => {
            tracing::error!(
                "check_global_accounts_rate_limit: Redis error (hour): {}",
                e
            );
            return Err(());
        }
        Ok(WindowCheckResult::Allowed) => {}
    }

    Ok(SponsorRlResult::Allowed)
}

// ============================================================
// Accounts Rate Limit Middleware (IP-based, unauthenticated)
// ============================================================

/// Pre-authentication rate limiting middleware for the public
/// `GET /api/accounts/{owner}/exists` route.
///
/// Hosted MCP used to share this budget. It must not be mounted here again:
/// `/api/mcp*` is on `mcp_rate_limit_middleware`, whose Redis keys are
/// `rate:mcp:*`. This budget stays small because the route is an anonymous
/// address-existence oracle.
///
/// This is the only route in `public_routes` that reaches the DB pool
/// (`max_connections(10)`) — `/health`, `/version`, `/config`, `/metrics`
/// are all static/no-DB. Modeled directly on `sponsor_rate_limit_middleware`:
/// enforces a per-IP sliding-window limit via `AccountsRateLimitConfig`
/// (a dedicated, stricter budget than the general authenticated
/// `RateLimitConfig` this middleware used to reuse — see that config's doc
/// comment for the reasoning behind its numbers), plus a deployment-wide
/// global cap via `check_global_accounts_rate_limit` so IP rotation alone
/// cannot exceed an aggregate ceiling.
///
/// Redis errors return 503. A local fallback cannot provide consistent abuse
/// protection across replicas, so — like `sponsor_rate_limit_middleware` —
/// this path intentionally fails closed.
pub async fn accounts_rate_limit_middleware(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    // RATE_LIMIT_DISABLED=1 — see RateLimitConfig::bench_bypass_enabled.
    if state.config.rate_limit.bench_bypass_enabled {
        return next.run(request).await;
    }

    // XFF is ignored by default. Only walk back through the explicitly
    // configured number of trusted proxy hops, using the same resolver as
    // the sponsor and MCP proxy paths.
    let ip = rate_limit_peer_addr(&request, &state.config.client_ip).to_string();

    let config = &state.config.accounts_rate_limit;
    let mut redis = state.redis.clone();
    let now = chrono::Utc::now().timestamp_millis() as f64;

    let min_key = format!("rate:accounts:ip:min:{}", ip);
    let hr_key = format!("rate:accounts:ip:hr:{}", ip);
    let min_window_start = now - 60_000.0;
    let hr_window_start = now - 3_600_000.0;

    // --- Atomic check-and-record for minute bucket (IP-based) ---
    match check_and_record_window(
        &mut redis,
        &min_key,
        min_window_start,
        now,
        config.per_minute,
        1,
        120,
    )
    .await
    {
        Ok(WindowCheckResult::Denied) => {
            tracing::warn!(
                "accounts rate limit [IP/min]: ip={} denied (limit={})",
                ip,
                config.per_minute
            );
            return rate_limit_response("accounts_ip_burst", config.per_minute, "min", 60);
        }
        Err(e) => {
            tracing::error!(
                "accounts_rate_limit_middleware: Redis error (minute bucket): {}",
                e
            );
            return rate_limiter_unavailable_response();
        }
        Ok(WindowCheckResult::Allowed) => {}
    }

    // --- Atomic check-and-record for hour bucket (IP-based) ---
    match check_and_record_window(
        &mut redis,
        &hr_key,
        hr_window_start,
        now + 0.1,
        config.per_hour,
        1,
        3700,
    )
    .await
    {
        Ok(WindowCheckResult::Denied) => {
            tracing::warn!(
                "accounts rate limit [IP/hr]: ip={} denied (limit={})",
                ip,
                config.per_hour
            );
            return rate_limit_response("accounts_ip_sustained", config.per_hour, "hour", 300);
        }
        Err(e) => {
            tracing::error!(
                "accounts_rate_limit_middleware: Redis error (hour bucket): {}",
                e
            );
            return rate_limiter_unavailable_response();
        }
        Ok(WindowCheckResult::Allowed) => {}
    }

    match check_global_accounts_rate_limit(&state, config.global_per_minute, config.global_per_hour)
        .await
    {
        Ok(SponsorRlResult::MinuteLimitExceeded) => {
            return rate_limit_response(
                "accounts_global_burst",
                config.global_per_minute,
                "min",
                60,
            );
        }
        Ok(SponsorRlResult::HourLimitExceeded) | Ok(SponsorRlResult::DayLimitExceeded) => {
            return rate_limit_response(
                "accounts_global_sustained",
                config.global_per_hour,
                "hour",
                300,
            );
        }
        Ok(SponsorRlResult::Allowed) => {}
        Err(()) => return rate_limiter_unavailable_response(),
    }

    next.run(request).await
}

// ============================================================
// Hosted MCP rate limit (own budget, one ceiling for every IP)
// ============================================================

fn mcp_ip_rate_keys(ip: std::net::IpAddr) -> (String, String) {
    let ip = McpRateLimitConfig::normalize_ip(ip);
    (
        format!("rate:mcp:ip:min:{ip}"),
        format!("rate:mcp:ip:hr:{ip}"),
    )
}

const MCP_GLOBAL_MIN_KEY: &str = "rate:mcp:global:min";
const MCP_GLOBAL_HR_KEY: &str = "rate:mcp:global:hr";
const MCP_PREAUTH_GLOBAL_MIN_KEY: &str = "rate:mcp:preauth:global:min";
const MCP_PREAUTH_GLOBAL_HR_KEY: &str = "rate:mcp:preauth:global:hr";

/// Pre-authentication deployment-wide MCP cap (`rate:mcp:preauth:global:*`).
///
/// Separate from the post-authentication `rate:mcp:global:*` bucket so:
/// 1. A distributed caller rotating syntactically valid legacy delegate
///    seeds / account IDs (missing the verify/reject caches) hits a hard
///    deployment-wide ceiling in `mcp_rate_limit_middleware` before
///    `classify_and_resolve` performs on-chain Sui fullnode checks.
/// 2. An authenticated tenant that exceeds its own `tenant_per_minute` /
///    `tenant_per_hour` bucket is rejected in `check_mcp_tenant_windows`
///    before touching `rate:mcp:global:*`, while its pre-auth requests
///     remain bounded by its IP cap and this pre-auth deployment ceiling.
pub(crate) async fn check_mcp_preauth_global_windows<C>(
    redis: &mut C,
    per_minute: i64,
    per_hour: i64,
    global_keys: (&str, &str),
) -> Result<SponsorRlResult, redis::RedisError>
where
    C: redis::aio::ConnectionLike,
{
    let now = chrono::Utc::now().timestamp_millis() as f64;
    let min_window_start = now - 60_000.0;
    let hr_window_start = now - 3_600_000.0;

    if check_and_record_window(
        redis,
        global_keys.0,
        min_window_start,
        now,
        per_minute,
        1,
        120,
    )
    .await?
        == WindowCheckResult::Denied
    {
        return Ok(SponsorRlResult::MinuteLimitExceeded);
    }

    if check_and_record_window(
        redis,
        global_keys.1,
        hr_window_start,
        now + 0.1,
        per_hour,
        1,
        3700,
    )
    .await?
        == WindowCheckResult::Denied
    {
        return Ok(SponsorRlResult::HourLimitExceeded);
    }

    Ok(SponsorRlResult::Allowed)
}

async fn check_mcp_preauth_global(
    state: &crate::types::AppState,
    per_minute: i64,
    per_hour: i64,
) -> Result<SponsorRlResult, ()> {
    let mut redis = state.redis.clone();
    match check_mcp_preauth_global_windows(
        &mut redis,
        per_minute,
        per_hour,
        (MCP_PREAUTH_GLOBAL_MIN_KEY, MCP_PREAUTH_GLOBAL_HR_KEY),
    )
    .await
    {
        Ok(res) => Ok(res),
        Err(e) => {
            tracing::error!("check_mcp_preauth_global: Redis error: {}", e);
            Err(())
        }
    }
}

/// Redis keys for one MCP tenant's own bucket. `tenant` comes from
/// `mcp_proxy::mcp_tenant_id` (account id + delegate public key), so two
/// tenants never share a window whatever IPs they connect from (GH #1050).
fn mcp_tenant_rate_keys(tenant: &str) -> (String, String) {
    (
        format!("rate:mcp:tenant:min:{tenant}"),
        format!("rate:mcp:tenant:hr:{tenant}"),
    )
}

/// Which MCP window denied a request, mapped to the 429 `layer`.
#[derive(Debug, PartialEq)]
enum McpTenantDenial {
    TenantBurst,
    TenantSustained,
    GlobalBurst,
    GlobalSustained,
}

/// Post-authentication MCP budget: the caller's own tenant windows first,
/// then the deployment-wide ceiling.
///
/// The global ceiling is checked only after the tenant windows admit the
/// request, so a tenant that is already over its own budget is turned away
/// without recording anything in `rate:mcp:global:*`. One tenant therefore
/// cannot fill the shared ceiling as long as `tenant_per_minute` and
/// `tenant_per_hour` stay below the global caps.
async fn check_mcp_tenant_windows<C>(
    redis: &mut C,
    config: &McpRateLimitConfig,
    tenant: &str,
    global_keys: (&str, &str),
) -> Result<Option<McpTenantDenial>, redis::RedisError>
where
    C: redis::aio::ConnectionLike,
{
    let now = chrono::Utc::now().timestamp_millis() as f64;
    let min_start = now - 60_000.0;
    let hr_start = now - 3_600_000.0;
    let (tenant_min, tenant_hr) = mcp_tenant_rate_keys(tenant);

    let windows: [(&str, f64, f64, i64, i64, McpTenantDenial); 4] = [
        (
            &tenant_min,
            min_start,
            now,
            config.tenant_per_minute,
            120,
            McpTenantDenial::TenantBurst,
        ),
        (
            &tenant_hr,
            hr_start,
            now + 0.1,
            config.tenant_per_hour,
            3700,
            McpTenantDenial::TenantSustained,
        ),
        (
            global_keys.0,
            min_start,
            now + 0.2,
            config.global_per_minute,
            120,
            McpTenantDenial::GlobalBurst,
        ),
        (
            global_keys.1,
            hr_start,
            now + 0.3,
            config.global_per_hour,
            3700,
            McpTenantDenial::GlobalSustained,
        ),
    ];
    for (key, start, at, limit, ttl, denial) in windows {
        if check_and_record_window(redis, key, start, at, limit, 1, ttl).await?
            == WindowCheckResult::Denied
        {
            return Ok(Some(denial));
        }
    }
    Ok(None)
}

/// Per-tenant MCP rate limit, called by the MCP proxy handlers once the
/// bearer has been resolved to a tenant. Returns the 429 (or 503 when Redis
/// is down) to send instead of proxying, or `None` to proceed. `RATE_LIMIT_DISABLED=1` skips it.
pub async fn check_mcp_tenant_rate_limit(state: &AppState, tenant: &str) -> Option<Response> {
    if state.config.rate_limit.bench_bypass_enabled {
        return None;
    }
    let config = &state.config.mcp_rate_limit;
    let mut redis = state.redis.clone();
    match check_mcp_tenant_windows(
        &mut redis,
        config,
        tenant,
        (MCP_GLOBAL_MIN_KEY, MCP_GLOBAL_HR_KEY),
    )
    .await
    {
        Ok(None) => None,
        Ok(Some(denial)) => {
            tracing::warn!(
                "mcp rate limit [{:?}]: tenant={}... denied",
                denial,
                &tenant[..24.min(tenant.len())]
            );
            Some(mcp_denial_response(config, denial))
        }
        Err(e) => {
            tracing::error!("check_mcp_tenant_rate_limit: Redis error: {}", e);
            Some(rate_limiter_unavailable_response())
        }
    }
}

fn mcp_denial_response(config: &McpRateLimitConfig, denial: McpTenantDenial) -> Response {
    match denial {
        McpTenantDenial::TenantBurst => {
            rate_limit_response("mcp_tenant_burst", config.tenant_per_minute, "min", 60)
        }
        McpTenantDenial::TenantSustained => {
            rate_limit_response("mcp_tenant_sustained", config.tenant_per_hour, "hour", 300)
        }
        McpTenantDenial::GlobalBurst => {
            rate_limit_response("mcp_global_burst", config.global_per_minute, "min", 60)
        }
        McpTenantDenial::GlobalSustained => {
            rate_limit_response("mcp_global_sustained", config.global_per_hour, "hour", 300)
        }
    }
}

/// Pre-authentication rate limit for `/api/mcp`, `/api/mcp/sse`, and
/// `/api/mcp/messages`.
///
/// Every client IP uses the same `per_minute` / `per_hour` pair, followed by
/// a deployment-wide pre-authentication ceiling (`rate:mcp:preauth:global:*`)
/// so distributed callers rotating uncached legacy delegate credentials
/// cannot trigger unbounded on-chain Sui fullnode lookups before
/// `classify_and_resolve` completes. Post-authentication per-tenant and
/// authenticated global windows then run in `check_mcp_tenant_rate_limit`.
/// Redis errors return 503, same as the accounts-exists limiter.
/// `RATE_LIMIT_DISABLED=1` skips this, same as every other request-rate
/// middleware.
pub async fn mcp_rate_limit_middleware(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    if state.config.rate_limit.bench_bypass_enabled {
        return next.run(request).await;
    }

    let ip =
        McpRateLimitConfig::normalize_ip(rate_limit_peer_addr(&request, &state.config.client_ip));
    let config = &state.config.mcp_rate_limit;

    let mut redis = state.redis.clone();
    let now = chrono::Utc::now().timestamp_millis() as f64;
    let (min_key, hr_key) = mcp_ip_rate_keys(ip);
    let min_window_start = now - 60_000.0;
    let hr_window_start = now - 3_600_000.0;

    match check_and_record_window(
        &mut redis,
        &min_key,
        min_window_start,
        now,
        config.per_minute,
        1,
        120,
    )
    .await
    {
        Ok(WindowCheckResult::Denied) => {
            tracing::warn!(
                "mcp rate limit [IP/min]: ip={} denied (limit={})",
                ip,
                config.per_minute
            );
            return rate_limit_response("mcp_ip_burst", config.per_minute, "min", 60);
        }
        Err(e) => {
            tracing::error!(
                "mcp_rate_limit_middleware: Redis error (minute bucket): {}",
                e
            );
            return rate_limiter_unavailable_response();
        }
        Ok(WindowCheckResult::Allowed) => {}
    }

    match check_and_record_window(
        &mut redis,
        &hr_key,
        hr_window_start,
        now + 0.1,
        config.per_hour,
        1,
        3700,
    )
    .await
    {
        Ok(WindowCheckResult::Denied) => {
            tracing::warn!(
                "mcp rate limit [IP/hr]: ip={} denied (limit={})",
                ip,
                config.per_hour
            );
            return rate_limit_response("mcp_ip_sustained", config.per_hour, "hour", 300);
        }
        Err(e) => {
            tracing::error!(
                "mcp_rate_limit_middleware: Redis error (hour bucket): {}",
                e
            );
            return rate_limiter_unavailable_response();
        }
        Ok(WindowCheckResult::Allowed) => {}
    }

    match check_mcp_preauth_global(&state, config.global_per_minute, config.global_per_hour).await {
        Ok(SponsorRlResult::MinuteLimitExceeded) => {
            return rate_limit_response("mcp_global_burst", config.global_per_minute, "min", 60);
        }
        Ok(SponsorRlResult::HourLimitExceeded) | Ok(SponsorRlResult::DayLimitExceeded) => {
            return rate_limit_response(
                "mcp_global_sustained",
                config.global_per_hour,
                "hour",
                300,
            );
        }
        Ok(SponsorRlResult::Allowed) => {}
        Err(()) => return rate_limiter_unavailable_response(),
    }

    next.run(request).await
}

// ============================================================
// Signed REST API — pre-authentication admission rate limiting
// ============================================================

fn signed_preauth_ip_rate_keys(ip: std::net::IpAddr) -> (String, String) {
    let ip = McpRateLimitConfig::normalize_ip(ip);
    (
        format!("rate:signed:preauth:ip:min:{ip}"),
        format!("rate:signed:preauth:ip:hr:{ip}"),
    )
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SignedPreauthDenial {
    IpBurst,
    IpSustained,
}

/// Pre-authentication source-IP admission windows for signed REST
/// routes (`/api/*` and signed `/v1/owners/*`).
///
/// Only per-IP sliding windows (`rate:signed:preauth:ip:min:{ip}`,
/// `rate:signed:preauth:ip:hr:{ip}`) are evaluated here. Global upstream Sui
/// RPC concurrency is bounded separately by `DelegateVerifyCache`'s
/// `rpc_semaphore`, avoiding a shared global pre-auth window where a few noisy
/// external IPs could lock out legitimate traffic across SDK keys, Console,
/// and MCP.
///
/// If `ip_min` admits and `ip_hr` denies (or errors), `ip_min` is rolled back
/// so sustained rejections past the hourly cap do not accumulate in the minute
/// window.
pub(crate) async fn check_signed_preauth_windows<C>(
    redis: &mut C,
    config: &McpRateLimitConfig,
    ip: Option<std::net::IpAddr>,
) -> Result<Option<SignedPreauthDenial>, redis::RedisError>
where
    C: redis::aio::ConnectionLike,
{
    let Some(ip) = ip else {
        return Ok(None);
    };

    let now = chrono::Utc::now().timestamp_millis() as f64;
    let min_start = now - 60_000.0;
    let hr_start = now - 3_600_000.0;
    let (ip_min, ip_hr) = signed_preauth_ip_rate_keys(ip);
    let request_id = Uuid::new_v4().to_string();

    match check_and_record_window_with_id(
        redis,
        &ip_min,
        min_start,
        now,
        config.per_minute,
        1,
        120,
        &request_id,
    )
    .await?
    {
        WindowCheckResult::Denied => return Ok(Some(SignedPreauthDenial::IpBurst)),
        WindowCheckResult::Allowed => {}
    }

    match check_and_record_window_with_id(
        redis,
        &ip_hr,
        hr_start,
        now + 0.1,
        config.per_hour,
        1,
        3700,
        &request_id,
    )
    .await
    {
        Ok(WindowCheckResult::Denied) => {
            if let Err(e) = rollback_window_entries(redis, &ip_min, &request_id, 1).await {
                tracing::warn!(
                    "signed preauth [sustained] rollback of minute entry failed: {}",
                    e
                );
            }
            Ok(Some(SignedPreauthDenial::IpSustained))
        }
        Err(e) => {
            let _ = rollback_window_entries(redis, &ip_min, &request_id, 1).await;
            Err(e)
        }
        Ok(WindowCheckResult::Allowed) => Ok(None),
    }
}

fn signed_preauth_denial_response(
    config: &McpRateLimitConfig,
    denial: SignedPreauthDenial,
) -> Response {
    match denial {
        SignedPreauthDenial::IpBurst => {
            rate_limit_response("signed_preauth_ip_burst", config.per_minute, "min", 60)
        }
        SignedPreauthDenial::IpSustained => {
            rate_limit_response("signed_preauth_ip_sustained", config.per_hour, "hour", 300)
        }
    }
}

fn is_valid_read_api_owner_bearer(headers: &axum::http::HeaderMap, secret: &[u8]) -> bool {
    if secret.is_empty() {
        return false;
    }
    let Some(token) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return false;
    };
    let Ok(claims) =
        crate::owner_token_auth::verify_token(secret, token, chrono::Utc::now().timestamp())
    else {
        return false;
    };
    claims
        .permissions
        .iter()
        .any(|p| p == crate::owner_token_auth::PERMISSION_MEMORIES_READ)
}

async fn signed_preauth_rate_limit_inner(
    state: Arc<AppState>,
    request: Request,
    next: Next,
    allow_owner_bearer: bool,
) -> Response {
    if state.config.rate_limit.bench_bypass_enabled {
        return next.run(request).await;
    }

    if allow_owner_bearer
        && is_valid_read_api_owner_bearer(
            request.headers(),
            state.config.owner_token_secret.as_bytes(),
        )
    {
        return next.run(request).await;
    }

    let direct_peer = request
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|ci| McpRateLimitConfig::normalize_ip(ci.0.ip()));
    let ip =
        McpRateLimitConfig::normalize_ip(rate_limit_peer_addr(&request, &state.config.client_ip));
    let is_internal_loopback = direct_peer.is_some_and(|p| p.is_loopback()) && ip.is_loopback();
    let ip_window = if is_internal_loopback { None } else { Some(ip) };
    let config = &state.config.mcp_rate_limit;
    let mut redis = state.redis.clone();

    match check_signed_preauth_windows(&mut redis, config, ip_window).await {
        Ok(None) => next.run(request).await,
        Ok(Some(denial)) => {
            tracing::warn!("signed preauth rate limit [{:?}]: ip={} denied", denial, ip);
            signed_preauth_denial_response(config, denial)
        }
        Err(e) => {
            tracing::error!("signed preauth rate limit: Redis error: {}", e);
            rate_limiter_unavailable_response()
        }
    }
}

/// Outermost pre-authentication rate limiter for `protected_routes` (`/api/*`).
///
/// Runs outside `auth::verify_signature` so source-IP floods of unregistered
/// delegate keys are rejected with `429` before body buffering, Ed25519
/// signature verification, Redis nonce writes, or Sui RPC lookups. Does not
/// exempt `Authorization: Bearer` tokens because `verify_signature` ignores
/// bearer auth. Fails closed with `503` on Redis error.
pub async fn signed_preauth_rate_limit_middleware(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    signed_preauth_rate_limit_inner(state, request, next, false).await
}

/// Outermost pre-authentication rate limiter for `read_api_routes`
/// (`/v1/owners/*`).
///
/// Runs outside `auth::verify_read_api_auth` so signed-request source-IP
/// floods are bounded before authentication. Verified Console owner-scoped
/// `Authorization: Bearer` tokens with `memories.read` bypass this per-IP
/// admission cap because Console calls from a small set of shared server IPs
/// and is authenticated locally via HMAC before `verify_read_api_auth`
/// validates account active status against Postgres/cache/Sui. Fails closed
/// with `503` on Redis error.
pub async fn read_api_preauth_rate_limit_middleware(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    signed_preauth_rate_limit_inner(state, request, next, true).await
}

// ============================================================
// Owner Token — issuance rate limiting
// ============================================================

/// Pre-handler rate limiting for `POST /v1/owner-tokens`, keyed by a
/// SHA-256 hash of the caller's `x-service-credential` header value (the
/// raw credential itself is never used as a Redis key or logged).
///
/// Phase 1 has exactly one shared service credential (see
/// `routes::owner_token` module doc), so today this is effectively one
/// deployment-wide bucket — same mechanism as
/// `check_global_sponsor_rate_limit`'s fixed-key global cap — but hashing
/// the credential rather than hardcoding one key means a future
/// multi-credential Console rollout (e.g. per-integration credentials)
/// gets independent buckets for free, with no changes needed here.
///
/// This is the "per-service-credential" layer only. The additional
/// per-owner cap (`check_owner_token_owner_rate_limit`) is applied inside
/// the `issue_token` handler itself, after the owner address has been
/// canonicalized — not here — because this middleware runs before the
/// request body is parsed by the handler's `Json` extractor, and
/// buffering + re-parsing the body a second time here (mirroring
/// `auth::verify_signature`'s body-consumption pattern) would duplicate
/// validation the handler already has to do, for no benefit: an
/// unauthenticated or malformed-body request is rejected by the
/// credential gate or the handler's own `Json` extractor either way.
///
/// Per-IP budget on `POST /v1/owner-tokens`, independent of whether the
/// supplied `x-service-credential` is valid. Wired as the TRUE outermost
/// layer on this route (outside `service_credential_gate` itself) — see
/// `main.rs`'s `owner_token_routes` wiring for why this is load-bearing:
/// `service_credential_gate` rejects a bad credential in-process with no
/// I/O, so `owner_token_credential_rate_limit_middleware` below (keyed by
/// the *value* of the supplied credential, hashed) is structurally never
/// reached by a failing-credential request, and an attacker who varies
/// their guess every request gets a fresh Redis bucket key each time and
/// is never throttled by it either. Without a limiter keyed by something
/// an attacker can't freely vary (their source IP), guessing the single
/// shared service credential has no throttling at all — this closes that
/// gap the same way `accounts_rate_limit_middleware`/
/// `sponsor_rate_limit_middleware` already do for their own routes (IP
/// budget applied unconditionally, before any auth/validity check).
/// Fails closed to 503 on Redis error, matching every other limiter here.
pub async fn owner_token_ip_rate_limit_middleware(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    if state.config.rate_limit.bench_bypass_enabled {
        return next.run(request).await;
    }

    let ip = rate_limit_peer_addr(&request, &state.config.client_ip).to_string();

    let config = &state.config.owner_token_rate_limit;
    let mut redis = state.redis.clone();
    let now = chrono::Utc::now().timestamp_millis() as f64;

    let min_key = format!("rate:ownertoken:ip:min:{}", ip);
    let hr_key = format!("rate:ownertoken:ip:hr:{}", ip);
    let min_window_start = now - 60_000.0;
    let hr_window_start = now - 3_600_000.0;

    match check_and_record_window(
        &mut redis,
        &min_key,
        min_window_start,
        now,
        config.ip_per_minute,
        1,
        120,
    )
    .await
    {
        Ok(WindowCheckResult::Denied) => {
            tracing::warn!(
                "owner-token rate limit [IP/min]: ip={} denied (limit={})",
                ip,
                config.ip_per_minute
            );
            return rate_limit_response("owner_token_ip_burst", config.ip_per_minute, "min", 60);
        }
        Err(e) => {
            tracing::error!(
                "owner_token_ip_rate_limit_middleware: Redis error (minute bucket): {}",
                e
            );
            return rate_limiter_unavailable_response();
        }
        Ok(WindowCheckResult::Allowed) => {}
    }

    match check_and_record_window(
        &mut redis,
        &hr_key,
        hr_window_start,
        now + 0.1,
        config.ip_per_hour,
        1,
        3700,
    )
    .await
    {
        Ok(WindowCheckResult::Denied) => {
            tracing::warn!(
                "owner-token rate limit [IP/hr]: ip={} denied (limit={})",
                ip,
                config.ip_per_hour
            );
            return rate_limit_response(
                "owner_token_ip_sustained",
                config.ip_per_hour,
                "hour",
                300,
            );
        }
        Err(e) => {
            tracing::error!(
                "owner_token_ip_rate_limit_middleware: Redis error (hour bucket): {}",
                e
            );
            return rate_limiter_unavailable_response();
        }
        Ok(WindowCheckResult::Allowed) => {}
    }

    next.run(request).await
}

pub async fn owner_token_credential_rate_limit_middleware(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    // RATE_LIMIT_DISABLED=1 — see RateLimitConfig::bench_bypass_enabled.
    if state.config.rate_limit.bench_bypass_enabled {
        return next.run(request).await;
    }

    // Header name duplicated from `routes::owner_token::SERVICE_CREDENTIAL_HEADER`
    // rather than imported: `rate_limit.rs` is compiled into BOTH the
    // `main.rs` binary crate tree and the separate `lib.rs` library crate
    // tree (see that file's module doc — it deliberately does not declare
    // `mod routes`, only what `sui`'s dependency closure needs), so a
    // `crate::routes::...` reference here would fail to resolve under
    // `cargo test --lib`. Keep this literal in sync with
    // `SERVICE_CREDENTIAL_HEADER` if that constant's value ever changes.
    const SERVICE_CREDENTIAL_HEADER: &str = "x-service-credential";
    let credential = request
        .headers()
        .get(SERVICE_CREDENTIAL_HEADER)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let credential_hash = hex::encode(Sha256::digest(credential.as_bytes()));

    let config = &state.config.owner_token_rate_limit;
    let mut redis = state.redis.clone();
    let now = chrono::Utc::now().timestamp_millis() as f64;

    let min_key = format!("rate:ownertoken:cred:min:{credential_hash}");
    let hr_key = format!("rate:ownertoken:cred:hr:{credential_hash}");
    let min_window_start = now - 60_000.0;
    let hr_window_start = now - 3_600_000.0;

    match check_and_record_window(
        &mut redis,
        &min_key,
        min_window_start,
        now,
        config.per_minute,
        1,
        120,
    )
    .await
    {
        Ok(WindowCheckResult::Denied) => {
            tracing::warn!(
                "owner-token rate limit [credential/min]: denied (limit={})",
                config.per_minute
            );
            return rate_limit_response(
                "owner_token_credential_burst",
                config.per_minute,
                "min",
                60,
            );
        }
        Err(e) => {
            tracing::error!(
                "owner_token_credential_rate_limit_middleware: Redis error (minute bucket): {}",
                e
            );
            return rate_limiter_unavailable_response();
        }
        Ok(WindowCheckResult::Allowed) => {}
    }

    match check_and_record_window(
        &mut redis,
        &hr_key,
        hr_window_start,
        now + 0.1,
        config.per_hour,
        1,
        3700,
    )
    .await
    {
        Ok(WindowCheckResult::Denied) => {
            tracing::warn!(
                "owner-token rate limit [credential/hr]: denied (limit={})",
                config.per_hour
            );
            return rate_limit_response(
                "owner_token_credential_sustained",
                config.per_hour,
                "hour",
                300,
            );
        }
        Err(e) => {
            tracing::error!(
                "owner_token_credential_rate_limit_middleware: Redis error (hour bucket): {}",
                e
            );
            return rate_limiter_unavailable_response();
        }
        Ok(WindowCheckResult::Allowed) => {}
    }

    next.run(request).await
}

/// Per-owner cap on `POST /v1/owner-tokens` issuance. Keyed by
/// the canonical (lowercased) owner address, independent of the
/// per-service-credential budget enforced by
/// `owner_token_credential_rate_limit_middleware` — a compromised or buggy
/// Console instance that still holds a valid service credential must not
/// be able to mint unbounded tokens for one owner. Called directly from
/// the `issue_token` handler (see that function's doc comment for why this
/// isn't middleware).
///
/// Reuses `SponsorRlResult` (`Allowed` / `MinuteLimitExceeded` /
/// `HourLimitExceeded`) rather than defining a fourth near-identical
/// two-tier rate-limit result enum — this crate already has
/// `check_global_sponsor_rate_limit` and `check_global_accounts_rate_limit`
/// returning the same shape for the same reason.
///
/// Returns `Err(())` on Redis failure so the caller can fail closed —
/// consistent with every other limiter in this module.
pub async fn check_owner_token_owner_rate_limit(
    state: &crate::types::AppState,
    owner: &str,
    per_minute: i64,
    per_hour: i64,
) -> Result<SponsorRlResult, ()> {
    let now = chrono::Utc::now().timestamp_millis() as f64;
    let mut redis = state.redis.clone();

    let min_key = format!("rate:ownertoken:owner:min:{owner}");
    let hr_key = format!("rate:ownertoken:owner:hr:{owner}");
    let min_window_start = now - 60_000.0;
    let hr_window_start = now - 3_600_000.0;

    match check_and_record_window(
        &mut redis,
        &min_key,
        min_window_start,
        now,
        per_minute,
        1,
        120,
    )
    .await
    {
        Ok(WindowCheckResult::Denied) => {
            crate::observability::record_rate_limit_denial("owner_token_owner_burst");
            return Ok(SponsorRlResult::MinuteLimitExceeded);
        }
        Err(e) => {
            tracing::error!(
                "check_owner_token_owner_rate_limit: Redis error (minute): {}",
                e
            );
            return Err(());
        }
        Ok(WindowCheckResult::Allowed) => {}
    }

    match check_and_record_window(
        &mut redis,
        &hr_key,
        hr_window_start,
        now + 0.1,
        per_hour,
        1,
        3700,
    )
    .await
    {
        Ok(WindowCheckResult::Denied) => {
            crate::observability::record_rate_limit_denial("owner_token_owner_sustained");
            return Ok(SponsorRlResult::HourLimitExceeded);
        }
        Err(e) => {
            tracing::error!(
                "check_owner_token_owner_rate_limit: Redis error (hour): {}",
                e
            );
            return Err(());
        }
        Ok(WindowCheckResult::Allowed) => {}
    }

    Ok(SponsorRlResult::Allowed)
}

#[derive(Clone, Debug)]
pub(crate) struct VerificationSendLimits {
    pub resend_secs: u64,
    pub per_owner_hour: u32,
    pub per_address_day: u32,
    pub global_minute: u32,
}

impl Default for VerificationSendLimits {
    fn default() -> Self {
        Self {
            resend_secs: 60,
            per_owner_hour: 5,
            per_address_day: 5,
            global_minute: 60,
        }
    }
}

impl VerificationSendLimits {
    pub(crate) fn from_env() -> Self {
        fn positive(name: &str, default: u32) -> u32 {
            match std::env::var(name) {
                Ok(value) => {
                    let value = value.trim();
                    if value.is_empty() {
                        return default;
                    }
                    value
                        .parse()
                        .ok()
                        .filter(|value| *value > 0)
                        .unwrap_or_else(|| panic!("{name} must be a positive integer"))
                }
                Err(_) => default,
            }
        }
        let defaults = Self::default();
        Self {
            resend_secs: u64::from(positive(
                "MARKETING_CONSENT_CODE_RESEND_SECS",
                defaults.resend_secs as u32,
            )),
            per_owner_hour: positive(
                "MARKETING_CONSENT_CODE_SENDS_PER_HOUR",
                defaults.per_owner_hour,
            ),
            per_address_day: positive(
                "MARKETING_CONSENT_CODE_SENDS_PER_ADDRESS_PER_DAY",
                defaults.per_address_day,
            ),
            global_minute: positive(
                "MARKETING_CONSENT_CODE_GLOBAL_SENDS_PER_MINUTE",
                defaults.global_minute,
            ),
        }
    }
}

const VERIFICATION_WINDOWS_LUA: &str = r#"
local time = redis.call('TIME')
local now = time[1] * 1000 + math.floor(time[2] / 1000)
local retry_ms = 0
for i, key in ipairs(KEYS) do
    local window = tonumber(ARGV[2 * i]) * 1000
    local limit = tonumber(ARGV[2 * i + 1])
    redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
    local count = redis.call('ZCARD', key)
    if count >= limit then
        local release = redis.call('ZRANGE', key, count - limit, count - limit, 'WITHSCORES')
        retry_ms = math.max(retry_ms, tonumber(release[2]) + window - now)
    end
end
if retry_ms > 0 then return math.ceil(retry_ms / 1000) end
for i, key in ipairs(KEYS) do
    redis.call('ZADD', key, now, ARGV[1])
    redis.call('EXPIRE', key, ARGV[2 * i])
end
return 0
"#;

pub(crate) async fn check_verification_send_limits(
    redis: &redis::aio::ConnectionManager,
    limits: &VerificationSendLimits,
    owner: &str,
    address_hash: &str,
) -> Result<u64, redis::RedisError> {
    // Reserve all four windows together so denied requests cannot spend another bucket.
    redis::Script::new(VERIFICATION_WINDOWS_LUA)
        .key(format!("rate:marketing_consent:cooldown:{owner}"))
        .key(format!("rate:marketing_consent:owner:{owner}"))
        .key(format!("rate:marketing_consent:address:{address_hash}"))
        .key("rate:marketing_consent:global")
        .arg(Uuid::new_v4().to_string())
        .arg(limits.resend_secs)
        .arg(1)
        .arg(3600)
        .arg(limits.per_owner_hour)
        .arg(86400)
        .arg(limits.per_address_day)
        .arg(60)
        .arg(limits.global_minute)
        .invoke_async(&mut redis.clone())
        .await
}

pub(crate) async fn check_owner_session_rate_limit(
    redis: &redis::aio::ConnectionManager,
    ip: &str,
) -> Result<u64, redis::RedisError> {
    redis::Script::new(VERIFICATION_WINDOWS_LUA)
        .key(format!("rate:owner_session:marketing_consent:{ip}"))
        .arg(Uuid::new_v4().to_string())
        .arg(60)
        .arg(20)
        .invoke_async(&mut redis.clone())
        .await
}

/// Per-owner request budget for verification issue/confirm before heavier work
/// (Sui RPC or a Postgres transaction) runs.
pub(crate) async fn check_marketing_consent_route_limit(
    redis: &redis::aio::ConnectionManager,
    owner: &str,
    route: &str,
) -> Result<u64, redis::RedisError> {
    let per_minute = match route {
        "confirm" => 60,
        _ => 30,
    };
    redis::Script::new(VERIFICATION_WINDOWS_LUA)
        .key(format!("rate:marketing_consent:route:{route}:{owner}"))
        .arg(Uuid::new_v4().to_string())
        .arg(60)
        .arg(per_minute)
        .invoke_async(&mut redis.clone())
        .await
}

// ============================================================
// Unit Tests
// ============================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_rate_limit_keys_do_not_share_the_accounts_budget() {
        let v4: std::net::IpAddr = "203.0.113.5".parse().unwrap();
        let mapped: std::net::IpAddr = "::ffff:203.0.113.5".parse().unwrap();
        let (min_a, hr_a) = mcp_ip_rate_keys(v4);
        let (min_b, hr_b) = mcp_ip_rate_keys(mapped);
        assert_eq!(min_a, min_b);
        assert_eq!(hr_a, hr_b);
        assert_eq!(min_a, "rate:mcp:ip:min:203.0.113.5");
        assert_eq!(hr_a, "rate:mcp:ip:hr:203.0.113.5");
        for key in [&min_a, &hr_a, MCP_GLOBAL_MIN_KEY, MCP_GLOBAL_HR_KEY] {
            assert!(key.starts_with("rate:mcp:"), "{key}");
            assert!(!key.contains("accounts"), "{key}");
        }
    }

    #[test]
    fn test_endpoint_weight_trailing_slash_normalized() {
        // Without trailing slash
        assert_eq!(endpoint_weight("/api/analyze"), 5);
        assert_eq!(endpoint_weight("/api/remember"), 5);
        assert_eq!(endpoint_weight("/api/remember/manual"), 3);
        assert_eq!(endpoint_weight("/api/restore"), 3);
        assert_eq!(endpoint_weight("/api/ask"), 2);
        assert_eq!(endpoint_weight("/api/embed"), 2);

        // With trailing slash — must return SAME weight.
        assert_eq!(
            endpoint_weight("/api/analyze/"),
            5,
            "trailing slash bypass!"
        );
        assert_eq!(
            endpoint_weight("/api/remember/"),
            5,
            "trailing slash bypass!"
        );
        assert_eq!(endpoint_weight("/api/ask/"), 2, "trailing slash bypass!");

        // Unknown path → weight 1
        assert_eq!(endpoint_weight("/api/recall"), 1);
        assert_eq!(endpoint_weight("/health"), 1);
        assert_eq!(endpoint_weight("/unknown/path/"), 1);
    }

    #[test]
    fn test_endpoint_weight_no_regression() {
        // Double trailing slash should also normalize
        assert_eq!(endpoint_weight("/api/analyze//"), 5);
    }

    #[test]
    fn charge_windows_match_live_limiter_not_now() {
        let now = 1_700_000_000_000.0;
        let (dk, burst, hourly) = sliding_window_starts(now);
        assert_eq!(dk, now - 60_000.0);
        assert_eq!(burst, now - 60_000.0);
        assert_eq!(hourly, now - 3_600_000.0);
        assert!(dk < now && burst < now && hourly < now);
    }

    #[test]
    fn test_endpoint_weight_owner_scoped_read_api_routes() {
        // Previously these three fell through to the default `1`
        // implicitly (no explicit entry) — now explicit, and /agents is
        // weighted higher since it makes a live on-chain RPC call per request.
        assert_eq!(endpoint_weight("/v1/owners/0xabc123/namespaces"), 1);
        assert_eq!(endpoint_weight("/v1/owners/0xabc123/memories"), 1);
        assert_eq!(
            endpoint_weight("/v1/owners/0xabc123/agents"),
            2,
            "agents does a live on-chain RPC call and must outweigh plain DB reads"
        );
        // Trailing slash must not bypass the explicit weight.
        assert_eq!(endpoint_weight("/v1/owners/0xabc123/agents/"), 2);
    }

    // ---- stable_hash_i64 ----

    #[test]
    fn test_stable_hash_i64_deterministic() {
        let owner = "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
        let h1 = stable_hash_i64(owner);
        let h2 = stable_hash_i64(owner);
        assert_eq!(h1, h2, "hash must be deterministic");
    }

    #[test]
    fn test_stable_hash_i64_different_owners() {
        let h1 = stable_hash_i64("owner_a");
        let h2 = stable_hash_i64("owner_b");
        assert_ne!(h1, h2, "different owners must produce different lock keys");
    }

    #[test]
    fn test_stable_hash_i64_empty() {
        // Should not panic on empty string
        let h = stable_hash_i64("");
        let _ = h; // just verify no panic
    }

    // ---- fail-closed response ----

    #[test]
    fn test_rate_limiter_unavailable_response_is_503() {
        let resp = rate_limiter_unavailable_response();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        // Verify Retry-After header is present
        assert!(resp.headers().contains_key("retry-after"));
    }

    // ---- Missing ConnectInfo must still be rate-limited (WALM-626) ----

    fn rate_limit_request(peer: Option<std::net::SocketAddr>, xff: Option<&str>) -> Request {
        let mut builder = axum::http::Request::builder().uri("/");
        if let Some(xff) = xff {
            builder = builder.header("x-forwarded-for", xff);
        }
        let mut request = builder.body(axum::body::Body::empty()).unwrap();
        if let Some(peer) = peer {
            request
                .extensions_mut()
                .insert(axum::extract::ConnectInfo(peer));
        }
        request
    }

    #[test]
    fn missing_connect_info_with_zero_hops_uses_unspecified_peer() {
        let request = rate_limit_request(None, Some("198.51.100.7"));
        assert_eq!(
            rate_limit_peer_addr(&request, &crate::client_ip::ClientIpSource::with_hops(0)),
            "0.0.0.0".parse::<std::net::IpAddr>().unwrap()
        );
    }

    #[test]
    fn connect_info_present_with_zero_hops_ignores_xff() {
        let peer = "203.0.113.9:443".parse().unwrap();
        let request = rate_limit_request(Some(peer), Some("198.51.100.7"));
        assert_eq!(
            rate_limit_peer_addr(&request, &crate::client_ip::ClientIpSource::with_hops(0)),
            "203.0.113.9".parse::<std::net::IpAddr>().unwrap()
        );
    }

    #[test]
    fn missing_connect_info_with_trusted_hop_uses_xff() {
        let request = rate_limit_request(None, Some("198.51.100.7"));
        assert_eq!(
            rate_limit_peer_addr(&request, &crate::client_ip::ClientIpSource::with_hops(1)),
            "198.51.100.7".parse::<std::net::IpAddr>().unwrap()
        );
    }

    #[test]
    fn missing_connect_info_with_trusted_hop_falls_back_without_xff() {
        let no_xff = rate_limit_request(None, None);
        let malformed = rate_limit_request(None, Some("not-an-ip"));
        assert_eq!(
            rate_limit_peer_addr(&no_xff, &crate::client_ip::ClientIpSource::with_hops(1)),
            "0.0.0.0".parse::<std::net::IpAddr>().unwrap()
        );
        assert_eq!(
            rate_limit_peer_addr(&malformed, &crate::client_ip::ClientIpSource::with_hops(1)),
            "0.0.0.0".parse::<std::net::IpAddr>().unwrap()
        );
    }

    #[test]
    fn verification_send_limits_from_env_trims_and_treats_empty_as_unset() {
        std::env::set_var("MARKETING_CONSENT_CODE_RESEND_SECS", "  ");
        std::env::set_var("MARKETING_CONSENT_CODE_SENDS_PER_HOUR", " 7 ");
        std::env::remove_var("MARKETING_CONSENT_CODE_SENDS_PER_ADDRESS_PER_DAY");
        std::env::remove_var("MARKETING_CONSENT_CODE_GLOBAL_SENDS_PER_MINUTE");
        let limits = VerificationSendLimits::from_env();
        assert_eq!(
            limits.resend_secs,
            VerificationSendLimits::default().resend_secs
        );
        assert_eq!(limits.per_owner_hour, 7);
        assert_eq!(
            limits.per_address_day,
            VerificationSendLimits::default().per_address_day
        );
        assert_eq!(
            limits.global_minute,
            VerificationSendLimits::default().global_minute
        );
        std::env::remove_var("MARKETING_CONSENT_CODE_RESEND_SECS");
        std::env::remove_var("MARKETING_CONSENT_CODE_SENDS_PER_HOUR");
    }

    #[tokio::test]
    async fn verification_windows_lua_covers_all_four_send_buckets() {
        let Ok(redis_url) = std::env::var("TEST_REDIS_URL").or_else(|_| std::env::var("REDIS_URL"))
        else {
            eprintln!("skipping verification windows lua test: REDIS_URL unset");
            return;
        };
        assert!(matches!(
            url::Url::parse(&redis_url).ok().and_then(|url| url.host_str().map(str::to_owned)),
            Some(host) if matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]")
        ));
        let redis = redis::Client::open(redis_url)
            .unwrap()
            .get_connection_manager()
            .await
            .unwrap();
        let run = Uuid::new_v4().as_simple().to_string();
        let owner = format!("0xtest-rl-{run}");
        let address_hash = format!("test-address-{run}");
        let limits = VerificationSendLimits {
            // 1s cooldown so we can spend the owner/address budgets in-process.
            resend_secs: 1,
            per_owner_hour: 2,
            per_address_day: 2,
            // Keep well above shared CI traffic on the process-wide global key.
            global_minute: 10_000,
        };
        let cooldown = format!("rate:marketing_consent:cooldown:{owner}");
        let owner_key = format!("rate:marketing_consent:owner:{owner}");
        let address_key = format!("rate:marketing_consent:address:{address_hash}");
        let request_key = format!("rate:marketing_consent:route:request:{owner}");
        let confirm_key = format!("rate:marketing_consent:route:confirm:{owner}");
        let _: () = redis::cmd("DEL")
            .arg(&cooldown)
            .arg(&owner_key)
            .arg(&address_key)
            .arg(&request_key)
            .arg(&confirm_key)
            .query_async(&mut redis.clone())
            .await
            .unwrap();
        assert_eq!(
            check_verification_send_limits(&redis, &limits, &owner, &address_hash)
                .await
                .unwrap(),
            0
        );
        // Cooldown bucket (limit 1) must deny a back-to-back resend.
        let cooldown_retry = check_verification_send_limits(&redis, &limits, &owner, &address_hash)
            .await
            .unwrap();
        assert!(
            cooldown_retry > 0,
            "resend cooldown must deny the second send"
        );
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        assert_eq!(
            check_verification_send_limits(&redis, &limits, &owner, &address_hash)
                .await
                .unwrap(),
            0,
            "second send after cooldown window"
        );
        let retry = check_verification_send_limits(&redis, &limits, &owner, &address_hash)
            .await
            .unwrap();
        assert!(
            retry > 0,
            "owner/address buckets must deny once their limit is spent"
        );
        assert_eq!(
            check_marketing_consent_route_limit(&redis, &owner, "request")
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            check_marketing_consent_route_limit(&redis, &owner, "confirm")
                .await
                .unwrap(),
            0
        );
        let _: () = redis::cmd("DEL")
            .arg(&cooldown)
            .arg(&owner_key)
            .arg(&address_key)
            .arg(&request_key)
            .arg(&confirm_key)
            .query_async(&mut redis.clone())
            .await
            .unwrap();
    }

    // ---- Read API rate limit config + response shape ----

    #[test]
    fn test_read_api_rate_limit_config_defaults() {
        let config = crate::types::ReadApiRateLimitConfig::default();
        assert_eq!(config.per_delegate_key_per_minute, 200);
    }

    #[test]
    fn test_read_api_rate_limit_response_uses_dedicated_layer_name() {
        // Guards against re-drifting into the shared "delegate_key" /
        // "account_burst" layer names the write path uses — the whole point
        // of this budget is that it is a *separate* bucket clients (and
        // dashboards keying off `layer`) can distinguish from write-path 429s.
        let resp = rate_limit_response("read_delegate_key", 200, "min", 60);
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            resp.headers().get("retry-after").unwrap(),
            "60",
            "Retry-After header must be present with the same value as retry_after_seconds"
        );
    }

    #[test]
    fn test_rate_limit_response_is_429() {
        let resp = rate_limit_response("account_burst", 60, "min", 60);
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp.headers().contains_key("retry-after"));
    }

    // ---- Atomic Lua script structure ----

    /// Verify the Lua script constant is non-empty and contains the critical
    /// idempotency guard (`count + weight > limit`). If the guard disappears,
    /// the TOCTOU race is reintroduced.
    #[test]
    fn test_lua_script_contains_atomic_guard() {
        assert!(
            !SLIDING_WINDOW_LUA.is_empty(),
            "Lua script must not be empty"
        );
        assert!(
            SLIDING_WINDOW_LUA.contains("count + weight > limit"),
            "Lua script must contain atomic count+weight guard"
        );
        assert!(
            SLIDING_WINDOW_LUA.contains("ZREMRANGEBYSCORE"),
            "Lua script must prune stale entries"
        );
        assert!(
            SLIDING_WINDOW_LUA.contains("ZADD"),
            "Lua script must add new entries"
        );
        assert!(
            SLIDING_WINDOW_LUA.contains("EXPIRE"),
            "Lua script must refresh TTL"
        );
        assert!(
            SLIDING_WINDOW_LUA.contains("request_id .. ':' .. tostring(i)"),
            "Lua script must use a unique request ID for every ZSET member"
        );
    }

    /// Regression test for same-millisecond concurrent requests. This talks to
    /// a real Redis instance because Redis ZSET member de-duplication and Lua
    /// atomicity cannot be faithfully covered by a mock.
    ///
    /// Run with:
    /// TEST_REDIS_URL=redis://127.0.0.1:6379 \
    ///   cargo test concurrent_same_millisecond_requests_respect_limit -- --ignored
    #[tokio::test]
    #[ignore = "requires TEST_REDIS_URL pointing to a real Redis instance"]
    async fn concurrent_same_millisecond_requests_respect_limit() {
        let redis_url = std::env::var("TEST_REDIS_URL")
            .expect("TEST_REDIS_URL must be set when running Redis integration tests");
        let client = redis::Client::open(redis_url).expect("valid TEST_REDIS_URL");
        let mut connection = client
            .get_multiplexed_async_connection()
            .await
            .expect("connect to test Redis");
        let key = format!("test:rate-limit:concurrent:{}", Uuid::new_v4());
        let _: i64 = redis::cmd("DEL")
            .arg(&key)
            .query_async(&mut connection)
            .await
            .expect("clear test key");

        const REQUESTS: usize = 32;
        const LIMIT: i64 = 10;
        let now = chrono::Utc::now().timestamp_millis() as f64;
        let barrier = Arc::new(tokio::sync::Barrier::new(REQUESTS + 1));
        let mut tasks = Vec::with_capacity(REQUESTS);

        for _ in 0..REQUESTS {
            let mut task_connection = connection.clone();
            let task_key = key.clone();
            let task_barrier = barrier.clone();
            tasks.push(tokio::spawn(async move {
                task_barrier.wait().await;
                check_and_record_window(
                    &mut task_connection,
                    &task_key,
                    now - 60_000.0,
                    now,
                    LIMIT,
                    1,
                    120,
                )
                .await
            }));
        }

        barrier.wait().await;
        let mut allowed = 0;
        for task in tasks {
            if task
                .await
                .expect("rate-limit task panicked")
                .expect("Redis script failed")
                == WindowCheckResult::Allowed
            {
                allowed += 1;
            }
        }

        let cardinality: i64 = redis::cmd("ZCARD")
            .arg(&key)
            .query_async(&mut connection)
            .await
            .expect("read test bucket cardinality");
        let _: i64 = redis::cmd("DEL")
            .arg(&key)
            .query_async(&mut connection)
            .await
            .expect("clean test key");

        assert_eq!(allowed, LIMIT);
        assert_eq!(cardinality, LIMIT);
    }

    /// Regression test for `check_restore_call_rate_limit`'s underlying
    /// window (GH #501 / WALM-299 owner-scoped restore-call guard). Talks to
    /// a real Redis instance for the same reason as
    /// `concurrent_same_millisecond_requests_respect_limit`.
    ///
    /// `check_restore_call_rate_limit` itself takes `&AppState`, which
    /// nothing in this crate constructs outside of `main.rs` (it wires a DB
    /// pool, Sui clients, the memory engine, embedder, extractor, ranker,
    /// etc.). Standing one up here would test plumbing this fix didn't
    /// touch, so this test drives the exact `rate:restore-call:{owner}` key
    /// + 1-minute-window + weight-1 shape through `check_and_record_window`
    /// directly — the same primitive `check_restore_call_rate_limit` calls,
    /// with no logic of its own in between.
    ///
    /// Run with:
    /// TEST_REDIS_URL=redis://127.0.0.1:6379 \
    ///   cargo test restore_call_rate_limit_denies_past_the_owner_window -- --ignored
    #[tokio::test]
    #[ignore = "requires TEST_REDIS_URL pointing to a real Redis instance"]
    async fn restore_call_rate_limit_denies_past_the_owner_window() {
        let redis_url = std::env::var("TEST_REDIS_URL")
            .expect("TEST_REDIS_URL must be set when running Redis integration tests");
        let client = redis::Client::open(redis_url).expect("valid TEST_REDIS_URL");
        let mut connection = client
            .get_multiplexed_async_connection()
            .await
            .expect("connect to test Redis");

        const LIMIT: i64 = 10;
        let owner = format!("0xrestore-rl-owner-{}", Uuid::new_v4());
        let other_owner = format!("0xrestore-rl-other-{}", Uuid::new_v4());
        let key = format!("rate:restore-call:{owner}");
        let other_key = format!("rate:restore-call:{other_owner}");
        let now = chrono::Utc::now().timestamp_millis() as f64;
        let window_start = now - 60_000.0;

        // First LIMIT calls for `owner` are allowed, the LIMIT+1'th is denied.
        for i in 0..LIMIT {
            let result = check_and_record_window(
                &mut connection,
                &key,
                window_start,
                now + i as f64,
                LIMIT,
                1,
                120,
            )
            .await
            .expect("Redis script failed");
            assert_eq!(
                result,
                WindowCheckResult::Allowed,
                "call {} of {} should be allowed",
                i + 1,
                LIMIT
            );
        }
        let denied = check_and_record_window(
            &mut connection,
            &key,
            window_start,
            now + LIMIT as f64,
            LIMIT,
            1,
            120,
        )
        .await
        .expect("Redis script failed");
        assert_eq!(
            denied,
            WindowCheckResult::Denied,
            "call {} should be denied for a limit of {}",
            LIMIT + 1,
            LIMIT
        );

        // Key isolation: a distinct owner's window is unaffected by the
        // first owner having exhausted theirs.
        let other_allowed = check_and_record_window(
            &mut connection,
            &other_key,
            window_start,
            now,
            LIMIT,
            1,
            120,
        )
        .await
        .expect("Redis script failed");
        assert_eq!(
            other_allowed,
            WindowCheckResult::Allowed,
            "a distinct owner must not be affected by another owner's exhausted window"
        );

        let _: i64 = redis::cmd("DEL")
            .arg(&key)
            .arg(&other_key)
            .query_async(&mut connection)
            .await
            .expect("clean test keys");
    }

    /// Verify that WindowCheckResult variants are correctly defined.
    #[test]
    fn test_window_check_result_variants() {
        let allowed = WindowCheckResult::Allowed;
        let denied = WindowCheckResult::Denied;
        assert_eq!(allowed, WindowCheckResult::Allowed);
        assert_eq!(denied, WindowCheckResult::Denied);
        assert_ne!(allowed, denied, "Allowed and Denied must be distinct");
    }

    // ---- Percent-encoded path normalization ----

    #[test]
    fn test_endpoint_weight_percent_encoded_analyze() {
        // "%79" = 'y', so "/api/anal%79ze" = "/api/analyze"
        assert_eq!(
            endpoint_weight("/api/anal%79ze"),
            5,
            "percent-encoded 'y' bypass"
        );
    }

    #[test]
    fn test_endpoint_weight_percent_encoded_remember() {
        // "%72" = 'r', so "/api/%72emember" = "/api/remember"
        assert_eq!(
            endpoint_weight("/api/%72emember"),
            5,
            "percent-encoded 'r' bypass"
        );
    }

    #[test]
    fn test_endpoint_weight_percent_encoded_slash_and_trailing() {
        // "%2F" = '/', combined with trailing slash
        // "/api/remember/manual%2F" → "/api/remember/manual/"
        // After slash stripping → "/api/remember/manual"
        assert_eq!(endpoint_weight("/api/remember/manual%2F"), 3);
    }

    #[test]
    fn test_endpoint_weight_full_percent_encoded_path() {
        // Full path encoded: /api/ask → /%61%70%69/%61%73%6b
        assert_eq!(endpoint_weight("/%61%70%69/%61%73%6b"), 2);
    }

    #[test]
    fn test_endpoint_weight_mixed_case_percent_encoding() {
        // Mixed case encoding: %41 = 'A' — not matching lowercase paths
        // "/api/%41nalyze" → "/api/Analyze" → weight 1 (no match, different case)
        assert_eq!(endpoint_weight("/api/%41nalyze"), 1);
    }

    #[test]
    fn test_endpoint_weight_malformed_percent_encoding() {
        // Invalid percent encoding → lossy decode → U+FFFD → no match → weight 1
        assert_eq!(endpoint_weight("/api/%ZZ/bad"), 1);
    }

    // ---- In-memory token bucket fallback ----

    #[test]
    fn test_fallback_token_bucket_new_starts_full() {
        let bucket = TokenBucket::new(10.0);
        assert_eq!(bucket.tokens, 10.0);
    }

    #[test]
    fn test_fallback_token_bucket_consume_reduces_tokens() {
        let mut bucket = TokenBucket::new(10.0);
        bucket.consume(3.0, 10.0, 1.0); // consume 3 of 10
                                        // tokens should be ~7.0 (with tiny time delta adding a fraction)
        assert!(
            bucket.tokens < 8.0,
            "tokens should be around 7, got {}",
            bucket.tokens
        );
        assert!(
            bucket.tokens > 6.0,
            "tokens should be around 7, got {}",
            bucket.tokens
        );
    }

    #[test]
    fn test_fallback_token_bucket_peek_does_not_modify() {
        let bucket = TokenBucket::new(10.0);
        let can1 = bucket.peek(5.0, 10.0, 1.0);
        let can2 = bucket.peek(5.0, 10.0, 1.0);
        assert!(can1);
        assert!(can2);
        // Peeking twice must not reduce tokens
        assert_eq!(bucket.tokens, 10.0);
    }

    #[test]
    fn test_fallback_token_bucket_rejects_when_empty() {
        let mut bucket = TokenBucket::new(5.0);
        bucket.consume(5.0, 5.0, 0.0); // consume all, no refill
                                       // With 0 refill rate and ~0 elapsed time, no tokens available
        assert!(!bucket.peek(1.0, 5.0, 0.0));
    }

    #[test]
    fn test_fallback_inmemory_cleanup() {
        let mut fb = InMemoryFallback {
            cleanup_counter: 999,
            ..Default::default()
        };

        // Add a bucket and consume to trigger cleanup
        fb.consume("test_key", 1.0, 10.0, 60.0);

        // After cleanup_counter >= 1000, it resets to 0
        assert_eq!(
            fb.cleanup_counter, 0,
            "cleanup counter should reset after reaching 1000"
        );
    }

    #[test]
    fn test_fallback_inmemory_can_consume_and_consume() {
        let mut fb = InMemoryFallback::default();

        // First request should be allowed
        assert!(fb.can_consume("k1", 1.0, 10.0, 60.0));
        fb.consume("k1", 1.0, 10.0, 60.0);

        // Should still have capacity
        assert!(fb.can_consume("k1", 1.0, 10.0, 60.0));
    }

    #[test]
    fn test_fallback_inmemory_independent_keys() {
        let mut fb = InMemoryFallback::default();

        // Exhaust key k1
        for _ in 0..10 {
            fb.consume("k1", 1.0, 10.0, 60.0);
        }

        // k2 should still be available
        assert!(fb.can_consume("k2", 1.0, 10.0, 60.0));
    }

    // ---- Analyze weight calculations ----

    #[test]
    fn test_analyze_additional_weight() {
        assert_eq!(analyze_additional_weight(0), 0);
        assert_eq!(analyze_additional_weight(1), 1);
        assert_eq!(analyze_additional_weight(5), 5);
        assert_eq!(analyze_additional_weight(20), 20);
    }

    #[test]
    fn test_analyze_total_weight() {
        // base weight (5) + fact_count
        assert_eq!(analyze_total_weight(0), 5);
        assert_eq!(analyze_total_weight(1), 6);
        assert_eq!(analyze_total_weight(10), 15);
        assert_eq!(analyze_total_weight(20), 25); // max: 5 + 20
    }

    // ---- RateLimitConfig defaults ----

    #[test]
    fn test_rate_limit_config_defaults() {
        let config = RateLimitConfig::default();
        assert_eq!(config.max_requests_per_minute, 60);
        assert_eq!(config.max_requests_per_hour, 500);
        assert_eq!(config.max_requests_per_delegate_key, 30);
        assert_eq!(config.max_storage_bytes, 1_073_741_824); // 1 GB
        assert_eq!(config.redis_url, "redis://127.0.0.1:6379");
        // Bench bypass MUST default to false — production safety net.
        assert!(!config.bench_bypass_enabled);
    }

    // ---- SponsorRlResult variants & daily global cap (GH #1031) ----

    #[test]
    fn test_sponsor_rl_result_variants() {
        assert_eq!(SponsorRlResult::Allowed, SponsorRlResult::Allowed);
        assert_eq!(
            SponsorRlResult::MinuteLimitExceeded,
            SponsorRlResult::MinuteLimitExceeded
        );
        assert_eq!(
            SponsorRlResult::HourLimitExceeded,
            SponsorRlResult::HourLimitExceeded
        );
        assert_eq!(
            SponsorRlResult::DayLimitExceeded,
            SponsorRlResult::DayLimitExceeded
        );
        assert_ne!(
            SponsorRlResult::Allowed,
            SponsorRlResult::MinuteLimitExceeded
        );
        assert_ne!(
            SponsorRlResult::MinuteLimitExceeded,
            SponsorRlResult::HourLimitExceeded
        );
        assert_ne!(
            SponsorRlResult::HourLimitExceeded,
            SponsorRlResult::DayLimitExceeded
        );
    }

    /// In-memory sliding-window simulator matching `SLIDING_WINDOW_LUA`
    /// (`ZREMRANGEBYSCORE key -inf window_start`, `ZCARD`, `count + weight > limit`, `ZADD`)
    /// and the exact 5-bucket `/sponsor` rate-limit sequence in
    /// `sponsor_rate_limit_middleware` + `check_global_sponsor_rate_limit`.
    #[derive(Default)]
    struct SponsorSlidingWindowSim {
        windows: std::collections::HashMap<String, Vec<f64>>,
    }

    impl SponsorSlidingWindowSim {
        fn check_and_record(
            &mut self,
            key: &str,
            window_start: f64,
            now: f64,
            limit: i64,
            weight: i64,
        ) -> WindowCheckResult {
            let entries = self.windows.entry(key.to_string()).or_default();
            entries.retain(|score| *score > window_start);
            if (entries.len() as i64) + weight > limit {
                return WindowCheckResult::Denied;
            }
            for _ in 0..weight {
                entries.push(now);
            }
            WindowCheckResult::Allowed
        }

        fn check_sponsor_request(
            &mut self,
            ip: &str,
            now: f64,
            config: &crate::types::SponsorRateLimitConfig,
        ) -> Option<Response> {
            let min_key = format!("rate:sponsor:ip:min:{ip}");
            let hr_key = format!("rate:sponsor:ip:hr:{ip}");
            if self.check_and_record(
                &min_key,
                now - SPONSOR_MIN_WINDOW_MS,
                now,
                config.per_minute,
                1,
            ) == WindowCheckResult::Denied
            {
                return Some(rate_limit_response(
                    "sponsor_ip_burst",
                    config.per_minute,
                    "min",
                    60,
                ));
            }
            if self.check_and_record(
                &hr_key,
                now - SPONSOR_HR_WINDOW_MS,
                now + 0.1,
                config.per_hour,
                1,
            ) == WindowCheckResult::Denied
            {
                return Some(rate_limit_response(
                    "sponsor_ip_sustained",
                    config.per_hour,
                    "hour",
                    300,
                ));
            }
            if self.check_and_record(
                SPONSOR_GLOBAL_MIN_KEY,
                now - SPONSOR_MIN_WINDOW_MS,
                now,
                config.global_per_minute,
                1,
            ) == WindowCheckResult::Denied
            {
                return Some(rate_limit_response(
                    "sponsor_global_burst",
                    config.global_per_minute,
                    "min",
                    60,
                ));
            }
            if self.check_and_record(
                SPONSOR_GLOBAL_HR_KEY,
                now - SPONSOR_HR_WINDOW_MS,
                now + 0.1,
                config.global_per_hour,
                1,
            ) == WindowCheckResult::Denied
            {
                return Some(rate_limit_response(
                    "sponsor_global_sustained",
                    config.global_per_hour,
                    "hour",
                    300,
                ));
            }
            if self.check_and_record(
                SPONSOR_GLOBAL_DAY_KEY,
                now - SPONSOR_DAY_WINDOW_MS,
                now + 0.2,
                config.global_per_day,
                1,
            ) == WindowCheckResult::Denied
            {
                return Some(rate_limit_response(
                    "sponsor_global_daily",
                    config.global_per_day,
                    "day",
                    3600,
                ));
            }
            None
        }
    }

    #[tokio::test]
    async fn sponsor_daily_global_cap_blocks_multi_ip_sustained_drain_across_hours() {
        // Reproduces GH #1031: 34 source IPs each stay inside
        // 10/min and 30/hr per IP, pacing 1,000 requests/hour across Hour 0
        // and Hour 1 (2,000 total). In Hour 2, even though every per-IP bucket
        // and the rolling 1-hour global bucket have expired, the 24-hour global
        // cap (`rate:sponsor:global:day`, default 2000) rejects request #2,001
        // with 429 (`layer: "sponsor_global_daily"`).
        let config = crate::types::SponsorRateLimitConfig::default();
        assert_eq!(config.per_minute, 10);
        assert_eq!(config.per_hour, 30);
        assert_eq!(config.global_per_minute, 100);
        assert_eq!(config.global_per_hour, 1000);
        assert_eq!(config.global_per_day, 2000);

        let mut sim = SponsorSlidingWindowSim::default();
        let t0 = 1_700_000_000_000.0;

        for hour in 0..2 {
            let hour_base = t0 + (hour as f64) * (SPONSOR_HR_WINDOW_MS + 1_000.0);
            let mut sent_in_hour = 0;

            // 30 waves separated by 61s so neither per-IP minute (10/min),
            // per-IP hour (30/hr), nor global minute (100/min) trips, while
            // 34 IPs × <=30/hr reaches the 1000/hr global ceiling.
            for wave in 0..30 {
                let wave_ts = hour_base + (wave as f64) * 61_000.0;
                for ip_idx in 0..34 {
                    if sent_in_hour >= 1000 {
                        break;
                    }
                    let ip = format!("203.0.113.{}", ip_idx + 1);
                    let denied = sim.check_sponsor_request(&ip, wave_ts + (ip_idx as f64), &config);
                    assert!(
                        denied.is_none(),
                        "request {} in hour {} from {} should be allowed",
                        sent_in_hour + 1,
                        hour,
                        ip
                    );
                    sent_in_hour += 1;
                }
            }
            assert_eq!(sent_in_hour, 1000);
        }

        // Hour 2: all per-IP buckets and `rate:sponsor:global:hr` are now empty,
        // and the attacker rotates to a brand-new 35th IP.
        let hour_2_ts = t0 + 2.0 * (SPONSOR_HR_WINDOW_MS + 1_000.0);
        let denied_resp = sim
            .check_sponsor_request("198.51.100.250", hour_2_ts, &config)
            .expect("2001st request within 24h must be rejected by daily global cap");

        assert_eq!(denied_resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(denied_resp.headers().get("retry-after").unwrap(), "3600");
        let body_bytes = axum::body::to_bytes(denied_resp.into_body(), 4096)
            .await
            .unwrap();
        let body_json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body_json["error"], "Rate limit exceeded");
        assert_eq!(body_json["layer"], "sponsor_global_daily");
        assert_eq!(body_json["limit"], "2000 weighted-requests/day");
        assert_eq!(body_json["retry_after_seconds"], 3600);

        // After the full 24h rolling window slides past Hour 0, sponsorship recovers.
        let next_day_ts = t0 + SPONSOR_DAY_WINDOW_MS + 1_000.0;
        assert!(
            sim.check_sponsor_request("198.51.100.250", next_day_ts, &config)
                .is_none(),
            "requests must be allowed again once the 24h sliding window advances past Hour 0"
        );
    }

    #[tokio::test]
    #[ignore = "requires TEST_REDIS_URL pointing to a real Redis instance"]
    async fn sponsor_global_daily_cap_denies_past_window_redis() {
        let redis_url = std::env::var("TEST_REDIS_URL")
            .expect("TEST_REDIS_URL must be set when running Redis integration tests");
        let client = redis::Client::open(redis_url).expect("valid TEST_REDIS_URL");
        let mut connection = client
            .get_multiplexed_async_connection()
            .await
            .expect("connect to test Redis");

        const DAILY_LIMIT: i64 = 15;
        let key = format!("{}:test:{}", SPONSOR_GLOBAL_DAY_KEY, Uuid::new_v4());
        let t0 = chrono::Utc::now().timestamp_millis() as f64;

        // Spread requests across 3 simulated hours within the same 24h window.
        for i in 0..DAILY_LIMIT {
            let now = t0 + (i / 5) as f64 * SPONSOR_HR_WINDOW_MS + (i as f64);
            let window_start = now - SPONSOR_DAY_WINDOW_MS;
            let res = check_and_record_window(
                &mut connection,
                &key,
                window_start,
                now,
                DAILY_LIMIT,
                1,
                SPONSOR_DAY_TTL_SECS,
            )
            .await
            .expect("Redis script failed");
            assert_eq!(res, WindowCheckResult::Allowed);
        }

        let hour_3_now = t0 + 3.0 * SPONSOR_HR_WINDOW_MS;
        let denied = check_and_record_window(
            &mut connection,
            &key,
            hour_3_now - SPONSOR_DAY_WINDOW_MS,
            hour_3_now,
            DAILY_LIMIT,
            1,
            SPONSOR_DAY_TTL_SECS,
        )
        .await
        .expect("Redis script failed");
        assert_eq!(denied, WindowCheckResult::Denied);

        let _: i64 = redis::cmd("DEL")
            .arg(&key)
            .query_async(&mut connection)
            .await
            .expect("clean test key");
    }

    // ---- GH #1050: per-tenant MCP bucket ----

    #[test]
    fn mcp_tenant_keys_are_per_tenant_and_mcp_scoped() {
        let (min_a, hr_a) = mcp_tenant_rate_keys("0xaa:11");
        let (min_b, hr_b) = mcp_tenant_rate_keys("0xbb:22");
        assert_eq!(min_a, "rate:mcp:tenant:min:0xaa:11");
        assert_eq!(hr_a, "rate:mcp:tenant:hr:0xaa:11");
        assert_ne!(min_a, min_b);
        assert_ne!(hr_a, hr_b);
        assert_ne!(min_a, MCP_GLOBAL_MIN_KEY);
        assert_ne!(min_a, MCP_PREAUTH_GLOBAL_MIN_KEY);
        assert_ne!(MCP_GLOBAL_MIN_KEY, MCP_PREAUTH_GLOBAL_MIN_KEY);
        assert_ne!(MCP_GLOBAL_HR_KEY, MCP_PREAUTH_GLOBAL_HR_KEY);
    }

    #[tokio::test]
    async fn mcp_preauth_ceiling_caps_rotating_invalid_legacy_delegates_while_isolating_tenant_quotas(
    ) {
        use std::collections::HashMap;
        use std::sync::Mutex;

        /// In-memory Redis ConnectionLike double that implements the exact
        /// sliding-window ZREMRANGEBYSCORE + ZCARD + ZADD Lua script used by
        /// `check_and_record_window`, so this test runs in every CI unit suite
        /// without requiring an external Redis daemon.
        #[derive(Clone, Default)]
        struct SlidingWindowMockRedis {
            sets: Arc<Mutex<HashMap<String, Vec<(f64, String)>>>>,
        }

        impl redis::aio::ConnectionLike for SlidingWindowMockRedis {
            fn req_packed_command<'a>(
                &'a mut self,
                cmd: &'a redis::Cmd,
            ) -> redis::RedisFuture<'a, redis::Value> {
                let sets = Arc::clone(&self.sets);
                let args: Vec<String> = cmd
                    .args_iter()
                    .map(|a| match a {
                        redis::Arg::Simple(bytes) => String::from_utf8_lossy(bytes).into_owned(),
                        redis::Arg::Cursor => "0".to_string(),
                    })
                    .collect();
                Box::pin(async move {
                    if args.first().map(String::as_str) == Some("ZREM") {
                        let key = &args[1];
                        let to_remove: std::collections::HashSet<&str> =
                            args[2..].iter().map(String::as_str).collect();
                        let mut guard = sets.lock().unwrap();
                        if let Some(entries) = guard.get_mut(key) {
                            let before_len = entries.len();
                            entries.retain(|(_, member)| !to_remove.contains(member.as_str()));
                            let removed = (before_len - entries.len()) as i64;
                            return Ok(redis::Value::Int(removed));
                        }
                        return Ok(redis::Value::Int(0));
                    }
                    // EVAL/EVALSHA <script_or_sha> 1 <key> <window_start> <now> <limit> <weight> <ttl> <request_id>
                    assert!(matches!(
                        args.first().map(String::as_str),
                        Some("EVAL" | "EVALSHA")
                    ));
                    let key = &args[3];
                    let window_start: f64 = args[4].parse().unwrap();
                    let now: f64 = args[5].parse().unwrap();
                    let limit: usize = args[6].parse().unwrap();
                    let weight: usize = args[7].parse().unwrap();
                    let member_base = &args[9];

                    let mut guard = sets.lock().unwrap();
                    let entries = guard.entry(key.clone()).or_default();
                    entries.retain(|(score, _)| *score > window_start);
                    if entries.len() + weight > limit {
                        return Ok(redis::Value::Int(0));
                    }
                    for i in 0..weight {
                        entries.push((now, format!("{member_base}:{i}")));
                    }
                    Ok(redis::Value::Int(1))
                })
            }

            fn req_packed_commands<'a>(
                &'a mut self,
                _cmd: &'a redis::Pipeline,
                _offset: usize,
                _count: usize,
            ) -> redis::RedisFuture<'a, Vec<redis::Value>> {
                Box::pin(async { Ok(Vec::new()) })
            }

            fn get_db(&self) -> i64 {
                0
            }
        }

        let mut redis = SlidingWindowMockRedis::default();
        let config = McpRateLimitConfig {
            per_minute: 20,
            per_hour: 100,
            tenant_per_minute: 5,
            tenant_per_hour: 50,
            global_per_minute: 12,
            global_per_hour: 120,
        };

        // 1. Tenant A and Tenant B have isolated post-auth per-tenant buckets:
        //    Tenant A sending 10 authenticated requests hits its own tenant_per_minute=5
        //    cap without exhausting Tenant B's 5-request quota or the post-auth global cap (12).
        let mut a_allowed = 0;
        let mut a_tenant_denied = 0;
        for _ in 0..10 {
            match check_mcp_tenant_windows(
                &mut redis,
                &config,
                "0xaaa:1111",
                (MCP_GLOBAL_MIN_KEY, MCP_GLOBAL_HR_KEY),
            )
            .await
            .unwrap()
            {
                None => a_allowed += 1,
                Some(McpTenantDenial::TenantBurst) => a_tenant_denied += 1,
                Some(other) => panic!("unexpected denial for tenant A: {other:?}"),
            }
        }
        assert_eq!(a_allowed, 5);
        assert_eq!(a_tenant_denied, 5);

        let mut b_allowed = 0;
        for _ in 0..5 {
            assert_eq!(
                check_mcp_tenant_windows(
                    &mut redis,
                    &config,
                    "0xbbb:2222",
                    (MCP_GLOBAL_MIN_KEY, MCP_GLOBAL_HR_KEY),
                )
                .await
                .unwrap(),
                None,
                "tenant B must retain its full per-tenant quota when tenant A is throttled"
            );
            b_allowed += 1;
        }
        assert_eq!(b_allowed, 5);

        // 2. Rotating invalid legacy delegate requests across distributed IPs
        //    are capped by `check_mcp_preauth_global_windows` BEFORE reaching
        //    `classify_and_resolve` / on-chain Sui fullnode checks.
        let mut preauth_admitted_to_fullnode = 0;
        let mut preauth_global_denied = 0;
        for i in 0..30 {
            let _rotated_delegate = format!("0xdeadbeef{i:04x}:{i:064x}");
            match check_mcp_preauth_global_windows(
                &mut redis,
                config.global_per_minute,
                config.global_per_hour,
                (MCP_PREAUTH_GLOBAL_MIN_KEY, MCP_PREAUTH_GLOBAL_HR_KEY),
            )
            .await
            .unwrap()
            {
                SponsorRlResult::Allowed => preauth_admitted_to_fullnode += 1,
                SponsorRlResult::MinuteLimitExceeded => preauth_global_denied += 1,
                other => panic!("unexpected pre-auth global result: {other:?}"),
            }
        }
        assert_eq!(
            preauth_admitted_to_fullnode, config.global_per_minute as usize,
            "pre-auth global ceiling must cap rotating uncached legacy delegate floods"
        );
        assert_eq!(
            preauth_global_denied,
            30 - config.global_per_minute as usize
        );

        // 3. Signed REST pre-auth admission (`check_signed_preauth_windows`):
        //    - An abusive IP sending unregistered delegate probes is capped at `per_minute`.
        //    - A legitimate caller on a different IP retains its full per-IP budget.
        let mut redis_signed = SlidingWindowMockRedis::default();
        let signed_cfg = McpRateLimitConfig {
            per_minute: 4,
            per_hour: 40,
            tenant_per_minute: 4,
            tenant_per_hour: 40,
            global_per_minute: 10,
            global_per_hour: 100,
        };
        let attacker_ip: std::net::IpAddr = "203.0.113.99".parse().unwrap();
        let legit_ip: std::net::IpAddr = "198.51.100.7".parse().unwrap();
        let mut attacker_admitted = 0;
        let mut attacker_denied = 0;
        for _ in 0..15 {
            match check_signed_preauth_windows(&mut redis_signed, &signed_cfg, Some(attacker_ip))
                .await
                .unwrap()
            {
                None => attacker_admitted += 1,
                Some(SignedPreauthDenial::IpBurst) => attacker_denied += 1,
                Some(other) => panic!("unexpected denial for attacker IP: {other:?}"),
            }
        }
        assert_eq!(attacker_admitted, 4);
        assert_eq!(attacker_denied, 11);

        for _ in 0..4 {
            assert_eq!(
                check_signed_preauth_windows(&mut redis_signed, &signed_cfg, Some(legit_ip))
                    .await
                    .unwrap(),
                None,
                "legitimate caller on separate IP must retain pre-auth admission capacity"
            );
        }

        // 4. Sustained hourly denial rolls back the just-recorded minute entry via ZREM
        //    so hourly rejections do not pollute the minute window.
        let mut redis_sustained = SlidingWindowMockRedis::default();
        let sustained_cfg = McpRateLimitConfig {
            per_minute: 5,
            per_hour: 2,
            ..signed_cfg
        };
        let sustained_ip: std::net::IpAddr = "198.51.100.42".parse().unwrap();
        assert_eq!(
            check_signed_preauth_windows(&mut redis_sustained, &sustained_cfg, Some(sustained_ip))
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            check_signed_preauth_windows(&mut redis_sustained, &sustained_cfg, Some(sustained_ip))
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            check_signed_preauth_windows(&mut redis_sustained, &sustained_cfg, Some(sustained_ip))
                .await
                .unwrap(),
            Some(SignedPreauthDenial::IpSustained)
        );
        let (min_key, hr_key) = signed_preauth_ip_rate_keys(sustained_ip);
        {
            let sets = redis_sustained.sets.lock().unwrap();
            assert_eq!(
                sets.get(&min_key).map(Vec::len),
                Some(2),
                "sustained denial must roll back its minute-window entry via ZREM"
            );
            assert_eq!(sets.get(&hr_key).map(Vec::len), Some(2));
        }

        // 5. Internal loopback callers (`ip: None`) skip external source-IP windows.
        let mut loopback_redis = SlidingWindowMockRedis::default();
        for _ in 0..15 {
            assert_eq!(
                check_signed_preauth_windows(&mut loopback_redis, &signed_cfg, None)
                    .await
                    .unwrap(),
                None,
                "loopback caller without source IP must be admitted immediately"
            );
        }
    }

    #[tokio::test]
    async fn mcp_tenant_denial_is_429_with_retry_after() {
        let config = McpRateLimitConfig::default();
        let resp = mcp_denial_response(&config, McpTenantDenial::TenantBurst);
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(resp.headers()["retry-after"], "60");
        let body = axum::body::to_bytes(resp.into_body(), 1 << 16)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["layer"], "mcp_tenant_burst");
        assert_eq!(json["limit"], "1000 weighted-requests/min");
        assert_eq!(json["retry_after_seconds"], 60);

        let resp = mcp_denial_response(&config, McpTenantDenial::TenantSustained);
        assert_eq!(resp.headers()["retry-after"], "300");
    }

    #[test]
    fn mcp_tenant_defaults_stay_below_global_caps() {
        let c = McpRateLimitConfig::default();
        assert!(c.tenant_per_minute < c.global_per_minute);
        assert!(c.tenant_per_hour < c.global_per_hour);
    }

    /// GH #1050 regression. Tenant A and tenant B send concurrently. A sends
    /// far more than its bucket; B stays inside its own. A must get
    /// `mcp_tenant_burst` denials, B must get none, and A's refused requests
    /// must not be recorded in the shared global window.
    ///
    /// Run with:
    /// TEST_REDIS_URL=redis://127.0.0.1:6379 \
    ///   cargo test mcp_tenant_a_exhausting_bucket_does_not_throttle_tenant_b -- --ignored
    #[tokio::test]
    #[ignore = "requires TEST_REDIS_URL pointing to a real Redis instance"]
    async fn mcp_tenant_a_exhausting_bucket_does_not_throttle_tenant_b() {
        let redis_url = std::env::var("TEST_REDIS_URL")
            .expect("TEST_REDIS_URL must be set when running Redis integration tests");
        let client = redis::Client::open(redis_url).expect("valid TEST_REDIS_URL");
        let connection = client
            .get_multiplexed_async_connection()
            .await
            .expect("connect to test Redis");

        let run = Uuid::new_v4();
        let tenant_a = format!("test-1050-{run}:a");
        let tenant_b = format!("test-1050-{run}:b");
        let global_min = format!("test:rate:mcp:global:min:{run}");
        let global_hr = format!("test:rate:mcp:global:hr:{run}");

        const TENANT_LIMIT: i64 = 10;
        const A_REQUESTS: usize = 200;
        const B_REQUESTS: usize = 10;
        let config = Arc::new(McpRateLimitConfig {
            per_minute: 2000,
            per_hour: 8000,
            tenant_per_minute: TENANT_LIMIT,
            tenant_per_hour: 1000,
            // Lower than A's request count: under the old shared bucket A
            // alone would fill it and B would be refused.
            global_per_minute: 50,
            global_per_hour: 5000,
        });

        let barrier = Arc::new(tokio::sync::Barrier::new(A_REQUESTS + B_REQUESTS + 1));
        let mut tasks = Vec::new();
        for i in 0..(A_REQUESTS + B_REQUESTS) {
            let mut conn = connection.clone();
            let tenant = if i % 21 == 20 && i / 21 < B_REQUESTS {
                tenant_b.clone()
            } else {
                tenant_a.clone()
            };
            let (gm, gh, cfg, bar) = (
                global_min.clone(),
                global_hr.clone(),
                config.clone(),
                barrier.clone(),
            );
            tasks.push(tokio::spawn(async move {
                bar.wait().await;
                let r = check_mcp_tenant_windows(&mut conn, &cfg, &tenant, (&gm, &gh))
                    .await
                    .expect("Redis script failed");
                (tenant, r)
            }));
        }
        barrier.wait().await;

        let (mut a_ok, mut a_denied, mut b_ok, mut b_denied) = (0, 0, 0, 0);
        for task in tasks {
            let (tenant, result) = task.await.expect("task panicked");
            match (tenant == tenant_b, result) {
                (false, None) => a_ok += 1,
                (false, Some(McpTenantDenial::TenantBurst)) => a_denied += 1,
                (false, Some(other)) => panic!("tenant A denied by {other:?}"),
                (true, None) => b_ok += 1,
                (true, Some(d)) => {
                    b_denied += 1;
                    eprintln!("tenant B denied by {d:?}");
                }
            }
        }
        eprintln!("#1050: A ok={a_ok} denied={a_denied}; B ok={b_ok} denied={b_denied}");
        assert_eq!(a_ok + a_denied, A_REQUESTS);
        assert_eq!(b_ok + b_denied, B_REQUESTS);
        assert_eq!(a_ok, TENANT_LIMIT as usize, "A gets exactly its own bucket");
        assert_eq!(b_denied, 0, "A exhausting its bucket must not throttle B");
        assert_eq!(b_ok, B_REQUESTS);

        let mut conn = connection.clone();
        let global_count: i64 = redis::cmd("ZCARD")
            .arg(&global_min)
            .query_async(&mut conn)
            .await
            .unwrap();
        assert_eq!(
            global_count,
            TENANT_LIMIT + B_REQUESTS as i64,
            "A's refused requests must not spend the global window"
        );

        // A is still refused afterwards, with the 429 + Retry-After shape.
        let denial =
            check_mcp_tenant_windows(&mut conn, &config, &tenant_a, (&global_min, &global_hr))
                .await
                .unwrap()
                .expect("A stays over its bucket");
        let resp = mcp_denial_response(&config, denial);
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(resp.headers()["retry-after"], "60");

        let (a_min, a_hr) = mcp_tenant_rate_keys(&tenant_a);
        let (b_min, b_hr) = mcp_tenant_rate_keys(&tenant_b);
        let _: i64 = redis::cmd("DEL")
            .arg(&[a_min, a_hr, b_min, b_hr, global_min, global_hr])
            .query_async(&mut conn)
            .await
            .unwrap();
    }

    // ---- GH #1002: later-layer denial must roll back earlier layers ----

    #[tokio::test]
    async fn account_burst_and_sustained_denials_roll_back_earlier_layers() {
        use std::collections::HashMap;
        use std::sync::Mutex;

        #[derive(Clone, Default)]
        struct RollbackMockRedis {
            sets: Arc<Mutex<HashMap<String, Vec<(f64, String)>>>>,
        }

        impl RollbackMockRedis {
            fn zcard(&self, key: &str) -> usize {
                self.sets
                    .lock()
                    .unwrap()
                    .get(key)
                    .map(|v| v.len())
                    .unwrap_or(0)
            }
        }

        impl redis::aio::ConnectionLike for RollbackMockRedis {
            fn req_packed_command<'a>(
                &'a mut self,
                cmd: &'a redis::Cmd,
            ) -> redis::RedisFuture<'a, redis::Value> {
                let sets = Arc::clone(&self.sets);
                let args: Vec<String> = cmd
                    .args_iter()
                    .map(|a| match a {
                        redis::Arg::Simple(bytes) => String::from_utf8_lossy(bytes).into_owned(),
                        redis::Arg::Cursor => "0".to_string(),
                    })
                    .collect();
                Box::pin(async move {
                    match args.first().map(String::as_str) {
                        Some("EVAL" | "EVALSHA") => {
                            let key = &args[3];
                            let window_start: f64 = args[4].parse().unwrap();
                            let now: f64 = args[5].parse().unwrap();
                            let limit: usize = args[6].parse().unwrap();
                            let weight: usize = args[7].parse().unwrap();
                            let member_base = &args[9];

                            let mut guard = sets.lock().unwrap();
                            let entries = guard.entry(key.clone()).or_default();
                            entries.retain(|(score, _)| *score > window_start);
                            if entries.len() + weight > limit {
                                return Ok(redis::Value::Int(0));
                            }
                            for i in 0..weight {
                                entries.push((now, format!("{member_base}:{i}")));
                            }
                            Ok(redis::Value::Int(1))
                        }
                        Some("ZREM") => {
                            let key = &args[1];
                            let members_to_remove = &args[2..];
                            let mut guard = sets.lock().unwrap();
                            let mut removed = 0i64;
                            if let Some(entries) = guard.get_mut(key) {
                                let before = entries.len();
                                entries
                                    .retain(|(_, m)| !members_to_remove.iter().any(|rm| rm == m));
                                removed = (before - entries.len()) as i64;
                            }
                            Ok(redis::Value::Int(removed))
                        }
                        other => panic!("unexpected Redis command: {other:?}"),
                    }
                })
            }

            fn req_packed_commands<'a>(
                &'a mut self,
                _cmd: &'a redis::Pipeline,
                _offset: usize,
                _count: usize,
            ) -> redis::RedisFuture<'a, Vec<redis::Value>> {
                Box::pin(async { Ok(Vec::new()) })
            }

            fn get_db(&self) -> i64 {
                0
            }
        }

        // Case 1 (exact GH #1002 reproducer): delegate-key budget = 10, account burst = 1.
        // Request 1 is allowed; Request 2 is denied at Layer 2 (`AccountBurst`).
        // `ZCARD rate:dk:<public_key>` must remain 1 (not 2), and repeated retries in the
        // same window must keep reporting `AccountBurst` rather than draining `delegate_key`.
        let mut redis = RollbackMockRedis::default();
        let config = RateLimitConfig {
            max_requests_per_delegate_key: 10,
            max_requests_per_minute: 1,
            max_requests_per_hour: 500,
            ..RateLimitConfig::default()
        };
        let dk_key = "rate:dk:0xdelegate_pk_1002";
        let burst_key = "rate:0xowner_1002";
        let hourly_key = "rate:hr:0xowner_1002";
        let now = 1_700_000_000_000.0;

        let first = check_write_rate_limit_windows(
            &mut redis, dk_key, burst_key, hourly_key, now, &config, 1,
        )
        .await
        .unwrap();
        assert_eq!(first, None, "first request must be allowed by all 3 layers");
        assert_eq!(redis.zcard(dk_key), 1);
        assert_eq!(redis.zcard(burst_key), 1);
        assert_eq!(redis.zcard(hourly_key), 1);

        for attempt in 0..15 {
            let second = check_write_rate_limit_windows(
                &mut redis,
                dk_key,
                burst_key,
                hourly_key,
                now + ((attempt + 1) as f64) * 10.0,
                &config,
                1,
            )
            .await
            .unwrap();
            assert_eq!(
                second,
                Some(WriteRateLimitDenial::AccountBurst),
                "attempt {} must be denied by AccountBurst, never misattributed to DelegateKey",
                attempt + 2
            );
            assert_eq!(
                redis.zcard(dk_key),
                1,
                "AccountBurst denial must roll back the delegate-key ZSET entry"
            );
            assert_eq!(redis.zcard(burst_key), 1);
            assert_eq!(redis.zcard(hourly_key), 1);
        }

        // Case 2: Multi-weight endpoint (`weight = 5`, e.g. `/api/remember`) denied at Layer 3
        // (`AccountSustained`) rolls back all 5 weighted members in both Layer 1 (`dk_key`)
        // and Layer 2 (`burst_key`).
        let mut redis_sustained = RollbackMockRedis::default();
        let sustained_config = RateLimitConfig {
            max_requests_per_delegate_key: 30,
            max_requests_per_minute: 60,
            max_requests_per_hour: 5,
            ..RateLimitConfig::default()
        };
        let first_heavy = check_write_rate_limit_windows(
            &mut redis_sustained,
            dk_key,
            burst_key,
            hourly_key,
            now,
            &sustained_config,
            5,
        )
        .await
        .unwrap();
        assert_eq!(first_heavy, None);
        assert_eq!(redis_sustained.zcard(dk_key), 5);
        assert_eq!(redis_sustained.zcard(burst_key), 5);
        assert_eq!(redis_sustained.zcard(hourly_key), 5);

        let second_heavy = check_write_rate_limit_windows(
            &mut redis_sustained,
            dk_key,
            burst_key,
            hourly_key,
            now + 100.0,
            &sustained_config,
            5,
        )
        .await
        .unwrap();
        assert_eq!(second_heavy, Some(WriteRateLimitDenial::AccountSustained));
        assert_eq!(
            redis_sustained.zcard(dk_key),
            5,
            "AccountSustained denial must roll back all 5 weighted members from rate:dk:*"
        );
        assert_eq!(
            redis_sustained.zcard(burst_key),
            5,
            "AccountSustained denial must roll back all 5 weighted members from rate:*"
        );
        assert_eq!(redis_sustained.zcard(hourly_key), 5);
    }

    #[tokio::test]
    #[ignore = "requires TEST_REDIS_URL pointing to a real Redis instance"]
    async fn account_burst_denial_does_not_spend_delegate_key_budget_redis() {
        let redis_url = std::env::var("TEST_REDIS_URL")
            .expect("TEST_REDIS_URL must be set when running Redis integration tests");
        let client = redis::Client::open(redis_url).expect("valid TEST_REDIS_URL");
        let mut conn = client
            .get_multiplexed_async_connection()
            .await
            .expect("connect to test Redis");

        let run = Uuid::new_v4();
        let dk_key = format!("test:rate:dk:{run}");
        let burst_key = format!("test:rate:{run}");
        let hourly_key = format!("test:rate:hr:{run}");
        let now = chrono::Utc::now().timestamp_millis() as f64;

        let config = RateLimitConfig {
            max_requests_per_delegate_key: 10,
            max_requests_per_minute: 1,
            max_requests_per_hour: 500,
            ..RateLimitConfig::default()
        };

        assert_eq!(
            check_write_rate_limit_windows(
                &mut conn,
                &dk_key,
                &burst_key,
                &hourly_key,
                now,
                &config,
                1
            )
            .await
            .unwrap(),
            None
        );
        assert_eq!(
            check_write_rate_limit_windows(
                &mut conn,
                &dk_key,
                &burst_key,
                &hourly_key,
                now + 10.0,
                &config,
                1,
            )
            .await
            .unwrap(),
            Some(WriteRateLimitDenial::AccountBurst)
        );

        let dk_count: i64 = redis::cmd("ZCARD")
            .arg(&dk_key)
            .query_async(&mut conn)
            .await
            .unwrap();
        assert_eq!(
            dk_count, 1,
            "denied request at account_burst must not remain recorded in rate:dk:<public_key>"
        );

        let _: i64 = redis::cmd("DEL")
            .arg(&[&dk_key, &burst_key, &hourly_key])
            .query_async(&mut conn)
            .await
            .unwrap();
    }

    #[test]
    fn delegate_key_charge_split_for_bulk_is_disjoint_and_bounded() {
        let base = DelegateKeyRateLimitCharge {
            request_id: "req-bulk".into(),
            public_key: "pk-1".into(),
            owner: "0xowner".into(),
            weight: 10,
            member_offset: 0,
            charged_in_fallback: false,
            extra_charge: None,
        };

        // 3 pending out of 3 requested: [4, 3, 3] covering 0..10 with no overlap.
        let slices3 = base.split_for_bulk(3, 3);
        assert_eq!(slices3.len(), 3);
        let ranges3: Vec<(i64, i64)> = slices3
            .into_iter()
            .map(|s| {
                let s = s.expect("non-empty slice");
                (s.member_offset, s.member_offset + s.weight)
            })
            .collect();
        assert_eq!(ranges3, vec![(0, 4), (4, 7), (7, 10)]);

        // 20 pending out of 20 requested (> weight 10): first 10 get 1 each, rest None.
        let slices20 = base.split_for_bulk(20, 20);
        assert_eq!(slices20.len(), 20);
        let non_empty: Vec<(i64, i64)> = slices20
            .iter()
            .filter_map(|s| s.as_ref().map(|c| (c.member_offset, c.weight)))
            .collect();
        assert_eq!(non_empty.len(), 10);
        assert_eq!(non_empty.iter().map(|(_, w)| *w).sum::<i64>(), 10);
        assert!(slices20[10..].iter().all(|s| s.is_none()));

        // Partial idempotent collapse: 2 pending out of 10 requested -> refundable share is 2 (not 10).
        let collapsed = base.split_for_bulk(10, 2);
        let collapsed_ranges: Vec<(i64, i64)> = collapsed
            .into_iter()
            .map(|s| {
                let s = s.expect("slice");
                (s.member_offset, s.weight)
            })
            .collect();
        assert_eq!(collapsed_ranges, vec![(0, 1), (1, 1)]);

        // 1 pending out of 20 requested -> refundable share is clamped to at least 1.
        let tiny = base.split_for_bulk(20, 1);
        assert_eq!(tiny.len(), 1);
        let only = tiny[0].as_ref().expect("single slice");
        assert_eq!((only.member_offset, only.weight), (0, 1));

        // 0 pending -> empty.
        assert!(base.split_for_bulk(5, 0).is_empty());

        // Out-of-bounds and overflowing slices rejected.
        assert!(base.slice(-1, 1).is_none());
        assert!(base.slice(0, 0).is_none());
        assert!(base.slice(8, 3).is_none());
        let overflow_charge = DelegateKeyRateLimitCharge {
            request_id: "req-overflow".into(),
            public_key: "pk-1".into(),
            owner: "0xowner".into(),
            weight: 10,
            member_offset: i64::MAX - 2,
            charged_in_fallback: false,
            extra_charge: None,
        };
        assert!(overflow_charge.slice(0, 5).is_none());

        // combine pairs distinct request_ids without losing either charge.
        let combined = DelegateKeyRateLimitCharge::combine(
            base.slice(0, 1),
            Some(DelegateKeyRateLimitCharge {
                request_id: "req-base".into(),
                public_key: "pk-1".into(),
                owner: "0xowner".into(),
                weight: 5,
                member_offset: 0,
                charged_in_fallback: true,
                extra_charge: None,
            }),
        )
        .expect("combined");
        assert_eq!(combined.request_id, "req-bulk");
        assert_eq!(combined.weight, 1);
        assert!(!combined.charged_in_fallback);
        let companion = combined.extra_charge.as_deref().expect("extra_charge");
        assert_eq!(companion.request_id, "req-base");
        assert_eq!(companion.weight, 5);
        assert!(companion.charged_in_fallback);
    }

    #[test]
    fn fallback_sliding_window_prevents_refill_double_crediting() {
        // Reproduces the TokenBucket double-credit bypass:
        // dk=30/min: spend 30 at t=0, attempt to spend 27 at t=55s, then fail
        // t=0 jobs at t=55s and spend at t=55.1s. Under a true 60s sliding
        // window, t=55s MUST stay denied until the t=0 entries expire or refund,
        // and refunding restores at most 30 total succeeding units (never 57).
        let mut fallback = InMemoryFallback::default();
        let dk_key = "rate:dk:pk-sliding";
        let t0 = std::time::Instant::now();

        for i in 0..3 {
            assert!(fallback.can_consume_delegate_key_at(dk_key, 10, 30, t0));
            fallback.consume_delegate_key_at(dk_key, &format!("req-{i}"), 10, true, t0);
        }
        assert!(!fallback.can_consume_delegate_key_at(dk_key, 1, 30, t0));

        let t55 = t0 + Duration::from_secs(55);
        // At t=55s, the t=0 entries are still in the 60s window: 27 (or even 1) MUST be denied.
        assert!(
            !fallback.can_consume_delegate_key_at(dk_key, 27, 30, t55),
            "in-window entries must still occupy full capacity at t=55s"
        );
        assert!(!fallback.can_consume_delegate_key_at(dk_key, 1, 30, t55));

        // Failing all three t=0 jobs at t=55s frees their 30 active slots.
        for i in 0..3 {
            assert_eq!(
                fallback.refund_delegate_key_charge_at(dk_key, &format!("req-{i}"), 0, 10, t55),
                10
            );
        }

        // At t=55.1s, exactly 30 units are available — never 31 or 57.
        let t55_1 = t0 + Duration::from_millis(55_100);
        assert!(fallback.can_consume_delegate_key_at(dk_key, 30, 30, t55_1));
        assert!(!fallback.can_consume_delegate_key_at(dk_key, 31, 30, t55_1));
        fallback.consume_delegate_key_at(dk_key, "req-after", 30, true, t55_1);
        assert!(!fallback.can_consume_delegate_key_at(dk_key, 1, 30, t55_1));
    }

    #[test]
    fn fallback_refund_respects_lowered_live_limit_and_is_idempotent() {
        let mut fallback = InMemoryFallback::default();
        let dk_key = "rate:dk:pk-fallback";
        let t0 = std::time::Instant::now();

        // Consume 10 out of capacity 30 and record the same-process charge.
        assert!(fallback.can_consume_delegate_key_at(dk_key, 10, 30, t0));
        fallback.consume_delegate_key_at(dk_key, "req-1", 10, true, t0);

        // Refund disjoint slice [0..4) -> 4 active slots removed (6 remain active).
        assert_eq!(
            fallback.refund_delegate_key_charge_at(dk_key, "req-1", 0, 4, t0),
            4
        );
        // Repeating the exact same slice is a no-op.
        assert_eq!(
            fallback.refund_delegate_key_charge_at(dk_key, "req-1", 0, 4, t0),
            0
        );

        // Owner policy drops live limit from 30 to 12: with 6 active slots, at
        // most 6 more fit (7 denied).
        assert!(fallback.can_consume_delegate_key_at(dk_key, 6, 12, t0));
        assert!(!fallback.can_consume_delegate_key_at(dk_key, 7, 12, t0));

        // Refunding remaining [4..10) leaves 0 active slots -> live limit 12
        // still strictly enforced (12 allowed, 13 denied).
        assert_eq!(
            fallback.refund_delegate_key_charge_at(dk_key, "req-1", 4, 6, t0),
            6
        );
        assert!(!fallback.can_consume_delegate_key_at(dk_key, 13, 12, t0));
        assert!(fallback.can_consume_delegate_key_at(dk_key, 12, 12, t0));
    }

    #[test]
    fn fallback_refund_rejects_untracked_and_expired_charges() {
        let mut fallback = InMemoryFallback::default();
        let dk_key = "rate:dk:pk-untracked";
        let t0 = std::time::Instant::now();

        assert!(fallback.can_consume_delegate_key_at(dk_key, 5, 10, t0));
        // Non-refundable route (track_for_refund = false) occupies window capacity
        // but cannot be refunded.
        fallback.consume_delegate_key_at(dk_key, "poll-req", 5, false, t0);
        assert_eq!(
            fallback.refund_delegate_key_charge_at(dk_key, "poll-req", 0, 5, t0),
            0
        );
        assert_eq!(
            fallback.refund_delegate_key_charge_at(dk_key, "redis-req", 0, 5, t0),
            0
        );
        // All 5 non-refundable slots still occupy capacity.
        assert!(fallback.can_consume_delegate_key_at(dk_key, 5, 10, t0));
        assert!(!fallback.can_consume_delegate_key_at(dk_key, 6, 10, t0));

        // Tracked charge that expires (>60s old) must not refund and must be evicted.
        fallback.consume_delegate_key_at(dk_key, "expired-req", 5, true, t0);
        let t61 = t0 + Duration::from_secs(61);
        assert_eq!(
            fallback.refund_delegate_key_charge_at(dk_key, "expired-req", 0, 5, t61),
            0
        );
        assert!(!fallback.dk_windows.contains_key(dk_key));
        assert_eq!(fallback.tracked_refundable_charges, 0);
    }

    #[test]
    fn non_refundable_routes_do_not_starve_fallback_charge_tracking() {
        // Verify refundable path gating matches only the 4 refundable write endpoints.
        for path in [
            "/api/remember",
            "/api/remember/",
            "/api/remember/bulk",
            "/api/remember/manual",
            "/api/analyze",
            "/api/anal%79ze/",
        ] {
            assert!(
                is_refundable_write_path(path),
                "expected refundable write path: {path}"
            );
            let normalized = normalize_rate_limit_path(path);
            assert!(
                is_refundable_write_request(&axum::http::Method::POST, &normalized),
                "expected POST refundable write: {path}"
            );
            assert!(
                !is_refundable_write_request(&axum::http::Method::GET, &normalized),
                "GET on write path must NOT occupy fallback refund tracking: {path}"
            );
        }
        for path in [
            "/api/remember/job-123",
            "/api/remember/bulk/status",
            "/api/recall",
            "/api/recall/manual",
            "/api/ask",
            "/api/embed",
            "/api/restore",
            "/api/forget",
            "/v1/owners/0x1/memories",
        ] {
            assert!(
                !is_refundable_write_path(path),
                "expected non-refundable read/poll path: {path}"
            );
        }

        // Flood >MAX_TRACKED_FALLBACK_CHARGES non-refundable read/poll requests
        // across many keys; tracked_refundable_charges must stay 0 so a real
        // write still records and refunds cleanly.
        let mut fallback = InMemoryFallback::default();
        let t0 = std::time::Instant::now();
        for i in 0..(MAX_TRACKED_FALLBACK_CHARGES + 100) {
            let poll_key = format!("rate:dk:poll-key-{}", i % 512);
            fallback.consume_delegate_key_at(&poll_key, &format!("poll-{i}"), 1, false, t0);
        }
        assert_eq!(fallback.tracked_refundable_charges, 0);

        let write_key = "rate:dk:writer";
        fallback.consume_delegate_key_at(write_key, "write-req", 5, true, t0);
        assert_eq!(fallback.tracked_refundable_charges, 1);
        assert_eq!(
            fallback.refund_delegate_key_charge_at(write_key, "write-req", 0, 5, t0),
            5
        );
        assert_eq!(fallback.tracked_refundable_charges, 0);
    }

    #[tokio::test]
    async fn rollback_window_entries_range_restores_only_delegate_key_slice_and_is_idempotent() {
        use std::collections::HashMap;
        use std::sync::{Arc as StdArc, Mutex};

        #[derive(Clone, Default)]
        struct RangeMockRedis {
            sets: StdArc<Mutex<HashMap<String, Vec<(f64, String)>>>>,
        }

        impl RangeMockRedis {
            fn zcard(&self, key: &str) -> usize {
                self.sets
                    .lock()
                    .unwrap()
                    .get(key)
                    .map_or(0, std::vec::Vec::len)
            }
        }

        impl redis::aio::ConnectionLike for RangeMockRedis {
            fn req_packed_command<'a>(
                &'a mut self,
                cmd: &'a redis::Cmd,
            ) -> redis::RedisFuture<'a, redis::Value> {
                let sets = self.sets.clone();
                let args: Vec<String> = cmd
                    .args_iter()
                    .map(|a| match a {
                        redis::Arg::Simple(bytes) => String::from_utf8_lossy(bytes).into_owned(),
                        redis::Arg::Cursor => "0".to_string(),
                    })
                    .collect();
                Box::pin(async move {
                    match args.first().map(String::as_str) {
                        Some("EVAL" | "EVALSHA") => {
                            let key = &args[3];
                            let window_start: f64 = args[4].parse().unwrap();
                            let now: f64 = args[5].parse().unwrap();
                            let limit: usize = args[6].parse().unwrap();
                            let weight: usize = args[7].parse().unwrap();
                            let member_base = &args[9];

                            let mut guard = sets.lock().unwrap();
                            let entries = guard.entry(key.clone()).or_default();
                            entries.retain(|(score, _)| *score > window_start);
                            if entries.len() + weight > limit {
                                return Ok(redis::Value::Int(0));
                            }
                            for i in 0..weight {
                                entries.push((now, format!("{member_base}:{i}")));
                            }
                            Ok(redis::Value::Int(1))
                        }
                        Some("ZREM") => {
                            let key = &args[1];
                            let members_to_remove = &args[2..];
                            let mut guard = sets.lock().unwrap();
                            let mut removed = 0i64;
                            if let Some(entries) = guard.get_mut(key) {
                                let before = entries.len();
                                entries
                                    .retain(|(_, m)| !members_to_remove.iter().any(|rm| rm == m));
                                removed = (before - entries.len()) as i64;
                            }
                            Ok(redis::Value::Int(removed))
                        }
                        other => panic!("unexpected Redis command: {other:?}"),
                    }
                })
            }

            fn req_packed_commands<'a>(
                &'a mut self,
                _cmd: &'a redis::Pipeline,
                _offset: usize,
                _count: usize,
            ) -> redis::RedisFuture<'a, Vec<redis::Value>> {
                Box::pin(async { Ok(Vec::new()) })
            }

            fn get_db(&self) -> i64 {
                0
            }
        }

        let mut redis = RangeMockRedis::default();
        let config = RateLimitConfig {
            max_requests_per_delegate_key: 10,
            max_requests_per_minute: 60,
            max_requests_per_hour: 500,
            ..RateLimitConfig::default()
        };
        let dk_key = "rate:dk:pk-refund-mock";
        let burst_key = "rate:0xowner-refund-mock";
        let hourly_key = "rate:hr:0xowner-refund-mock";
        let now = 1_700_000_000_000.0;

        assert_eq!(
            check_write_rate_limit_windows_with_id(
                &mut redis, dk_key, burst_key, hourly_key, now, &config, 5, "req-1",
            )
            .await
            .unwrap(),
            None
        );
        assert_eq!(
            check_write_rate_limit_windows_with_id(
                &mut redis,
                dk_key,
                burst_key,
                hourly_key,
                now + 5.0,
                &config,
                5,
                "req-2",
            )
            .await
            .unwrap(),
            None
        );
        assert_eq!(
            check_write_rate_limit_windows_with_id(
                &mut redis,
                dk_key,
                burst_key,
                hourly_key,
                now + 10.0,
                &config,
                5,
                "req-3-denied",
            )
            .await
            .unwrap(),
            Some(WriteRateLimitDenial::DelegateKey)
        );

        // Refund a disjoint sub-slice [2..5) of req-2 (3 units) -> only dk_key shrinks.
        assert_eq!(
            rollback_window_entries_range(&mut redis, dk_key, "req-2", 2, 3)
                .await
                .unwrap(),
            3
        );
        assert_eq!(redis.zcard(dk_key), 7);
        assert_eq!(redis.zcard(burst_key), 10);
        assert_eq!(redis.zcard(hourly_key), 10);

        // Duplicate rollback of the same slice is a strict no-op.
        assert_eq!(
            rollback_window_entries_range(&mut redis, dk_key, "req-2", 2, 3)
                .await
                .unwrap(),
            0
        );
        assert_eq!(redis.zcard(dk_key), 7);

        // Refund remaining [0..2) -> 2 units removed; next weight-5 request passes.
        assert_eq!(
            rollback_window_entries_range(&mut redis, dk_key, "req-2", 0, 2)
                .await
                .unwrap(),
            2
        );
        assert_eq!(redis.zcard(dk_key), 5);
        assert_eq!(
            check_write_rate_limit_windows_with_id(
                &mut redis,
                dk_key,
                burst_key,
                hourly_key,
                now + 20.0,
                &config,
                5,
                "req-3-retry",
            )
            .await
            .unwrap(),
            None
        );
    }

    #[tokio::test]
    #[ignore = "requires TEST_REDIS_URL pointing to a real Redis instance"]
    async fn delegate_key_refund_restores_only_delegate_key_window_and_is_idempotent_redis() {
        let redis_url = std::env::var("TEST_REDIS_URL")
            .expect("TEST_REDIS_URL must be set when running Redis integration tests");
        let client = redis::Client::open(redis_url).expect("valid TEST_REDIS_URL");
        let mut conn = client
            .get_multiplexed_async_connection()
            .await
            .expect("connect to test Redis");

        let run = Uuid::new_v4();
        let dk_key = format!("test:refund:dk:{run}");
        let burst_key = format!("test:refund:burst:{run}");
        let hourly_key = format!("test:refund:hr:{run}");
        let now = chrono::Utc::now().timestamp_millis() as f64;
        let config = RateLimitConfig {
            max_requests_per_delegate_key: 10,
            max_requests_per_minute: 60,
            max_requests_per_hour: 500,
            ..RateLimitConfig::default()
        };

        // Two weight-5 requests fill the 10/min delegate-key budget.
        assert_eq!(
            check_write_rate_limit_windows_with_id(
                &mut conn,
                &dk_key,
                &burst_key,
                &hourly_key,
                now,
                &config,
                5,
                "req-a",
            )
            .await
            .unwrap(),
            None
        );
        assert_eq!(
            check_write_rate_limit_windows_with_id(
                &mut conn,
                &dk_key,
                &burst_key,
                &hourly_key,
                now + 10.0,
                &config,
                5,
                "req-b",
            )
            .await
            .unwrap(),
            None
        );
        assert_eq!(
            check_write_rate_limit_windows_with_id(
                &mut conn,
                &dk_key,
                &burst_key,
                &hourly_key,
                now + 20.0,
                &config,
                5,
                "req-c-denied",
            )
            .await
            .unwrap(),
            Some(WriteRateLimitDenial::DelegateKey)
        );

        // Refund req-b's delegate-key slice [0..5) -> removes 5 from dk_key ONLY.
        let removed = rollback_window_entries_range(&mut conn, &dk_key, "req-b", 0, 5)
            .await
            .unwrap();
        assert_eq!(removed, 5);

        let dk_count: i64 = redis::cmd("ZCARD")
            .arg(&dk_key)
            .query_async(&mut conn)
            .await
            .unwrap();
        let burst_count: i64 = redis::cmd("ZCARD")
            .arg(&burst_key)
            .query_async(&mut conn)
            .await
            .unwrap();
        let hr_count: i64 = redis::cmd("ZCARD")
            .arg(&hourly_key)
            .query_async(&mut conn)
            .await
            .unwrap();
        assert_eq!(dk_count, 5, "delegate-key bucket must drop from 10 to 5");
        assert_eq!(burst_count, 10, "account-burst bucket must stay untouched");
        assert_eq!(hr_count, 10, "account-hourly bucket must stay untouched");

        // Second refund of req-b is a strict no-op.
        assert_eq!(
            rollback_window_entries_range(&mut conn, &dk_key, "req-b", 0, 5)
                .await
                .unwrap(),
            0
        );

        // Next weight-5 request now succeeds using the restored delegate-key budget.
        assert_eq!(
            check_write_rate_limit_windows_with_id(
                &mut conn,
                &dk_key,
                &burst_key,
                &hourly_key,
                now + 30.0,
                &config,
                5,
                "req-c-retry",
            )
            .await
            .unwrap(),
            None
        );

        // Disjoint bulk slice rollback removes only the targeted member slice.
        let bulk_key = format!("test:refund:bulk:{run}");
        assert_eq!(
            check_and_record_window_with_id(
                &mut conn,
                &bulk_key,
                now - 60_000.0,
                now,
                30,
                10,
                120,
                "bulk-req",
            )
            .await
            .unwrap(),
            WindowCheckResult::Allowed
        );
        assert_eq!(
            rollback_window_entries_range(&mut conn, &bulk_key, "bulk-req", 4, 3)
                .await
                .unwrap(),
            3
        );
        let bulk_remaining: i64 = redis::cmd("ZCARD")
            .arg(&bulk_key)
            .query_async(&mut conn)
            .await
            .unwrap();
        assert_eq!(bulk_remaining, 7);

        // Expired entries pruned by a later window check are no-ops on refund.
        assert_eq!(
            check_and_record_window_with_id(
                &mut conn,
                &bulk_key,
                now + 61_000.0 - 60_000.0,
                now + 61_000.0,
                30,
                1,
                120,
                "fresh-req",
            )
            .await
            .unwrap(),
            WindowCheckResult::Allowed
        );
        assert_eq!(
            rollback_window_entries_range(&mut conn, &bulk_key, "bulk-req", 0, 4)
                .await
                .unwrap(),
            0,
            "expired bulk members must not refund into the new window"
        );

        let _: i64 = redis::cmd("DEL")
            .arg(&[&dk_key, &burst_key, &hourly_key, &bulk_key])
            .query_async(&mut conn)
            .await
            .unwrap();
    }
}

#[cfg(test)]
mod owner_policy_tests {
    use super::*;
    use crate::owner_rate_limits::OwnerRateLimit;
    #[test]
    fn override_and_expiry_preserve_other_limits() {
        let defaults = RateLimitConfig::default();
        let now = chrono::Utc::now();
        let mut policy = OwnerRateLimit {
            requests_per_minute: 180,
            requests_per_hour: 1500,
            delegate_key_per_minute: 90,
            expires_at: Some(now + chrono::Duration::minutes(1)),
        };
        let effective = effective_owner_budgets(&defaults, Some(&policy), now);
        assert_eq!(effective.max_requests_per_minute, 180);
        assert_eq!(effective.max_requests_per_hour, 1500);
        assert_eq!(effective.max_requests_per_delegate_key, 90);
        policy.expires_at = Some(now);
        assert_eq!(
            effective_owner_budgets(&defaults, Some(&policy), now).max_requests_per_minute,
            defaults.max_requests_per_minute
        );
        assert_eq!(
            effective_owner_budgets(&defaults, None, now).max_requests_per_hour,
            defaults.max_requests_per_hour
        );
    }
}
