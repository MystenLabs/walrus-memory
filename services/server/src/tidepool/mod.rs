//! Embedded Tidepool knowledge-graph engine (WALM-1148 Shape B).
//!
//! Wraps the Tidepool crates (`tidepool-memory`, `tidepool-knowledge`,
//! `tidepool-compiler`, `tidepool-query`, `tidepool-schema`) behind an
//! optional `tidepool` Cargo feature with zero modifications to Tidepool core.

pub mod brain;
pub mod checkpoint;
pub mod compact;
pub mod encoder;
pub mod extractor;
pub mod pool;
pub mod provenance;
pub mod registry;
pub mod scheduler;
pub mod service;
pub mod transport;

use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::types::AppError;

pub use brain::{ImportedBrain, PublishedBrain};
pub use checkpoint::{CheckpointSummary, HydrationSummary};
pub use compact::CompactionSummary;
pub use encoder::BridgeEncoder;
pub use pool::TidepoolStorePool;
pub use provenance::{FetchedProvenance, OffloadedProvenance};
pub use registry::{
    CheckpointRecord, ProvenanceBlobRecord, PublishedBrainRecord, TidepoolWalrusRegistry,
};
pub use scheduler::FlushSummary;
pub use service::TidepoolService;
pub use transport::{
    DownloadedBlob, InMemoryWalrusTransport, SidecarWalrusTransport, UploadedBlob,
    WalrusBlobTransport,
};

/// Embedding backend for Tidepool's synchronous `Encoder` trait.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncoderKind {
    /// Deterministic hashed character trigrams (zero external calls).
    #[default]
    HashedTrigrams,
    /// Pre-embedded OpenAI-compatible vectors bridged synchronously via `BridgeEncoder`.
    CachedOpenAi,
}

impl EncoderKind {
    /// Parse from an environment variable (`"trigrams"` or `"openai"`).
    pub fn parse_env(raw: &str) -> Result<Self, AppError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "trigrams" | "hashed_trigrams" => Ok(Self::HashedTrigrams),
            "openai" | "cached_openai" => Ok(Self::CachedOpenAi),
            other => Err(AppError::BadRequest(format!(
                "invalid Tidepool encoder kind {other:?}; expected \"trigrams\" or \"openai\""
            ))),
        }
    }
}

/// Text-entry ranking mode passed to `tidepool_query::recall::with_ranking`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RankingKind {
    /// Dense embedding cosine similarity only.
    Dense,
    /// Reciprocal-rank fusion of dense cosine similarity and BM25.
    #[default]
    Hybrid,
}

impl RankingKind {
    /// Parse from an environment variable (`"dense"` or `"hybrid"`).
    pub fn parse_env(raw: &str) -> Result<Self, AppError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "dense" => Ok(Self::Dense),
            "hybrid" => Ok(Self::Hybrid),
            other => Err(AppError::BadRequest(format!(
                "invalid Tidepool ranking kind {other:?}; expected \"dense\" or \"hybrid\""
            ))),
        }
    }

    /// Convert to Tidepool's query ranking enum.
    pub fn to_tidepool(self) -> tidepool_query::hybrid::Ranking {
        match self {
            Self::Dense => tidepool_query::hybrid::Ranking::Dense,
            Self::Hybrid => tidepool_query::hybrid::Ranking::Hybrid,
        }
    }
}

/// Extraction schema strategy when Tidepool unified extraction is enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtractMode {
    /// Minimal 1-pass JSON (`facts` with optional `supersedes`/`qualifies`) compiled in Rust.
    #[default]
    Unified,
    /// Full 1-pass LLM-derived graph (`entities`, `facts`, temporal `valid`, and typed `edges`
    /// across all 12 non-destructive Tidepool kinds + guarded `supersedes` on verified prior facts).
    /// Blocks host-only `declare_kind`/`declare_floor`, `blob`, and `same_as`.
    RichGraph,
    /// Direct LLM-authored Tidepool L0 `{"ops": [...]}` filtered by the Pi-partial dangerous-op
    /// guard (blocks `declare_kind`, `declare_floor`, `blob`, `same_as`, and unverified `supersedes`).
    RawL0,
}

impl ExtractMode {
    /// Parse from an environment variable (`"unified"`, `"rich_graph"`, or `"raw_l0"`).
    pub fn parse_env(raw: &str) -> Result<Self, AppError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "unified" => Ok(Self::Unified),
            "rich_graph" | "rich" | "graph" => Ok(Self::RichGraph),
            "raw_l0" | "l0" => Ok(Self::RawL0),
            other => Err(AppError::BadRequest(format!(
                "invalid Tidepool extract mode {other:?}; expected \"unified\", \"rich_graph\", or \"raw_l0\""
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unified => "unified",
            Self::RichGraph => "rich_graph",
            Self::RawL0 => "raw_l0",
        }
    }
}

/// Runtime configuration for the embedded Tidepool engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TidepoolConfig {
    pub enabled: bool,
    pub data_dir: PathBuf,
    pub encoder: EncoderKind,
    pub ranking: RankingKind,
    pub max_open_stores: usize,
    pub default_budget: u32,
    pub default_depth: usize,
    pub default_seeds: usize,
    pub llm_extract: bool,
    pub unified_extract: bool,
    pub extract_mode: ExtractMode,
    pub extract_model: String,
    pub allow_fallback: bool,
    pub extract_retries: usize,
    pub walrus_checkpoint_enabled: bool,
    pub walrus_checkpoint_only: bool,
    pub checkpoint_every_turns: usize,
    pub checkpoint_idle_secs: u64,
    pub checkpoint_include_f16: bool,
    pub provenance_offload_bytes: usize,
}

impl Default for TidepoolConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            data_dir: PathBuf::from("./data/tidepool"),
            encoder: EncoderKind::HashedTrigrams,
            ranking: RankingKind::Hybrid,
            max_open_stores: 64,
            default_budget: 2048,
            default_depth: 2,
            default_seeds: 10,
            llm_extract: false,
            unified_extract: false,
            extract_mode: ExtractMode::Unified,
            extract_model: "openai/gpt-4o-mini".to_string(),
            allow_fallback: false,
            extract_retries: 2,
            walrus_checkpoint_enabled: false,
            walrus_checkpoint_only: false,
            checkpoint_every_turns: 50,
            checkpoint_idle_secs: 300,
            checkpoint_include_f16: true,
            provenance_offload_bytes: 4096,
        }
    }
}

impl TidepoolConfig {
    /// Parse Tidepool configuration from process environment variables.
    pub fn from_env() -> Result<Self, AppError> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Pure configuration parser parameterized by an env lookup closure so
    /// tests can exercise every variable without mutating process state.
    pub fn from_lookup<F>(lookup: F) -> Result<Self, AppError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut cfg = Self::default();

        if let Some(raw) = lookup("TIDEPOOL_ENABLED") {
            cfg.enabled = parse_bool_env(&raw);
        }
        if let Some(raw) = lookup("TIDEPOOL_DATA_DIR") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                cfg.data_dir = PathBuf::from(trimmed);
            }
        }
        if let Some(raw) = lookup("TIDEPOOL_ENCODER") {
            if !raw.trim().is_empty() {
                cfg.encoder = EncoderKind::parse_env(&raw)?;
            }
        }
        if let Some(raw) = lookup("TIDEPOOL_RANKING") {
            if !raw.trim().is_empty() {
                cfg.ranking = RankingKind::parse_env(&raw)?;
            }
        }
        if let Some(raw) = lookup("TIDEPOOL_LLM_EXTRACT") {
            cfg.llm_extract = parse_bool_env(&raw);
        }
        if let Some(raw) = lookup("TIDEPOOL_MAX_OPEN_STORES") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let parsed = trimmed.parse::<usize>().map_err(|_| {
                    AppError::BadRequest(format!(
                        "invalid TIDEPOOL_MAX_OPEN_STORES {trimmed:?}; expected positive integer"
                    ))
                })?;
                if parsed == 0 {
                    return Err(AppError::BadRequest(
                        "invalid TIDEPOOL_MAX_OPEN_STORES \"0\"; expected >= 1".into(),
                    ));
                }
                cfg.max_open_stores = parsed;
            }
        }
        if let Some(raw) = lookup("TIDEPOOL_DEFAULT_BUDGET") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let parsed = trimmed.parse::<u32>().map_err(|_| {
                    AppError::BadRequest(format!(
                        "invalid TIDEPOOL_DEFAULT_BUDGET {trimmed:?}; expected positive integer"
                    ))
                })?;
                if parsed == 0 {
                    return Err(AppError::BadRequest(
                        "invalid TIDEPOOL_DEFAULT_BUDGET \"0\"; expected >= 1".into(),
                    ));
                }
                cfg.default_budget = parsed;
            }
        }
        if let Some(raw) = lookup("TIDEPOOL_DEFAULT_DEPTH") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                cfg.default_depth = trimmed.parse::<usize>().map_err(|_| {
                    AppError::BadRequest(format!(
                        "invalid TIDEPOOL_DEFAULT_DEPTH {trimmed:?}; expected non-negative integer"
                    ))
                })?;
            }
        }
        if let Some(raw) = lookup("TIDEPOOL_DEFAULT_SEEDS") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let parsed = trimmed.parse::<usize>().map_err(|_| {
                    AppError::BadRequest(format!(
                        "invalid TIDEPOOL_DEFAULT_SEEDS {trimmed:?}; expected positive integer"
                    ))
                })?;
                if parsed == 0 {
                    return Err(AppError::BadRequest(
                        "invalid TIDEPOOL_DEFAULT_SEEDS \"0\"; expected >= 1".into(),
                    ));
                }
                cfg.default_seeds = parsed;
            }
        }
        if let Some(raw) = lookup("TIDEPOOL_UNIFIED_EXTRACT") {
            cfg.unified_extract = parse_bool_env(&raw);
        }
        if let Some(raw) = lookup("TIDEPOOL_EXTRACT_MODE") {
            if !raw.trim().is_empty() {
                cfg.extract_mode = ExtractMode::parse_env(&raw)?;
            }
        }
        if let Some(raw) = lookup("TIDEPOOL_EXTRACT_MODEL") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                cfg.extract_model = trimmed.to_owned();
            }
        }
        if let Some(raw) = lookup("TIDEPOOL_ALLOW_FALLBACK") {
            if !raw.trim().is_empty() {
                cfg.allow_fallback = parse_bool_env(&raw);
            }
        }
        if let Some(raw) = lookup("TIDEPOOL_EXTRACT_RETRIES") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                cfg.extract_retries = trimmed.parse::<usize>().map_err(|_| {
                    AppError::BadRequest(format!(
                        "invalid TIDEPOOL_EXTRACT_RETRIES {trimmed:?}; expected non-negative integer"
                    ))
                })?;
            }
        }
        if let Some(raw) = lookup("TIDEPOOL_WALRUS_CHECKPOINT_ENABLED") {
            cfg.walrus_checkpoint_enabled = parse_bool_env(&raw);
        }
        if let Some(raw) = lookup("TIDEPOOL_WALRUS_CHECKPOINT_ONLY") {
            cfg.walrus_checkpoint_only = parse_bool_env(&raw);
        }
        if let Some(raw) = lookup("TIDEPOOL_CHECKPOINT_EVERY_TURNS") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                cfg.checkpoint_every_turns = trimmed.parse::<usize>().map_err(|_| {
                    AppError::BadRequest(format!(
                        "invalid TIDEPOOL_CHECKPOINT_EVERY_TURNS {trimmed:?}; expected non-negative integer"
                    ))
                })?;
            }
        }
        if let Some(raw) = lookup("TIDEPOOL_CHECKPOINT_IDLE_SECS") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                cfg.checkpoint_idle_secs = trimmed.parse::<u64>().map_err(|_| {
                    AppError::BadRequest(format!(
                        "invalid TIDEPOOL_CHECKPOINT_IDLE_SECS {trimmed:?}; expected non-negative integer"
                    ))
                })?;
            }
        }
        if let Some(raw) = lookup("TIDEPOOL_CHECKPOINT_INCLUDE_F16") {
            if !raw.trim().is_empty() {
                cfg.checkpoint_include_f16 = parse_bool_env(&raw);
            }
        }
        if let Some(raw) = lookup("TIDEPOOL_PROVENANCE_OFFLOAD_BYTES") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                cfg.provenance_offload_bytes = trimmed.parse::<usize>().map_err(|_| {
                    AppError::BadRequest(format!(
                        "invalid TIDEPOOL_PROVENANCE_OFFLOAD_BYTES {trimmed:?}; expected non-negative integer"
                    ))
                })?;
            }
        }

        Ok(cfg)
    }
}

fn parse_bool_env(raw: &str) -> bool {
    matches!(raw.trim().to_ascii_lowercase().as_str(), "true" | "1")
}

/// Multi-tenant isolation key for a per-(owner, namespace) Tidepool store.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StoreKey {
    pub owner: String,
    pub namespace: String,
}

impl StoreKey {
    pub fn new(owner: impl Into<String>, namespace: impl Into<String>) -> Self {
        Self {
            owner: owner.into(),
            namespace: namespace.into(),
        }
    }

    /// On-disk store directory: `<root>/<sha256(owner)>/<sha256(namespace)>`.
    pub fn store_dir(&self, root: &Path) -> PathBuf {
        root.join(sha256_hex(&self.owner))
            .join(sha256_hex(&self.namespace))
    }
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

/// One recalled node returned from Tidepool.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TidepoolRecallHit {
    pub node_id: String,
    pub blob_id: String,
    pub text: String,
    pub relevance: f32,
    pub distance: f64,
    pub node_kind: String,
    pub cost: u32,
}

/// Summary of an ingest or record operation against a Tidepool store.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TidepoolIngestSummary {
    pub source_node_id: Option<String>,
    pub asserted_node_ids: Vec<String>,
    pub diagnostics: Vec<String>,
    pub used_fallback: bool,
    pub encoder_cache_misses: usize,
}

/// Point-in-time counters for one `(owner, namespace)` store.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TidepoolStoreStats {
    pub total_nodes: usize,
    pub live_nodes: usize,
    pub journal_len: u64,
    pub walrus_ref_count: usize,
}

/// Convert `chrono::DateTime<Utc>` to `jiff::Timestamp`.
///
/// Leap-second subsec nanos (`>= 1_000_000_000`) are clamped to `999_999_999`
/// because `jiff::Timestamp` does not represent leap seconds.
pub fn chrono_to_jiff(dt: DateTime<Utc>) -> Result<jiff::Timestamp, AppError> {
    let nanos = dt.timestamp_subsec_nanos().min(999_999_999) as i32;
    jiff::Timestamp::new(dt.timestamp(), nanos)
        .map_err(|e| AppError::BadRequest(format!("timestamp out of jiff range: {e}")))
}

/// Convert `jiff::Timestamp` to `chrono::DateTime<Utc>`.
pub fn jiff_to_chrono(ts: jiff::Timestamp) -> Result<DateTime<Utc>, AppError> {
    let secs = ts.as_second();
    let nanos = ts.subsec_nanosecond();
    let (secs, nanos) = if nanos < 0 {
        (secs - 1, (nanos + 1_000_000_000) as u32)
    } else {
        (secs, nanos as u32)
    };
    DateTime::from_timestamp(secs, nanos)
        .ok_or_else(|| AppError::Internal(format!("jiff timestamp out of chrono range: {ts}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_parsers_accept_valid_and_reject_unknown() {
        assert_eq!(EncoderKind::parse_env("trigrams").unwrap(), EncoderKind::HashedTrigrams);
        assert_eq!(EncoderKind::parse_env("OPENAI").unwrap(), EncoderKind::CachedOpenAi);
        assert!(EncoderKind::parse_env("bogus").is_err());

        assert_eq!(RankingKind::parse_env("dense").unwrap(), RankingKind::Dense);
        assert_eq!(RankingKind::parse_env(" Hybrid ").unwrap(), RankingKind::Hybrid);
        assert!(RankingKind::parse_env("bm25").is_err());
    }

    #[test]
    fn store_key_dir_hashes_owner_and_namespace_separately() {
        let root = Path::new("/tmp/tp");
        let a = StoreKey::new("0xalice", "default").store_dir(root);
        let b = StoreKey::new("0xalice", "work").store_dir(root);
        let c = StoreKey::new("0xbob", "default").store_dir(root);
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.parent(), b.parent());
        assert_ne!(a.parent(), c.parent());
    }

    #[test]
    fn chrono_jiff_timestamp_round_trip() {
        let dt = DateTime::parse_from_rfc3339("2026-03-15T12:34:56.789123456Z")
            .unwrap()
            .with_timezone(&Utc);
        let j = chrono_to_jiff(dt).unwrap();
        let back = jiff_to_chrono(j).unwrap();
        assert_eq!(dt, back);
    }

    #[test]
    fn tidepool_config_from_lookup_uses_defaults_when_unset() {
        let cfg = TidepoolConfig::from_lookup(|_| None).unwrap();
        assert!(!cfg.enabled);
        assert_eq!(cfg.data_dir, PathBuf::from("./data/tidepool"));
        assert_eq!(cfg.encoder, EncoderKind::HashedTrigrams);
        assert_eq!(cfg.ranking, RankingKind::Hybrid);
        assert!(!cfg.llm_extract);
        assert_eq!(cfg.max_open_stores, 64);
        assert_eq!(cfg.default_budget, 2048);
        assert_eq!(cfg.default_depth, 2);
        assert_eq!(cfg.default_seeds, 10);
        assert!(!cfg.allow_fallback);
        assert!(!cfg.walrus_checkpoint_enabled);
        assert_eq!(cfg.checkpoint_every_turns, 50);
        assert_eq!(cfg.checkpoint_idle_secs, 300);
    }

    #[test]
    fn tidepool_config_from_lookup_parses_all_env_vars() {
        let vars: std::collections::HashMap<&str, &str> = [
            ("TIDEPOOL_ENABLED", "true"),
            ("TIDEPOOL_DATA_DIR", "/var/lib/memwal/tidepool"),
            ("TIDEPOOL_ENCODER", "openai"),
            ("TIDEPOOL_RANKING", "dense"),
            ("TIDEPOOL_LLM_EXTRACT", "1"),
            ("TIDEPOOL_MAX_OPEN_STORES", "128"),
            ("TIDEPOOL_DEFAULT_BUDGET", "1024"),
            ("TIDEPOOL_DEFAULT_DEPTH", "6"),
            ("TIDEPOOL_WALRUS_CHECKPOINT_ENABLED", "true"),
            ("TIDEPOOL_CHECKPOINT_EVERY_TURNS", "25"),
            ("TIDEPOOL_CHECKPOINT_IDLE_SECS", "120"),
        ]
        .into_iter()
        .collect();

        let cfg =
            TidepoolConfig::from_lookup(|k| vars.get(k).map(|v| (*v).to_string())).unwrap();
        assert!(cfg.enabled);
        assert_eq!(cfg.data_dir, PathBuf::from("/var/lib/memwal/tidepool"));
        assert_eq!(cfg.encoder, EncoderKind::CachedOpenAi);
        assert_eq!(cfg.ranking, RankingKind::Dense);
        assert!(cfg.llm_extract);
        assert_eq!(cfg.max_open_stores, 128);
        assert_eq!(cfg.default_budget, 1024);
        assert_eq!(cfg.default_depth, 6);
        assert!(cfg.walrus_checkpoint_enabled);
        assert_eq!(cfg.checkpoint_every_turns, 25);
        assert_eq!(cfg.checkpoint_idle_secs, 120);

        let zero_triggers = TidepoolConfig::from_lookup(|k| match k {
            "TIDEPOOL_CHECKPOINT_EVERY_TURNS" => Some("0".to_string()),
            "TIDEPOOL_CHECKPOINT_IDLE_SECS" => Some("0".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(zero_triggers.checkpoint_every_turns, 0);
        assert_eq!(zero_triggers.checkpoint_idle_secs, 0);
    }

    #[test]
    fn tidepool_config_from_lookup_rejects_invalid_values() {
        let bad_encoder = TidepoolConfig::from_lookup(|k| {
            (k == "TIDEPOOL_ENCODER").then(|| "invalid".to_string())
        });
        assert!(bad_encoder.is_err());

        let bad_ranking = TidepoolConfig::from_lookup(|k| {
            (k == "TIDEPOOL_RANKING").then(|| "bm25".to_string())
        });
        assert!(bad_ranking.is_err());

        let zero_stores = TidepoolConfig::from_lookup(|k| {
            (k == "TIDEPOOL_MAX_OPEN_STORES").then(|| "0".to_string())
        });
        assert!(zero_stores.is_err());

        let bad_budget = TidepoolConfig::from_lookup(|k| {
            (k == "TIDEPOOL_DEFAULT_BUDGET").then(|| "not-a-number".to_string())
        });
        assert!(bad_budget.is_err());

        let bad_depth = TidepoolConfig::from_lookup(|k| {
            (k == "TIDEPOOL_DEFAULT_DEPTH").then(|| "-1".to_string())
        });
        assert!(bad_depth.is_err());

        let bad_idle = TidepoolConfig::from_lookup(|k| {
            (k == "TIDEPOOL_CHECKPOINT_IDLE_SECS").then(|| "-5".to_string())
        });
        assert!(bad_idle.is_err());
    }
}
