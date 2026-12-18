//! Embedded Tidepool knowledge-graph engine (WALM-1148 Shape B).
//!
//! Wraps the Tidepool crates (`tidepool-memory`, `tidepool-knowledge`,
//! `tidepool-compiler`, `tidepool-query`, `tidepool-schema`) behind an
//! optional `tidepool` Cargo feature with zero modifications to Tidepool core.

pub mod encoder;
pub mod extractor;
pub mod pool;
pub mod service;

use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::types::AppError;

pub use encoder::BridgeEncoder;
pub use pool::TidepoolStorePool;
pub use service::TidepoolService;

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
    pub llm_extract: bool,
}

impl Default for TidepoolConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            data_dir: PathBuf::from("./data/tidepool"),
            encoder: EncoderKind::HashedTrigrams,
            ranking: RankingKind::Hybrid,
            max_open_stores: 64,
            default_budget: 512,
            default_depth: 3,
            llm_extract: false,
        }
    }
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
}
