//! Synchronous bridge between MemWal's async `Embedder` and Tidepool's sync `Encoder`.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use futures::{stream, StreamExt, TryStreamExt};
use tidepool_memory::encoder::{Embedding, Encoder, HashedTrigrams};

use crate::services::embedder::Embedder;
use crate::types::AppError;

const MAX_MISSED_SAMPLES: usize = 32;
const PRE_EMBED_CONCURRENCY: usize = 8;

enum Backend {
    Trigrams(HashedTrigrams),
    Cached {
        model_id: String,
        dims: usize,
        vectors: HashMap<String, Vec<f32>>,
        misses: AtomicUsize,
        missed_samples: Mutex<Vec<String>>,
    },
}

/// Tidepool `Encoder` backed either by `HashedTrigrams` or a pre-embedded vector cache.
pub struct BridgeEncoder {
    backend: Backend,
}

impl BridgeEncoder {
    /// Deterministic local trigram encoder (`HashedTrigrams::default()`).
    pub fn trigrams() -> Self {
        Self {
            backend: Backend::Trigrams(HashedTrigrams::default()),
        }
    }

    /// Synchronous cache over asynchronously pre-embedded vectors.
    ///
    /// Cache misses return the zero vector of width `dims` (so uncached vocabulary
    /// nodes cannot produce spurious cosine hits) and record the miss count plus
    /// up to 32 sample strings for diagnostics.
    pub fn cached(model_id: String, dims: usize, vectors: HashMap<String, Vec<f32>>) -> Self {
        Self {
            backend: Backend::Cached {
                model_id,
                dims: dims.max(1),
                vectors,
                misses: AtomicUsize::new(0),
                missed_samples: Mutex::new(Vec::new()),
            },
        }
    }

    /// Number of `encode()` calls that missed the pre-embedded cache.
    pub fn cache_misses(&self) -> usize {
        match &self.backend {
            Backend::Trigrams(_) => 0,
            Backend::Cached { misses, .. } => misses.load(Ordering::Relaxed),
        }
    }

    /// Sample of missed text inputs (capped at 32 entries).
    pub fn missed_samples(&self) -> Vec<String> {
        match &self.backend {
            Backend::Trigrams(_) => Vec::new(),
            Backend::Cached { missed_samples, .. } => missed_samples
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
        }
    }
}

impl Encoder for BridgeEncoder {
    fn id(&self) -> String {
        match &self.backend {
            Backend::Trigrams(t) => t.id(),
            Backend::Cached { model_id, dims, .. } => format!("{model_id}/{dims}"),
        }
    }

    fn dims(&self) -> usize {
        match &self.backend {
            Backend::Trigrams(t) => t.dims(),
            Backend::Cached { dims, .. } => *dims,
        }
    }

    fn encode(&self, text: &str) -> Embedding {
        match &self.backend {
            Backend::Trigrams(t) => t.encode(text),
            Backend::Cached {
                dims,
                vectors,
                misses,
                missed_samples,
                ..
            } => {
                if let Some(vec) = vectors.get(text) {
                    return Embedding::new(vec.clone());
                }
                misses.fetch_add(1, Ordering::Relaxed);
                let mut guard = missed_samples.lock().unwrap_or_else(|e| e.into_inner());
                if guard.len() < MAX_MISSED_SAMPLES {
                    guard.push(text.to_owned());
                }
                Embedding::new(vec![0.0; *dims])
            }
        }
    }
}

/// Deduplicate non-empty texts and embed them asynchronously via `embedder`.
pub async fn pre_embed_texts(
    embedder: &dyn Embedder,
    texts: &[String],
) -> Result<HashMap<String, Vec<f32>>, AppError> {
    let mut seen = HashSet::new();
    let unique: Vec<String> = texts
        .iter()
        .filter(|t| !t.trim().is_empty())
        .filter(|t| seen.insert((*t).as_str()))
        .cloned()
        .collect();

    if unique.is_empty() {
        return Ok(HashMap::new());
    }

    let pairs: Vec<(String, Vec<f32>)> = stream::iter(unique)
        .map(|text| async move {
            let vector = embedder.embed(&text).await?;
            Ok::<_, AppError>((text, vector))
        })
        .buffer_unordered(PRE_EMBED_CONCURRENCY)
        .try_collect()
        .await?;

    Ok(pairs.into_iter().collect())
}
