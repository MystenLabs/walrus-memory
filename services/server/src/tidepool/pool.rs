//! LRU-bounded pool of per-`(owner, namespace)` Tidepool stores with persisted
//! `walrus_refs.jsonl` node-to-blob mappings.

use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::json;
use tidepool_compiler::context::WriteContext;
use tidepool_memory::assertion::{Channel, Principal};
use tidepool_memory::encoder::Encoder;
use tidepool_memory::graph::Config as GraphConfig;
use tidepool_memory::id::NodeId;
use tidepool_memory::lattice::Tier;
use tidepool_memory::store::Store;
use tidepool_schema::Schema;
use tokio::sync::{Mutex, RwLock};

use super::StoreKey;
use crate::types::AppError;

const WALRUS_REFS_FILE: &str = "walrus_refs.jsonl";
const GRAPH_CACHE_FILE: &str = "graph.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WalrusRefRecord {
    node_id: String,
    blob_id: String,
}

/// One open Tidepool store plus its external `walrus_blob_id` index.
#[derive(Debug)]
pub struct StoreEntry {
    pub store: Store,
    pub dir: PathBuf,
    pub refs_by_node: HashMap<String, String>,
    pub nodes_by_blob: HashMap<String, Vec<String>>,
}

impl StoreEntry {
    /// Persist a `node_id -> walrus_blob_id` mapping to `<dir>/walrus_refs.jsonl`
    /// and update the in-memory lookup tables.
    pub fn record_walrus_ref(&mut self, node_id: &str, blob_id: &str) -> Result<(), AppError> {
        let already_same = self
            .refs_by_node
            .get(node_id)
            .is_some_and(|existing| existing == blob_id);
        if already_same {
            return Ok(());
        }

        let path = self.dir.join(WALRUS_REFS_FILE);
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| AppError::Internal(format!("open {}: {e}", path.display())))?;
        let line = serde_json::to_string(&WalrusRefRecord {
            node_id: node_id.to_owned(),
            blob_id: blob_id.to_owned(),
        })
        .map_err(|e| AppError::Internal(format!("serialize walrus ref: {e}")))?;
        writeln!(file, "{line}")
            .map_err(|e| AppError::Internal(format!("write {}: {e}", path.display())))?;
        file.sync_data()
            .map_err(|e| AppError::Internal(format!("sync {}: {e}", path.display())))?;

        self.insert_ref_in_memory(node_id.to_owned(), blob_id.to_owned());
        Ok(())
    }

    fn insert_ref_in_memory(&mut self, node_id: String, blob_id: String) {
        if let Some(prev_blob) = self.refs_by_node.insert(node_id.clone(), blob_id.clone()) {
            if prev_blob != blob_id {
                if let Some(list) = self.nodes_by_blob.get_mut(&prev_blob) {
                    list.retain(|id| id != &node_id);
                    if list.is_empty() {
                        self.nodes_by_blob.remove(&prev_blob);
                    }
                }
            }
        }
        let nodes = self.nodes_by_blob.entry(blob_id).or_default();
        if !nodes.iter().any(|existing| existing == &node_id) {
            nodes.push(node_id);
        }
    }

    /// Look up the Walrus `blob_id` linked to `node_id`, if any.
    pub fn blob_id_for(&self, node_id: &str) -> Option<&str> {
        self.refs_by_node.get(node_id).map(String::as_str)
    }

    /// Return all parsed `NodeId`s linked to `blob_id`.
    pub fn nodes_for_blob(&self, blob_id: &str) -> Vec<NodeId> {
        self.nodes_by_blob
            .get(blob_id)
            .map(|ids| {
                ids.iter()
                    .filter_map(|hex| hex.parse::<NodeId>().ok())
                    .collect()
            })
            .unwrap_or_default()
    }
}

fn load_walrus_refs(dir: &Path) -> Result<(HashMap<String, String>, HashMap<String, Vec<String>>), AppError> {
    let path = dir.join(WALRUS_REFS_FILE);
    if !path.exists() {
        return Ok((HashMap::new(), HashMap::new()));
    }
    let file = File::open(&path)
        .map_err(|e| AppError::Internal(format!("open {}: {e}", path.display())))?;
    let reader = BufReader::new(file);
    let mut refs_by_node: HashMap<String, String> = HashMap::new();
    let mut nodes_by_blob: HashMap<String, Vec<String>> = HashMap::new();
    for (idx, line) in reader.lines().enumerate() {
        let line = line.map_err(|e| {
            AppError::Internal(format!("read {} line {}: {e}", path.display(), idx + 1))
        })?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec: WalrusRefRecord = serde_json::from_str(trimmed).map_err(|e| {
            AppError::Internal(format!("parse {} line {}: {e}", path.display(), idx + 1))
        })?;
        if let Some(prev_blob) = refs_by_node.insert(rec.node_id.clone(), rec.blob_id.clone()) {
            if prev_blob != rec.blob_id {
                if let Some(list) = nodes_by_blob.get_mut(&prev_blob) {
                    list.retain(|id| id != &rec.node_id);
                    if list.is_empty() {
                        nodes_by_blob.remove(&prev_blob);
                    }
                }
            }
        }
        let nodes = nodes_by_blob.entry(rec.blob_id).or_default();
        if !nodes.iter().any(|existing| existing == &rec.node_id) {
            nodes.push(rec.node_id);
        }
    }
    Ok((refs_by_node, nodes_by_blob))
}

/// Peek the `"encoder"` stamp from `<dir>/graph.json` without opening or locking the store.
///
/// Used by read-only/admin paths (`stats`, `forget_by_blob_id`) so opening a
/// `CachedOpenAi` store from disk reuses its cached embeddings instead of
/// triggering a full journal replay with an empty vector cache.
pub(crate) fn peek_cached_encoder_id(dir: &Path) -> Option<String> {
    #[derive(Deserialize)]
    struct StampOnly {
        encoder: String,
    }
    let text = std::fs::read_to_string(dir.join(GRAPH_CACHE_FILE)).ok()?;
    serde_json::from_str::<StampOnly>(&text).ok().map(|s| s.encoder)
}

#[derive(Default)]
struct PoolInner {
    entries: HashMap<StoreKey, Arc<Mutex<StoreEntry>>>,
    lru: VecDeque<StoreKey>,
    lifecycle_locks: HashMap<StoreKey, Arc<RwLock<()>>>,
    publication_locks: HashMap<StoreKey, Arc<Mutex<()>>>,
}

impl PoolInner {
    fn touch(&mut self, key: &StoreKey) {
        if let Some(pos) = self.lru.iter().position(|k| k == key) {
            self.lru.remove(pos);
        }
        self.lru.push_back(key.clone());
    }
}

/// Thread-safe, LRU-bounded pool of open Tidepool stores.
pub struct TidepoolStorePool {
    root: PathBuf,
    max_open_stores: usize,
    inner: Mutex<PoolInner>,
}

impl TidepoolStorePool {
    pub fn new(root: PathBuf, max_open_stores: usize) -> Self {
        Self {
            root,
            max_open_stores: max_open_stores.max(1),
            inner: Mutex::new(PoolInner::default()),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn store_dir(&self, key: &StoreKey) -> PathBuf {
        key.store_dir(&self.root)
    }

    /// Return an open store handle for `key`, opening and bootstrapping it on first access.
    pub async fn get_or_open(
        &self,
        key: &StoreKey,
        encoder: &(dyn Encoder + Sync),
    ) -> Result<Arc<Mutex<StoreEntry>>, AppError> {
        let mut guard = self.inner.lock().await;
        if let Some(existing) = guard.entries.get(key).cloned() {
            guard.touch(key);
            return Ok(existing);
        }

        while guard.entries.len() >= self.max_open_stores {
            let Some(oldest_key) = guard.lru.pop_front() else {
                break;
            };
            if let Some(evicted) = guard.entries.remove(&oldest_key) {
                if let Ok(mut entry) = evicted.try_lock() {
                    let _ = entry.store.flush();
                }
            }
        }

        let dir = key.store_dir(&self.root);
        let mut store = Store::open(&dir, GraphConfig::default(), encoder)
            .map_err(|e| AppError::Internal(format!("open tidepool store {}: {e}", dir.display())))?;

        if store.journal().is_empty() {
            let now = jiff::Timestamp::now();
            tidepool_compiler::vocab::bootstrap(&mut store, now, encoder).map_err(|e| {
                AppError::Internal(format!("bootstrap tidepool vocab {}: {e}", dir.display()))
            })?;
            // Declare MemWal's flat-fact fallback predicate `"memory"` at Class::Private
            // so flat facts are visible to owner Private readers without undeclared-predicate
            // warnings (Tidepool floors undeclared predicates at writer clearance).
            let mem_floor_schema = Schema {
                ops: vec![json!({
                    "op": "declare_floor",
                    "name": "memory",
                    "class": "private"
                })],
            };
            let ctx = WriteContext::new(Principal::new("host", Tier::Trusted), "bootstrap", now)
                .on_channel(Channel::Rule);
            tidepool_compiler::commit(&mut store, ctx, mem_floor_schema, encoder).map_err(|e| {
                AppError::Internal(format!(
                    "declare tidepool memory predicate floor {}: {e}",
                    dir.display()
                ))
            })?;
            store.flush().map_err(|e| {
                AppError::Internal(format!("flush bootstrapped store {}: {e}", dir.display()))
            })?;
        }

        let (refs_by_node, nodes_by_blob) = load_walrus_refs(&dir)?;
        let entry = Arc::new(Mutex::new(StoreEntry {
            store,
            dir,
            refs_by_node,
            nodes_by_blob,
        }));
        guard.entries.insert(key.clone(), Arc::clone(&entry));
        guard.lru.push_back(key.clone());
        Ok(entry)
    }

    /// Open an existing local store ONLY if `<store_dir>/journal.jsonl` already
    /// exists on disk (or it is already open in memory). Returns `Ok(None)` without
    /// creating or bootstrapping a directory when no local store exists.
    pub async fn get_if_exists(
        &self,
        key: &StoreKey,
        encoder: &(dyn Encoder + Sync),
    ) -> Result<Option<Arc<Mutex<StoreEntry>>>, AppError> {
        {
            let mut guard = self.inner.lock().await;
            if let Some(existing) = guard.entries.get(key).cloned() {
                guard.touch(key);
                return Ok(Some(existing));
            }
        }
        if !self.has_local_journal(key) {
            return Ok(None);
        }
        self.get_or_open(key, encoder).await.map(Some)
    }

    /// Return true if `<store_dir>/journal.jsonl` already exists locally on disk.
    pub fn has_local_journal(&self, key: &StoreKey) -> bool {
        key.store_dir(&self.root).join("journal.jsonl").exists()
    }

    /// Return a per-`(owner, namespace)` async `RwLock` used to coordinate store access:
    /// ordinary reads/writes acquire a shared `.read()` guard while directory-swapping
    /// lifecycle operations (`hydrate`, `compact`, `reset`) acquire `.write()`.
    pub async fn lifecycle_lock(&self, key: &StoreKey) -> Arc<RwLock<()>> {
        let mut guard = self.inner.lock().await;
        if guard.lifecycle_locks.len() > self.max_open_stores.saturating_mul(2) {
            guard
                .lifecycle_locks
                .retain(|k, lock| k == key || Arc::strong_count(lock) > 1);
        }
        Arc::clone(
            guard
                .lifecycle_locks
                .entry(key.clone())
                .or_insert_with(|| Arc::new(RwLock::new(()))),
        )
    }

    /// Return a per-`(owner, namespace)` async mutex serializing remote checkpoint
    /// publications (`checkpoint_namespace` vs `compact_namespace`) without blocking
    /// concurrent `/api/recall` or ordinary store reads/writes during Walrus uploads.
    pub async fn publication_lock(&self, key: &StoreKey) -> Arc<Mutex<()>> {
        let mut guard = self.inner.lock().await;
        if guard.publication_locks.len() > self.max_open_stores.saturating_mul(2) {
            guard
                .publication_locks
                .retain(|k, lock| k == key || Arc::strong_count(lock) > 1);
        }
        Arc::clone(
            guard
                .publication_locks
                .entry(key.clone())
                .or_insert_with(|| Arc::new(Mutex::new(()))),
        )
    }

    /// Evict `key` from the in-memory LRU pool without deleting its files on disk
    /// (releases `<dir>/lock` so cold hydration or compaction can swap the directory).
    pub async fn evict(&self, key: &StoreKey) {
        let removed = {
            let mut guard = self.inner.lock().await;
            if let Some(pos) = guard.lru.iter().position(|k| k == key) {
                guard.lru.remove(pos);
            }
            guard.lifecycle_locks.retain(|_, lock| Arc::strong_count(lock) > 1);
            guard.publication_locks.retain(|_, lock| Arc::strong_count(lock) > 1);
            guard.entries.remove(key)
        };
        drop(removed);
    }

    /// Evict `key` from the pool and delete its store directory on disk if present.
    pub async fn reset(&self, key: &StoreKey) -> Result<(), AppError> {
        let removed = {
            let mut guard = self.inner.lock().await;
            if let Some(pos) = guard.lru.iter().position(|k| k == key) {
                guard.lru.remove(pos);
            }
            guard.lifecycle_locks.retain(|_, lock| Arc::strong_count(lock) > 1);
            guard.publication_locks.retain(|_, lock| Arc::strong_count(lock) > 1);
            guard.entries.remove(key)
        };
        // Drop handle before removing directory so the exclusive `<dir>/lock` is released.
        drop(removed);

        let dir = key.store_dir(&self.root);
        if dir.exists() {
            std::fs::remove_dir_all(&dir).map_err(|e| {
                AppError::Internal(format!("remove tidepool store {}: {e}", dir.display()))
            })?;
        }
        Ok(())
    }
}
