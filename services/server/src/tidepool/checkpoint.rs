//! Encrypted Walrus journal checkpoints and cold-start hydration for embedded
//! Tidepool stores (WALM-1148 Use Case 1).
//!
//! Bundles Tidepool's 32-byte keyed-BLAKE3 `AddressKey` (`key`, persisted as 64
//! hex chars — required by `persist.rs:172-175,196` for fresh-directory replay),
//! `config.json`, `journal.jsonl`, optional `walrus_refs.jsonl`, and an optional
//! compact IEEE-754 binary16 `vectors_f16.bin` vector cache into a gzipped
//! archive, Seal-encrypts it, and stores it as one batched Walrus blob.

use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::time::Instant;

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::transport::WalrusBlobTransport;
use crate::types::{AppError, AuthInfo};

/// Maximum gunzipped checkpoint archive size accepted on hydration (128 MiB).
const MAX_CHECKPOINT_UNCOMPRESSED_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BundleEntryMeta {
    name: String,
    bytes: usize,
}

/// Result of packing and gzipping a local Tidepool store directory.
#[derive(Debug, Clone)]
pub struct PackedCheckpoint {
    pub raw_bytes: usize,
    pub gzip_bytes: Vec<u8>,
    pub raw_sha256: String,
    pub gzip_sha256: String,
    pub includes_f16: bool,
    pub vector_count: usize,
    pub file_names: Vec<String>,
    pub compress_ms: u64,
}

/// Summary returned after uploading a Seal-encrypted Tidepool checkpoint to Walrus.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointSummary {
    pub owner: String,
    pub namespace: String,
    pub checkpoint_blob_id: String,
    pub head_pos: u64,
    pub raw_bytes: usize,
    pub gzip_bytes: usize,
    pub ciphertext_bytes: usize,
    pub payload_sha256: String,
    pub includes_f16: bool,
    pub vector_count: usize,
    pub compress_ms: u64,
    pub seal_encrypt_ms: u64,
    pub walrus_upload_ms: u64,
}

/// Summary returned after downloading, decrypting, and unpacking a Walrus checkpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HydrationSummary {
    pub owner: String,
    pub namespace: String,
    pub checkpoint_blob_id: String,
    pub raw_bytes: usize,
    pub gzip_bytes: usize,
    pub ciphertext_bytes: usize,
    pub payload_sha256: String,
    pub unpacked_files: Vec<String>,
    pub walrus_download_ms: u64,
    pub seal_decrypt_ms: u64,
    pub gunzip_unpack_ms: u64,
    pub rust_open_ms: u64,
    pub restored_nodes: usize,
}

/// Convert `f32` to IEEE-754 binary16 (`u16`) with round-to-nearest-even and subnormals.
pub fn f32_to_f16_bits(val: f32) -> u16 {
    let bits = val.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let exp_raw = ((bits >> 23) & 0xff) as i32;
    let frac = bits & 0x007f_ffff;
    if exp_raw == 255 {
        return sign
            | 0x7c00
            | if frac != 0 {
                0x0200 | ((frac >> 13) as u16)
            } else {
                0
            };
    }
    let exp = exp_raw - 127 + 15;
    if exp >= 31 {
        return sign | 0x7c00;
    }
    if exp <= 0 {
        if exp < -10 {
            return sign;
        }
        let mant = frac | 0x0080_0000;
        let shift = (14 - exp) as u32;
        let mut h_frac = (mant >> shift) as u16;
        let rem_mask = (1u32 << shift) - 1;
        let rem = mant & rem_mask;
        let half = 1u32 << (shift - 1);
        if rem > half || (rem == half && (h_frac & 1) != 0) {
            h_frac = h_frac.wrapping_add(1);
        }
        return sign | h_frac;
    }
    let mut h_exp = exp as u16;
    let mut h_frac = (frac >> 13) as u16;
    let rem = frac & 0x1fff;
    if rem > 0x1000 || (rem == 0x1000 && (h_frac & 1) != 0) {
        h_frac += 1;
        if h_frac == 0x0400 {
            h_frac = 0;
            h_exp += 1;
            if h_exp >= 31 {
                return sign | 0x7c00;
            }
        }
    }
    sign | (h_exp << 10) | h_frac
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn validate_entry_name(name: &str) -> Result<(), AppError> {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name == "."
        || name == ".."
        || name.contains("..")
    {
        return Err(AppError::BadRequest(format!(
            "invalid checkpoint archive entry name: {name:?}"
        )));
    }
    Ok(())
}

/// Export compact binary `f16` vectors from `<store_dir>/graph.json`'s `/graph/embeddings`.
/// Returns `(bytes, vector_count)`.
fn export_f16_vectors(store_dir: &Path) -> Result<(Vec<u8>, usize), AppError> {
    let graph_path = store_dir.join("graph.json");
    if !graph_path.exists() {
        return Ok((Vec::new(), 0));
    }
    let text = fs::read_to_string(&graph_path)
        .map_err(|e| AppError::Internal(format!("read {}: {e}", graph_path.display())))?;
    let val: serde_json::Value = serde_json::from_str(&text)
        .map_err(|e| AppError::Internal(format!("parse {}: {e}", graph_path.display())))?;
    let Some(map) = val.pointer("/graph/embeddings").and_then(|v| v.as_object()) else {
        return Ok((Vec::new(), 0));
    };

    // Header: magic "TPF16V1\0" (8 B) + u32 vector_count + u32 dims
    let dims = map
        .values()
        .find_map(|v| v.as_array().map(Vec::len))
        .unwrap_or(0);
    let mut out = Vec::with_capacity(16 + map.len() * (32 + dims * 2));
    out.extend_from_slice(b"TPF16V1\0");
    out.extend_from_slice(&(map.len() as u32).to_le_bytes());
    out.extend_from_slice(&(dims as u32).to_le_bytes());

    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    for node_hex in keys {
        let mut key32 = [0u8; 32];
        if let Ok(decoded) = hex::decode(node_hex) {
            let n = decoded.len().min(32);
            key32[..n].copy_from_slice(&decoded[..n]);
        }
        out.extend_from_slice(&key32);
        if let Some(arr) = map.get(node_hex).and_then(|v| v.as_array()) {
            for x in arr {
                let f = x.as_f64().unwrap_or(0.0) as f32;
                out.extend_from_slice(&f32_to_f16_bits(f).to_le_bytes());
            }
        }
    }
    Ok((out, map.len()))
}

/// Persistent local checkpoint lineage metadata stored at `<store_dir>/checkpoint_state.json`.
///
/// Tracks the monotonic compaction `generation`, the remote `base_blob_id` this local store
/// was hydrated from or last checkpointed to (used for CAS fencing so stale/unhydrated pods
/// cannot overwrite newer remote checkpoints), and deferred compaction metadata when
/// `compact_namespace` ran with `upload_checkpoint = false`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalCheckpointState {
    pub generation: i64,
    #[serde(default)]
    pub reset_epoch: Option<i64>,
    #[serde(default)]
    pub base_blob_id: Option<String>,
    #[serde(default)]
    pub pending_compaction: bool,
    #[serde(default)]
    pub pending_pruned_blobs: Vec<String>,
    #[serde(default)]
    pub pending_remapped_nodes: Vec<(String, String)>,
}

impl Default for LocalCheckpointState {
    fn default() -> Self {
        Self {
            generation: 1,
            reset_epoch: None,
            base_blob_id: None,
            pending_compaction: false,
            pending_pruned_blobs: Vec::new(),
            pending_remapped_nodes: Vec::new(),
        }
    }
}

const CHECKPOINT_STATE_FILE: &str = "checkpoint_state.json";

/// Read local checkpoint lineage metadata from `<store_dir>/checkpoint_state.json`
/// (falls back to legacy `<store_dir>/generation` or default `{ generation: 1, base_blob_id: None }`).
pub fn read_checkpoint_state(store_dir: &Path) -> LocalCheckpointState {
    if let Ok(text) = fs::read_to_string(store_dir.join(CHECKPOINT_STATE_FILE)) {
        if let Ok(mut st) = serde_json::from_str::<LocalCheckpointState>(&text) {
            if st.generation < 1 {
                st.generation = 1;
            }
            return st;
        }
    }
    let gen = fs::read_to_string(store_dir.join("generation"))
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .filter(|&g| g >= 1)
        .unwrap_or(1);
    LocalCheckpointState {
        generation: gen,
        reset_epoch: None,
        base_blob_id: None,
        pending_compaction: false,
        pending_pruned_blobs: Vec::new(),
        pending_remapped_nodes: Vec::new(),
    }
}

/// Persist local checkpoint lineage metadata to `<store_dir>/checkpoint_state.json`.
pub fn write_checkpoint_state(
    store_dir: &Path,
    state: &LocalCheckpointState,
) -> Result<(), AppError> {
    let path = store_dir.join(CHECKPOINT_STATE_FILE);
    let body = serde_json::to_vec_pretty(state)
        .map_err(|e| AppError::Internal(format!("serialize {}: {e}", path.display())))?;
    fs::write(&path, body)
        .map_err(|e| AppError::Internal(format!("write {}: {e}", path.display())))
}

/// Pack `<store_dir>` (`key`, `config.json`, `journal.jsonl`, optional
/// `walrus_refs.jsonl`, optional `checkpoint_state.json`, and optional `vectors_f16.bin`)
/// into a deterministic gzipped archive. When `state_override` is `Some`, its serialized
/// bytes are packed as `checkpoint_state.json` without mutating `<store_dir>` on disk.
pub fn pack_store_checkpoint_with_state(
    store_dir: &Path,
    include_f16: bool,
    state_override: Option<&LocalCheckpointState>,
) -> Result<PackedCheckpoint, AppError> {
    let mut parts: Vec<(String, Vec<u8>)> = Vec::new();

    for required in ["key", "config.json", "journal.jsonl"] {
        let path = store_dir.join(required);
        let data = fs::read(&path).map_err(|e| {
            AppError::Internal(format!(
                "missing required Tidepool store file {} for checkpoint: {e}",
                path.display()
            ))
        })?;
        parts.push((required.to_owned(), data));
    }

    let refs_path = store_dir.join("walrus_refs.jsonl");
    if refs_path.exists() {
        let data = fs::read(&refs_path)
            .map_err(|e| AppError::Internal(format!("read {}: {e}", refs_path.display())))?;
        parts.push(("walrus_refs.jsonl".to_owned(), data));
    }

    if let Some(st) = state_override {
        let data = serde_json::to_vec_pretty(st)
            .map_err(|e| AppError::Internal(format!("serialize checkpoint state override: {e}")))?;
        parts.push((CHECKPOINT_STATE_FILE.to_owned(), data));
    } else {
        let state_path = store_dir.join(CHECKPOINT_STATE_FILE);
        if state_path.exists() {
            let data = fs::read(&state_path)
                .map_err(|e| AppError::Internal(format!("read {}: {e}", state_path.display())))?;
            parts.push((CHECKPOINT_STATE_FILE.to_owned(), data));
        }
    }

    let mut vector_count = 0usize;
    let mut actually_included_f16 = false;
    if include_f16 {
        let (f16_bytes, count) = export_f16_vectors(store_dir)?;
        if count > 0 {
            vector_count = count;
            actually_included_f16 = true;
            parts.push(("vectors_f16.bin".to_owned(), f16_bytes));
        }
    }

    let meta: Vec<BundleEntryMeta> = parts
        .iter()
        .map(|(name, data)| BundleEntryMeta {
            name: name.clone(),
            bytes: data.len(),
        })
        .collect();
    let header_json = serde_json::to_vec(&meta)
        .map_err(|e| AppError::Internal(format!("serialize checkpoint header: {e}")))?;

    let mut raw = Vec::with_capacity(
        4 + header_json.len() + 1 + parts.iter().map(|(_, d)| d.len()).sum::<usize>(),
    );
    raw.extend_from_slice(&((header_json.len() + 1) as u32).to_le_bytes());
    raw.extend_from_slice(&header_json);
    raw.push(b'\n');
    for (_, data) in &parts {
        raw.extend_from_slice(data);
    }
    if raw.len() as u64 > MAX_CHECKPOINT_UNCOMPRESSED_BYTES {
        return Err(AppError::BadRequest(format!(
            "checkpoint archive ({} bytes) exceeds maximum restorable size (128 MiB)",
            raw.len()
        )));
    }

    let raw_sha256 = sha256_hex(&raw);
    let t_comp = Instant::now();
    let mut encoder = GzEncoder::new(Vec::new(), Compression::new(6));
    encoder
        .write_all(&raw)
        .map_err(|e| AppError::Internal(format!("gzip checkpoint: {e}")))?;
    let gzip_bytes = encoder
        .finish()
        .map_err(|e| AppError::Internal(format!("finish gzip checkpoint: {e}")))?;
    let compress_ms = t_comp.elapsed().as_millis() as u64;
    let gzip_sha256 = sha256_hex(&gzip_bytes);

    Ok(PackedCheckpoint {
        raw_bytes: raw.len(),
        gzip_bytes,
        raw_sha256,
        gzip_sha256,
        includes_f16: actually_included_f16,
        vector_count,
        file_names: parts.into_iter().map(|(n, _)| n).collect(),
        compress_ms,
    })
}

/// Convenience wrapper packing `<store_dir>` using its on-disk `checkpoint_state.json`.
pub fn pack_store_checkpoint(
    store_dir: &Path,
    include_f16: bool,
) -> Result<PackedCheckpoint, AppError> {
    pack_store_checkpoint_with_state(store_dir, include_f16, None)
}

/// Unpack a verified checkpoint archive into a fresh staging directory under
/// `dest_dir`'s parent (without mutating `dest_dir` yet). Returns
/// `(staging_dir, unpacked_files, raw_bytes, payload_sha256)`.
pub fn unpack_checkpoint_to_staging(
    gzip_bytes: &[u8],
    dest_dir: &Path,
    expected_gzip_sha256: Option<&str>,
) -> Result<(std::path::PathBuf, Vec<String>, usize, String), AppError> {
    let actual_sha = sha256_hex(gzip_bytes);
    if let Some(expected) = expected_gzip_sha256 {
        if !expected.eq_ignore_ascii_case(&actual_sha) {
            return Err(AppError::Internal(format!(
                "checkpoint SHA-256 mismatch: expected {expected}, got {actual_sha}"
            )));
        }
    }

    let decoder = GzDecoder::new(gzip_bytes);
    let mut raw = Vec::new();
    decoder
        .take(MAX_CHECKPOINT_UNCOMPRESSED_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| AppError::Internal(format!("gunzip checkpoint: {e}")))?;
    if raw.len() as u64 > MAX_CHECKPOINT_UNCOMPRESSED_BYTES {
        return Err(AppError::BadRequest(
            "checkpoint exceeds maximum uncompressed size limit (128 MiB)".into(),
        ));
    }
    if raw.len() < 4 {
        return Err(AppError::Internal(
            "corrupted checkpoint archive: shorter than 4-byte header prefix".into(),
        ));
    }
    let header_len = u32::from_le_bytes(raw[0..4].try_into().unwrap()) as usize;
    if 4 + header_len > raw.len() {
        return Err(AppError::Internal(
            "corrupted checkpoint archive: header length exceeds payload".into(),
        ));
    }
    let entries: Vec<BundleEntryMeta> = serde_json::from_slice(&raw[4..4 + header_len])
        .map_err(|e| AppError::Internal(format!("parse checkpoint header: {e}")))?;

    let mut has_key = false;
    let mut has_config = false;
    let mut has_journal = false;
    for entry in &entries {
        validate_entry_name(&entry.name)?;
        match entry.name.as_str() {
            "key" => has_key = true,
            "config.json" => has_config = true,
            "journal.jsonl" => has_journal = true,
            _ => {}
        }
    }
    if !(has_key && has_config && has_journal) {
        return Err(AppError::Internal(
            "checkpoint archive missing required Tidepool files (key, config.json, journal.jsonl)"
                .into(),
        ));
    }

    let parent = dest_dir
        .parent()
        .ok_or_else(|| AppError::Internal("store_dir has no parent directory".into()))?;
    fs::create_dir_all(parent)
        .map_err(|e| AppError::Internal(format!("create parent {}: {e}", parent.display())))?;

    let staging = parent.join(format!(
        ".hydrate-staging-{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&staging)
        .map_err(|e| AppError::Internal(format!("create staging {}: {e}", staging.display())))?;

    let mut offset = 4 + header_len;
    let mut written = Vec::with_capacity(entries.len());
    let write_res: Result<(), AppError> = (|| {
        for entry in &entries {
            let end = offset.checked_add(entry.bytes).ok_or_else(|| {
                AppError::Internal("checkpoint archive entry length overflow".into())
            })?;
            if end > raw.len() {
                return Err(AppError::Internal(format!(
                    "truncated checkpoint entry {}",
                    entry.name
                )));
            }
            let out_path = staging.join(&entry.name);
            if entry.name == "key" {
                // Create key file atomically with 0600 permissions so it is never world-readable.
                let mut opts = fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                let mut f = opts
                    .open(&out_path)
                    .map_err(|e| AppError::Internal(format!("create key {}: {e}", out_path.display())))?;
                f.write_all(&raw[offset..end])
                    .map_err(|e| AppError::Internal(format!("write key {}: {e}", out_path.display())))?;
                f.sync_all()
                    .map_err(|e| AppError::Internal(format!("sync key {}: {e}", out_path.display())))?;
            } else {
                fs::write(&out_path, &raw[offset..end])
                    .map_err(|e| AppError::Internal(format!("write {}: {e}", out_path.display())))?;
            }
            written.push(entry.name.clone());
            offset = end;
        }
        if offset != raw.len() {
            return Err(AppError::Internal(format!(
                "checkpoint archive trailing bytes: consumed {offset} of {}",
                raw.len()
            )));
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_dir_all(&staging);
        return Err(err);
    }

    Ok((staging, written, raw.len(), actual_sha))
}

/// Swap `staging` into `dest_dir`, returning an optional backup path that the
/// caller MUST either remove (after `Store::open` succeeds) or roll back!
pub fn swap_staging_preserving_backup(
    dest_dir: &Path,
    staging: &Path,
) -> Result<Option<std::path::PathBuf>, AppError> {
    let parent = dest_dir
        .parent()
        .ok_or_else(|| AppError::Internal("store_dir has no parent directory".into()))?;
    if dest_dir.exists() {
        let backup = parent.join(format!(".swap-backup-{}", uuid::Uuid::new_v4().simple()));
        fs::rename(dest_dir, &backup)
            .map_err(|e| AppError::Internal(format!("backup {}: {e}", dest_dir.display())))?;
        if let Err(e) = fs::rename(staging, dest_dir) {
            let rb = fs::rename(&backup, dest_dir);
            let _ = fs::remove_dir_all(staging);
            return Err(match rb {
                Ok(()) => AppError::Internal(format!("swap dir {}: {e}", dest_dir.display())),
                Err(rb_err) => AppError::Internal(format!(
                    "swap dir {} failed ({e}); restoring backup {} also failed ({rb_err})",
                    dest_dir.display(),
                    backup.display()
                )),
            });
        }
        Ok(Some(backup))
    } else {
        if let Err(e) = fs::rename(staging, dest_dir) {
            let _ = fs::remove_dir_all(staging);
            return Err(AppError::Internal(format!(
                "move dir {}: {e}",
                dest_dir.display()
            )));
        }
        Ok(None)
    }
}

/// Restore `backup` over `dest_dir` if reopening a swapped store fails.
/// Surfaces rollback failures explicitly instead of swallowing them.
pub fn rollback_swap_backup(dest_dir: &Path, backup: Option<&Path>) -> Result<(), AppError> {
    if dest_dir.exists() {
        fs::remove_dir_all(dest_dir).map_err(|e| {
            AppError::Internal(format!(
                "rollback failed removing broken {}: {e}",
                dest_dir.display()
            ))
        })?;
    }
    if let Some(bak) = backup {
        fs::rename(bak, dest_dir).map_err(|e| {
            AppError::Internal(format!(
                "rollback failed restoring {} -> {}: {e}",
                bak.display(),
                dest_dir.display()
            ))
        })?;
    }
    Ok(())
}

/// Verify, gunzip, and unpack a checkpoint archive into `dest_dir` (convenience wrapper).
pub fn unpack_store_checkpoint(
    gzip_bytes: &[u8],
    dest_dir: &Path,
    expected_gzip_sha256: Option<&str>,
) -> Result<(Vec<String>, usize, String), AppError> {
    let (staging, written, raw_len, sha) =
        unpack_checkpoint_to_staging(gzip_bytes, dest_dir, expected_gzip_sha256)?;
    let backup = swap_staging_preserving_backup(dest_dir, &staging)?;
    if let Some(bak) = backup {
        let _ = fs::remove_dir_all(bak);
    }
    Ok((written, raw_len, sha))
}

/// Upload an already-packed checkpoint archive to Walrus (call AFTER releasing the store lock).
pub async fn upload_packed_checkpoint(
    packed: PackedCheckpoint,
    head_pos: u64,
    transport: &dyn WalrusBlobTransport,
    owner: &str,
    account_id: &str,
    namespace: &str,
) -> Result<CheckpointSummary, AppError> {
    let uploaded = transport
        .encrypt_and_upload(owner, account_id, namespace, &packed.gzip_bytes)
        .await?;
    Ok(CheckpointSummary {
        owner: owner.to_owned(),
        namespace: namespace.to_owned(),
        checkpoint_blob_id: uploaded.blob_id,
        head_pos,
        raw_bytes: packed.raw_bytes,
        gzip_bytes: packed.gzip_bytes.len(),
        ciphertext_bytes: uploaded.ciphertext_bytes,
        payload_sha256: packed.gzip_sha256,
        includes_f16: packed.includes_f16,
        vector_count: packed.vector_count,
        compress_ms: packed.compress_ms,
        seal_encrypt_ms: uploaded.seal_encrypt_ms,
        walrus_upload_ms: uploaded.walrus_upload_ms,
    })
}

/// Pack, Seal-encrypt, and upload a Tidepool store checkpoint to Walrus.
pub async fn upload_store_checkpoint(
    store_dir: &Path,
    head_pos: u64,
    include_f16: bool,
    transport: &dyn WalrusBlobTransport,
    owner: &str,
    account_id: &str,
    namespace: &str,
) -> Result<CheckpointSummary, AppError> {
    let packed = pack_store_checkpoint(store_dir, include_f16)?;
    upload_packed_checkpoint(packed, head_pos, transport, owner, account_id, namespace).await
}

/// Download, Seal-decrypt, verify, and unpack into a staging dir (does NOT touch `dest_dir` yet!).
pub async fn download_checkpoint_to_staging(
    dest_dir: &Path,
    checkpoint_blob_id: &str,
    expected_sha256: Option<&str>,
    transport: &dyn WalrusBlobTransport,
    owner: &str,
    namespace: &str,
    auth: &AuthInfo,
) -> Result<(std::path::PathBuf, HydrationSummary), AppError> {
    let dl = transport
        .download_and_decrypt(owner, checkpoint_blob_id, auth)
        .await?;
    let t_unp = Instant::now();
    let (staging, unpacked_files, raw_bytes, payload_sha256) =
        unpack_checkpoint_to_staging(&dl.plaintext, dest_dir, expected_sha256)?;
    let gunzip_unpack_ms = t_unp.elapsed().as_millis() as u64;

    Ok((
        staging,
        HydrationSummary {
            owner: owner.to_owned(),
            namespace: namespace.to_owned(),
            checkpoint_blob_id: checkpoint_blob_id.to_owned(),
            raw_bytes,
            gzip_bytes: dl.plaintext.len(),
            ciphertext_bytes: dl.ciphertext_bytes,
            payload_sha256,
            unpacked_files,
            walrus_download_ms: dl.walrus_download_ms,
            seal_decrypt_ms: dl.seal_decrypt_ms,
            gunzip_unpack_ms,
            rust_open_ms: 0,
            restored_nodes: 0,
        },
    ))
}

/// Download, Seal-decrypt, verify, and unpack a Walrus checkpoint into `dest_dir`.
pub async fn download_and_unpack_checkpoint(
    dest_dir: &Path,
    checkpoint_blob_id: &str,
    expected_sha256: Option<&str>,
    transport: &dyn WalrusBlobTransport,
    owner: &str,
    namespace: &str,
    auth: &AuthInfo,
) -> Result<HydrationSummary, AppError> {
    let (staging, summary) = download_checkpoint_to_staging(
        dest_dir,
        checkpoint_blob_id,
        expected_sha256,
        transport,
        owner,
        namespace,
        auth,
    )
    .await?;
    let backup = swap_staging_preserving_backup(dest_dir, &staging)?;
    if let Some(bak) = backup {
        let _ = fs::remove_dir_all(bak);
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tidepool::encoder::BridgeEncoder;
    use crate::tidepool::transport::InMemoryWalrusTransport;
    use tidepool_compiler::context::WriteContext;
    use tidepool_memory::assertion::{Channel, Principal};
    use tidepool_memory::graph::Config as GraphConfig;
    use tidepool_memory::lattice::{Class, Tier};
    use tidepool_memory::node::BlobKind;
    use tidepool_memory::persist::Options as PersistOptions;
    use tidepool_memory::reader::Reader;
    use tidepool_memory::store::Store;
    use tidepool_query::hybrid::Ranking;
    use tidepool_query::recall::Query;

    fn test_auth(owner: &str) -> AuthInfo {
        AuthInfo {
            owner: owner.to_owned(),
            account_id: "0xacct".to_owned(),
            public_key: "pk".to_owned(),
            delegate_key: None,
            seal_session: None,
        }
    }

    #[test]
    fn f32_to_f16_handles_normal_subnormal_and_rounding() {
        assert_eq!(f32_to_f16_bits(0.0), 0x0000);
        assert_eq!(f32_to_f16_bits(1.0), 0x3c00);
        assert_eq!(f32_to_f16_bits(-2.0), 0xc000);
        // Smallest positive normal f16 is 2^-14 = 6.1035156e-5 (0x0400)
        assert_eq!(f32_to_f16_bits(2f32.powi(-14)), 0x0400);
        // Half of smallest normal is subnormal 2^-15 (0x0200), not flushed to zero
        assert_eq!(f32_to_f16_bits(2f32.powi(-15)), 0x0200);
        // Infinity preserved
        assert_eq!(f32_to_f16_bits(f32::INFINITY), 0x7c00);
    }

    #[tokio::test]
    async fn checkpoint_and_cold_hydrate_into_fresh_dir_passes_address_key_check() {
        let root = std::env::temp_dir().join(format!(
            "walm-ckpt-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let src_dir = root.join("src_store");
        let dst_dir = root.join("dst_store");
        fs::create_dir_all(&src_dir).unwrap();

        let enc = BridgeEncoder::trigrams();
        let mut store = Store::open(&src_dir, GraphConfig::default(), &enc).unwrap();
        let ts = jiff::Timestamp::now();
        tidepool_compiler::vocab::bootstrap(&mut store, ts, &enc).unwrap();
        let ctx = WriteContext::new(Principal::new("0xalice", Tier::Trusted), "memwal", ts)
            .on_channel(Channel::Operator)
            .at_clearance(Class::Private);
        tidepool_compiler::record(
            &mut store,
            ctx,
            BlobKind::TranscriptSpan,
            "Alice prefers Rust and deploys on Walrus",
            &enc,
        )
        .unwrap();
        store.flush().unwrap();
        let expected_nodes = store.graph().node_ids().count();
        let head_pos = store.journal().next_pos().0;
        drop(store);

        let transport = InMemoryWalrusTransport::new();
        let ckpt = upload_store_checkpoint(
            &src_dir,
            head_pos,
            true,
            &transport,
            "0xalice",
            "0xacct",
            "default",
        )
        .await
        .unwrap();
        assert!(ckpt.includes_f16);
        assert!(ckpt.vector_count > 0);
        assert!(ckpt.gzip_bytes < ckpt.raw_bytes);

        // Cross-owner download must be denied.
        let denied = download_and_unpack_checkpoint(
            &dst_dir,
            &ckpt.checkpoint_blob_id,
            Some(&ckpt.payload_sha256),
            &transport,
            "0xbob",
            "default",
            &test_auth("0xbob"),
        )
        .await;
        assert!(denied.is_err());

        // SHA-256 mismatch must be rejected.
        let bad_sha = download_and_unpack_checkpoint(
            &dst_dir,
            &ckpt.checkpoint_blob_id,
            Some("0000000000000000000000000000000000000000000000000000000000000000"),
            &transport,
            "0xalice",
            "default",
            &test_auth("0xalice"),
        )
        .await;
        assert!(bad_sha.is_err());

        // Valid cold hydration into brand-new directory passes keyed-BLAKE3 address verification!
        let hyd = download_and_unpack_checkpoint(
            &dst_dir,
            &ckpt.checkpoint_blob_id,
            Some(&ckpt.payload_sha256),
            &transport,
            "0xalice",
            "default",
            &test_auth("0xalice"),
        )
        .await
        .unwrap();
        assert!(hyd.unpacked_files.contains(&"key".to_owned()));
        assert!(hyd.unpacked_files.contains(&"journal.jsonl".to_owned()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let key_mode = fs::metadata(dst_dir.join("key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(key_mode, 0o600, "restored AddressKey file must be 0o600");
        }

        let reopened = Store::open_with(
            &dst_dir,
            GraphConfig::default(),
            &enc,
            &PersistOptions {
                flush_every: 64,
                rebuild: true,
            },
        )
        .unwrap();
        assert_eq!(reopened.graph().node_ids().count(), expected_nodes);
        let reader = Reader::new("0xalice", Class::Private);
        let q = Query::text("Alice Rust Walrus", 2048);
        let view =
            tidepool_query::recall::with_ranking(reopened.graph(), &reader, &enc, &q, Ranking::Hybrid)
                .unwrap();
        assert!(!view.nodes.is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn unpack_rejects_path_traversal_entries() {
        let meta = vec![BundleEntryMeta {
            name: "../evil".to_owned(),
            bytes: 3,
        }];
        let header = serde_json::to_vec(&meta).unwrap();
        let mut raw = Vec::new();
        raw.extend_from_slice(&((header.len() + 1) as u32).to_le_bytes());
        raw.extend_from_slice(&header);
        raw.push(b'\n');
        raw.extend_from_slice(b"abc");
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(&raw).unwrap();
        let gz = enc.finish().unwrap();

        let dest = std::env::temp_dir().join(format!(
            "walm-ckpt-evil-{}",
            uuid::Uuid::new_v4().simple()
        ));
        assert!(unpack_store_checkpoint(&gz, &dest, None).is_err());
    }
}
