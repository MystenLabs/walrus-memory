//! Store large provenance outside the graph, leaving a searchable preview.

use std::io::{Read, Write};

use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::transport::WalrusBlobTransport;
use crate::types::{AppError, AuthInfo};

pub const WALRUS_REF_PREFIX: &str = "[walrus-ref:";
pub const PREVIEW_MAX_CHARS: usize = 240;
const MAX_RAW_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OffloadedProvenance {
    pub walrus_blob_id: String,
    pub content_sha256: String,
    pub raw_bytes: usize,
    pub gzip_bytes: usize,
    pub ciphertext_bytes: usize,
    pub preview_text: String,
    pub stub_text: String,
    pub seal_encrypt_ms: u64,
    pub walrus_upload_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FetchedProvenance {
    pub walrus_blob_id: String,
    pub content_sha256: String,
    pub raw_bytes: usize,
    pub content: String,
    pub walrus_download_ms: u64,
    pub seal_decrypt_ms: u64,
}

fn preview_text(text: &str) -> String {
    let mut chars = text.chars().peekable();
    std::iter::from_fn(|| {
        let ch = chars.next()?;
        if ch == '\r' {
            chars.next_if_eq(&'\n');
            Some(' ')
        } else if ch == '\n' {
            Some(' ')
        } else {
            Some(ch)
        }
    })
    .take(PREVIEW_MAX_CHARS)
    .collect()
}

pub fn build_stub_text(blob_id: &str, sha256: &str, raw_bytes: usize, preview: &str) -> String {
    let preview = preview_text(preview);
    format!("{WALRUS_REF_PREFIX}walrus://{blob_id} sha256:{sha256} bytes:{raw_bytes}] {preview}")
}

pub fn parse_stub_ref(text: &str) -> Option<(String, String, usize)> {
    let (header, _) = text
        .strip_prefix(WALRUS_REF_PREFIX)?
        .strip_prefix("walrus://")?
        .split_once(']')?;
    let (blob_id, rest) = header.split_once(" sha256:")?;
    let (sha256, size) = rest.split_once(" bytes:")?;
    if blob_id.is_empty()
        || blob_id.contains(char::is_whitespace)
        || sha256.is_empty()
        || sha256.contains(char::is_whitespace)
        || !size.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some((blob_id.to_owned(), sha256.to_owned(), size.parse().ok()?))
}

/// Pre-compressed provenance payload ready for quota reservation and Walrus upload.
#[derive(Debug, Clone)]
pub struct PreparedProvenance {
    pub content_sha256: String,
    pub raw_bytes: usize,
    pub gzip_bytes: Vec<u8>,
    pub preview_text: String,
}

/// Step 1 of provenance offload (sync): validate size, hash, gzip, and build preview
/// so callers know exact compressed byte size for storage quota admission BEFORE uploading.
pub fn prepare_provenance_offload(raw_text: &str) -> Result<PreparedProvenance, AppError> {
    if raw_text.len() > MAX_RAW_BYTES {
        return Err(AppError::BadRequest("provenance exceeds 32 MiB".into()));
    }
    let content_sha256 = hex::encode(Sha256::digest(raw_text.as_bytes()));
    let mut encoder = GzEncoder::new(Vec::new(), Compression::new(6));
    encoder
        .write_all(raw_text.as_bytes())
        .map_err(|e| AppError::Internal(format!("gzip provenance: {e}")))?;
    let gzip_bytes = encoder
        .finish()
        .map_err(|e| AppError::Internal(format!("finish gzip provenance: {e}")))?;
    Ok(PreparedProvenance {
        content_sha256,
        raw_bytes: raw_text.len(),
        gzip_bytes,
        preview_text: preview_text(raw_text),
    })
}

/// Step 2 of provenance offload (async): Seal-encrypt and upload the prepared gzip payload.
pub async fn upload_prepared_provenance(
    prepared: PreparedProvenance,
    transport: &dyn WalrusBlobTransport,
    owner: &str,
    account_id: &str,
    namespace: &str,
) -> Result<OffloadedProvenance, AppError> {
    let upload = transport
        .encrypt_and_upload(owner, account_id, namespace, &prepared.gzip_bytes)
        .await?;
    let stub_text = build_stub_text(
        &upload.blob_id,
        &prepared.content_sha256,
        prepared.raw_bytes,
        &prepared.preview_text,
    );
    Ok(OffloadedProvenance {
        walrus_blob_id: upload.blob_id,
        content_sha256: prepared.content_sha256,
        raw_bytes: prepared.raw_bytes,
        gzip_bytes: prepared.gzip_bytes.len(),
        ciphertext_bytes: upload.ciphertext_bytes,
        preview_text: prepared.preview_text,
        stub_text,
        seal_encrypt_ms: upload.seal_encrypt_ms,
        walrus_upload_ms: upload.walrus_upload_ms,
    })
}

pub async fn offload_heavy_provenance(
    transport: &dyn WalrusBlobTransport,
    owner: &str,
    account_id: &str,
    namespace: &str,
    raw_text: &str,
) -> Result<OffloadedProvenance, AppError> {
    let prepared = prepare_provenance_offload(raw_text)?;
    upload_prepared_provenance(prepared, transport, owner, account_id, namespace).await
}

pub async fn fetch_offloaded_provenance(
    transport: &dyn WalrusBlobTransport,
    owner: &str,
    blob_id: &str,
    expected_sha256: Option<&str>,
    auth: &AuthInfo,
) -> Result<FetchedProvenance, AppError> {
    let download = transport.download_and_decrypt(owner, blob_id, auth).await?;
    let mut raw = Vec::new();
    GzDecoder::new(download.plaintext.as_slice())
        .take(MAX_RAW_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|e| AppError::Internal(format!("gunzip provenance: {e}")))?;
    if raw.len() > MAX_RAW_BYTES {
        return Err(AppError::Internal("provenance exceeds 32 MiB".into()));
    }
    let content_sha256 = hex::encode(Sha256::digest(&raw));
    if expected_sha256.is_some_and(|expected| expected != content_sha256) {
        return Err(AppError::Internal("provenance SHA-256 mismatch".into()));
    }
    let content = String::from_utf8(raw)
        .map_err(|e| AppError::Internal(format!("invalid provenance UTF-8: {e}")))?;
    Ok(FetchedProvenance {
        walrus_blob_id: blob_id.to_owned(),
        content_sha256,
        raw_bytes: content.len(),
        content,
        walrus_download_ms: download.walrus_download_ms,
        seal_decrypt_ms: download.seal_decrypt_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tidepool::transport::InMemoryWalrusTransport;

    fn auth(owner: &str) -> AuthInfo {
        AuthInfo {
            owner: owner.into(),
            account_id: "acct".into(),
            public_key: "pk".into(),
            delegate_key: None,
            seal_session: None,
        }
    }

    #[test]
    fn preview_counts_unicode_characters_and_normalizes_line_breaks() {
        let text = format!("a\r\nb\nc\r{}!", "🦭".repeat(240));
        let stub = build_stub_text("id", "abc", text.len(), &text);
        assert_eq!(
            stub,
            format!(
                "[walrus-ref:walrus://id sha256:abc bytes:{}] a b c {}",
                text.len(),
                "🦭".repeat(234)
            )
        );
    }

    #[test]
    fn parse_only_the_leading_reference() {
        let stub = build_stub_text("a_-", "abc", 42, "] bytes:0]");
        assert_eq!(
            parse_stub_ref(&stub),
            Some(("a_-".into(), "abc".into(), 42))
        );
        for bad in [
            "plain",
            "prefix [walrus-ref:walrus://id sha256:a bytes:1]",
            "[walrus-ref:walrus:// sha256:a bytes:1]",
            "[walrus-ref:walrus://id bytes:1]",
            "[walrus-ref:walrus://id sha256:a bytes:-2]",
            "[walrus-ref:walrus://id sha256:a bytes:1",
        ] {
            assert_eq!(parse_stub_ref(bad), None);
        }
    }

    #[tokio::test]
    async fn round_trip_from_stub() {
        let transport = InMemoryWalrusTransport::new();
        let text = "Résumé\n🦭".repeat(2048);
        let saved = offload_heavy_provenance(&transport, "alice", "acct", "ns", &text)
            .await
            .unwrap();
        let (id, hash, size) = parse_stub_ref(&saved.stub_text).unwrap();
        assert_eq!(id, saved.walrus_blob_id);
        assert_eq!(size, text.len());
        assert_eq!(hash, hex::encode(Sha256::digest(text.as_bytes())));
        assert!(saved.gzip_bytes < size && saved.ciphertext_bytes > saved.gzip_bytes);
        assert_eq!(saved.preview_text.chars().count(), PREVIEW_MAX_CHARS);
        assert!(saved.stub_text.ends_with(&saved.preview_text));
        let fetched =
            fetch_offloaded_provenance(&transport, "alice", &id, Some(&hash), &auth("alice"))
                .await
                .unwrap();
        assert_eq!(fetched.content, text);
        assert_eq!(fetched.raw_bytes, size);
        assert_eq!(fetched.content_sha256, hash);
    }

    #[tokio::test]
    async fn rejects_wrong_digest_and_other_owner() {
        let transport = InMemoryWalrusTransport::new();
        let saved = offload_heavy_provenance(&transport, "alice", "acct", "ns", "private")
            .await
            .unwrap();
        let id = &saved.walrus_blob_id;
        assert!(
            matches!(fetch_offloaded_provenance(&transport,"alice",id,Some("wrong"),&auth("alice")).await, Err(AppError::Internal(msg)) if msg.contains("SHA-256"))
        );
        assert!(matches!(
            fetch_offloaded_provenance(&transport, "bob", id, None, &auth("bob")).await,
            Err(AppError::Forbidden(_))
        ));
    }

    #[tokio::test]
    async fn rejects_invalid_utf8_and_oversized_decompressed_content() {
        let transport = InMemoryWalrusTransport::new();
        for (raw, reason) in [
            (vec![0xff], "UTF-8"),
            (vec![0; MAX_RAW_BYTES + 1], "32 MiB"),
        ] {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
            encoder.write_all(&raw).unwrap();
            let blob = transport
                .encrypt_and_upload("alice", "acct", "ns", &encoder.finish().unwrap())
                .await
                .unwrap();
            assert!(
                matches!(fetch_offloaded_provenance(&transport,"alice",&blob.blob_id,None,&auth("alice")).await, Err(AppError::Internal(msg)) if msg.contains(reason))
            );
        }
    }
}
