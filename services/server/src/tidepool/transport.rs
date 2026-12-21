//! Seal + Walrus binary blob transport used by Tidepool checkpoints,
//! heavy provenance offloading, `tidepool-brain` publishing, and compacted
//! snapshot uploads.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;

use crate::storage::seal::{self, SealCredential};
use crate::storage::walrus;
use crate::types::{AppError, AuthInfo, Config, KeyPool};

/// Metadata and timing breakdown from a Seal encrypt + Walrus upload.
#[derive(Debug, Clone)]
pub struct UploadedBlob {
    pub blob_id: String,
    pub object_id: Option<String>,
    pub end_epoch: Option<i32>,
    pub plaintext_bytes: usize,
    pub ciphertext_bytes: usize,
    pub seal_encrypt_ms: u64,
    pub walrus_upload_ms: u64,
}

/// Decrypted bytes and timing breakdown from a Walrus download + Seal decrypt.
#[derive(Debug, Clone)]
pub struct DownloadedBlob {
    pub plaintext: Vec<u8>,
    pub ciphertext_bytes: usize,
    pub walrus_download_ms: u64,
    pub seal_decrypt_ms: u64,
}

/// Chain-agnostic binary Seal + Walrus transport seam for Tidepool persistence.
#[async_trait]
pub trait WalrusBlobTransport: Send + Sync {
    async fn encrypt_and_upload(
        &self,
        owner: &str,
        account_id: &str,
        namespace: &str,
        plaintext: &[u8],
    ) -> Result<UploadedBlob, AppError>;

    async fn download_and_decrypt(
        &self,
        owner: &str,
        blob_id: &str,
        auth: &AuthInfo,
    ) -> Result<DownloadedBlob, AppError>;
}

/// Production transport backed by the Walrus upload-relay and Seal sidecars.
pub struct SidecarWalrusTransport {
    http_client: reqwest::Client,
    key_pool: Arc<KeyPool>,
    config: Arc<Config>,
}

impl SidecarWalrusTransport {
    pub fn new(
        http_client: reqwest::Client,
        key_pool: Arc<KeyPool>,
        config: Arc<Config>,
    ) -> Self {
        Self {
            http_client,
            key_pool,
            config,
        }
    }
}

#[async_trait]
impl WalrusBlobTransport for SidecarWalrusTransport {
    async fn encrypt_and_upload(
        &self,
        owner: &str,
        account_id: &str,
        namespace: &str,
        plaintext: &[u8],
    ) -> Result<UploadedBlob, AppError> {
        let t_enc = Instant::now();
        let ciphertext = seal::seal_encrypt(
            &self.http_client,
            &self.config.seal_sidecar_url,
            self.config.sidecar_secret.as_deref(),
            plaintext,
            owner,
            account_id,
            &self.config.package_id,
            self.config.seal_expected_committee_identity.as_ref(),
        )
        .await?;
        let seal_encrypt_ms = t_enc.elapsed().as_millis() as u64;

        let key_index = self.key_pool.least_loaded_index().ok_or_else(|| {
            AppError::Internal(
                "No Sui keys configured (set SERVER_SUI_PRIVATE_KEYS or SERVER_SUI_PRIVATE_KEY)"
                    .into(),
            )
        })?;
        let _wallet_slot = self.key_pool.begin_attempt(key_index);

        let t_up = Instant::now();
        let upload = walrus::upload_blob(
            &self.http_client,
            &self.config.sidecar_url,
            self.config.sidecar_secret.as_deref(),
            &ciphertext,
            self.config.walrus_storage_epochs as u64,
            owner,
            key_index,
            namespace,
            &self.config.package_id,
            None,
            None,
            walrus::SealPersistence::V1New {
                account_id,
                registry_id: &self.config.registry_id,
                policy_package_id: &self.config.seal_policy_package_id,
            },
        )
        .await
        .map_err(|e| match e {
            walrus::UploadBlobError::App(err) => err,
            walrus::UploadBlobError::MetadataTransferFailed {
                blob_id, message, ..
            } => AppError::Internal(format!(
                "Walrus upload succeeded (blob_id={blob_id}) but metadata transfer failed: {message}"
            )),
        })?;
        let walrus_upload_ms = t_up.elapsed().as_millis() as u64;

        Ok(UploadedBlob {
            blob_id: upload.blob_id,
            object_id: upload.object_id,
            end_epoch: upload.end_epoch,
            plaintext_bytes: plaintext.len(),
            ciphertext_bytes: ciphertext.len(),
            seal_encrypt_ms,
            walrus_upload_ms,
        })
    }

    async fn download_and_decrypt(
        &self,
        _owner: &str,
        blob_id: &str,
        auth: &AuthInfo,
    ) -> Result<DownloadedBlob, AppError> {
        let credential =
            SealCredential::from_auth_or_fallback(auth, self.config.sui_private_key.as_deref())
                .ok_or_else(|| {
                    AppError::Internal(
                        "SEAL credential required (x-seal-session, x-delegate-key, or SERVER_SUI_PRIVATE_KEY)"
                            .into(),
                    )
                })?;

        let t_dl = Instant::now();
        let ciphertext = walrus::download_blob_from_aggregators(
            &self.http_client,
            &self.config.walrus_aggregator_urls,
            blob_id,
            self.config.walrus_skip_consistency_check,
            Duration::from_millis(self.config.walrus_aggregator_race_after_ms),
        )
        .await?;
        let walrus_download_ms = t_dl.elapsed().as_millis() as u64;

        let t_dec = Instant::now();
        let plaintext = seal::seal_decrypt(
            &self.http_client,
            &self.config.seal_sidecar_url,
            self.config.sidecar_secret.as_deref(),
            &ciphertext,
            &credential,
            &self.config.package_id,
            &self.config.seal_policy_package_id,
            &self.config.registry_id,
            &auth.account_id,
        )
        .await?;
        let seal_decrypt_ms = t_dec.elapsed().as_millis() as u64;

        Ok(DownloadedBlob {
            plaintext,
            ciphertext_bytes: ciphertext.len(),
            walrus_download_ms,
            seal_decrypt_ms,
        })
    }
}

/// Deterministic in-memory transport for unit tests (enforces owner ACL on decrypt).
#[derive(Default)]
pub struct InMemoryWalrusTransport {
    blobs: RwLock<HashMap<String, (String, Vec<u8>)>>,
}

impl InMemoryWalrusTransport {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn blob_count(&self) -> usize {
        self.blobs.read().await.len()
    }

    pub async fn raw_blob(&self, blob_id: &str) -> Option<Vec<u8>> {
        self.blobs.read().await.get(blob_id).map(|(_, b)| b.clone())
    }
}

#[async_trait]
impl WalrusBlobTransport for InMemoryWalrusTransport {
    async fn encrypt_and_upload(
        &self,
        owner: &str,
        _account_id: &str,
        _namespace: &str,
        plaintext: &[u8],
    ) -> Result<UploadedBlob, AppError> {
        // Content-addressed deterministic base64url-like blob ID derived from owner + payload.
        let mut hasher = Sha256::new();
        hasher.update(owner.as_bytes());
        hasher.update(b":");
        hasher.update(plaintext);
        let digest = hex::encode(hasher.finalize());
        let blob_id = format!("mem_{}", &digest[..32]);
        // Simulate Seal envelope overhead (+292 B) for realistic byte accounting.
        let mut envelope = Vec::with_capacity(plaintext.len() + 292);
        envelope.extend_from_slice(plaintext);
        self.blobs
            .write()
            .await
            .insert(blob_id.clone(), (owner.to_owned(), envelope));
        Ok(UploadedBlob {
            blob_id,
            object_id: None,
            end_epoch: Some(1),
            plaintext_bytes: plaintext.len(),
            ciphertext_bytes: plaintext.len() + 292,
            seal_encrypt_ms: 0,
            walrus_upload_ms: 0,
        })
    }

    async fn download_and_decrypt(
        &self,
        owner: &str,
        blob_id: &str,
        _auth: &AuthInfo,
    ) -> Result<DownloadedBlob, AppError> {
        let guard = self.blobs.read().await;
        let (stored_owner, bytes) = guard
            .get(blob_id)
            .ok_or_else(|| AppError::BlobNotFound(format!("blob {blob_id} not found")))?;
        if stored_owner != owner {
            return Err(AppError::Forbidden(format!(
                "SEAL policy denied: blob {blob_id} belongs to another owner"
            )));
        }
        Ok(DownloadedBlob {
            plaintext: bytes.clone(),
            ciphertext_bytes: bytes.len() + 292,
            walrus_download_ms: 0,
            seal_decrypt_ms: 0,
        })
    }
}
