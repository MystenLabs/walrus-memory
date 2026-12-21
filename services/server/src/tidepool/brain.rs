//! Publish and import policy-bounded Tidepool contributions through Seal and Walrus.

use std::io::{Read, Write};

use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tidepool_brain::{Bundle, ExportPolicy};
use tidepool_memory::{
    encoder::Encoder, graph::Liveness, lattice::Class, node::Node, reader::Reader, store::Store,
};

use super::transport::WalrusBlobTransport;
use crate::types::{AppError, AuthInfo};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishedBrain {
    pub brain_id: String,
    pub walrus_blob_id: String,
    pub topic: String,
    pub title: String,
    pub fingerprint: String,
    pub node_count: usize,
    pub edge_count: usize,
    pub root_count: usize,
    pub raw_bytes: usize,
    pub gzip_bytes: usize,
    pub ciphertext_bytes: usize,
    pub payload_sha256: String,
    pub seal_encrypt_ms: u64,
    pub walrus_upload_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportedBrain {
    pub walrus_blob_id: String,
    pub topic: String,
    pub fingerprint: String,
    pub new_nodes: usize,
    pub new_edges: usize,
    pub new_assertions: usize,
    pub duplicate_assertions: usize,
    pub walrus_download_ms: u64,
    pub seal_decrypt_ms: u64,
}

/// In-memory prepared `tidepool-brain` offer ready for lock-free Seal + Walrus upload.
#[derive(Debug, Clone)]
pub struct PreparedBrain {
    pub topic: String,
    pub title: String,
    pub fingerprint: String,
    pub node_count: usize,
    pub edge_count: usize,
    pub root_count: usize,
    pub raw_bytes: usize,
    pub gzip_bytes: Vec<u8>,
    pub payload_sha256: String,
}

/// Downloaded and SHA-256-verified `tidepool-brain` bundle ready for synchronous store accept.
pub struct DownloadedBrain {
    pub walrus_blob_id: String,
    pub bundle: Bundle,
    pub walrus_download_ms: u64,
    pub seal_decrypt_ms: u64,
}

/// Step 1 of Brain publishing (sync, runs while holding the store lock):
/// export policy-bounded `Bundle`, serialize, hash, and gzip.
pub fn prepare_brain_offer(
    store: &Store,
    encoder: &(dyn Encoder + Sync),
    owner: &str,
    topic: &str,
    title: &str,
    max_class: Class,
    include_evidence: bool,
) -> Result<PreparedBrain, AppError> {
    let graph = store.graph();
    let reader = Reader::new(owner, max_class);
    let mut policy = ExportPolicy {
        max_class,
        max_nodes: 256,
        budget: 4000,
        depth: 3,
        evidence: Default::default(),
    };
    if include_evidence {
        policy.evidence.extend(graph.node_ids().filter(|id| {
            graph.record(*id).is_some_and(|record| {
                record.liveness == Liveness::Live && matches!(record.node, Node::Blob { .. })
            })
        }));
    }
    let bundle = tidepool_brain::offer(graph, &reader, encoder, topic, &[], &policy)
        .map_err(|e| AppError::Internal(format!("offer brain: {e}")))?;
    let fingerprint = bundle
        .fingerprint()
        .map_err(|e| AppError::Internal(format!("fingerprint brain: {e}")))?;
    let raw = serde_json::to_vec(&bundle)
        .map_err(|e| AppError::Internal(format!("serialize brain: {e}")))?;
    let payload_sha256 = hex::encode(Sha256::digest(&raw));
    let mut gzip = GzEncoder::new(Vec::new(), Compression::new(6));
    gzip.write_all(&raw)
        .map_err(|e| AppError::Internal(format!("gzip brain: {e}")))?;
    let compressed = gzip
        .finish()
        .map_err(|e| AppError::Internal(format!("finish gzip brain: {e}")))?;
    Ok(PreparedBrain {
        topic: bundle.topic,
        title: title.to_owned(),
        fingerprint,
        node_count: bundle.nodes.len(),
        edge_count: bundle.edges.len(),
        root_count: bundle.manifest.roots.len(),
        raw_bytes: raw.len(),
        gzip_bytes: compressed,
        payload_sha256,
    })
}

/// Step 2 of Brain publishing (async, runs AFTER releasing the store lock):
/// Seal-encrypt and upload the prepared gzipped bundle to Walrus.
pub async fn upload_prepared_brain(
    prepared: PreparedBrain,
    transport: &dyn WalrusBlobTransport,
    owner: &str,
    account_id: &str,
    namespace: &str,
) -> Result<PublishedBrain, AppError> {
    let upload = transport
        .encrypt_and_upload(owner, account_id, namespace, &prepared.gzip_bytes)
        .await?;
    Ok(PublishedBrain {
        brain_id: uuid::Uuid::new_v4().to_string(),
        walrus_blob_id: upload.blob_id,
        topic: prepared.topic,
        title: prepared.title,
        fingerprint: prepared.fingerprint,
        node_count: prepared.node_count,
        edge_count: prepared.edge_count,
        root_count: prepared.root_count,
        raw_bytes: prepared.raw_bytes,
        gzip_bytes: prepared.gzip_bytes.len(),
        ciphertext_bytes: upload.ciphertext_bytes,
        payload_sha256: prepared.payload_sha256,
        seal_encrypt_ms: upload.seal_encrypt_ms,
        walrus_upload_ms: upload.walrus_upload_ms,
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn publish_brain_to_walrus(
    store: &Store,
    encoder: &(dyn Encoder + Sync),
    transport: &dyn WalrusBlobTransport,
    owner: &str,
    account_id: &str,
    namespace: &str,
    topic: &str,
    title: &str,
    max_class: Class,
    include_evidence: bool,
) -> Result<PublishedBrain, AppError> {
    let prepared = prepare_brain_offer(store, encoder, owner, topic, title, max_class, include_evidence)?;
    upload_prepared_brain(prepared, transport, owner, account_id, namespace).await
}

/// Step 1 of Brain import (async, runs BEFORE acquiring the store lock):
/// download from Walrus, Seal-decrypt, gunzip, SHA-256 verify, and parse `Bundle`.
pub async fn download_brain_bundle(
    transport: &dyn WalrusBlobTransport,
    owner: &str,
    walrus_blob_id: &str,
    expected_sha256: Option<&str>,
    auth: &AuthInfo,
) -> Result<DownloadedBrain, AppError> {
    const MAX_RAW_BYTES: usize = tidepool_brain::MAX_BYTES * 2;
    let download = transport
        .download_and_decrypt(owner, walrus_blob_id, auth)
        .await?;
    let mut raw = Vec::new();
    GzDecoder::new(download.plaintext.as_slice())
        .take(MAX_RAW_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|e| AppError::Internal(format!("gunzip brain: {e}")))?;
    if raw.len() > MAX_RAW_BYTES {
        return Err(AppError::Internal(
            "brain exceeds decompression limit".into(),
        ));
    }
    if expected_sha256.is_some_and(|expected| expected != hex::encode(Sha256::digest(&raw))) {
        return Err(AppError::Internal("brain SHA-256 mismatch".into()));
    }
    let bundle =
        Bundle::read(&raw[..]).map_err(|e| AppError::Internal(format!("read brain: {e}")))?;
    Ok(DownloadedBrain {
        walrus_blob_id: walrus_blob_id.to_owned(),
        bundle,
        walrus_download_ms: download.walrus_download_ms,
        seal_decrypt_ms: download.seal_decrypt_ms,
    })
}

/// Step 2 of Brain import (sync, runs while holding the store lock):
/// review, additively accept into `store`, and flush.
pub fn accept_downloaded_brain(
    store: &mut Store,
    encoder: &(dyn Encoder + Sync),
    downloaded: DownloadedBrain,
    max_class: Class,
) -> Result<ImportedBrain, AppError> {
    let review = tidepool_brain::review(store, &downloaded.bundle, max_class, encoder)
        .map_err(|e| AppError::Internal(format!("review brain: {e}")))?;
    let accepted = tidepool_brain::accept(
        store,
        &downloaded.bundle,
        &review.fingerprint,
        max_class,
        encoder,
    )
    .map_err(|e| AppError::Internal(format!("accept brain: {e}")))?;
    store
        .flush()
        .map_err(|e| AppError::Internal(format!("flush imported brain: {e}")))?;
    Ok(ImportedBrain {
        walrus_blob_id: downloaded.walrus_blob_id,
        topic: downloaded.bundle.topic,
        fingerprint: accepted.fingerprint,
        new_nodes: accepted.new_nodes,
        new_edges: accepted.new_edges,
        new_assertions: accepted.new_assertions,
        duplicate_assertions: accepted.duplicate_assertions,
        walrus_download_ms: downloaded.walrus_download_ms,
        seal_decrypt_ms: downloaded.seal_decrypt_ms,
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn import_brain_from_walrus(
    store: &mut Store,
    encoder: &(dyn Encoder + Sync),
    transport: &dyn WalrusBlobTransport,
    owner: &str,
    walrus_blob_id: &str,
    expected_sha256: Option<&str>,
    max_class: Class,
    auth: &AuthInfo,
) -> Result<ImportedBrain, AppError> {
    let downloaded =
        download_brain_bundle(transport, owner, walrus_blob_id, expected_sha256, auth).await?;
    accept_downloaded_brain(store, encoder, downloaded, max_class)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tidepool::{transport::InMemoryWalrusTransport, BridgeEncoder};
    use tidepool_compiler::context::WriteContext;
    use tidepool_memory::{
        assertion::{Channel, Principal},
        graph::Config,
        lattice::Tier,
        node::{BlobKind, Literal, Value},
    };
    use tidepool_query::{hybrid::Ranking, recall::Query};

    #[tokio::test]
    async fn publish_import_recall_and_replay_across_namespaces() {
        let root = std::env::temp_dir().join(format!("walrus-brain-{}", uuid::Uuid::new_v4()));
        let enc = BridgeEncoder::trigrams();
        let now = jiff::Timestamp::now();
        let fresh = |namespace: &str| {
            let dir = root.join("owner").join(namespace);
            std::fs::create_dir_all(&dir).unwrap();
            let mut store = Store::open(&dir, Config::default(), &enc).unwrap();
            tidepool_compiler::vocab::bootstrap(&mut store, now, &enc).unwrap();
            store
        };
        let mut source = fresh("ns-a");
        let mut dest = fresh("ns-b");
        let class = Class::Private;
        let context = || {
            WriteContext::new(Principal::new("owner", Tier::Trusted), "session", now)
                .on_channel(Channel::Operator)
                .at_clearance(class)
        };
        let fact = "Move resources cannot be implicitly copied";
        let span =
            tidepool_compiler::record(&mut source, context(), BlobKind::TranscriptSpan, fact, &enc)
                .unwrap()
                .delta
                .new_nodes[0];
        let schema = serde_json::from_value(serde_json::json!({"ops":[
            {"op":"fact","as":"f","subject":"Move","predicate":"semantics","object":{"text":fact},"cites":[span]},
            {"op":"edge","kind":"grounds","from":{"ref":"f"},"to":{"id":span},"cites":[span]}
        ]})).unwrap();
        let ctx = context().shown(class, source.graph().node_ids());
        tidepool_compiler::commit_strict(&mut source, ctx, schema, &enc).unwrap();

        let transport = InMemoryWalrusTransport::new();
        let auth = AuthInfo {
            owner: "owner".into(),
            account_id: "acct".into(),
            public_key: "pk".into(),
            delegate_key: None,
            seal_session: None,
        };
        let published = publish_brain_to_walrus(
            &source,
            &enc,
            &transport,
            "owner",
            "acct",
            "ns-a",
            "Move",
            "Move semantics",
            class,
            true,
        )
        .await
        .unwrap();
        assert!(published.node_count > 0 && published.root_count > 0);
        assert_eq!(published.edge_count, 1);
        assert_eq!(transport.blob_count().await, 1);
        assert!(published.ciphertext_bytes > published.gzip_bytes);
        let id = &published.walrus_blob_id;
        let before = dest.journal().next_pos();
        assert!(
            matches!(import_brain_from_walrus(&mut dest,&enc,&transport,"owner",id,Some("wrong"),class,&auth).await,Err(AppError::Internal(msg)) if msg.contains("SHA-256"))
        );
        assert_eq!(dest.journal().next_pos(), before);
        let imported = import_brain_from_walrus(
            &mut dest,
            &enc,
            &transport,
            "owner",
            id,
            Some(&published.payload_sha256),
            class,
            &auth,
        )
        .await
        .unwrap();
        assert_eq!(imported.fingerprint, published.fingerprint);
        assert!(imported.new_nodes > 0 && imported.new_assertions > 0);
        assert_eq!(imported.new_edges, published.edge_count);

        drop(dest);
        let mut dest = Store::open(&root.join("owner/ns-b"), Config::default(), &enc).unwrap();
        let view = tidepool_query::recall::with_ranking(
            dest.graph(),
            &Reader::new("owner", class),
            &enc,
            &Query::text("Move", 2048),
            Ranking::Hybrid,
        )
        .unwrap();
        assert!(view.full().into_iter().any(|id| matches!(&dest.graph().record(id).unwrap().node, Node::Fact { object: Value::Lit(Literal::Text(text)), .. } if text == fact)));
        let replay =
            import_brain_from_walrus(&mut dest, &enc, &transport, "owner", id, None, class, &auth)
                .await
                .unwrap();
        assert_eq!(replay.new_nodes, 0);
        assert_eq!(replay.new_edges, 0);
        assert_eq!(replay.new_assertions, 0);
        assert!(replay.duplicate_assertions > 0);
        drop(dest);
        drop(source);
        std::fs::remove_dir_all(root).unwrap();
    }
}
