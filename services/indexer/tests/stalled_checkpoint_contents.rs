//! Decodes the checkpoint that stalled the Mysten testnet indexer, through the real
//! ingestion client (WALM-1065).
//!
//! `tests/fixtures/411075747.binpb.zst` is testnet checkpoint 411075747 exactly as
//! `gs://mysten-testnet-checkpoints-use4` serves it. Serving the fixture directory as a
//! local object store runs the same `StoreIngestionClient::checkpoint` path production
//! uses (zstd -> protobuf -> types), so a pin that cannot decode what testnet produces
//! fails here offline.
//!
//! Under the sui `ceaaff1c` pin (v1.80) this checkpoint failed with
//! `Failed to convert checkpoint protobuf to checkpoint data: error converting from
//! protobuf: field: contents.bcs reason: FIELD_INVALID`, and the indexer retried it
//! forever: every checkpoint has to decode before any pipeline sees it.

use std::sync::Arc;

use object_store::local::LocalFileSystem;
use sui_indexer_alt_framework::ingestion::store_client::StoreIngestionClient;

const STALLED_CHECKPOINT: u64 = 411_075_747;

#[tokio::test]
async fn decodes_the_checkpoint_that_stalled_testnet() {
    let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
    let store = LocalFileSystem::new_with_prefix(fixtures).expect("fixture dir should be readable");
    let client = StoreIngestionClient::new(Arc::new(store), None);

    let checkpoint = client
        .checkpoint(STALLED_CHECKPOINT)
        .await
        .expect("checkpoint 411075747 should decode; the v1.80 pin fails here on contents.bcs");

    assert_eq!(
        checkpoint.summary.sequence_number, STALLED_CHECKPOINT,
        "fixture should be the checkpoint named in the incident"
    );
}
