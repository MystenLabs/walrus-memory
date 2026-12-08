//! Walrus Memory indexer — wires `AccountPipeline` into a `sui-indexer-alt-framework`
//! `IndexerCluster`. The framework owns checkpoint ingestion, watermarks, batching, and
//! shutdown; this binary configures the cluster and registers the account pipelines.
//!
//! Ingestion source + checkpoint range come from CLI flags (`--remote-store-url`,
//! `--first-checkpoint`); package id + DATABASE_URL come from the environment.
//!
//! `--first-checkpoint` only seeds a pipeline with no row in `watermarks`
//! (`accounts_v1`, `account_owner_deactivations_v1`). Once a pipeline's row exists
//! (same database, so a dump carries it), that pipeline resumes at its
//! `checkpoint_hi_inclusive + 1` and ignores the flag.
use clap::Parser;
use diesel_migrations::{embed_migrations, EmbeddedMigrations};
use move_core_types::account_address::AccountAddress;
use sui_indexer_alt_framework::cluster::{Args, IndexerCluster};
use sui_indexer_alt_framework::ingestion::{IngestConcurrencyConfig, IngestionConfig};
use sui_indexer_alt_framework::pipeline::concurrent::ConcurrentConfig;
use sui_indexer_alt_framework::postgres::DbArgs;

mod handler;
mod owner_deactivations;
mod schema;

use handler::AccountPipeline;

const MIGRATIONS: EmbeddedMigrations = embed_migrations!("migrations");

/// Most checkpoints fetched at once. The framework's adaptive default grows to 500 while
/// catching up, and every in-flight checkpoint is held decompressed: on testnet that came
/// to about 3 GiB (300-415 in flight). The pipelines keep only one event type and one
/// transaction kind per checkpoint, so 100 is plenty and keeps catch-up memory near 1 GiB.
const MAX_INGEST_CONCURRENCY: usize = 100;

fn ingestion_config() -> IngestionConfig {
    IngestionConfig {
        ingest_concurrency: IngestConcurrencyConfig::Adaptive {
            initial: 1,
            min: 1,
            max: MAX_INGEST_CONCURRENCY,
            dead_band: None,
        },
        ..IngestionConfig::default()
    }
}

/// The framework's cluster flags plus its database flags, which `Args` leaves out.
/// The framework's default pool is 100 connections; deployments sharing the
/// relayer's database pass a smaller `--db-connection-pool-size` (the image's
/// `INDEXER_DB_POOL_SIZE`, 10).
#[derive(Parser)]
struct Cli {
    #[clap(flatten)]
    cluster: Args,
    #[clap(flatten)]
    db: DbArgs,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Pin the ring CryptoProvider before any TLS: the ingestion client fetches checkpoints
    // over HTTPS and rustls 0.23 panics on the first handshake if a provider isn't set.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let _ = dotenvy::dotenv();

    // No tracing_subscriber::init here — IndexerCluster::build installs the framework's
    // own global subscriber (honors RUST_LOG); a second init panics.
    let cli = Cli::parse();
    let package = AccountAddress::from_hex_literal(&std::env::var("MEMWAL_PACKAGE_ID")?)
        .map_err(|e| anyhow::anyhow!("invalid MEMWAL_PACKAGE_ID: {e}"))?;
    let database_url: url::Url = std::env::var("DATABASE_URL")?.parse()?;

    let mut cluster = IndexerCluster::builder()
        .with_database_url(database_url)
        .with_args(cli.cluster)
        .with_db_args(cli.db)
        .with_ingestion_config(ingestion_config())
        .with_migrations(&MIGRATIONS)
        .build()
        .await?;

    cluster
        .concurrent_pipeline(AccountPipeline { package }, ConcurrentConfig::default())
        .await?;

    cluster
        .concurrent_pipeline(
            owner_deactivations::OwnerDeactivationPipeline { package },
            ConcurrentConfig::default(),
        )
        .await?;

    cluster.run().await?.join().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ingestion_is_capped_and_otherwise_default() {
        let config = ingestion_config();
        assert_eq!(config.ingest_concurrency.max(), MAX_INGEST_CONCURRENCY);
        assert_eq!(config.ingest_concurrency.min(), 1);
        let default = IngestionConfig::default();
        assert_eq!(config.retry_interval_ms, default.retry_interval_ms);
        assert_eq!(config.min_cohort_boundary, default.min_cohort_boundary);
    }
}
