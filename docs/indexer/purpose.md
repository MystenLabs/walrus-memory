---
title: "Purpose"
description: >-
  Why the Walrus Memory indexer exists, how it eliminates expensive onchain RPC calls
  by syncing account data to PostgreSQL, and the auth resolution priority flow.
keywords:
  - Walrus Memory
  - MemWal
  - indexer
  - purpose
  - auth resolution
  - PostgreSQL
goal:
  description: Explain why the indexer exists, trace the auth resolution priority chain the relayer uses to look up delegate key ownership, and predict what happens if the indexer falls behind.
  requires:
    - has_frontmatter:
        - title
        - description
        - keywords
      label: Has required frontmatter fields
    - min_words: 300
      label: Needs more content depth
    - has_questions: true
      label: Needs questions for AI search visibility
    - has_answer: true
      label: Needs answer summary for AI citation
questions:
  - "Why does Walrus Memory need an indexer?"
  - "How does the MemWal relayer resolve delegate key ownership?"
  - "How do I configure and run the MemWal indexer?"
answer: >-
  The indexer listens to Sui events and records which owner has an account.
  Delegate-key authentication does not scan AccountRegistry. A cold key needs
  x-account-id or MEMWAL_ACCOUNT_ID. A key already cached resolves without either.
---

The indexer keeps the backend in sync with onchain state so the relayer can resolve accounts quickly.

## Why It Exists

Delegate-key authentication does not walk `AccountRegistry`. A cold key is verified against the signed `x-account-id`, or against `MEMWAL_ACCOUNT_ID` when that env is set. The indexer is what fills the `accounts` table the existence check and owner-token lookup read.

## How It Works

The indexer is a standalone Rust service (`services/indexer`) built on `sui-indexer-alt-framework`. It:

1. Connects to the same PostgreSQL database as the relayer
2. Reads whole checkpoints from a checkpoint store (`https://checkpoints.<network>.sui.io`), not the fullnode event API
3. Runs two pipelines over the Walrus Memory package:
   - `accounts_v1` inserts `account_id → owner` mappings from `AccountCreated` events into the `accounts` table
   - `account_owner_deactivations_v1` records owner deactivations in the `account_owner_deactivations` table
4. Records each pipeline's last fully committed checkpoint in the `watermarks` table, so it resumes after restarts

## Auth Resolution Flow

When the relayer receives a signed request, it resolves the delegate key's account in this order:

1. **PostgreSQL cache** (`delegate_key_cache`) — populated after a successful resolution
2. **Signed `x-account-id`**, or **`MEMWAL_ACCOUNT_ID`** when the header is absent — one account object, not a registry walk
3. Otherwise **`401`**. A cold key with no account id is not looked up onchain

After a successful resolution, the mapping is cached in `delegate_key_cache`. The indexed `accounts` table is not part of this chain.

## Configuration

The indexer reads these environment variables:

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `DATABASE_URL` | Yes | — | PostgreSQL connection string |
| `MEMWAL_PACKAGE_ID` | Yes | — | Walrus Memory contract package ID to filter events |
| `RUST_LOG` | No | — | Log filter, for example `info` |

And these command-line flags (the Docker image fills the first three from `INDEXER_REMOTE_STORE_URL`, `INDEXER_FIRST_CHECKPOINT` and `INDEXER_DB_POOL_SIZE`):

| Flag | Description |
|------|-------------|
| `--remote-store-url` | Checkpoint store for the network, for example `https://checkpoints.mainnet.sui.io` |
| `--first-checkpoint` | Where a pipeline starts when it has no watermark row. Pick a checkpoint before the package was published |
| `--db-connection-pool-size` | Maximum database connections. The image sets `10` (`INDEXER_DB_POOL_SIZE`), which is what production uses on the database it shares with the relayer. Without the flag the framework opens up to `100` |
| `--metrics-address` | Prometheus metrics listener (default `0.0.0.0:9184`) |

## Running

```bash
cd services/indexer
cargo run -- --remote-store-url https://checkpoints.testnet.sui.io --first-checkpoint 360074900 --db-connection-pool-size 10
```

Run exactly one indexer per database. Two would commit the same checkpoints and race on the watermark.

## Restarts and Restores

The framework keeps one row per pipeline in `watermarks`: `accounts_v1` and `account_owner_deactivations_v1`. `checkpoint_hi_inclusive` is the highest checkpoint whose rows are all committed. Each pipeline moves on its own, so the two rows can differ.

On startup, for each pipeline:

- **No row**: the pipeline starts at `--first-checkpoint` and creates its row. This also applies to a pipeline added later to an existing database, for example a dump taken before `account_owner_deactivations_v1` existed.
- **Row present**: the pipeline starts at `checkpoint_hi_inclusive + 1` and ignores `--first-checkpoint`.

`watermarks` lives in the same database as the pipelines' tables, so a whole-database `pg_dump` carries the indexer's position with its rows. After `pg_restore` into a new database, start the indexer against it and each pipeline catches up from its dump watermark + 1. There is no gap, and history before the watermark is not read again.

Rows can be ahead of the watermark, because concurrent commits land before the watermark moves. Only those checkpoints are processed a second time after a restart or restore, and that does not duplicate rows. In `accounts`, `account_id` is the primary key, `owner` is unique, and the commit is an upsert on `owner`. In `account_owner_deactivations`, the commit is an upsert on `(package_id, account_id)` that keeps the higher `account_version`.

Restore into an empty database, with the indexer stopped. An indexer started first on the new database writes its own watermark and rows, which the restore then collides with.

The indexer is recommended for production but optional for development — the relayer can fall back to onchain resolution without it.
