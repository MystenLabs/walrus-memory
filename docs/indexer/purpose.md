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
3. Filters for `AccountCreated` events from the Walrus Memory package
4. Inserts `account_id → owner` mappings into the `accounts` table (pipeline `accounts_v1`)
5. Records the last fully committed checkpoint in the `watermarks` table, so it resumes after restarts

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

And these command-line flags (the Docker image fills the first two from `INDEXER_REMOTE_STORE_URL` and `INDEXER_FIRST_CHECKPOINT`):

| Flag | Description |
|------|-------------|
| `--remote-store-url` | Checkpoint store for the network, for example `https://checkpoints.mainnet.sui.io` |
| `--first-checkpoint` | Where to start on a database with no watermark. Pick a checkpoint before the package was published |
| `--db-connection-pool-size` | Maximum database connections (default `100`). Lower it when the database is shared |
| `--metrics-address` | Prometheus metrics listener (default `0.0.0.0:9184`) |

## Running

```bash
cd services/indexer
cargo run -- --remote-store-url https://checkpoints.testnet.sui.io --first-checkpoint 360074900
```

Run exactly one indexer per database. Two would commit the same checkpoints and race on the watermark.

## Restarts and Restores

The framework keeps one row per pipeline in `watermarks`. `checkpoint_hi_inclusive` is the highest checkpoint whose rows are all committed.

On startup:

- **No `accounts_v1` row**: the indexer starts at `--first-checkpoint` and creates the row.
- **Row present**: the indexer starts at `checkpoint_hi_inclusive + 1` and ignores `--first-checkpoint`.

`watermarks` lives in the same database as `accounts`, so a whole-database `pg_dump` carries the indexer's position with its rows. After `pg_restore` into a new database, start the indexer against it and it continues from the dump's watermark. There is no gap: every checkpoint after the watermark is fetched again from the store.

Rows can be ahead of the watermark, because concurrent commits land before the watermark moves. Those checkpoints are processed again after a restart or restore. That does not duplicate accounts: `account_id` is the primary key, `owner` is unique, and the commit is an upsert on `owner`.

Restore into an empty database, with the indexer stopped. An indexer started first on the new database writes its own watermark and rows, which the restore then collides with.

The indexer is recommended for production but optional for development — the relayer can fall back to onchain resolution without it.
