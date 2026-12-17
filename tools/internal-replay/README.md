# MemWal Failed Remember-Job Replay CLI

Bounded, idempotent operational CLI (`@memwal/internal-replay`) for auditing, replaying, and verifying failed `remember_jobs` backed by `Killed` `apalis.jobs` `upload_and_transfer` rows.

## Prerequisites

- **Node.js `>=22.13.0`** (`.nvmrc`) and `pnpm@9.12.3`.
- **Direct Postgres URL** via `TOOLS_REPLAY_DATABASE_URL` env var (strict — never falls back to `DATABASE_URL`, so a dedicated least-privilege role can coexist in the same secret manager environment; inject via `op run` / `doppler run` or masked interactive prompt; never passed in CLI argv). Non-localhost hosts require `--allow-production`. Live `--execute` runs always acquire a Postgres session advisory lock and reject `-pooler` hosts.
- **Minimal Postgres role privileges:** `USAGE` on `public, apalis`; `SELECT` on `remember_jobs, vector_entries, memory_tombstones, storage_reservations, account_owner_deactivations, deletion_batches, delete_blobs_tracking, watermarks, apalis.jobs`; `UPDATE (status, error_msg, upload_wallet_index, upload_wallet_address, upload_execution_identity, upload_resume_step, upload_register_transaction, prepare_claimed_at, updated_at)` on `public.remember_jobs`; `INSERT` on `apalis.jobs`.
- **Sui GraphQL access** (`SUI_GRAPHQL_URL`, defaults to `https://graphql.mainnet.sui.io/graphql` on mainnet and `https://graphql.testnet.sui.io/graphql` on testnet).

## Usage

Use `pnpm -s` (`--silent`) so piped stdout stays clean JSONL and pnpm never echoes launcher headers:

```sh
# Grouped help
pnpm -s --filter @memwal/internal-replay start -- --help
pnpm -s --filter @memwal/internal-replay start -- <audit|run|verify|emit-sql> --help

# Interactive wizard on TTY
doppler run -p walrus-memory -c prd -- pnpm -s --filter @memwal/internal-replay start

# 1. Read-only preflight audit (window counts, owner quota projection, on-chain SEAL check)
doppler run -p walrus-memory -c prd -- pnpm -s --filter @memwal/internal-replay start -- \
  audit --network mainnet --allow-production

# 2. Dry-run preview (default when --execute is omitted; zero DB writes)
doppler run -p walrus-memory -c prd -- pnpm -s --filter @memwal/internal-replay start -- \
  run --network mainnet --allow-production --canary 5

# 3. Execute canary batch (diverse mix of claim-token + tokenless /api/analyze jobs)
doppler run -p walrus-memory -c prd -- pnpm -s --filter @memwal/internal-replay start -- \
  run --network mainnet --allow-production --canary 5 --execute

# 4. Execute full paced replay (10 jobs/batch across 16-wallet pool)
doppler run -p walrus-memory -c prd -- pnpm -s --filter @memwal/internal-replay start -- \
  run --network mainnet --allow-production --batch-size 10 --execute

# 5. Post-replay full outage-window verification
doppler run -p walrus-memory -c prd -- pnpm -s --filter @memwal/internal-replay start -- \
  verify --network mainnet --allow-production

# 6. Offline SQL emission (zero DB or network access)
pnpm -s --filter @memwal/internal-replay start -- emit-sql --kind audit
pnpm -s --filter @memwal/internal-replay start -- emit-sql --kind window-summary
pnpm -s --filter @memwal/internal-replay start -- emit-sql --kind batch --dry-run --ids <uuid>
```

## Modes

- `audit`: Read-only window audit, storage quota projection, and batched Sui GraphQL `multiGetObjects` SEAL account validation.
- `run`: Runs `audit` + SEAL check, then replays eligible jobs in paced batches. Defaults to read-only dry-run; `--execute` resets `remember_jobs` (preserving `prepare_claim_token`, clearing uncommitted upload journal columns) before inserting deterministic Crockford ULID `apalis.jobs` rows with `ON CONFLICT (id) DO NOTHING`, `congestion_requeues = 0`, and `operation.rate_limit_charge = null`.
- `verify`: Verifies full outage-window outcomes (`vector_entries` 1:1 parity, zero duplicates, zero leaked `storage_reservations`, untouched pre-replay `done` rows) plus optional `--ids`/`--ids-file` batch status.
- `emit-sql`: Pure offline SQL emitter for `audit`, `seal-inputs`, `eligible`, `batch`, `verify`, and `window-summary`.

## Safety Guards

- **Dry-run by default**: `run` never mutates Postgres unless `--execute` is passed explicitly.
- **Host & pooler gates**: Non-loopback Postgres hosts fail closed without `--allow-production`; `-pooler` hosts are rejected when executing under the session advisory lock.
- **Dedicated advisory lock**: `--execute` acquires a session-scoped `PostgresAdvisoryLock` (`REPLAY_ADVISORY_LOCK_KEY`) with keep-alive + `pg_locks` heartbeat and aborts immediately if lock ownership is lost.
- **Chain watermark verification**: `--execute` verifies `watermarks.chain_id` matches `--network` before mutating Postgres.
- **Guarded network fetch**: `createGuardedFetch` blocks cross-network URLs and forbidden third-party hosts; GraphQL calls fail closed on errors and retry only transient failures.
- **Mainnet `.env` guard**: Implicit `.env` auto-loading is disabled on `--network mainnet`; explicit `--env-file` fails closed if missing; shell env always wins.
- **Secret scrubbing & logs**: All stdout, stderr, JSONL, fatal errors, and log files (`.local/replay/<mode>-<id>.log`, mode `0700`/`0600`) are scrubbed via `scrubCredentials` + `extractDatabaseSecretTokens`.
- **Dual-mode UX & graceful Ctrl-C**: Interactive TTY gets `@clack/prompts`, animated progress, tables, and a Safe-to-Interrupt resume banner; piped stdout emits compact scrubbed JSONL; `SIGINT`/`SIGTERM` stops new batch enqueues, finishes the current poll check, emits summary, and releases the advisory lock.

## Offline Verification

```sh
pnpm --filter @memwal/internal-replay run check:types
pnpm --filter @memwal/internal-replay test
```
