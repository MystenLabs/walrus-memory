# MemWal Memory Renewal Runner

Production-safe CLI for renewing expiring Walrus Blob objects for existing MemWal memories without re-encrypting ciphertext.

## How it works

Each eligible unique `(owner, blob_id)` pair goes through a resumable 2-transaction flow:

1. **Plan / Prepare:** Reads `vector_entries` using keyset pagination, excludes tombstones, active `delete_blobs_tracking` rows (`deleting`, `deleted`, `deleted_external` when the legacy table exists), and opted-out owners (`--opt-out-file`), resolves authoritative on-chain leases directly via single-pass Sui gRPC + archival GraphQL creation provenance (shared with the sidecar via `services/server/scripts/sidecar/walrus-leases.ts`, verifying `deletable === true`, `certified_epoch`, and immutable creation-sender provenance against the relayer's `trustedBlobUploaderAddresses`) reducing duplicate `blob_id` entries by maximum `storageEndEpoch`, and downloads encrypted ciphertext + metadata concurrently (`--workers`) with backoff retries on 408/425/429/5xx/network errors.
2. **Register (`renew.register`):** Binds a deterministic one-epoch `ValidDuring` address-balance expiration, pays Walrus storage + upload relay tip from the assigned writer's address balance (no owned-coin fallback), and creates a new deletable Walrus `Blob` with identical original metadata attributes.
3. **Upload & Certify + Transfer (`renew.certify_transfer`):** Uploads unchanged ciphertext to the Walrus upload relay (with backoff retry), certifies the new `Blob`, and transfers ownership directly to the original memory owner. Unchanged-ciphertext renewals do not invoke `seal_encrypt_fence`, so historical memories from accounts that rotated `access_counter_version` remain renewable.
4. **Verify & Commit:** Re-reads the certified `Blob` object, attributes, and aggregator bytes, then monotonically updates `vector_entries.end_epoch`, `expires_at`, and `expiry_synced_at` across all sibling rows matching `(owner, blob_id)` without touching `metadata_synced_at` or failing on concurrent user updates/deletes.

All run state, per-memory checkpoints, transaction journals, and skip lists are stored in a **local SQLite database** (`.local/renewal/state/renewal.sqlite`, overridable via `--state-dir` or `MEMWAL_RENEWAL_STATE_DIR`). Read-only commands (`plan`, `status`, `verify`) never create or mutate SQLite. No tables or columns are created in Postgres.

All six execution and audit modes write scrubbed logs under `.local/renewal/` by default (`plan-<id>.log`, `run-<runId>.log`, `verify-<runId>.log`, `e2e-<runTag>.log`, `e2e-cleanup-<id>.log`, `rehearsal-seed-<seedTag>.log`); `status` is offline read-only and writes no log file. When a custom `--state-dir` (or `MEMWAL_RENEWAL_STATE_DIR` for `plan`/`run`/`verify`) is used, `plan`/`run`/`verify` write `<mode>-<id>.log` inside that state directory, while `rehearsal-seed` honors `--state-dir` only.

## Prerequisites

- **Node.js 22.13+** (uses built-in `node:sqlite` and `node:test`).
- **Sui CLI** configured with the target network active (`sui client active-env` must match `--network`) and the writer wallet keys loaded in the local keystore. Private keys never enter Node.
- **Relayer provenance registration:** Every renewal writer address must be registered in the relayer's trusted uploader set (`TRUSTED_BLOB_UPLOADER_ADDRESSES`, or `SERVER_SUI_PRIVATE_KEYS`) before running. Otherwise `/api/restore` rejects renewed Blobs and the server's expiry refresh sweep ignores them. Preflight verifies this automatically via `GET $MEMWAL_SERVER_URL/config` (`trustedBlobUploaderAddresses`, defaulting to `https://relayer.memory.walrus.xyz` on mainnet and `https://relayer.dev.memwal.ai` on testnet). No sidecar access is required.
- **Direct Postgres URL:** Postgres session advisory locks (`pg_try_advisory_lock`) prevent concurrent operators from paying for the same cohort and abort the run immediately if the lock connection drops. Supply a direct Postgres connection URL (not a `-pooler` endpoint).
- **Writer funding:** Each writer wallet requires settled address-balance SUI and WAL on the target network. Live runs require at least 2 distinct writers.

## Setup

Install dependencies from the committed lockfile without lifecycle scripts:

```sh
pnpm install --frozen-lockfile --ignore-scripts --filter "@memwal/internal-renewal..."
```

Create a public writers file (never commit private keys; use `sui keytool list --json` for canonical 33-byte flagged Ed25519 base64 public keys):

```json
[
  {
    "fundingAlias": "renewal-writer-1",
    "fundingPublicKey": "AA...",
    "fundingAddress": "0x..."
  },
  {
    "fundingAlias": "renewal-writer-2",
    "fundingPublicKey": "AA...",
    "fundingAddress": "0x..."
  }
]
```

## Usage

All renewal workflows run through a single CLI (`src/cli.ts`) with seven modes (`plan`, `run`, `verify`, `status`, `e2e`, `e2e-cleanup`, `rehearsal-seed`):

```sh
# Interactive mode (TTY): asks which CLI mode to run first, explains what it does, then prompts only relevant options
pnpm --filter @memwal/internal-renewal start
# or from tools/internal-renewal/:
pnpm start

# Grouped per-mode CLI reference
pnpm --filter @memwal/internal-renewal start -- --help
pnpm --filter @memwal/internal-renewal start -- <plan|run|verify|status|e2e|e2e-cleanup|rehearsal-seed> --help
```

While running on an interactive TTY, each mode displays a **Safe to Interrupt Anytime** banner with the exact copy-pasteable command to resume or retry (suppressed when stdout is piped so JSONL stays clean).

Secrets are read strictly from environment variables and are never written to disk (mainnet never auto-loads implicit `.env` files). To provision the dedicated least-privilege `"tools-renewal"` Postgres role for `plan`/`run`/`verify`, run [`setup-role.sql`](./setup-role.sql) as-is (idempotent, zero placeholders; Postgres generates a 244-bit random password on first run and returns it once in the final `SELECT` row):

```sh
export TOOLS_RENEWAL_DATABASE_URL='postgresql://tools-renewal:pass@db-direct.example.com/app?sslmode=require'
# Optional endpoint overrides (also available as CLI flags):
# export MEMWAL_SERVER_URL='https://relayer.memory.walrus.xyz'
# export SUI_GRPC_URL='https://fullnode.mainnet.sui.io:443'
# export SUI_GRAPHQL_URL='https://graphql.mainnet.sui.io/graphql'
# export WALRUS_AGGREGATOR_URL='https://aggregator.walrus-mainnet.walrus.space'
# export WALRUS_RELAY_URL='https://upload-relay.mainnet.walrus.space'
```

### 1. Read-only plan

Scans the real cohort, prints skip counts, live Walrus WAL cost (`walrus.storageCost`), SUI estimate, writer count, and ETA without modifying Postgres or creating/mutating SQLite:

```sh
pnpm --filter @memwal/internal-renewal start -- plan \
  --network testnet \
  --mode blob \
  --count 100 \
  --renewal-epochs 5 \
  --max-end-epoch 55 \
  --writers-file ./writers.public.json \
  --owner 0x... \
  --opt-out-file ./opt-out.txt \
  --allow-production
```

Pass `--mode blob` (default: pipeline each unique blob concurrently up to `--workers`, capping at `--count` unique blobs) or `--mode account` (complete all eligible blobs of one owner account before starting the next account, with `--count` capping the number of eligible accounts).

Pass repeatable `--owner <0x...>` or `--owners-file <path>` to scope a run to specific accounts (required when targeting a single test account or pilot cohort on a shared database; repeat the exact owner filter when resuming).

### 2. Execute / resume a run

```sh
pnpm --filter @memwal/internal-renewal start -- run \
  --network testnet \
  --mode blob \
  --count 100 \
  --renewal-epochs 5 \
  --max-end-epoch 55 \
  --writers-file ./writers.public.json \
  --opt-out-file ./opt-out.txt \
  --workers 32 \
  --chain-concurrency 16 \
  --metadata-threads 8 \
  --verify-concurrency 16 \
  --allow-production \
  --execute
```

On interactive TTYs, all modes render animated multi-row step spinners (showing active cohort scan progress across Postgres pages, Sui gRPC/GraphQL lease checks, pricing, accounts, blob IDs, namespaces, and steps), step/blob/account separators, and summary tables; when piped or redirected, compact JSONL (ending with `run_summary`) is emitted automatically. The summary table (or `run_summary` event) is always printed even if interrupted midway, and a full scrubbed log is written to `.local/renewal/run-<run-id>.log` (or `<state-dir>/run-<run-id>.log` for custom `--state-dir`; `plan` and `verify` similarly write `plan-<id>.log` and `verify-<run-id>.log`, including partial progress when cancelled with Ctrl-C).

Interrupting with `SIGINT`/`SIGTERM` stops scheduling new work and waits for in-flight transactions to journal before releasing locks. Re-running with the original `--mode`, `--count`, `--renewal-epochs`, `--max-end-epoch`, and writers resumes the latest incomplete run, reconciles any pending prepared transactions before sending new ones, and skips already-renewed memories.

Pass `--new-run` to start a new run ID (cross-run deduplication still skips `(owner, blob_id)` pairs already renewed in local SQLite).

### 3. Inspect status & re-verify

```sh
pnpm --filter @memwal/internal-renewal start -- status --network testnet
pnpm --filter @memwal/internal-renewal start -- verify --network testnet --run-id <RUN_ID> --allow-production
```

Sanitized outputs (`report.json` and `skips.json`) are written under `<state-dir>/runs/<run-id>/` with mode `0600`. `report.json` includes per-phase timings (`preflight`, `reconcile`, `prepare`, `migrate`, `verify`), throughput (`migratedMemoriesPerMinute`, `endToEndMemoriesPerMinute`), and cohort size-mix percentiles.

### 4. Testnet scale rehearsal seeder (`rehearsal-seed` mode)

Seeds a synthetic testnet cohort (`src/rehearsal-seed.ts`; strictly locked to Sui/Walrus testnet, fails closed on mainnet/non-testnet watermarks or any non-rehearsal database rows), storing checkpoints in `.local/renewal/state/rehearsal-seed/seed.sqlite` by default, displaying live multi-row account and memory creation progress under the spinner, and writing the full scrubbed seed log to `.local/renewal/rehearsal-seed-<seed-tag>.log`:

```sh
pnpm --filter @memwal/internal-renewal start -- rehearsal-seed \
  --count 10000 \
  --owner-count 100 \
  --seed-epochs 2 \
  --writers-file ./writers.testnet.json \
  --workers 32 \
  --chain-concurrency 16 \
  --allow-rehearsal-db

# Dry-run cohort shape preview:
pnpm --filter @memwal/internal-renewal start -- rehearsal-seed --dry-run
```

## Live E2E Orchestrator (`e2e` mode, dev/testnet)

Runs the full stop/resume (100-memory intentional `SIGINT` interrupt and resume) and live concurrency (SDK recall/remember/forget/restore, Streamable HTTP MCP, Console incremental Read API, and post-expiry survival) flow against a non-production dev/testnet relayer. Every phase checks up front that the relayer (`GET /config` with `trustedBlobUploaderAddresses`), Sui GraphQL chain identity, and `TOOLS_RENEWAL_DATABASE_URL` target testnet/non-production before mutating anything.

`e2e` and `e2e-cleanup` launch an interactive wizard on TTY by default; pass `--ci` for non-interactive runs. Full scrubbed logs are saved automatically under `.local/renewal/e2e-<runTag>.log` and `.local/renewal/e2e-cleanup-<id>.log`:

```sh
export TOOLS_RENEWAL_DATABASE_URL='postgresql://user:pass@ep-direct-host.aws.neon.tech/memwal?sslmode=require'
export MEMWAL_SERVER_URL='https://relayer.dev.memwal.ai'
export MEMWAL_PRIVATE_KEY='...'
export MEMWAL_ACCOUNT_ID='0x...'

pnpm --filter @memwal/internal-renewal start -- e2e --ci \
  --phase all \
  --owner 0xE2E_OWNER \
  --owner 0xOPTIONAL_OPTOUT_OWNER \
  --writers-file ./writers.testnet.json
```

When repo `.env` (`TOOLS_RENEWAL_DATABASE_URL`) and `.local/renewal/` (`e2e-account.env` with `MEMWAL_PRIVATE_KEY`, `MEMWAL_ACCOUNT_ID`, `E2E_OWNER_ADDRESSES` comma-separated up to 2 addresses, plus `writers.testnet.json`; legacy `.local/e2e-renewal/` config is also discovered automatically) are present, `pnpm --filter @memwal/internal-renewal start -- e2e` auto-loads env defaults, defaults `--phase` to `preflight`, uses `.local/renewal/state/e2e/<runTag>` for state, renders pretty `@clack/prompts` terminal progress with spinners, a mode overview, an interrupt/retry banner, and a final summary, and always writes a scrubbed log (including errors/crashes) to `.local/renewal/e2e-<runTag>.log`:

```sh
# Interactive mode (default): shows mode overview, skips params already loaded from .env, and lets you select No at the review table to edit any value
pnpm --filter @memwal/internal-renewal start -- e2e

# Non-interactive CI / automated mode
pnpm --filter @memwal/internal-renewal start -- e2e --ci --phase preflight
```

Individual phases: `preflight`, `seed`, `stop-resume`, `concurrency`, `expiry-verify`. `preflight` (and `stop-resume`/`concurrency`) fail fast if stale `renew-e2e-*` rows from other run tags exist for `--owner`, printing the exact `e2e-cleanup` command so old sessions cannot consume `--count` slots. Use `--phase expiry-verify --run-tag <tag>` ~25 hours later (after 1 Walrus testnet epoch; waits up to `--expiry-sweep-timeout-sec`, default 420s, for the 5-minute relayer expiry sweep) to verify survival and monotonic `end_epoch` after pre-renewal `Blob` objects naturally expire.

### E2E Cleanup (`e2e-cleanup` mode)

Discovers previous dev/testnet E2E run-tag sessions across Postgres `vector_entries` (`renew-e2e-<tag>-*`) and `.local/renewal/` state/logs, lets you pick one or more sessions interactively, forgets their remote namespaces via `/api/forget`, optionally deletes local state (`--remove-local-state`), and writes a scrubbed log to `.local/renewal/e2e-cleanup-<id>.log`:

```sh
# Interactive session picker (default on TTY; skips .env params upfront, editable via Review -> No)
pnpm --filter @memwal/internal-renewal start -- e2e-cleanup

# Non-interactive CI cleanup of specific tag(s) or all discovered sessions
pnpm --filter @memwal/internal-renewal start -- e2e-cleanup --ci --run-tag <tag1> --run-tag <tag2>
pnpm --filter @memwal/internal-renewal start -- e2e-cleanup --ci --all --remove-local-state
```

## Offline checks

```sh
pnpm --filter @memwal/internal-renewal run check:types
pnpm --filter @memwal/internal-renewal test
```
