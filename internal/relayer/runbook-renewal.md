---
title: "Mainnet Memory Renewal Runbook"
description: >-
  End-to-end operator runbook for executing, resuming, verifying, and sweeping funds after a MemWal mainnet memory renewal campaign using tools/internal-renewal, timed from a 10,000-memory testnet rehearsal.
keywords:
  - Walrus Memory
  - MemWal
  - renewal
  - Walrus Blob
  - Sui
  - runbook
  - mainnet
  - crash recovery
goal:
  description: Safely prepare, execute, recover from mid-run failures, verify, and settle funds for mainnet Walrus memory renewals without re-encrypting user ciphertext or double-spending WAL.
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
  - "How do I run the MemWal mainnet memory renewal CLI safely across 8 writer wallets?"
  - "How do I recover and resume a MemWal renewal run after a crash without double-spending WAL?"
  - "How long does a MemWal mainnet memory renewal campaign take?"
answer: >-
  Provision 8 dedicated Sui writer wallets funded with settled address-balance SUI and WAL, register all 8 addresses in the relayer's trusted uploader set (TRUSTED_BLOB_UPLOADER_ADDRESSES, verified via public GET /config), and run tools/internal-renewal in epoch-bounded batches starting with the earliest expiring epoch using a direct Postgres URL. Rehearsed on 10,000 synthetic testnet memories, migrate sustains 92.6 memories/min (40.8 memories/min end-to-end including cold public-aggregator prepare) and batched verify completes 10,000 blobs in 20.1s, projecting ~18–41 active hours per 100,000 memories depending on aggregator read latency. On a hard crash, confirm the old PID is gone, remove stale run.lock, and re-run the exact command so reconcilePending finalizes or replays exact saved BCS bytes with zero double-spend.
---

When to use this: executing a mainnet renewal pilot or full mainnet renewal campaign with [`tools/internal-renewal`](../../tools/internal-renewal/README.md).

## Overview and timed schedule

Each unique eligible `(owner, blob_id)` pair runs a resumable 2-transaction flow (`renew.register` -> upload unchanged ciphertext to upload relay -> `renew.certify_transfer` -> object-bound post-certify readback via `/v1/blobs/by-object-id/<newObjectId>?strict_consistency_check=true` -> monotonic `vector_entries` update). Unchanged-ciphertext renewals do not call `seal_encrypt_fence`, so accounts that rotated `access_counter_version` remain renewable.

```mermaid
flowchart TD
    PF["Preflight, locks & reconcile"] --> SCAN["Scan eligible cohort"]

    subgraph Blob["Per eligible (owner, blob_id)"]
        direction LR
        F["Fetch & stage<br/>ciphertext"] --> R["Tx 1: register<br/>(WAL + tip)"] --> U["Upload to relay"] --> C["Tx 2: certify<br/>& transfer"] --> D["Readback &<br/>DB update"]
    end

    SCAN --> F
    D --> VER["Post-run verify & report"]
```

### Measured 10,000-memory testnet rehearsal timings

Measured on Sui/Walrus testnet (8 writer wallets, 100 skewed synthetic owners including a 2,000-blob heavy owner, multi-bucket ciphertext size mix `p50=676 B` / `avg=1,894 B` / `p99=23.2 KB` / `max=553 KB`, flags `--workers 32 --chain-concurrency 12 --metadata-threads 8 --verify-concurrency 12`):

| Step | Measured duration (10k cohort) | Rate | Notes |
|---|---:|---:|---|
| Read-only `plan` | `12.0s` | `50,000/min` | Zero Postgres/SQLite writes |
| `preflight` | `1.0s` (`1.7s` resume) | — | Chain ID, archival GraphQL chain ID, direct Postgres advisory lock, relayer `/config` provenance, writer balances |
| `prepare` — lease scan | `10.0s` | `60,000/min` | Per-owner lease cache avoids redundant scans across DB pages |
| `prepare` — cold aggregator fetch + stage | `2h 16m 43s` (`8,203s`) | `73.1/min` | Bottlenecked by cold uncached reads on public testnet aggregator (`37.1s` p50 at c=32); `107ms` on resume |
| `migrate` (pre-crash + resumed active) | `1h 47m 59s` (`6,479s`) | `92.6/min` | `1,289` pre-crash (`92.3/min`) + `8,711` resumed (`92.6/min`), `0` failed txs |
| Crash recovery (`SIGKILL` + `reconcile`) | `8.85s` (`reconcile`) + `<5s` lock clear | — | `8` in-flight `prepared` txs reconciled (`5` finalized on-chain, `3` exact-byte replayed, `0` double-spend) |
| `verify` (batched 50-object gRPC + DB audit) | `20.1s` | `29,785/min` | Audits all `10,000` Postgres rows, `10,000` on-chain `Blob` objects, and `10,000` metadata dynamic fields (`0` failures) |
| **Total active (clean 10k batch)** | **`4h 05m 13s`** | **`40.8/min` end-to-end** | Dominated 56% by public cold-aggregator `prepare`, 44% by `migrate` |

### Scaling projections

Project active runtime for any target cohort size `N` using the rehearsal rates (`N / 92.6` minutes with warm/fast aggregator reads; `N / 40.8` minutes with cold public aggregator reads), and add at least 25% operational buffer:

| Illustrative cohort size (`N`) | Active @ `92.6/min` (fast/warm aggregator) | Active @ `40.8/min` (cold public aggregator) | Planned calendar window (+25% ops buffer) |
|---|---:|---:|---|
| `10,000` (single batch) | `1.8h` | `4.1h` | `2.5–5.5 hours` |
| `100,000` memories | `18.0h` | `40.8h` | `1–2.5 days` |
| `250,000` memories | `45.0h` | `102.1h` | `2.5–5.5 days` |

Mainnet throughput depends on mainnet aggregator cold-read speed, mainnet upload relay latency, and whether a dedicated `SUI_GRPC_URL` is configured. Validate live mainnet throughput during an initial small pilot batch before locking the full campaign schedule.

## Prerequisites and preflight checklist

Complete all items before running `plan` or `run`:

1. **Operator workstation:**
   - Node.js `22.13+` (`node -v`).
   - Sui CLI (`sui --version`) configured for mainnet: `sui client active-env` must print `mainnet`.
   - Dependencies installed from lockfile without lifecycle scripts:
     ```sh
     pnpm install --frozen-lockfile --ignore-scripts --filter '@memwal/internal-renewal...'
     ```
2. **8 dedicated renewal writer wallets** (private keys stay strictly in the operator's local Sui CLI keystore; never export private keys into Node or git):
   - Generate 8 Ed25519 keys in Sui CLI (`sui client new-address ed25519 renewal-writer-1` through `renewal-writer-8`).
   - Build a public-only `writers.mainnet.json` (`chmod 600`) from `sui keytool list --json` containing only `fundingAlias`, `fundingPublicKey` (33-byte flagged Ed25519 base64), and `fundingAddress`.
3. **Relayer provenance registration (mandatory fail-closed gate):**
   - Add all 8 writer addresses to the production relayer's `TRUSTED_BLOB_UPLOADER_ADDRESSES` environment variable and deploy before running.
   - Verify `GET https://relayer.memory.walrus.xyz/config` (or `$MEMWAL_SERVER_URL/config`) reports:
     - `network: "mainnet"`
     - All 8 writer addresses in `trustedBlobUploaderAddresses` (union of the relayer's upload wallets and `TRUSTED_BLOB_UPLOADER_ADDRESSES`).
   - Blobs created by unregistered writers are rejected by `/api/restore` and ignored by expiry sweeps; preflight aborts if any writer is missing. No internal sidecar access is needed.
4. **Writer funding (settled address balance only):**
   - Run read-only `plan` first to obtain exact live `estimatedWal` and `estimatedSui` for the target cohort and `--renewal-epochs` setting, then add at least 10% retry/price-drift headroom and split evenly across all 8 writers (either upfront or per batch).
   - Deposit SUI and WAL into each writer's **settled address balance** (`sui client send-funds --to <WRITER_ADDR> --amount <BASE_UNITS> [--coin-type <WAL_COIN_TYPE>]`, where `--amount` is in base units: `1 SUI = 1_000_000_000 MIST`, `1 WAL = 1_000_000_000 FROST`). `tools/internal-renewal` enforces `gasPayment = []` and address-balance `FundsWithdrawal` (no owned-coin fallback).
5. **Direct Postgres connection, endpoints, and state directory:**
   - Use a **direct** Postgres host (not a `-pooler` hostname) so `pg_try_advisory_lock` holds a durable session lock and immediately aborts the run if the connection drops. Provision the dedicated least-privilege `"tools-renewal"` role by running `tools/internal-renewal/setup-role.sql` as-is (idempotent, zero placeholders; Postgres generates and returns the password once on first creation).
   - Choose a persistent local state directory with at least **10 GB free disk** per `25,000`-memory batch (stores `renewal.sqlite`, staged ciphertext scratch, `runs/<run-id>/report.json`, `runs/<run-id>/skips.json`, and scrubbed `0600` mode logs `plan-<id>.log`, `run-<run-id>.log`, and `verify-<run-id>.log`) and create it upfront with mode `0700`. (When `--state-dir` / `MEMWAL_RENEWAL_STATE_DIR` is omitted, state defaults to `.local/renewal/state` and logs write under `.local/renewal/`.)
   - Export secrets and optional overrides strictly via environment variables (mainnet never auto-loads implicit `.env` files; explicit `--env-file <path>` fails closed if the file does not exist, and never write credentials to files inside the repo):
     ```sh
     export TOOLS_RENEWAL_DATABASE_URL='postgresql://<user>:<pass>@<direct-host>/<db>?sslmode=require'
     export MEMWAL_RENEWAL_STATE_DIR="$HOME/memwal-renewal-mainnet"
     mkdir -p -m 700 "$MEMWAL_RENEWAL_STATE_DIR"

     # Optional dedicated/internal endpoint overrides (uncomment only if overriding public defaults):
     # export MEMWAL_SERVER_URL='https://relayer.memory.walrus.xyz'
     # export SUI_GRPC_URL='https://<dedicated-mainnet-fullnode>'
     # export SUI_GRAPHQL_URL='https://<dedicated-mainnet-graphql>'
     # export WALRUS_AGGREGATOR_URL='https://<dedicated-or-fast-mainnet-aggregator>'
     # export WALRUS_RELAY_URL='https://<dedicated-mainnet-relay>'
     ```
   - Prepare `--opt-out-file` (newline-separated or JSON array of opted-out owner Sui addresses) if any users opted out; omit `--opt-out-file` (or pass an empty file) if there are no opt-outs.

## Execution procedure (epoch-bounded batches)

`fetchCandidateBatch` scans candidate rows ordered by `v.id ASC` (and includes rows where `end_epoch IS NULL`), not `end_epoch ASC`. To renew the earliest-expiring memories first, start `--max-end-epoch` at the **earliest expiring Walrus epoch** in the cohort and run bounded batches (`10,000–25,000` memories per batch) until that epoch is exhausted before advancing `--max-end-epoch` to the next epoch. An epoch is exhausted when either `plan` reports `eligibleUniqueBlobs === 0`, or a batch with `eligibleUniqueBlobs < --count` (confirming the scan reached EOF) finishes with `migrated === 0` and all remaining eligible blobs match previously audited `unavailable` skips in `skips.json` (since `plan` does not query the Walrus aggregator and cross-run dedup skips only `migrated` rows).

Owner leases are resolved directly via single-pass Sui gRPC (`SUI_GRPC_URL`, `pageSize: 1000`, filtered strictly to each owner's Postgres candidate `blob_id`s) + archival GraphQL creation provenance (`SUI_GRAPHQL_URL`) against the relayer's `trustedBlobUploaderAddresses` from `GET /config`, using the shared `walrus-leases` module without calling the internal sidecar. Superseded expired `Blob` objects skip GraphQL provenance while expired-only candidates still verify `trustedBlobUploaderAddresses` provenance; in `--mode account`, `plan` scans up to 4 owners concurrently through a bounded ordered FIFO window. Preflight verifies Sui gRPC and archival GraphQL genesis chain identity fail-closed before scanning.

### Step 1: Read-only plan (`~10–30s` per 10k batch)

Verify cohort size, skips, live WAL pricing, and writer set without touching Postgres or creating SQLite (`plan` also writes a scrubbed log to `$MEMWAL_RENEWAL_STATE_DIR/plan-<id>.log`, including partial progress if interrupted with `Ctrl-C`):

```sh
pnpm --filter @memwal/internal-renewal start -- plan \
  --network mainnet \
  --count 10000 \
  --renewal-epochs 15 \
  --max-end-epoch <EARLIEST_EXPIRING_EPOCH> \
  --writers-file "$HOME/writers.mainnet.json" \
  --opt-out-file "$HOME/opt-out.txt" \
  --state-dir "$MEMWAL_RENEWAL_STATE_DIR" \
  --allow-production
```

Confirm before proceeding:
- `eligibleUniqueBlobs` matches expectations and `skipsByReason` shows no unexpected spikes.
- `estimatedWal` fits comfortably within the 8 writers' combined settled WAL address balance (with >= 10% headroom).
- Every writer holds enough settled SUI for `estimatedSui / 8` plus >= 10% headroom (`ceil(eligibleUniqueBlobs / 8) * 0.025 SUI * 1.1`, matching `plan`'s `0.025 SUI/blob` estimate so upload-relay tips, two transactions' gas, and concurrent reservation budgets never run low mid-batch).

### Step 2: Execute the batch (`~2–4h` per 10k batch)

Launch in a persistent `tmux` / `screen` session with `set -o pipefail` so any runner error propagates out of the `tee` pipeline. Output format is automatic: piping through `tee` emits clean compact JSONL, while an interactive TTY renders multi-row `@clack/prompts` spinners, a `Safe to Interrupt Anytime` banner with borderless copy-pasteable `--ci` resume/monitor commands, and 120-column capped summary tables. Either way, a full scrubbed log is always written to `$MEMWAL_RENEWAL_STATE_DIR/run-<run-id>.log` (mode `0600`). Pass `--mode account` instead of `--mode blob` to finish all eligible blobs of each owner account before moving to the next, with `--count` capping accounts rather than blobs (pass `--ci` when running non-interactively in scripts):

```sh
set -o pipefail
pnpm --filter @memwal/internal-renewal start -- run \
  --network mainnet \
  --mode blob \
  --count 10000 \
  --renewal-epochs 15 \
  --max-end-epoch <EARLIEST_EXPIRING_EPOCH> \
  --writers-file "$HOME/writers.mainnet.json" \
  --opt-out-file "$HOME/opt-out.txt" \
  --state-dir "$MEMWAL_RENEWAL_STATE_DIR" \
  --workers 32 \
  --chain-concurrency 12 \
  --metadata-threads 8 \
  --verify-concurrency 12 \
  --allow-production \
  --execute 2>&1 | tee -a "$MEMWAL_RENEWAL_STATE_DIR/run-$(date -u +%Y%m%dT%H%M%SZ).jsonl"
```

Pass `--new-run` only when starting the **next** batch after the previous batch reaches `status: "complete"`. Once `<EARLIEST_EXPIRING_EPOCH>` is exhausted (`plan` returns `eligibleUniqueBlobs: 0`, or a batch with `eligibleUniqueBlobs < --count` completes with `migrated: 0` and all remaining eligible blobs match previously audited `unavailable` skips), increment `--max-end-epoch` and repeat. On an interactive TTY, `run` prints a full summary table on every exit path (marking `STOPPED MIDWAY` only on `failed` runs, and showing `Owners Touched` in `--mode blob`).

### Step 3: Monitor while running

From a second terminal, inspect read-only SQLite progress at any time without interfering with locks:

```sh
pnpm --filter @memwal/internal-renewal start -- status \
  --network mainnet \
  --state-dir "$MEMWAL_RENEWAL_STATE_DIR"
```

Watch `$MEMWAL_RENEWAL_STATE_DIR/run-<run-id>.log`, the piped `run-*.jsonl` stream, and `status` counts for:
- `cohort_scanned` in `--mode blob` (shows `resumedPending`, `newlyEligible`, and `totalWork` queued) or `account_started` / `account_completed` in `--mode account` (plus `run_resumed` / `accounts_resumed` on resumed runs).
- `migrate_progress` every 100 memories (or every 25 when `< 1,000` queued) / 30s in `run-*.jsonl` (`failedAfterPayment` should remain 0; `memoriesPerMinute` should stay steady).
- Writer SUI/WAL balances if running multi-batch campaigns without full upfront funding.

## Graceful stop, crash recovery, and resume

### How crash-safe resume works

Resume is safe after either a graceful pause (`SIGINT`/`SIGTERM`) or a hard crash (`SIGKILL`, host reboot, network drop) because every side effect is fenced by local SQLite write-ahead journaling, deterministic Sui transaction replay, per-step checkpoints, and monotonic Postgres updates:

```mermaid
flowchart TD
    START["Re-run exact command"] --> LOCK["Acquire locks & verify run binding"]
    LOCK --> HAS{"Pending prepared TXs?"}

    HAS -->|"Yes"| LOOKUP{"Check digest on Sui"}
    LOOKUP -->|"Found on-chain"| FIN["Journal finalized / failed"]
    LOOKUP -->|"Not found & valid"| REPLAY["Replay exact BCS bytes<br/>(idempotent)"]
    LOOKUP -->|"Not found & expired"| EXP["Mark expired<br/>(rebuild fresh)"]
    LOOKUP -->|"RPC error"| ABORT["Abort (fail closed)"]

    FIN --> RESUME
    REPLAY --> RESUME
    EXP --> RESUME
    HAS -->|"No"| RESUME["Resume unfinished memories"]

    RESUME --> CHK["Jump to last SQLite checkpoint<br/>(encoded → registered → uploaded → certified)"]
    CHK --> DB["Idempotent readback & DB update"] --> VER["Auto verify & report"]
```

Five invariants make mid-run interruption and resume deterministic with **zero double-spend**:

1. **Durable SQLite WAL + immutable run binding (`runs` & `run_accounts`):**
   - `renewal.sqlite` runs with `PRAGMA journal_mode = WAL`, `PRAGMA synchronous = FULL`, and `PRAGMA foreign_keys = ON`, so committed checkpoints survive abrupt process termination.
   - Re-running without `--new-run` selects the latest incomplete run for `--network` and verifies immutable bindings (`network`, `run_mode`, `renewal_epochs`, `max_end_epoch`, `target_count`, `target_owners`, and `writers_fingerprint`), refusing to resume if any parameter or writer wallet changed.
   - In `--mode account`, `run_accounts` records per-owner completion (`running` -> `complete`) so a resumed run finishes any partially processed owner before scanning new accounts.
2. **Write-before-send transaction journaling + exact-byte Sui replay (`journal`):**
   - Every Sui transaction (`renew.register`, `renew.upload_tip`, `renew.certify_transfer`) is built with `gasPayment = []` and a deterministic one-epoch `ValidDuring` expiration (`minEpoch = maxEpoch = currentSuiEpoch`, `chain = chainId`, deterministic `nonce`).
   - Before signing or broadcasting, `submitTx` reserves the writer's settled address balance in `AddressBalanceLedger` and writes `state = 'prepared'` with the **exact BCS bytes** and Sui digest into `journal`. If interrupted before broadcast, it records `aborted_before_submit`.
   - On restart, `reconcilePending` resolves every unresolved `prepared` digest before any new transaction is built:
     - **Finalized on-chain:** journals `finalized` from chain effects (recording created `Blob` ID, gas, tips, and standalone tip nonces) without re-sending.
     - **Failed on-chain (`FailedTransaction`):** journals `failed_on_chain` with gas used so cost accounting remains exact and the step retries cleanly.
     - **Confirmed `NOT_FOUND` (3 confirmation reads across load-balanced fullnodes) & still valid:** verifies the saved BCS digest and replays the **exact saved BCS bytes**. Because Sui deduplicates by transaction digest, replaying identical bytes is strictly idempotent and cannot double-spend WAL or mint a duplicate `Blob`.
     - **Confirmed `NOT_FOUND` & expired (`currentSuiEpoch > ValidDuring.maxEpoch`):** validators can no longer execute the old digest, so it safely journals `expired_unsubmitted` and permits a fresh transaction build.
     - **RPC or non-`NOT_FOUND` error:** fails closed with `SystemicRunError` rather than mistaking an outage for an unsubmitted transaction.
3. **Append-only per-memory checkpoints & on-chain adoption (`memories` + `journal`):**
   - Ciphertext is written atomically to `runs/<run-id>/ciphertext/<seq>.bin` *before* seeding `memories` (`stage = 'seeded'`) with its `ciphertext_sha256` and assigned `writer_address`. On resume, staged files are hash-verified locally (falling back to aggregator re-download if missing, and aborting on any SHA-256 mismatch).
   - Each completed step appends an immutable checkpoint (`renew.lease_plan: planned`, `renew.flow: encoded` with RS2 `rootHash` & 32-byte `nonce`, `registered` with `newObjectId`, `uploaded` with BCS `RelayCertificate` & Walrus epoch, `certified`, and `db_commit: db_committed`) before marking `memories.stage = 'migrated'`.
   - Already-`migrated` and `skipped` rows are bypassed on resume; `seeded` and `failed_after_payment` rows re-enter at their furthest verified checkpoint. Paid or ambiguous memories are never marked `skipped`, preserving checkpoints for recovery.
   - If the newly registered `Blob` is already certified and transferred to the owner on Sui without a local `certified` or finalized `renew.certify_transfer` journal entry, resume detects it on-chain and adopts it (`adoptedFromChain: true`) once ownership, size, `certified_epoch`, lease plan, and metadata match.
4. **Dual locking & idempotent monotonic Postgres commits:**
   - Local `run.lock` (`O_CREAT | O_EXCL` with PID) prevents overlapping processes on the same state directory; the direct Postgres session advisory lock (`pg_try_advisory_lock` with 15s `pg_locks` heartbeat and socket-close abort) prevents concurrent operators and halts before `db_commit` if the lock drops.
   - `updateRenewedEntries` locks all `vector_entries` rows sharing `(owner, blob_id)` with `FOR UPDATE`, advances `end_epoch` monotonically (`GREATEST(COALESCE(end_epoch, newEndEpoch), newEndEpoch)`), leaves `metadata_synced_at` untouched, and tolerates concurrent user deletes (`missingIds`). If a crash happens between the Postgres commit and marking `memories.stage = 'migrated'`, re-running `verify_db` is a safe no-op on Postgres and completes the SQLite checkpoint.
5. **Delayed-resume protocol recovery:** If hours or a Walrus epoch pass before resuming, stale upload-relay tips, cross-epoch confirmation certificates, and Walrus package/tip-config updates recover automatically (see [Automatic delayed-resume and Walrus protocol recovery](#automatic-delayed-resume-and-walrus-protocol-recovery)).

### Planned pause (`SIGINT` / `SIGTERM`)

Press `Ctrl-C` once (`SIGINT`). The runner stops dequeuing new work, waits for in-flight transactions to finish journaling, releases the Postgres advisory lock and local `run.lock`, and exits cleanly with `run_stopped`.

Resume by running the borderless `--ci` resume command printed at startup (or re-running the **exact same `run` command**: same `--mode`, `--count`, `--renewal-epochs`, `--max-end-epoch`, `--writers-file`, and `--state-dir`; do **not** pass `--new-run`). On interactive TTYs, resumed progress prints `[RESUME]` acknowledgements, cumulative `Blob [index/total]` numbering, and `cached` labels for already-checkpointed steps.

### Unplanned hard crash (`SIGKILL`, host reboot, network drop)

If the process dies abruptly, `run.lock` remains on disk and up to `chainConcurrency` transactions may be left in `pendingPrepared` state. Recover in four steps (`~15s` total):

1. **Inspect `run.lock` and verify the old process is dead:**
   ```sh
   cat "$MEMWAL_RENEWAL_STATE_DIR/run.lock"
   ps -p <PID_FROM_LOCK>
   ```
   Never delete `run.lock` while `<PID_FROM_LOCK>` is still alive.
2. **Inspect read-only SQLite status** to confirm `pendingPrepared` count and last progress:
   ```sh
   pnpm --filter @memwal/internal-renewal start -- status \
     --network mainnet \
     --state-dir "$MEMWAL_RENEWAL_STATE_DIR"
   ```
3. **Remove the stale local lock file** (Postgres releases the dead session's advisory lock automatically on TCP disconnect):
   ```sh
   rm "$MEMWAL_RENEWAL_STATE_DIR/run.lock"
   ```
4. **Re-run the exact same `run` command.** Startup automatically runs `reconcilePending` across all `pendingPrepared` digests (`renew.register`, `renew.upload_tip`, `renew.certify_transfer`), replays any valid unsubmitted BCS bytes idempotently, skips already-staged/migrated work (`~100ms` when already staged), and resumes remaining memories from their saved checkpoints (`encoded`, `registered`, `uploaded`, `certified`) with **zero double-spend**.

#### Automatic delayed-resume and Walrus protocol recovery
- **Stale upload-relay tip (>1h after `register`):** If resuming more than an hour after `renew.register` exceeds the upload relay's freshness window (`tx_freshness_threshold_secs`), `tools/internal-renewal` verifies the registered `Blob` is still unexpired, resets `WalrusClient` + clears `@mysten/walrus` entries in `sui.cache`, and submits a standalone `renew.upload_tip` PTB with a fresh 32-byte nonce (capped at 2 per memory).
- **Cross-epoch confirmation certificate:** Before `certify` (and once on a certify epoch-flip MoveAbort), `tools/internal-renewal` validates the cached confirmation certificate's Walrus epoch, checks on-chain adoption and registered blob expiry, invalidates cached Walrus state, and re-uploads to obtain a fresh certificate for the new epoch.
- **Walrus package upgrades & tip-config changes:** On TTL rotation, Walrus package-upgrade MoveAborts (`EWrongVersion` / `::system::inner_mut`), or upload-relay tip-config mismatches, `WalrusClient` and scoped `@mysten/walrus` cache entries on `sui.cache` are invalidated and reloaded automatically.

If a run stops with `failedAfterPayment > 0` (in `--mode account`, the runner also halts before starting subsequent accounts) or a systemic RPC/DB error, resolve the underlying outage (or top up a low writer wallet), then re-run the exact same `run` command. Never delete `renewal.sqlite` while an incomplete run exists.

## Verification and post-run audit

`run` automatically executes `verify` upon completing migration, writing sanitized `report.json` (including per-writer `balanceBefore` and `balanceAfter`) and `skips.json` under `$MEMWAL_RENEWAL_STATE_DIR/runs/<run-id>/` alongside the scrubbed log `$MEMWAL_RENEWAL_STATE_DIR/run-<run-id>.log` (mode `0600`). You can also re-run read-only verification independently (`~20s` per 10,000 memories, writing `$MEMWAL_RENEWAL_STATE_DIR/verify-<run-id>.log`); archive the `run`-generated `report.json` first if you need to keep `balanceBefore`/`balanceAfter`, because standalone `verify` overwrites `report.json` without those before/after snapshots:

```sh
pnpm --filter @memwal/internal-renewal start -- verify \
  --network mainnet \
  --run-id <RUN_ID> \
  --state-dir "$MEMWAL_RENEWAL_STATE_DIR" \
  --verify-concurrency 12 \
  --allow-production
```

Confirm all acceptance checks in `report.json` (`verify` fails whenever `pipelineCompleted === false` or any `run_accounts` row has `status !== "complete"`):
- `passed: true` and `pipelineCompleted: true`
- `counts.pendingSeeded === 0`, `counts.pendingPrepared === 0`, `counts.failedAfterPayment === 0`, and `counts.incompleteAccounts === 0`
- `dbAudit.failures.length === 0` and `chainAudit.failures.length === 0`
- Review `skipsByReason` and `skips.json` to classify any skipped memories (`expired`, `unavailable`, `missing_object`, `opted_out`, `already_renewed`).
- Archive sanitized `report.json` and `skips.json` (contains only digests, object IDs, blob IDs, and aggregate cost/timing metrics — no keys or plaintext).
- Spot-check recall via the API on an authorized verification account to confirm end-to-end decrypt and restore.

## Sweeping leftover writer funds

After all batches finish and verify cleanly, sweep remaining settled WAL and SUI address balances from each of the 8 writer wallets back to the approved funding wallet.

For each writer alias (`renewal-writer-1` .. `renewal-writer-8`):

1. **Check remaining WAL and SUI address balances:**
   ```sh
   sui client switch --address renewal-writer-1
   sui client balance --with-coins
   ```
2. **Return WAL address balance first** (keep a SUI gas reserve on the writer until the WAL transfer completes; `--amount` is in FROST base units):
   ```sh
   sui client send-funds \
     --to <FUNDING_WALLET_ADDRESS> \
     --amount <WAL_FROST_BALANCE> \
     --coin-type 0x356a26eb9e012a68958082340d4c4116e7f55615cf27affcff209cf0ae544f59::wal::WAL \
     --from-address-balance \
     --gas-budget 5000000
   ```
3. **Re-check the post-WAL-sweep SUI balance** (Step 2 deducts SUI gas from the writer's SUI address balance; never reuse Step 1's pre-WAL SUI balance):
   ```sh
   sui client balance --with-coins
   ```
4. **Return remaining SUI address balance** (using the post-WAL-sweep SUI balance in MIST base units minus `5_000_000` MIST for `--gas-budget`):
   ```sh
   sui client send-funds \
     --to <FUNDING_WALLET_ADDRESS> \
     --amount <POST_WAL_SUI_MIST_BALANCE_MINUS_5000000> \
     --from-address-balance \
     --gas-budget 5000000
   ```
5. **Record sweep transaction digests** and final zeroed/dust writer balances in the completion report.

## Guardrails and troubleshooting

- **`Renewal writer address(es) not registered in relayer trustedBlobUploaderAddresses (TRUSTED_BLOB_UPLOADER_ADDRESSES):`**: Add the missing writer address(es) to `TRUSTED_BLOB_UPLOADER_ADDRESSES` on the relayer and redeploy before retrying. `--skip-provenance-check` is forbidden on mainnet.
- **`Database host "..." looks like a connection pooler (-pooler); Postgres session advisory locks require a direct connection URL`**: Switch `TOOLS_RENEWAL_DATABASE_URL` to the direct (non-`-pooler`) endpoint.
- **`Insufficient settled ... address balance`**: Top up the specific writer's settled address balance (not coin objects) and re-run the exact same command.
- **Slow `prepare` phase**: Cold reads through a public Walrus aggregator cap around `~70–80 blobs/min`. Point `WALRUS_AGGREGATOR_URL` at a dedicated or higher-capacity mainnet aggregator if available, and size batches at `10,000–25,000` memories so `migrate` starts quickly and reports land incrementally.
- **Rate limits (`RESOURCE_EXHAUSTED` / `429`)**: Lower `--chain-concurrency` (e.g. `12` -> `8`) and `--workers` (e.g. `32` -> `24`), or supply a dedicated `SUI_GRPC_URL`.
- **Stale upload-relay tip cap or Walrus epoch/package transition**: Delayed resumes recover stale upload-relay tips automatically via up to 2 standalone `renew.upload_tip` transactions per memory and refresh cross-epoch certificates automatically. If a memory reaches `failed_after_payment` after exhausting the 2-tip cap, inspect `$MEMWAL_RENEWAL_STATE_DIR/run-<run-id>.log` and verify upload-relay health/tip config before resuming.
- **Unattended / scripted runs**: Pass `--ci` to skip interactive wizards (stdout automatically switches to compact JSONL whenever piped or redirected).

## Extra CLI modes (testnet E2E & scale rehearsal)

In addition to the four campaign modes (`plan`, `run`, `status`, `verify`), `tools/internal-renewal` provides strictly **dev/testnet-only** modes for pre-campaign validation and throughput benchmarking. All of them fail closed against mainnet or production targets.

### `e2e` and `e2e-cleanup` (live dev/testnet validation)

`e2e` runs the full renewal lifecycle against a live dev/testnet MemWal relayer, Postgres database, and Sui/Walrus testnet before mainnet execution. Upfront guards verify that `sui client active-env` and archival GraphQL chain identity match testnet, relayer `GET /config` reports testnet with every writer in `trustedBlobUploaderAddresses`, and `TOOLS_RENEWAL_DATABASE_URL` / `MEMWAL_SERVER_URL` target non-production hosts. It also fails fast if stale `renew-e2e-*` rows from earlier run tags exist for `--owner`, printing the exact `e2e-cleanup` command so old sessions cannot consume `--count` slots.

**Phases (`--phase`):**
- `preflight` (default): checks relayer `/health` (`write_ready: true`), Postgres advisory lock availability, stale E2E sessions, relayer provenance, and writer balances.
- `seed`: writes encrypted sentinel memories via the SDK into `renew-e2e-<runTag>-bulk` (`--bulk-count`, default `100`).
- `stop-resume`: runs read-only `plan` (asserting no SQLite creation), launches `run --execute`, interrupts mid-run via `SIGINT` (at ~35% migrated, capped at `35`), checks advisory-lock release and `status`, resumes to completion, and verifies exactly-once journaling, unchanged embeddings/`blob_id`s, and zero secret or plaintext leaks.
- `concurrency`: runs renewal (rate-capped via `--concurrency-max-per-minute`, default `30`) alongside live SDK (`recall`/`remember`/`forget`/`restore`), Streamable HTTP MCP, and Read API traffic.
- `all`: runs `preflight` -> `seed` -> `stop-resume` -> `concurrency` in sequence.
- `expiry-verify`: run ~25 hours later (after 1 Walrus testnet epoch) with the same `--run-tag <tag>` (and optional `--delete-old-blob`) to wait up to `--expiry-sweep-timeout-sec` (default `420`) for the 5-minute relayer expiry sweep and verify renewed memories survive and decrypt cleanly.

**Env, state, and logs:** Reads `TOOLS_RENEWAL_DATABASE_URL`, `MEMWAL_PRIVATE_KEY`, and `MEMWAL_ACCOUNT_ID` (plus optional `E2E_OWNER_ADDRESSES` up to 2 comma-separated addresses, `MEMWAL_SERVER_URL`, and `MEMWAL_OWNER_BEARER_TOKEN`), auto-loading repo `.env` and `.local/renewal/e2e-account.env` when present. Defaults to an interactive wizard on a TTY (`--ci` for non-interactive runs), stores state in `.local/renewal/state/e2e/<runTag>`, and writes a scrubbed log to `.local/renewal/e2e-<runTag>.log`.

```sh
# Interactive wizard (defaults to --phase preflight)
pnpm --filter @memwal/internal-renewal start -- e2e

# Non-interactive full run against dev/testnet
pnpm --filter @memwal/internal-renewal start -- e2e --ci \
  --phase all \
  --owner 0xE2E_OWNER \
  --writers-file .local/renewal/writers.testnet.json

# Delayed post-expiry verification (~25h later, reusing the same tag)
pnpm --filter @memwal/internal-renewal start -- e2e --ci --phase expiry-verify --run-tag <RUN_TAG>
```

**Cleaning up sessions (`e2e-cleanup`):** Discovers previous `renew-e2e-<tag>-*` sessions across Postgres `vector_entries` and `.local/renewal/` state/logs, forgets all five E2E namespaces (`bulk`, `live`, `forget`, `restore`, `short`) via `/api/forget`, optionally removes `.local/renewal/state/e2e/<tag>` (`--remove-local-state`), and writes a scrubbed log to `.local/renewal/e2e-cleanup-<id>.log`:

```sh
# Interactive session picker on a TTY
pnpm --filter @memwal/internal-renewal start -- e2e-cleanup

# Non-interactive cleanup of specific tags or all discovered sessions
pnpm --filter @memwal/internal-renewal start -- e2e-cleanup --ci --run-tag <RUN_TAG> --remove-local-state
pnpm --filter @memwal/internal-renewal start -- e2e-cleanup --ci --all --remove-local-state
```

### `rehearsal-seed` (synthetic testnet scale seeder)

`rehearsal-seed` generates a reproducible synthetic testnet cohort (up to `100,000` memories across `5,000` owners; defaults: `--count 10000`, `--owner-count 100`, `--seed-epochs 2`, `--seed-tag rehearsal`) to benchmark renewal throughput, concurrency, WAL/SUI spend, and `SIGKILL` crash recovery without touching real user data.

- **Cohort shape:** Deterministic PRNG sampling an 8-bucket production-like ciphertext size distribution (`256 B–768 KiB`) across a skewed owner distribution (1 heavy owner ~20% of blobs, a small medium tier ~20%, and a long tail ~60%). Mints deletable Walrus `Blob` objects using >= 2 testnet writers' settled address balances and upserts `rehearsal-<seed-tag>-<seq>` rows into `vector_entries`.
- **Fail-closed safety guards:** Locked to Sui/Walrus testnet (`sui client active-env` must print `testnet`; cross-network URLs are blocked). Non-localhost `TOOLS_RENEWAL_DATABASE_URL` requires `--allow-rehearsal-db`; startup verifies `watermarks.chain_id` matches testnet when present and refuses any database containing non-`rehearsal-%` rows in `vector_entries` or `memory_tombstones`.
- **Resumable checkpoints & dry-run:** Saves checkpoints in `.local/renewal/state/rehearsal-seed/seed.sqlite` (overridable via `--state-dir`) so `Ctrl-C` interrupts resume cleanly by re-running with the same `--seed-tag` without `--truncate-existing`. Writes a scrubbed log to `.local/renewal/rehearsal-seed-<seed-tag>.log` (or `<state-dir>/rehearsal-seed-<seed-tag>.log`). Pass `--dry-run` to print cohort shape and size percentiles without touching Sui or Postgres, or `--truncate-existing` to delete prior `^rehearsal-<seed-tag>-[0-9]+$` rows before re-seeding.

```sh
# Preview synthetic cohort shape & size percentiles (no chain or DB access)
pnpm --filter @memwal/internal-renewal start -- rehearsal-seed --dry-run

# Seed a 10,000-memory synthetic testnet cohort for scale rehearsal
pnpm --filter @memwal/internal-renewal start -- rehearsal-seed --ci \
  --count 10000 \
  --owner-count 100 \
  --seed-epochs 2 \
  --writers-file .local/renewal/writers.testnet.json \
  --workers 32 \
  --chain-concurrency 16 \
  --allow-rehearsal-db
```
