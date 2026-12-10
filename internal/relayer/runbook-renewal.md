---
title: "Mainnet Memory Renewal Runbook"
description: >-
  End-to-end operator runbook for executing, resuming, verifying, and sweeping funds after a MemWal mainnet memory renewal campaign using tools/renewal, timed from a 10,000-memory testnet rehearsal.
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
  Provision 8 dedicated Sui writer wallets funded with settled address-balance SUI and WAL, register all 8 addresses in the relayer's trusted uploader set (TRUSTED_BLOB_UPLOADER_ADDRESSES, verified via public GET /config), and run tools/renewal in epoch-bounded batches starting with the earliest expiring epoch using a direct Postgres URL. Rehearsed on 10,000 synthetic testnet memories, migrate sustains 92.6 memories/min (40.8 memories/min end-to-end including cold public-aggregator prepare) and batched verify completes 10,000 blobs in 20.1s, projecting ~18–41 active hours per 100,000 memories depending on aggregator read latency. On a hard crash, confirm the old PID is gone, remove stale run.lock, and re-run the exact command so reconcilePending finalizes or replays exact saved BCS bytes with zero double-spend.
---

When to use this: executing a mainnet renewal pilot or full mainnet renewal campaign with [`tools/renewal`](../../tools/renewal/README.md).

## Overview and timed schedule

Each unique eligible `(owner, blob_id)` pair runs a resumable 2-transaction flow (`renew.register` -> upload unchanged ciphertext to upload relay -> `renew.certify_transfer` -> post-certify readback -> monotonic `vector_entries` update). Unchanged-ciphertext renewals do not call `seal_encrypt_fence`, so accounts that rotated `access_counter_version` remain renewable.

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
     npm ci --prefix tools/renewal --ignore-scripts --no-audit --no-fund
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
   - Deposit SUI and WAL into each writer's **settled address balance** (`sui client send-funds --to <WRITER_ADDR> --amount <BASE_UNITS> [--coin-type <WAL_COIN_TYPE>]`, where `--amount` is in base units: `1 SUI = 1_000_000_000 MIST`, `1 WAL = 1_000_000_000 FROST`). `tools/renewal` enforces `gasPayment = []` and address-balance `FundsWithdrawal` (no owned-coin fallback).
5. **Direct Postgres connection, endpoints, and state directory:**
   - Use a **direct** Postgres host (not a `-pooler` hostname) so `pg_try_advisory_lock` holds a durable session lock and immediately aborts the run if the connection drops.
   - Choose a persistent local state directory with at least **10 GB free disk** per `25,000`-memory batch (stores `renewal.sqlite`, staged ciphertext scratch, `report.json`, and `skips.json` with mode `0600`) and create it upfront with mode `0700`.
   - Export secrets and optional overrides strictly via environment variables (never write credentials to files inside the repo):
     ```sh
     export DATABASE_URL='postgresql://<user>:<pass>@<direct-host>/<db>?sslmode=require'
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

Owner leases are resolved directly via single-pass Sui gRPC (`SUI_GRPC_URL`) + archival GraphQL creation provenance (`SUI_GRAPHQL_URL`) against the relayer's `trustedBlobUploaderAddresses` from `GET /config`, using the shared `walrus-leases` module without calling the internal sidecar. Preflight verifies Sui gRPC and archival GraphQL genesis chain identity fail-closed before scanning.

### Step 1: Read-only plan (`~10–30s` per 10k batch)

Verify cohort size, skips, live WAL pricing, and writer set without touching Postgres or creating SQLite:

```sh
npm --prefix tools/renewal run renewal -- plan \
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

Launch in a persistent `tmux` / `screen` session with `set -o pipefail` so any runner error propagates out of the `tee` pipeline (`--output auto`, the default, writes JSONL automatically when piped through `tee`, while interactive TTY runs render spinners, separators, and summary tables; pass `--mode account` instead of `--mode blob` to finish all eligible blobs of each owner account before moving to the next, with `--count` capping accounts rather than blobs):

```sh
set -o pipefail
npm --prefix tools/renewal run renewal -- run \
  --network mainnet \
  --mode blob \
  --output auto \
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

Pass `--new-run` only when starting the **next** batch after the previous batch reaches `status: "complete"`. Once `<EARLIEST_EXPIRING_EPOCH>` is exhausted (`plan` returns `eligibleUniqueBlobs: 0`, or a batch with `eligibleUniqueBlobs < --count` completes with `migrated: 0` and all remaining eligible blobs match previously audited `unavailable` skips), increment `--max-end-epoch` and repeat. In pretty TTY mode (or `--output pretty`), `run` prints a full summary table even when stopped midway (`SIGINT`/`SIGTERM`, lock loss, or systemic stop).

### Step 3: Monitor while running

From a second terminal, inspect read-only SQLite progress at any time without interfering with locks:

```sh
npm --prefix tools/renewal run renewal -- status \
  --network mainnet \
  --state-dir "$MEMWAL_RENEWAL_STATE_DIR"
```

Watch the `run-*.jsonl` log stream (and `status` counts) for:
- `cohort_scanned` in `--mode blob` (shows `resumedPending`, `newlyEligible`, and `totalWork` queued) or `account_started` / `account_completed` in `--mode account`.
- `migrate_progress` every 100 memories (or every 25 when `< 1,000` queued) / 30s in `run-*.jsonl` (`failedAfterPayment` should remain 0; `memoriesPerMinute` should stay steady).
- Writer SUI/WAL balances if running multi-batch campaigns without full upfront funding.

## Graceful stop, crash recovery, and resume

### Planned pause (`SIGINT` / `SIGTERM`)

Press `Ctrl-C` once (`SIGINT`). The runner stops dequeuing new work, waits for in-flight transactions to finish journaling, releases the Postgres advisory lock and local `run.lock`, and exits cleanly with `run_stopped`.

Resume by re-running the **exact same `run` command** (same `--mode`, `--count`, `--renewal-epochs`, `--max-end-epoch`, `--writers-file`, and `--state-dir`; do **not** pass `--new-run`).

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
   npm --prefix tools/renewal run renewal -- status \
     --network mainnet \
     --state-dir "$MEMWAL_RENEWAL_STATE_DIR"
   ```
3. **Remove the stale local lock file** (Postgres releases the dead session's advisory lock automatically on TCP disconnect):
   ```sh
   rm "$MEMWAL_RENEWAL_STATE_DIR/run.lock"
   ```
4. **Re-run the exact same `run` command.** On startup:
   - `reconcilePending` inspects every `pendingPrepared` digest on-chain (confirming `NOT_FOUND` across multiple attempts to absorb replica lag).
   - Transactions that already landed on-chain are journaled `finalized` without re-sending.
   - Unexpired transactions confirmed `NOT_FOUND` on-chain are replayed using the **exact saved BCS bytes** (identical Sui digest; idempotent on Sui).
   - Expired unsubmitted transactions are journaled `expired_unsubmitted` so a fresh transaction can be built safely.
   - `prepare` resumes immediately (`~100ms` when already staged) and `migrate` picks up from saved per-memory checkpoints (`encoded`, `registered`, `uploaded`, `certified`) with **zero double-spend**.

If a run stops with `failedAfterPayment > 0` or a systemic RPC/DB error, resolve the underlying outage (or top up a low writer wallet), then re-run the exact same `run` command. Never delete `renewal.sqlite` while an incomplete run exists.

## Verification and post-run audit

`run` automatically executes `verify` upon completing migration, writing sanitized `report.json` (including per-writer `balanceBefore` and `balanceAfter`) and `skips.json` under `$MEMWAL_RENEWAL_STATE_DIR/runs/<run-id>/`. You can also re-run read-only verification independently (`~20s` per 10,000 memories); archive the `run`-generated `report.json` first if you need to keep `balanceBefore`/`balanceAfter`, because standalone `verify` overwrites `report.json` without those before/after snapshots:

```sh
npm --prefix tools/renewal run renewal -- verify \
  --network mainnet \
  --run-id <RUN_ID> \
  --state-dir "$MEMWAL_RENEWAL_STATE_DIR" \
  --verify-concurrency 12 \
  --allow-production
```

Confirm all acceptance checks in `report.json`:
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
- **`Database host "..." looks like a connection pooler (-pooler); Postgres session advisory locks require a direct connection URL`**: Switch `DATABASE_URL` to the direct (non-`-pooler`) endpoint.
- **`Insufficient settled ... address balance`**: Top up the specific writer's settled address balance (not coin objects) and re-run the exact same command.
- **Slow `prepare` phase**: Cold reads through a public Walrus aggregator cap around `~70–80 blobs/min`. Point `WALRUS_AGGREGATOR_URL` at a dedicated or higher-capacity mainnet aggregator if available, and size batches at `10,000–25,000` memories so `migrate` starts quickly and reports land incrementally.
- **Rate limits (`RESOURCE_EXHAUSTED` / `429`)**: Lower `--chain-concurrency` (e.g. `12` -> `8`) and `--workers` (e.g. `32` -> `24`), or supply a dedicated `SUI_GRPC_URL`.
