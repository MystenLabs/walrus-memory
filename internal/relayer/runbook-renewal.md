---
title: "Mainnet Memory Renewal Runbook"
description: >-
  End-to-end operator runbook for executing, resuming, verifying, and sweeping funds after the MemWal mainnet memory renewal run using tools/renewal, timed from a 10,000-memory testnet rehearsal.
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
  - "How long does the full MemWal mainnet memory renewal run take?"
answer: >-
  Provision 8 dedicated Sui writer wallets funded with settled address-balance SUI and WAL, register all 8 addresses in the sidecar's trusted uploader set, and run tools/renewal in oldest-expiry-first batches using a direct Postgres URL. Rehearsed on 10,000 production-shaped testnet memories, migrate sustains 92.6 memories/min (40.8 memories/min end-to-end including cold public-aggregator prepare) and batched verify completes 10,000 blobs in 20.1s, projecting 45–103 active hours (3–6 calendar days with margin) for Cohort A (~252.6k memories). On a hard crash, confirm the old PID is gone, remove stale run.lock, and re-run the exact command so reconcilePending finalizes or replays exact saved BCS bytes with zero double-spend.
---

When to use this: executing the mainnet renewal pilot (`WALM-990`) or full mainnet renewal campaign (`WALM-991`) with [`tools/renewal`](../../tools/renewal/README.md).

## Overview and timed schedule

Each unique eligible `(owner, blob_id)` pair runs a resumable 2-transaction flow (`renew.register` -> upload unchanged ciphertext to upload relay -> `renew.certify_transfer` -> post-certify readback -> monotonic `vector_entries` update). Unchanged-ciphertext renewals do not call `seal_encrypt_fence`, so accounts that rotated `access_counter_version` remain renewable.

### Measured 10,000-memory testnet rehearsal timings

Measured on Sui/Walrus testnet (`epoch 605`, 8 writer wallets, 100 skewed owners including a 2,000-blob whale owner, production size mix `p50=676 B` / `avg=1,894 B` / `p99=23.2 KB` / `max=553 KB`, flags `--workers 32 --chain-concurrency 12 --metadata-threads 8 --verify-concurrency 12 --lease-source grpc`):

| Step | Measured duration (10k cohort) | Rate | Notes |
|---|---:|---:|---|
| Read-only `plan` | `12.0s` | `50,000/min` | Single-pass per-owner gRPC lease scan; zero DB/SQLite writes |
| `preflight` | `1.0s` (`1.7s` resume) | — | Chain ID, direct Postgres advisory lock, sidecar `/ready` provenance, writer balances |
| `prepare` — lease scan (`grpc`) | `10.0s` | `60,000/min` | 100 unique owners scanned once across DB pages |
| `prepare` — cold aggregator fetch + stage | `2h 16m 43s` (`8,203s`) | `73.1/min` | Bottlenecked by cold uncached reads on public testnet aggregator (`37.1s` p50 at c=32); `107ms` on resume |
| `migrate` (pre-crash + resumed active) | `1h 47m 59s` (`6,479s`) | `92.6/min` | `1,289` pre-crash (`92.3/min`) + `8,711` resumed (`92.6/min`), `0` failed txs |
| Crash recovery (`SIGKILL` + `reconcile`) | `8.85s` (`reconcile`) + `<5s` lock clear | — | `8` in-flight `prepared` txs reconciled (`5` finalized on-chain, `3` exact-byte replayed, `0` double-spend) |
| `verify` (batched 50-object gRPC + DB audit) | `20.1s` | `29,785/min` | Audits all `10,000` Postgres rows, `10,000` on-chain `Blob` objects, and `10,000` metadata dynamic fields (`0` failures) |
| **Total active (clean 10k batch)** | **`4h 05m 13s`** | **`40.8/min` end-to-end** | Dominated 56% by public cold-aggregator `prepare`, 44% by `migrate` |

### Projected mainnet window

Counts from live production `vector_entries` (`memwal`, 2026-12-08; first expiry epoch 51 / `2027-02-23`):

| Mainnet cohort | Memories | Active @ `92.6/min` (fast/warm aggregator) | Active @ `40.8/min` (cold public aggregator) | Planned calendar window (+25% ops buffer) |
|---|---:|---:|---:|---|
| **Cohort A** (known-future renewables) | `252,585` | `45.5h` (`1.9d`) | `103.2h` (`4.3d`) | **3–6 days** (`57h–129h`) |
| **Cohort B** (A + `111,656` null `end_epoch` if synced) | `364,241` | `65.6h` (`2.7d`) | `148.8h` (`6.2d`) | **4–8 days** (`82h–186h`) |

Mainnet throughput depends on mainnet aggregator cold-read speed, mainnet upload relay latency, and whether an internal/dedicated `SUI_GRPC_URL` is used. Validate live mainnet throughput during the `WALM-990` 1,000-memory pilot before locking the `WALM-991` schedule.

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
3. **Sidecar provenance registration (mandatory fail-closed gate):**
   - Add all 8 writer addresses to the production sidecar's trusted uploader set (`SERVER_SUI_ADDRESS_SET` / `TRUSTED_BLOB_UPLOADER_ADDRESSES`) and deploy before running.
   - Verify `GET $SIDECAR_URL/ready` reports `suiNetwork: "mainnet"`, mainnet `chainIdentifier` (`35834a8a`), mainnet `walrusPackageId`, and all 8 writer addresses.
   - Blobs created by unregistered writers are rejected by `/api/restore` and ignored by expiry sweeps; preflight aborts if any writer is missing.
4. **Writer funding (settled address balance only):**
   - Budget reference (`WALM-987`, price date `2026-12-02`, 15 epochs + 10% retry margin):
     - Cohort A: **~29.6k WAL + ~3.0k SUI** (~3,700 WAL + ~375 SUI per writer if funded upfront, or fund per batch).
     - Cohort B (if nulls enter scope): **~42.9k WAL + ~4.3k SUI**.
   - Deposit SUI and WAL as **settled address balance** (`0x2::coin::send_funds` / `sui client send-funds`) across all 8 writers. `tools/renewal` enforces `gasPayment = []` and address-balance `FundsWithdrawal` (no owned-coin fallback).
5. **Direct Postgres connection and opt-out list:**
   - Use a **direct** Neon/Postgres host (not a `-pooler` hostname) so `pg_try_advisory_lock` holds a durable session lock and immediately aborts the run if the connection drops.
   - Export secrets strictly via environment variables (never write to files inside the repo):
     ```sh
     export DATABASE_URL='postgresql://<user>:<pass>@<direct-host>/<db>?sslmode=require'
     export SIDECAR_URL='https://<prod-sidecar-host>'
     export SIDECAR_AUTH_TOKEN='<token>'
     # Optional dedicated/internal endpoints:
     export SUI_GRPC_URL='https://<dedicated-mainnet-fullnode>'
     export WALRUS_AGGREGATOR_URL='https://<dedicated-or-fast-mainnet-aggregator>'
     ```
   - Prepare `--opt-out-file` (newline-separated or JSON array of opted-out owner Sui addresses) if any users opted out.
6. **Persistent state directory:**
   - Choose a local directory with at least **10 GB free disk** per `25,000`-memory batch (stores `renewal.sqlite`, staged ciphertext scratch, `report.json`, and `skips.json` with mode `0600`), e.g. `export RENEWAL_STATE_DIR="$HOME/memwal-renewal-mainnet"`.

## Execution procedure (oldest expiry first)

Run in bounded epoch-ordered batches (`10,000–25,000` memories per batch) using `--max-end-epoch` and `--count`, starting with the earliest expiring epoch (`epoch 51` first, then advancing `--max-end-epoch`). Each batch gets a clean `report.json` and `skips.json`; cross-run deduplication in SQLite automatically skips already-renewed `(owner, blob_id)` pairs.

### Step 1: Read-only plan (`~10–30s` per 10k batch)

Verify cohort size, skips, live WAL pricing, and writer set without touching Postgres or creating SQLite:

```sh
npm --prefix tools/renewal run renewal -- plan \
  --network mainnet \
  --count 10000 \
  --renewal-epochs 15 \
  --max-end-epoch 55 \
  --writers-file "$HOME/writers.mainnet.json" \
  --opt-out-file "$HOME/opt-out.txt" \
  --state-dir "$RENEWAL_STATE_DIR" \
  --lease-source grpc \
  --allow-production
```

Confirm before proceeding:
- `eligibleUniqueBlobs` matches expectations and `skipsByReason` shows no unexpected spikes.
- `estimatedWal` fits comfortably within the 8 writers' combined settled WAL address balance.
- Every writer holds enough settled SUI for `ceil(eligibleUniqueBlobs / 8) * 0.015 SUI` (with headroom).

### Step 2: Execute the batch (`~2–4h` per 10k batch)

Launch in a persistent `tmux` / `screen` session and tee JSONL logs to a local operator log file:

```sh
npm --prefix tools/renewal run renewal -- run \
  --network mainnet \
  --count 10000 \
  --renewal-epochs 15 \
  --max-end-epoch 55 \
  --writers-file "$HOME/writers.mainnet.json" \
  --opt-out-file "$HOME/opt-out.txt" \
  --state-dir "$RENEWAL_STATE_DIR" \
  --workers 32 \
  --chain-concurrency 12 \
  --metadata-threads 8 \
  --verify-concurrency 12 \
  --lease-source grpc \
  --allow-production \
  --execute 2>&1 | tee -a "$RENEWAL_STATE_DIR/run-$(date -u +%Y%m%dT%H%M%SZ).jsonl"
```

Pass `--new-run` only when starting the **next** batch after the previous batch reaches `status: "complete"`.

### Step 3: Monitor while running

From a second terminal, inspect read-only progress at any time without interfering with locks:

```sh
npm --prefix tools/renewal run renewal -- status \
  --network mainnet \
  --state-dir "$RENEWAL_STATE_DIR"
```

Watch for:
- `prepare_progress` every 500 memories (`unavailableNow` should stay near 0).
- `migrate_progress` every 100 memories / 30s (`failedAfterPayment` should remain 0; `memoriesPerMinute` should stay steady).
- Writer SUI/WAL balances if running multi-batch campaigns without full upfront funding.

## Graceful stop, crash recovery, and resume

### Planned pause (`SIGINT` / `SIGTERM`)

Press `Ctrl-C` once (`SIGINT`). The runner stops dequeuing new work, waits for in-flight transactions to finish journaling, releases the Postgres advisory lock and local `run.lock`, and exits cleanly.

Resume by re-running the **exact same `run` command** (same `--count`, `--renewal-epochs`, `--max-end-epoch`, `--writers-file`, and `--state-dir`; do **not** pass `--new-run`).

### Unplanned hard crash (`SIGKILL`, host reboot, network drop)

If the process dies abruptly, `run.lock` remains on disk and up to `chainConcurrency` transactions may be left in `pendingPrepared` state. Recover in four steps (`~15s` total):

1. **Inspect `run.lock` and verify the old process is dead:**
   ```sh
   cat "$RENEWAL_STATE_DIR/run.lock"
   ps -p <PID_FROM_LOCK>
   ```
   Never delete `run.lock` while `<PID_FROM_LOCK>` is still alive.
2. **Inspect read-only SQLite status** to confirm `pendingPrepared` count and last progress:
   ```sh
   npm --prefix tools/renewal run renewal -- status \
     --network mainnet \
     --state-dir "$RENEWAL_STATE_DIR"
   ```
3. **Remove the stale local lock file** (Postgres releases the dead session's advisory lock automatically on TCP disconnect):
   ```sh
   rm "$RENEWAL_STATE_DIR/run.lock"
   ```
4. **Re-run the exact same `run` command.** On startup:
   - `reconcilePending` inspects every `pendingPrepared` digest on-chain (confirming `NOT_FOUND` across multiple attempts to absorb replica lag).
   - Transactions that already landed on-chain are journaled `finalized` without re-sending.
   - Unexpired transactions confirmed `NOT_FOUND` on-chain are replayed using the **exact saved BCS bytes** (identical Sui digest; idempotent on Sui).
   - Expired unsubmitted transactions are journaled `expired_unsubmitted` so a fresh transaction can be built safely.
   - `prepare` resumes immediately (`~100ms` when already staged) and `migrate` picks up from saved per-memory checkpoints (`encoded`, `registered`, `uploaded`, `certified`) with **zero double-spend**.

If a run stops with `failedAfterPayment > 0` or a systemic RPC/DB error, resolve the underlying outage (or top up a low writer wallet), then re-run the exact same `run` command. Never delete `renewal.sqlite` while an incomplete run exists.

## Verification and post-run audit

`run` automatically executes `verify` upon completing migration, writing sanitized `report.json` and `skips.json` under `$RENEWAL_STATE_DIR/runs/<run-id>/`. You can also re-run read-only verification independently (`~20s` per 10,000 memories):

```sh
npm --prefix tools/renewal run renewal -- verify \
  --network mainnet \
  --run-id <RUN_ID> \
  --state-dir "$RENEWAL_STATE_DIR" \
  --verify-concurrency 12 \
  --allow-production
```

Confirm all acceptance checks in `report.json`:
- `passed: true`
- `counts.pendingSeeded === 0`, `counts.pendingPrepared === 0`, `counts.failedAfterPayment === 0`
- `dbAudit.failures.length === 0` and `chainAudit.failures.length === 0`
- Review `skipsByReason` and `skips.json` to classify any skipped memories (`expired`, `unavailable`, `missing_object`, `opted_out`, `already_renewed`).
- Archive sanitized `report.json` and `skips.json` (contains only digests, object IDs, blob IDs, and aggregate cost/timing metrics — no keys or plaintext).
- Spot-check recall via the production API on test/team accounts (for `WALM-990` pilot and `WALM-991` completion report).

## Sweeping leftover writer funds

After all batches finish and verify cleanly, sweep remaining settled WAL and SUI address balances from each of the 8 writer wallets back to the approved funding wallet (`WALM-987`).

For each writer alias (`renewal-writer-1` .. `renewal-writer-8`):

1. **Check remaining address balances:**
   ```sh
   sui client switch --address renewal-writer-1
   sui client balance --with-coins
   ```
2. **Return WAL address balance first** (keep a small SUI gas reserve on the writer until WAL transfer completes):
   - Withdraw the exact WAL address balance and transfer it to the funding wallet (`0x2::coin::redeem_funds` -> `transfer_objects` or `sui client ptb` with `--move-call 0x2::coin::send_funds` targeting the funding wallet).
3. **Return remaining SUI address balance** (leave enough for gas on the sweep transaction, or pay gas from address balance with `gasPayment = []` and withdraw `balance - 5_000_000 MIST`).
4. **Record sweep transaction digests** and final zeroed/dust writer balances in the `WALM-991` completion report.

## Guardrails and troubleshooting

- **`Sidecar ... writer address(es) not registered`**: Add the missing writer address(es) to the sidecar trusted uploader list and redeploy before retrying. Never pass `--skip-provenance-check` on mainnet.
- **`Refusing pooler Postgres host`**: Switch `DATABASE_URL` to the direct (non-`-pooler`) endpoint.
- **`Insufficient settled ... address balance`**: Top up the specific writer's settled address balance (not coin objects) and re-run the exact same command.
- **Slow `prepare` phase**: Cold reads through a public Walrus aggregator cap around `~70–80 blobs/min`. Point `WALRUS_AGGREGATOR_URL` at a dedicated or higher-capacity mainnet aggregator if available, and size batches at `10,000–25,000` memories so `migrate` starts quickly and reports land incrementally.
- **Rate limits (`RESOURCE_EXHAUSTED` / `429`)**: Lower `--chain-concurrency` (e.g. `12` -> `8`) and `--workers` (e.g. `32` -> `24`), or supply a dedicated `SUI_GRPC_URL`.
