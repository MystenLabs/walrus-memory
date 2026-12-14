---
title: "Walrus Memory Alerts Runbook"
description: >-
  What each Walrus Memory alert means, what to check first and how to recover: writes failing, gas pool exhausted, low wallet balances, the sidecar down, 401s from the wrong network, Enoki Connect NOT_FOUND, Redis, the upload relay, the indexer and Postgres.
keywords:
  - Walrus Memory
  - MemWal
  - runbook
  - on-call
  - alerts
  - gas pool
  - wallet balance
goal:
  description: Give the on-call engineer one section per alert with the meaning, the first checks in order, the recovery step, the rollback and when to escalate.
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
  - "What do I do when a Walrus Memory alert pages me?"
  - "How do I fix gas pool exhausted errors on the Walrus Memory relayer?"
  - "Why do Walrus Memory writes return 503 and then 429?"
  - "What causes Enoki Connect NOT_FOUND for apps connecting to Walrus Memory?"
answer: >-
  Find the alert's section by its name. Each section says what the alert means, the first checks in order, the recovery step and when to escalate. Most write outages come down to an empty uploader wallet (top up WAL or SUI), the upload relay or sidecar being down (restart or roll back), or Redis full or down (the relayer fails closed). Enoki Connect NOT_FOUND is fixed in the Enoki portal's Allowed Origins.
---

One section per alert. The alert's `runbook_url` links straight to its
section. Alert rules live in sui-operations
`alerting/pkg/rules/internal-all-networks/alerts/walrus/memory.go`, and the
dashboard is **Walrus Memory** in Grafana (`/d/walrus-memory`).

**Owner:** the Walrus Memory on-call rotation (PagerDuty service "Walrus
Memory"). Who is on it, the escalation tiers, the namespaces, wallet addresses
and access steps are in the Notion technical design document, section
*On-call*. They are kept out of this public repository on purpose.

**Routing.** Mainnet `critical` pages at high urgency. Testnet pages, at low
urgency, only when an uploader wallet is critically low. Everything else posts
to Slack `#walrus-console-devs` only.

## The six paging scenarios

| Scenario | Alert | Section |
| --- | --- | --- |
| Writes fail with 503, then 429 | `WalrusUploadsFailing` | [Walrus uploads failing](#walrus-uploads-failing) |
| `gas_pool_exhausted` | `GasPoolExhausted` | [Gas pool exhausted](#gas-pool-exhausted) |
| Low wallet balance | `UploaderWal*Low`, `UploaderSui*Low` | [Uploader balance low](#uploader-balance-low) |
| Sidecar down | `RelayerRestarted`, `RelayerDown` | [Relayer restarted](#relayer-restarted) |
| 401 for the wrong network | `Auth401Spike` | [Auth 401 spike](#auth-401-spike) |
| Enoki Connect `NOT_FOUND` | none (it happens in the browser) | [Enoki Connect NOT_FOUND](#enoki-connect-not_found) |

Alert names carry the network: `WalrusMemoryMainnetGasPoolExhausted`,
`WalrusMemoryTestnetUploaderSuiLow`, and so on.

## Shared procedures

### Get access

Get a kubectl context for the namespace through Kitimat, as the Notion
*On-call* section describes. Every command below assumes `-n <namespace>`.

### Read the logs

The relayer logs JSON. In Grafana Explore (Loki):

```logql
{namespace="<namespace>", container="relayer"} | json
```

Add `|= "wallet-job"` for upload jobs and `|= "balance_monitor"` for the
balance monitor. The sidecar runs inside the relayer container, so its lines
are there too; they are partly JSON and partly plain text.

### Restart the relayer

```bash
kubectl -n <namespace> rollout restart deployment/relayer
kubectl -n <namespace> rollout status deployment/relayer
```

Jobs in flight resume after the restart. The relayer drains for
`SHUTDOWN_DRAIN_TIMEOUT_SECS` before it exits.

### Roll back a deploy

Set the previous image in the stack config (`Pulumi.<network>.yaml` in
sui-operations `pulumi/services/walrus-memory`), merge, and run the
`pulumi-up` workflow for the stack. Deploys run only from sui-operations
`main`.

### Pause writes

Set `WRITES_PAUSED=true` in the stack config and deploy. Writes then answer
503 `writes are paused` while reads keep working. Use it when writes would
fail anyway and retries make it worse.

### Silence an alert

Silence it in Grafana Alerting with the exact `alertname` and `namespace`,
for the time the fix needs and no longer than 24 hours. Say in
`#walrus-console-devs` who silenced what and why.

### Escalate

To the next tier of the PagerDuty escalation policy. For Walrus storage, Sui
RPC, Enoki or Seal problems outside our code, escalate to the owning team
listed in the Notion *On-call* section.

---

## Walrus uploads failing

**Meaning.** More than half of the Walrus uploads that the relayer hands to
its sidecar failed over 10 minutes. `POST /api/remember` still answers 202,
because the upload happens in a background job. The job then fails, and the
client polling `/api/remember/{job_id}` sees the generic infrastructure error.
A job that fails on an infrastructure error refunds its rate-limit charge, so a
client that waits for the failure and then retries is not limited. Clients that
retry while their job is still running, or that burst, still get **429**
(`"layer":"delegate_key"`, `Retry-After: 60`). That is the 503-then-429 pattern
from GitHub issue #655.

**Rule.** Non-2xx share of `memwal_external_request_duration_seconds_count{service="sidecar", operation="walrus_upload"}` above 50% for 10 minutes, with at least one upload a minute.
`walrus_upload` counts every call that can submit an upload: the legacy
`/walrus/upload` route and each step of a durable upload
(`/walrus/upload-step-v3`, which every `POST /api/remember`, `/api/remember/bulk`
and `/api/analyze` takes). A durable step the relayer recovers from by
rebuilding it is counted under `walrus_upload_reset`, and reconcile-only calls
under `walrus_upload_reconcile`, so neither moves the ratio.

**First checks.**
1. Dashboard, *Writes* row: *Wallet job failures, by classification*. The
   classification tells you which section applies: `gas_pool_exhausted` →
   [Gas pool exhausted](#gas-pool-exhausted); `walrus_balance_low` →
   [Uploader balance low](#uploader-balance-low). Congestion does not show
   here at first: a congested upload is requeued for up to six rounds (about
   25 minutes) before it counts as `upload_slot_congestion`. Look for
   `upload slots saturated; requeued` or `durable upload congested; requeued`
   in the logs instead.
2. Is the upload relay up? *Upload relay* row, or `kubectl -n <namespace> get pods -l app=walrus-upload-relay`.
   If not, see [Upload relay down](#upload-relay-down).
3. Logs: `|= "[wallet-job:upload]"`, and read the `classification=` and the
   error text.

**Recovery.** Fix the cause the classification points to. If Walrus itself is
degraded (storage nodes or the Sui RPC), [pause writes](#pause-writes) and
escalate to the Walrus team. Failed jobs are not replayed automatically; the
client has to send the fact again.

**Rollback.** If a relayer or relay deploy started it, [roll back](#roll-back-a-deploy).

**Silence.** Not while it is firing on mainnet.

## Gas pool exhausted

**Meaning.** An upload job failed with a gas error on every wallet in the pool
and was aborted. Writes are failing for everyone. The relayer also posts
"MemWal Walrus upload blocked — SUI gas pool maintenance" to Slack.

**Rule.** `memwal_wallet_job_failures_total{classification="gas_pool_exhausted"}` increased in the last 15 minutes. It keeps firing for 30 minutes after the last one.

Who pays gas depends on `DURABLE_ENOKI_REGISTER_ENABLED`:

- **Off (the default):** durable register signs directly, and the **uploader
  wallet** pays SUI gas from its address balance. Top up the uploader wallets.
  Sending SUI to an Enoki pool wallet does not help.
- **On:** durable register is sponsored by Enoki. Enoki's dry run splits a SUI
  coin on the selected pool wallet. When that wallet has no single coin large
  enough, Sui aborts in `0x2::balance::split` with `ENotEnough` (abort code 2).

**First checks.**
1. Dashboard, *Wallets* row: is any uploader's SUI near zero?
2. Read the flag in the stack config.
3. Logs: `|= "classification=gas_pool_exhausted"` shows the failed job and
   the error. That line has no wallet index; the job's start line
   (`[wallet-job:upload] job_id=<id> ... key=<index>`) and the relayer's Slack
   alert name it.

**Recovery, flag off.** Top up every uploader wallet below the floor from the
treasury wallet named in the Notion *On-call* section. The alert carries no
address; the *Wallets* row (`memwal_wallet_balance`, which has an `address`
label) and the Notion *On-call* section list them. Send SUI as an **address
balance** (`0x2::coin::send_funds`), not as a plain coin transfer (and do not
use `distribute-funds`, which targets the 40 migration writer pods rather than
`deployment/relayer` uploaders and rejects `0` for MIST/FROST):

```bash
sui client send-funds --to <UPLOADER_ADDRESS> --amount <MIST>
```

A plain coin transfer creates a coin object the uploader cannot spend, so the
balance gauge stays low and writes keep failing.

**Recovery, flag on.** For each pool wallet (one per key in
`SERVER_SUI_PRIVATE_KEYS`), check the total SUI, the largest coin and the
coin count:

```bash
sui client gas <POOL_ADDRESS>
```

If the largest coin is smaller than the sponsored budget, merge the coins:

```bash
sui client switch --address <POOL_ADDRESS>
# two coins:
sui client merge-coin --primary-coin <BIGGEST_COIN_ID> --coin-to-merge <COIN_ID>
# many coins in one transaction:
sui client ptb --merge-coins @<BIGGEST_COIN_ID> "[@<COIN_1>, @<COIN_2>]"
# or:
sui client pay-all-sui --input-coins <COIN_ID_1> <COIN_ID_2> ... --recipient <POOL_ADDRESS> --gas-budget 5000000
```

If the total is low, top the wallet up so its largest coin is well above the
budget.

**Verify.** The next upload succeeds and the alert resolves 30 minutes later.
The relayer's own Slack alert deduplicates for `WALRUS_GAS_POOL_ALERT_DEDUP_SECS`
(600 by default).

**Prevention.** A pre-upload pool health check (minimum total, minimum largest
coin, maximum coin count) is planned.

## Uploader balance low

**Meaning.** One uploader wallet holds less WAL or SUI than its floor. WAL pays
for Walrus storage; SUI pays gas and the relay tip. At zero, that wallet's
uploads fail.

**Rule.** `memwal_wallet_balance{role="uploader"}` below the floor for 15
minutes (warning), or below half of it for 5 minutes (critical). Mainnet floors
are 50 WAL and 5 SUI, testnet 10 WAL and 2 SUI. They match
`WALLET_BALANCE_LOW_THRESHOLD_WAL` and `_SUI` in the stack config, which drive
the relayer's own Slack alert. Those two are in base units (FROST and MIST,
10^9 per token), while the gauge is in whole tokens.

**First checks.**
1. The alert's `address` label names the wallet.
2. Dashboard, *Wallets* row: is it one wallet or all of them, and how fast is
   it falling?
3. If it fell suddenly, check *Wallet job failures* for retries that spend
   twice.

**Recovery.** Top up the uploader in the alert's `address` label from the
treasury wallet named in the Notion *On-call* section. Send SUI or WAL as an
**address balance** (`0x2::coin::send_funds`), which is the only balance
durable uploads spend and the gauge reads (do not use `distribute-funds`,
which targets the 40 migration writer pods rather than `deployment/relayer`
uploaders and rejects `0` for MIST/FROST):

```bash
# SUI (1 SUI = 10^9 MIST):
sui client send-funds --to <UPLOADER_ADDRESS> --amount <MIST>

# WAL (1 WAL = 10^9 FROST):
sui client send-funds --to <UPLOADER_ADDRESS> --amount <FROST> --coin-type <WAL_COIN_TYPE>
```

Do not send WAL or SUI as a plain coin transfer: the wallet cannot spend coin
objects for uploads, so it stays below the floor. Top up to about one month of
burn; the burn per wallet is on the dashboard.

**Silence.** Only after the transfer is on chain, until the next balance read
(at most 15 minutes).

## Sponsor balance low

**Meaning.** The security-delete sponsor wallet (`SPONSOR_PRIVATE_KEY`) holds
less SUI than its floor (5 SUI). It pays gas for security deletes only.
Sponsored account creation and delegate-key changes go through Enoki and do not
use it.

**Rule.** `memwal_wallet_balance{role="sponsor", coin="sui"}` below the floor for 15 minutes.

**Recovery.** Top up the address in the alert's `address` label. The monitor
reads its **address balance**, which is also what the sponsor spends, so send
the SUI as an address balance (`0x2::coin::send_funds`), not as a plain coin
transfer:

```bash
sui client send-funds --to <ADDRESS> --amount <MIST>
```

Security deletes fail at zero; writes do not depend on it.

The freshness alert below covers only the uploader read: if the sponsor read
fails, the relayer logs it and this gauge keeps its last value.

## Balance monitor stale

**Meaning.** The relayer has not read the uploader balances for 45 minutes, so
the wallet alerts above are blind.

**Rule.** `memwal_balance_monitor_last_success_timestamp_seconds` older than
45 minutes (or missing for an hour) while the relayer is meant to run.

**First checks.**
1. Logs: `|= "balance_monitor"`. Look for `failed to fetch sidecar wallet metrics` or a status code.
2. Is the sidecar up? See [Relayer restarted](#relayer-restarted).

The monitor only counts a read as fresh when the sidecar returned every
uploader wallet with parseable WAL and SUI balances, so a partial read keeps
this alert firing.

**Recovery.** [Restart the relayer](#restart-the-relayer). Until it reads again,
check the uploader address balances by hand. The sidecar's
`/internal/wallet-balances` (what the monitor reads) gives
`walAddressBalanceFrost` and `suiAddressBalanceMist` per wallet. Do not rely on
`sui client balance <ADDRESS>`: it adds coin objects to the address balance, so
a wallet can look funded while uploads fail.

## Relayer restarted

**Meaning.** A relayer container restarted. The most common cause is the
**sidecar watchdog**. The relayer checks the sidecar's `/health` every 30
seconds; after 6 failures in a row (about 3 minutes) it kills the sidecar and
exits, so Kubernetes restarts the container. In those 3 minutes, `/health`
reports `write_ready:false`, Seal calls answer 503 *Upstream temporarily
unavailable*, and Walrus uploads fail as 500. Other causes are an OOM kill and
a panic at boot.

**Rule.** `kube_pod_container_status_restarts_total{container="relayer"}` increased in the last 15 minutes (warning). A pod that keeps restarting also fires [Pod crash loop](#pod-crash-loop).

**First checks.**
1. `kubectl -n <namespace> describe pod -l app=relayer`: the *Last State* reason (`OOMKilled`, `Error`).
2. Logs from before the restart: `kubectl -n <namespace> logs -l app=relayer --previous`. Look for `sidecar: health check failed` and `unhealthy for 6 consecutive check(s)`.
3. Dashboard, *Relayer process*: memory against its limit.

**Recovery.** A single watchdog restart recovers by itself. If it repeats, find
why the sidecar stalls: the Sui gRPC endpoint, the Walrus aggregator, or
memory. Raise the memory limit for OOM kills. [Roll back](#roll-back-a-deploy)
if a deploy started it.

## Relayer down

**Meaning.** No relayer metrics for 10 minutes while the Deployment wants
replicas. Every read and write fails.

**First checks.**
1. `kubectl -n <namespace> get pods -l app=relayer` and `kubectl -n <namespace> rollout status deployment/relayer`.
2. Events: `kubectl -n <namespace> get events --sort-by=.lastTimestamp | tail -20`.
3. The public endpoint's `/health`.

**Recovery.** Fix what the events show: image pull, failed readiness, a
missing secret. Otherwise [roll back](#roll-back-a-deploy).

## Pod crash loop

**Meaning.** A container in the namespace is in `CrashLoopBackOff`. The
`container` label says which: `relayer`, `indexer`, `walrus-upload-relay`,
`redis` or `redis-exporter`.

**First checks.** `kubectl -n <namespace> logs <pod> -c <container> --previous`.
The relayer refuses to boot on a bad config and says why in its first lines.

**Recovery.** Fix the config or [roll back](#roll-back-a-deploy).

## Relayer 5xx ratio high

**Meaning.** More than 5% of relayer responses are 5xx, with at least six
requests a minute.

**First checks.**
1. Dashboard, *Overview*: which routes return 5xx.
2. `memwal_errors_total` by `kind`: `upstream_unavailable` (the sidecar, Seal
   or Sui), `embedding_provider_unavailable` (OpenAI), `writes_paused`,
   `internal`.
3. Logs for the trace ids in the error bodies.

**Recovery.** Follow the dependency the error kind names. For an OpenAI
credential or quota error, the relayer also posts to Slack; rotate the key in
1Password and the stack secrets.

## Write latency high

**Meaning.** The 95th percentile of the remember and analyze routes is above
10 seconds for 15 minutes. Neither waits for the upload. `POST /api/remember`
answers 202 after auth, rate limiting and Postgres, and runs summarization,
embedding and Seal encryption in a background task, so a slow `/api/remember`
points at Postgres or the auth path. `/api/analyze` runs LLM extraction,
embedding and Seal encryption inline, so it slows down with OpenAI and Seal.

**First checks.** In Grafana Explore, by route: for `/api/remember`, the p95 of
`memwal_db_query_duration_seconds`; for `/api/analyze`, the p95 of
`memwal_external_request_duration_seconds` for `service="openai"` and for
`service="sidecar", operation="seal_encrypt"`.

**Recovery.** Usually a slow upstream; escalate to its owner if it persists.

## Auth 401 spike

**Meaning.** More than half of the relayer's requests get 401 for 15 minutes.
Signed-auth 401s have an empty body and arrive after a fixed 100 ms delay.

**Causes, most likely first.**
1. **Wrong network.** A client signs with an account that exists on the other
   network, for example a mainnet account against the testnet relayer. The
   relayer cannot find the account and answers 401. Logs:
   `Account resolution failed: exact account <id> verification failed`. The SDK
   reports `AUTH_REJECTED`.
2. **Redis down or full.** Nonce checks fail closed as 401. Check
   [Redis down](#redis-down) and [Redis memory high](#redis-memory-high).
3. **Clock skew.** The response carries `x-auth-error: ERR_TIMESTAMP_OUT_OF_BOUNDS`.

**Recovery.** For a wrong network, tell the client to point `serverUrl` at the
relayer for the network its account lives on
(`docs/troubleshooting/overview.md` has the user-facing steps). For Redis, fix
Redis. A single client sending a lot of wrong-network traffic is not an
outage: silence for a few hours and contact the client.

## Enoki Connect NOT_FOUND

**Meaning.** An app connecting to Walrus Memory through Enoki Connect shows
"Something went wrong" / `RpcError: NOT_FOUND` from `scam-protection-guard`
on `<slug>.connect.enoki.mystenlabs.com/dapp-request/connect`. It happens in
the user's browser, in Enoki's hosted page, so no relayer metric or log fires
and there is no alert. It reaches on-call as a user report.

**Checks, in order** (detail in `internal/reference/enoki-connect-requirements.md`).
1. **Allowed Origins.** In the Enoki Developer Portal, the Walrus Memory app →
   Settings: the connecting app's exact origin (scheme, host and port) must be
   listed. This was the cause the one time it was diagnosed.
2. **Redirect URI.** `https://<slug>.connect.enoki.mystenlabs.com/auth/callback`
   must be an authorized redirect URI in the OAuth provider's console.
3. Neither: escalate to the Enoki team.

**Recovery.** Add the missing origin or redirect URI. It takes effect without a
deploy.

## Redis fallback in use

**Meaning.** The relayer could not reach Redis and used in-memory rate limits.
Signed requests fail closed on nonce checks meanwhile, so clients see 401s.

**Recovery.** See [Redis down](#redis-down).

## Redis down

**Meaning.** `redis_exporter` cannot reach Redis, or the exporter is not
scraped. Without Redis, every signed request fails closed.

**First checks.**
1. `kubectl -n <namespace> get pods -l app=redis` and `-l app=redis-exporter`.
2. `kubectl -n <namespace> logs redis-0`.
3. If only the exporter is down, Redis may be fine: check the relayer's 401 rate.

**Recovery.** If Redis crashed, the StatefulSet restarts it and it reloads the
append-only file from its volume, so nonces survive. A pod stuck `Pending`
usually means its volume cannot attach; see the events.

## Redis memory high

**Meaning.** Redis is above 75% (warning) or 90% (critical) of its 2 GB
`maxmemory`. It runs `noeviction`, so it never drops replay nonces. When it
is full, writes fail and the relayer fails closed.

**First checks.** `kubectl -n <namespace> exec redis-0 -- redis-cli info memory`
and `redis-cli --bigkeys` for what grew.

**Recovery.** Most keys have a TTL and expire by themselves. If growth is
steady, raise `maxmemory` and the container memory limit in `redis.go` (keep
about 25% headroom above `maxmemory` for the AOF rewrite) and deploy. Never
switch to an evicting policy: it would drop nonces and allow replays.

## Redis AOF write failed

**Meaning.** Redis failed its last append-only-file write, so nonces written
since are not durable. It is almost always a full volume.

**Recovery.** See [Redis volume high](#redis-volume-high), then confirm
`redis-cli info persistence` shows `aof_last_write_status:ok`.

## Redis volume high

**Meaning.** The Redis volume `data-redis-0` is more than 80% full.

**Recovery.** Run `redis-cli BGREWRITEAOF` to compact the AOF. If that is not
enough, grow the PVC: GKE volumes can be expanded in place by raising
`redisVolumeSize` in `redis.go`.

## Upload relay down

**Meaning.** The self-hosted Walrus upload relay has no available replica.
Every Walrus upload fails.

**First checks.** `kubectl -n <namespace> get pods -l app=walrus-upload-relay`,
then its logs and events.

**Recovery.** Fix what the events show, or [roll back](#roll-back-a-deploy) its
image. As a stopgap, point the relayer at Mysten's public relay
(`WALRUS_UPLOAD_RELAY_URL=https://upload-relay.<network>.walrus.space`); on
mainnet it charges a tip per upload.

## Upload relay memory high

**Meaning.** A relay pod is above 85% of its memory limit for 15 minutes. At
the limit it is OOM-killed. It holds about 2.2 GiB at rest.

**Recovery.** Raise `walrus-memory:upload-relay` → `resources.memory` in the
stack config and deploy.

## Upload relay restarted

**Meaning.** A relay container restarted. With two mainnet replicas, uploads
continue on the other one.

**First checks.** `kubectl -n <namespace> describe pod -l app=walrus-upload-relay`: the *Last State* reason.

## Indexer lag high

**Meaning.** The indexer's watermark is more than 10 minutes behind the chain.
New accounts and deactivations are not visible to the relayer until it catches
up.

**First checks.** Dashboard, *Indexer* row: is the lag growing or shrinking?
Logs: `{namespace="<namespace>", container="indexer"}`. The checkpoint bucket
(`mysten-<network>-checkpoints-use4`) may be slow. A lag that grows while the
logs repeat `Failed to decode checkpoint <n>` is not slowness: the indexer's
pinned Sui version cannot read what the network now produces, and it retries
that checkpoint forever.

**Recovery.** A lag that shrinks needs nothing. A stuck indexer: restart it
(`kubectl -n <namespace> rollout restart deployment/indexer`). It resumes from
its watermark. A decode failure needs a new indexer build with a newer Sui pin;
restarting does not help.

## Indexer commit failures

**Meaning.** The indexer failed to write batches to Postgres.

**Recovery.** Check Postgres connectivity and disk ([Postgres disk high](#postgres-disk-high)).
The indexer retries, and its watermark only moves after a commit.

## Postgres disk high

**Meaning.** The Cloud SQL instance's disk is above 80%. The rule is a Cloud
Monitoring alert policy, not a Mimir rule. In the past, writes failed when the
database hit its size cap and nothing alerted.

**First checks.** Cloud SQL console: disk usage trend and whether storage
auto-resize is on. The largest table is usually `apalis.jobs`.

**Recovery.** Auto-resize grows the disk by itself. If it is off or at its
limit, raise the disk size in sui-operations `pulumi/gcp/sql`. Do not delete
job rows in production to free space.
