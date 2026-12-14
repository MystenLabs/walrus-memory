---
title: "Observability"
description: >-
  Observability guide for production Walrus Memory relayers, covering structured logging, Prometheus metrics, recommended dashboards, alert rules, and APM integration for monitoring the relayer and its external dependencies.
keywords:
  - Walrus Memory
  - MemWal
  - observability
  - Prometheus metrics
  - monitoring
  - logging
goal:
  description: Instrument a Walrus Memory relayer with Prometheus metrics, build a Grafana dashboard to track request rates and latency, and configure alerts for production anomalies.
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
  - "What metrics does the Walrus Memory relayer expose?"
  - "How do I monitor a MemWal relayer in production?"
  - "What alerts should I set up for the Walrus Memory relayer?"
answer: >-
  The Walrus Memory relayer exposes Prometheus metrics at /metrics covering HTTP request volume, latency histograms, error counts, rate-limit denials, external service latency, sidecar failures, and PostgreSQL pool stats. Production deployments should use JSON structured logs with request correlation IDs and set up alerts for 5xx rates, latency regressions, Redis degradation, sidecar failures, and database saturation.
---

Production relayers should emit structured logs, scrape Prometheus metrics, and send alerts for the external systems Walrus Memory depends on: PostgreSQL, Redis, Sui RPC, OpenAI-compatible embedding/LLM APIs, SEAL, Walrus, and the TypeScript sidecar.

## Request Correlation

Every relayer request gets an `x-request-id`.

- If the client sends `x-request-id`, the relayer reuses it.
- If the client sends only `x-correlation-id`, the relayer uses that value.
- If neither is present, the relayer generates a UUID.
- The response includes `x-request-id`.
- Rust logs, internal error `traceId` values, outbound sidecar requests, and sidecar error responses use the same ID.

Use this ID when searching logs across the Rust relayer and TypeScript sidecar.

## Logs

For production, run with JSON logs:

```bash
RUST_LOG=memwal_server=info,tower_http=info
LOG_FORMAT=json
```

Useful fields include:

| Field | Meaning |
| --- | --- |
| `request_id` | Request/correlation ID shared across relayer and sidecar |
| `route` | Low-cardinality route label such as `/api/recall` |
| `method` | HTTP method |
| `status` | HTTP status code |
| `latency_ms` | Request latency in milliseconds |
| `owner`, `namespace` | User and namespace fields on selected route logs |

The relayer avoids logging memory text, recall queries, and ask/analyze prompts. It logs byte or character lengths instead.

## Prometheus Metrics

The Rust relayer exposes Prometheus metrics at:

```text
GET /metrics
```

The TypeScript sidecar also exposes wallet-specific counters and upload-queue counters at:

```text
GET <SIDECAR_URL>/metrics/wallet
GET <SIDECAR_URL>/metrics/uploads
```

`/metrics/uploads` returns `activeWalrusUploads`, `queuedWalrusUploads`, and `walrusUploadLimits` from in-memory counters, with no Sui or Walrus calls.

Core relayer metrics:

| Metric | Labels | Notes |
| --- | --- | --- |
| `memwal_http_requests_total` | `method`, `route`, `status` | Request volume and status mix |
| `memwal_http_request_duration_seconds` | `method`, `route`, `status` | HTTP latency histogram |
| `memwal_http_requests_in_flight` | none | Current in-flight request count |
| `memwal_errors_total` | `kind`, `route` | Application error counts |
| `memwal_rate_limit_denials_total` | `bucket`, `route` | Rate-limit denials |
| `memwal_rate_limit_fallbacks_total` | `scope` | Redis fallback usage |
| `memwal_external_request_duration_seconds` | `service`, `operation`, `status` | OpenAI, Sui RPC, SEAL sidecar, Walrus latency |
| `memwal_sidecar_failures_total` | `operation`, `reason` | Sidecar transport and HTTP failures |
| `memwal_db_query_duration_seconds` | `operation`, `status` | PostgreSQL and pgvector query latency |
| `memwal_db_pool_connections` | `state` | PostgreSQL pool `open` and `idle` gauges |
| `memwal_wallet_job_failures_total` | `operation`, `classification`, `retryable` | Failed wallet job attempts by `operation` (`upload`, `set_metadata`, `finalize`); `retryable="false"` means the job was aborted |
| `memwal_wallet_balance` | `role`, `address`, `coin` | Uploader and sponsor spendable balance in whole SUI or WAL, refreshed every `BALANCE_MONITOR_INTERVAL_SECS` |
| `memwal_balance_monitor_last_success_timestamp_seconds` | none | Last time the balance monitor read the uploader balances; alert when it is older than a few intervals |

Example Prometheus scrape config:

```yaml
scrape_configs:
  - job_name: memwal-relayer
    metrics_path: /metrics
    static_configs:
      - targets: ["relayer.example.com"]
```

## Recommended Dashboards

Create panels for:

- HTTP request rate by route and status.
- p50/p95/p99 HTTP latency by route.
- Error rate from `memwal_errors_total` and 5xx statuses.
- Rate-limit denials by bucket.
- External service p95 latency by `service` and `operation`.
- Sidecar failures by operation.
- PostgreSQL query latency and pool open/idle connections.
- Sidecar wallet counters: `walletSubmittedTotal`, `walletLockErrorsTotal`, `walletPermanentFailuresTotal`.

## Recommended Alerts

| Alert | Suggested Condition |
| --- | --- |
| High 5xx rate | 5xx responses exceed 1% for 5 minutes |
| Route latency regression | p95 `/api/recall` or `/api/remember` latency exceeds the normal SLO for 10 minutes |
| Redis degraded | `memwal_rate_limit_fallbacks_total` increases in production |
| Sidecar unhealthy | `memwal_sidecar_failures_total` increases for SEAL or Walrus operations |
| OpenAI latency/errors | External `service="openai"` p95 latency or non-2xx status rate spikes |
| Walrus download/upload failures | External `service="walrus"` or sidecar Walrus failures increase |
| Sui RPC failures | `service="sui_rpc"` transport errors or non-2xx statuses increase |
| DB saturation | PostgreSQL pool open connections near configured max, or idle connections stay at 0 |
| Wallet lock canary | Sidecar `walletLockErrorsTotal` is greater than 0 |
| Permanent wallet failures | Sidecar `walletPermanentFailuresTotal` increases |
| Gas pool exhausted | `memwal_wallet_job_failures_total{classification="gas_pool_exhausted"}` increases |
| Wallet balance low | `memwal_wallet_balance` for an uploader drops below its floor, or `memwal_balance_monitor_last_success_timestamp_seconds` is stale |
| Upload queue saturation | Built in: the relayer polls sidecar `/metrics/uploads` and alerts Slack when `queuedWalrusUploads` stays above `SIDECAR_QUEUE_SATURATION_THRESHOLD` (default 20) for `SIDECAR_QUEUE_SATURATION_CONSECUTIVE` checks (default 4) polled every `SIDECAR_QUEUE_SATURATION_INTERVAL_SECS` (default 30) |

## APM Integration

Walrus Memory emits structured logs and Prometheus metrics in vendor-neutral formats. For Datadog, New Relic, Grafana Cloud, or OpenTelemetry Collector based setups:

1. Scrape `/metrics` from the Rust relayer.
2. Collect stdout/stderr logs from both the Rust process and sidecar.
3. Parse JSON logs when `LOG_FORMAT=json`.
4. Treat `request_id` and `traceId` as the correlation key.
5. Scrape or poll sidecar `/metrics/wallet` when the sidecar is reachable from the monitoring agent.

If your APM supports custom spans, map `memwal_external_request_duration_seconds` operations to dependencies:

- `openai / embeddings`
- `openai / chat_completions`
- `sui_rpc / sui_getObject`
- `sidecar / seal_encrypt`
- `sidecar / seal_decrypt_batch`
- `sidecar / walrus_upload`
- `walrus / download_blob`
