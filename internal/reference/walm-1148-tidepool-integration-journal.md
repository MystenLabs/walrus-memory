# WALM-1148: Tidepool integration journal for Walrus Memory

Status: local end-to-end prototype working on branch `daniellam/walm-1148-spike-assess-tidepool-readiness-for`.
Revisions tested: Walrus Memory base `8fd616fa`, Tidepool `d8c45b9` at `/Users/daniellam258/Developer/mysten/tidepool` (zero changes to Tidepool crates).
Verdict for relayer integration: **ready with conditions** for local and `BENCHMARK_MODE` evaluation, **blocked for multi-tenant production rollout** until Tidepool addresses persistence (TP-3), async encoding (TP-1), hard deletion (TP-4), and the retired-fact recall bug (TP-10).

## 1. What this integration is about

This prototype embeds Tidepool inside the Walrus Memory relayer (`services/server`) behind an optional `tidepool` Cargo feature and `TIDEPOOL_ENABLED=true` runtime flag. Client SDKs, MCP connectors, and HTTP wire contracts stay unchanged.

Walrus Memory owns Sui wallet ownership, Ed25519 delegate authentication, Seal encryption, and Walrus blob durability. Today the relayer indexes flat text facts in PostgreSQL with `pgvector` cosine search, an ADD-only fact extractor (`services/server/src/services/extractor.rs`), a three-signal reranker (`services/server/src/services/ranker.rs`), and an empty consolidator placeholder (`services/server/src/services/consolidator.rs`).

Tidepool adds a claim graph (`Entity`, `Fact`, `Blob`), provenance citations, typed edges (`about`, `isa`, `qualifies`, `grounds`, `supersedes`), valid-time intervals, and bounded reader views. This integration wires Tidepool into `POST /api/analyze`, `POST /api/remember`, `POST /api/remember/bulk`, `POST /api/recall`, `POST /api/ask`, `POST /api/forget`, and `POST /api/restore` with zero modifications to Tidepool core crates.

## 2. Mental-model alignment

| Walrus Memory concept | Tidepool mapping | Fit | Key gap or constraint |
| --- | --- | --- | --- |
| `owner` and `namespace` | Dedicated Tidepool `Store` at `<TIDEPOOL_DATA_DIR>/<sha256(owner)>/<sha256(namespace)>` | Mapped at boundary | `Class::Private` is a clearance level, not an owner ACL. Sharing one store across owners leaks private claims. |
| `AuthInfo.owner` (Sui address) | `Trusted` operator `Principal` on `Channel::Operator` | Direct fit | Ed25519 and onchain delegate verification remain in `services/server/src/auth.rs`. |
| `AuthInfo.public_key` (delegate key) | `Agent` writer `Principal` for extracted schemas; `owner` governs `forget` | Partial mismatch | Walrus delegates hold full write and delete rights across all namespaces, while a Tidepool `Agent` cannot supersede or prune a `Trusted` assertion. |
| Stateless `/api/recall` | Fresh `Reader::new(owner, Class::Private)` per HTTP request | Partial mismatch | `RecallRequest` has no session ID. Reusing a session makes even the first recall after `record` return `delivered: []` via the page table (verified live against `tidepool serve`). |
| Flat `RecallResult` (`blob_id`, `text`, `distance`, `score`, `created_at`) | Full live `Fact` and `Blob` nodes from Tidepool `View` | Lossy projection | `distance = (1.0 - relevance).clamp(0.0, 1.0)`. Deferred stubs, redacted counts, edge types, and `created_at` do not map onto the unchanged response schema. |
| `AnalyzeRequest.occurred_at` | Assertion observation `at` and `valid.from` | Direct win | Maps optional RFC-3339 timestamps into Tidepool world valid time without changing the request schema. |
| `POST /api/forget` (namespace wipe) | `TidepoolService::reset_namespace` (evict and delete `<dir>`) | Direct fit | `routes/admin.rs:63-88` deletes the whole namespace, so deleting the store directory hard-deletes `journal.jsonl` and `graph.json`. |
| Per-memory deletion (`security_delete.rs`) | `Store::prune` under `Tier::Trusted` | Hard mismatch | `Store::prune` appends a retirement event and retains historical bytes in `journal.jsonl`. |
| Walrus plus Seal persistence and `/api/restore` | Existing `MemoryEngine` plus local `journal.jsonl` and `walrus_refs.jsonl` | Split persistence | `MemoryEngine` keeps persisting blobs. Rebuilding Tidepool after disk loss requires re-ingesting restored blobs or checkpointing encrypted journals to Walrus. |
| Async `OpenAiEmbedder` | Sync infallible `Encoder` trait | Workaround | Pre-embed rendered node texts asynchronously into `BridgeEncoder` before invoking Tidepool. |

## 3. Changes made in Walrus Memory

Default builds (`cargo check --manifest-path services/server/Cargo.toml`) compile without Tidepool and stay behaviorally identical on machines that have the Tidepool checkout at `/Users/daniellam258/Developer/mysten/tidepool`. Note: Cargo still parses optional `path` dependencies when `--features tidepool` is off, so those local paths must move to a git or registry dependency (or be removed) before merging to shared CI.

| File | Change |
| --- | --- |
| `services/server/Cargo.toml`, `services/server/Cargo.lock` | Added optional `tidepool` feature depending on local Tidepool path crates (`edition = "2024"`, `resolver = "3"`) and `jiff 0.2`. |
| `services/server/src/lib.rs`, `services/server/src/main.rs` | Exported `tidepool` module behind `#[cfg(feature = "tidepool")]`, initialized `TidepoolService` from `TidepoolConfig::from_env()` at startup, and added HTTP router tests (`tidepool_http_tests`). |
| `services/server/src/types.rs` | Added `#[cfg(feature = "tidepool")] pub tidepool: Option<Arc<TidepoolService>>` to `AppState`. Left `Config` untouched to avoid editing 30+ test struct literals. |
| `services/server/src/tidepool/mod.rs` | Domain types (`TidepoolConfig`, `EncoderKind`, `RankingKind`, `ExtractMode` [`unified`, `rich_graph`, `raw_l0`], `StoreKey`, `TidepoolRecallHit`, `TidepoolIngestSummary`, `TidepoolStoreStats`), env parsing (`TIDEPOOL_DEFAULT_SEEDS`, `TIDEPOOL_UNIFIED_EXTRACT`, `TIDEPOOL_EXTRACT_MODE`, `TIDEPOOL_EXTRACT_MODEL`, `TIDEPOOL_ALLOW_FALLBACK`, `TIDEPOOL_EXTRACT_RETRIES`), and `chrono` to `jiff` timestamp conversions. |
| `services/server/src/tidepool/encoder.rs` | `BridgeEncoder` implementing `Encoder` in `HashedTrigrams` or `CachedOpenAi` mode with cache-miss counters, plus concurrent async `pre_embed_texts`. |
| `services/server/src/tidepool/pool.rs` | LRU-bounded `TidepoolStorePool` (`Arc<tokio::sync::Mutex<StoreEntry>>` per `StoreKey`), `<dir>/walrus_refs.jsonl` sidecar persistence, automatic `vocab::bootstrap` plus `"memory"` `Class::Private` floor declaration, and `peek_cached_encoder_id`. |
| `services/server/src/tidepool/extractor.rs` | Deterministic `schema_from_flat_facts` (`"user"` alias for `0x...` addresses), hardened balanced-`{...}` JSON extraction + `"null"` serde tolerance, bounded diagnostic retry (`call_chat_with_diagnostic_retry`), 1-pass `extract_unified_llm`, full-graph `extract_rich_graph_llm` + `compile_rich_graph_to_schema` (12 non-destructive Tidepool edge kinds + guarded `supersedes`), direct `extract_raw_l0_llm` + `validate_and_filter_raw_l0` (Pi-partial dangerous-op guard blocking `declare_kind`/`declare_floor`/`blob`/`same_as`), and `collect_candidate_texts`. |
| `services/server/src/tidepool/service.rs` | `TidepoolService` (`record_text`, `ingest_analyzed`, `extract_unified`, `commit_unified`, `ingest_schema`, stateless `recall` with `TP-10` liveness guard, `TP-11` cosine tie-break, and `TP-13` `[YYYY-MM-DD]` date prefixing, `forget_by_blob_id`, `reset_namespace`, `stats`), plus `collect_recent_live_facts`. |
| `services/server/src/routes/analyze.rs` | Supports both dual-write flat/graph mode and 1-pass unified/rich_graph/raw_l0 mode (skipping redundant `LlmExtractor` and pre-extract PG embedding), enforces `TIDEPOOL_ALLOW_FALLBACK=false` zero-fallback semantics, and logs per-turn `retries_used`, `edge_count`, and `edge_kinds`. |
| `services/server/src/routes/remember.rs` | Records plaintext in `spawn_prepare_remember_job` and `spawn_prepare_bulk_remember_job` after job enqueue. |
| `services/server/src/routes/recall.rs` | Routes `recall_pipeline` to `TidepoolService::recall` when `state.tidepool` is `Some`, returning unchanged `RecallResponse` JSON. |
| `services/server/src/routes/admin.rs` | Routes `ask` retrieval through Tidepool, resets the Tidepool namespace directory in `forget`, and replays restored `(blob_id, text)` records into Tidepool in `restore_unbounded`. |
| `services/server/scripts/tidepool-local-e2e.mjs` | Self-contained Node 24 live E2E suite (11 checks) and 5-run interleaved 3-mode synthetic micro-benchmark against real Postgres, Redis, local Sui, and release `memwal-server`. |
| `services/server/scripts/local-llm-proxy.mjs` | OpenAI-compatible gateway bridging `memwal-server` to local LM Studio/Ollama or OpenRouter, tracking exact per-model prompt/completion/embed tokens and live OpenRouter `usage.cost` in USD (`/_stats`). |
| `services/server/benchmarks/run_tidepool_local_eval.py` | Real-dataset 3-mode runner driving official LoCoMo and LongMemEval adapters, `MemWalClient`, `LLMJudge`, and IR metrics (`Recall@10`, `MRR`, `NDCG@10`, token F1, J-score) plus egress, disk, and fallback telemetry. |
| `services/server/benchmarks/run_tidepool_matrix.py` | Parallel 7-combo OpenRouter runner isolating 4-stage pipeline tuning (`seeds`/`depth`/`budget`/`ranking`), Cell 4 (`openai` + flat), unified 1-pass extraction, and 3 model families (`C1`–`C7`). |
| `services/server/benchmarks/run_tidepool_slate_v2.py` | Fresh-slate parallel 14-combo × 4-competitor-benchmark runner (LoCoMo, LongMemEval, `Salesforce/ConvoMem`, `HotpotQA` multi-hop) with `--resume`, zero-fallback retry telemetry, edge-kind histograms, full ranking/extraction/response config logging, and live OpenRouter USD cost accounting (`S01`–`S14`). |
| `services/server/examples/tidepool_storage_fixtures.rs` | Real Rust Tidepool fixture generator (`10`/`50`/`100`/`200`/`500` turns from HotpotQA + ConvoMem with 1536-dim deterministic PRNG vectors, IEEE-754 binary16 `f16` & `f32` vector export, and `--restore <dir> <fold\|cached>` cold-start verification). |
| `services/server/scripts/walrus-tidepool-bench/` | Local `@mysten-incubation/devstack@0.9.0` stack (`devstack.config.ts`: Sui gRPC + 4-node Walrus `testnet-v1.49.1` + local Seal keygen + published `memwal` Move contract), standalone speed/cost benchmark (`bench-walrus-tidepool.ts` -> `walrus-tidepool-devstack-bench.json`), and live `memwal-server` E2E verifier (`e2e-memwal-server-walrus.ts` -> `walrus-tidepool-server-e2e.json`) exercising all 4 Walrus × Tidepool HTTP endpoints over real Ed25519 delegate-key auth. |
| `services/server/src/tidepool/{transport,registry,checkpoint,provenance,brain,compact,scheduler}.rs` | Production Rust implementations (zero Tidepool core edits) of all 4 Walrus × Tidepool use cases plus automatic background checkpointing: `WalrusBlobTransport` + `SidecarWalrusTransport`, Postgres `TidepoolWalrusRegistry` (`migrations/033_tidepool_walrus.sql`–`036_tidepool_provenance_ciphertext_bytes.sql`), encrypted checkpoint pack/unpack + stateless pod auto-hydration (`checkpoint.rs`), heavy provenance Walrus offload + lazy fetch/SHA-256 verify (`provenance.rs`), `tidepool-brain` publish/import over Seal+Walrus (`brain.rs`), live-only logical journal compaction (`compact.rs`), and dirty-namespace turn/idle/shutdown background checkpointer (`scheduler.rs`). |
| `services/server/src/routes/tidepool_walrus.rs` | Eight authenticated HTTP endpoints (`/api/tidepool/{checkpoint,hydrate,provenance,provenance/fetch,brains/publish,brains/import,brains,compact}`) wired in `main.rs`, plus cold auto-hydration in `routes/recall.rs`. |

## 4. Architecture decision records

### ADR-001: Embed Tidepool Rust crates behind an optional Cargo feature

- **Decision:** Embed `tidepool-memory`, `tidepool-knowledge`, `tidepool-compiler`, `tidepool-query`, and `tidepool-schema` in `services/server` behind `--features tidepool` and `TIDEPOOL_ENABLED=true`.
- **Rejected alternatives:** Spawning `tidepool serve` per namespace hardcodes `HashedTrigrams` (`crates/tidepool/src/main.rs:267`) and creates one OS process per active namespace. Client-side integration via `MemWalManual` requires SDK changes and excludes most current relayer users.
- **Result:** Verified that Tidepool's Rust `edition = "2024"` / `resolver = "3"` crates compile cleanly inside `memwal-server` (`edition = "2021"`) under `rustc 1.98.0` with zero edits to Tidepool.

### ADR-002: Isolate one Tidepool `Store` per `(owner, namespace)`

- **Decision:** Hash `owner` and `namespace` separately into `<TIDEPOOL_DATA_DIR>/<sha256(owner)>/<sha256(namespace)>`, bounded by an LRU `TidepoolStorePool` with per-store `tokio::sync::Mutex`.
- **Rationale:** Tidepool has no owner ACL or compartment model inside a single store. Separate stores eliminate cross-tenant private leakage and cross-tenant write lock contention without editing Tidepool.

### ADR-003: Keep `MemoryEngine` (Walrus + Seal) as the durable blob store

- **Decision:** Preserve existing `WalrusSealEngine` / `PlaintextEngine` writes and link Tidepool `Fact` and `Blob` nodes (never shared `Entity` nodes) to Walrus `blob_id` or `job_id` in `<dir>/walrus_refs.jsonl`.
- **Rationale:** Protects Walrus durability, storage quotas, and existing wire contracts. Avoiding `Entity` links ensures pruning one memory never retires a shared subject or predicate entity used by other live facts.
- **How Walrus is currently utilized (and what it does NOT store yet):**
  - **Production path (`WalrusSealEngine`):** Walrus remains the **durable, Seal-encrypted blob storage layer** (paired with Sui onchain ownership, delegate-key authorization, and storage quotas). On `POST /api/analyze`, `/api/remember`, and `/api/remember/bulk`, each extracted fact or raw memory is still Seal-encrypted and uploaded to Walrus via `WalletJob` (`jobs.rs`), and Tidepool's `<dir>/walrus_refs.jsonl` links Tidepool nodes back to those Walrus IDs so `RecallResponse.results[].blob_id` keeps returning Walrus blob references and `POST /api/restore` can replay decrypted Walrus blobs back into Tidepool.
  - **What is NOT on Walrus today:** Tidepool's own graph and vector index (`journal.jsonl`, `graph.json`, `walrus_refs.jsonl`, `key`) live on **local relayer disk (`TIDEPOOL_DATA_DIR`) in plaintext**, NOT on Walrus. Moving Tidepool's journal onto Walrus (e.g., Seal-encrypted journal checkpoints / deltas) requires Tidepool's pluggable `JournalStorage` trait (`TP-3`) plus either client-side decryption or a Nautilus TEE enclave.
  - **`BENCHMARK_MODE=true` path:** Used in all local E2E and AI-quality benchmarks; `PlaintextEngine` bypasses Walrus and Seal completely (writing facts to Postgres `plaintext` + Tidepool local disk) so benchmark runs do not burn Walrus testnet blobs.

### ADR-004: Bridge async `Embedder` to sync `Encoder` via `BridgeEncoder`

- **Decision:** Support `TIDEPOOL_ENCODER=trigrams` (unmodified baseline) and `TIDEPOOL_ENCODER=openai` (`CachedOpenAi`), where `TidepoolService` pre-embeds rendered node texts asynchronously before entering Tidepool's sync compiler or query path.
- **Rationale:** Enables real semantic embedding benchmarks with zero Tidepool core edits while instrumenting exact `encoder_cache_misses` (measured: 33 misses during first-open vocabulary bootstrap, 0 misses across all subsequent ingests).

### ADR-005: Use a fresh stateless `Reader` per `/api/recall`

- **Decision:** Run `tidepool_query::recall::with_ranking` with a fresh `Reader` and never call `Store::deliver` on stateless HTTP recall.
- **Rationale:** Verified live against `tidepool serve` that recording a turn inside a session puts that span into the session window immediately (`delivered: []` even on the first recall). Stateless readers preserve existing Walrus Memory `remember` / `analyze` / `recall` semantics at the cost of not using Tidepool's cross-turn page-table deduplication until an optional `session_id` field is added.

### ADR-006: Pass recent live `Fact` nodes alongside similarity recall to LLM extraction

- **Decision:** In `TidepoolService::ingest_analyzed`, pass both similarity-recalled `Fact` nodes (excluding `Blob` nodes) and the 15 most recent live visible `Fact` nodes in `prior_facts` and `WriteContext.shown_ids`.
- **Rationale:** Caught during live E2E. Under stateless HTTP `/api/analyze`, qualifying turns such as `"I went vegetarian"` have low cosine similarity to `"favorite_restaurant Peter Luger"`, so similarity-only pre-recall hid the target from both the extractor and Tidepool's I10 `shown_ids` check. Excluding `TranscriptSpan` `Blob` nodes also prevented `Agent`-tier `supersedes` edges from targeting `Trusted` source blobs and getting refused by Tidepool's integrity gate.

## 5. Gotchas and security or privacy boundary changes

- **Plaintext at rest on the relayer (major privacy shift).** Today the managed relayer holds plaintext only transiently in memory while Postgres stores vectors and metadata. Tidepool stores `journal.jsonl` and `graph.json` in plaintext (`<store>/key` only keys BLAKE3 content addresses). Production use inside a relayer requires self-hosting or a Nautilus TEE enclave with verified client attestation and encrypted journal persistence on Walrus.
- **`POST /api/remember/manual` cannot populate Tidepool.** Manual clients send Seal ciphertext and a precomputed vector with no plaintext, so Tidepool cannot compile entities, facts, or edges for manual writes.
- **Async `job_id` vs `blob_id` timing mismatch.** On production async `/api/analyze`, `/api/remember`, and `/api/remember/bulk`, the Walrus `blob_id` is not minted until `jobs.rs` finishes uploading, so Tidepool initially links nodes to `job_id`. Supporting per-blob deletion (`forget_by_blob_id`) against production Walrus `blob_id`s requires a post-certification link update in `jobs.rs`.
- **Dual-write error semantics.** On production async routes, Tidepool ingest runs after `WalletJob` enqueue so a Tidepool write error logs at `error!` instead of returning 500 over an already-queued paid upload. That can leave Postgres/Walrus ahead of Tidepool until reconciled.
- **Recall contract gaps when Tidepool is active.** `POST /api/recall` with Tidepool ignores `sort=recent` and `scoring_weights`, leaves `RecallResult.created_at` as `None`, and passes `as_of: None`. `POST /api/analyze` also returns early when Walrus Memory's existing `LlmExtractor` returns 0 facts, skipping `TidepoolExtractor` for turns where only the graph extractor would emit updates.
- **Subtle Tidepool defaults discovered during implementation.**
  - Undeclared predicates default to `WriteContext.clearance` (`Class::TOP` / `Secret` in `fold.rs:205`), silently hiding open-vocabulary facts from `Private` readers unless `.at_clearance(Class::Private)` is set and `"memory"` is declared at `Class::Private`.
  - Even a `Tier::Trusted` principal folds uncited assertions to `Tier::Untrusted` unless `.on_channel(Channel::Operator)` or `Channel::Rule` is set (`fold.rs:152`).
  - `Query::text` documents walk depth 4 (`recall.rs:38`) but initializes `depth: 3` (`recall.rs:55`); `TidepoolConfig::default()` overrides `default_depth` to `4`.
  - `POST /api/remember` does not have a `BENCHMARK_MODE` plaintext bypass (unlike `/api/analyze`), so it still requires the Seal sidecar in local benchmark runs.

## 6. Gaps and required changes in Tidepool

Every item below was observed directly in Tidepool `d8c45b9` source or live execution.

| ID | Gap or bug in Tidepool (`d8c45b9`) | Why Walrus Memory needs it | Prototype workaround | Should Tidepool change? |
| --- | --- | --- | --- | --- |
| TP-1 | `Encoder::encode` is synchronous and infallible (`crates/tidepool-memory/src/encoder.rs:41-51`) | Relayer embeddings are async fallible HTTP calls, and `l7_embedding` encodes internally rendered strings (`render::full` with Rust debug quotes on literals). Note: our `collect_candidate_texts` mirror achieved `0` post-bootstrap misses across all 11 opened LongMemEval stores (`363 = 11 × 33` first-open vocabulary bootstrap misses only), though maintaining an out-of-tree mirror of `render::full` remains brittle across Tidepool upgrades. | `BridgeEncoder::cached` + `collect_candidate_texts` mirroring `render::full`. | **Yes, high priority.** Support fallible, batched or async encoding so callers do not replicate `render::full` internals. |
| TP-2 | No tenant or compartment isolation inside one `Store` | Multi-tenant relayer serves many `(owner, namespace)` boundaries. | One `Store` directory and lock per `(owner, namespace)` in an LRU pool. | **Depends on product model.** Per-owner stores align with portable personal journals; compartments are needed only for shared team graphs with overlapping ACLs. |
| TP-3 | Local-filesystem-only `Persist` with full `graph.json` rewrite (`crates/tidepool-memory/src/persist.rs`) | Stateless relayer pods and Nautilus TEE enclaves cannot keep plaintext on local disk. **Real dataset evidence:** total `TIDEPOOL_DATA_DIR` (`graph.json` + `journal.jsonl` + `walrus_refs.jsonl` + `key`) grew to **3.17 MB for 58 LoCoMo turns** (`54.7 KB/turn`) and **20.76 MB for 144 LongMemEval turns** (`144.2 KB/turn`) under 1536-dim JSON vectors. | Local `TIDEPOOL_DATA_DIR` with explicit `store.flush()` per write. | **Yes, high priority.** Add a pluggable byte-level `JournalStorage` trait and binary/incremental vector cache so TEE and Walrus-backed persistence scale. |
| TP-4 | No hard-delete or journal compaction for `Store::prune` | `security_delete.rs` requires irreversible removal of deleted plaintext from server storage. | Namespace-wide `/api/forget` deletes the directory; per-blob `forget_by_blob_id` uses `prune` and leaves history in `journal.jsonl`. | **Yes, required for production compliance.** Add cryptographic erasure or journal compaction for pruned payloads. |
| TP-5 | `tidepool serve` hardcodes `HashedTrigrams::default()` (`crates/tidepool/src/main.rs:267`) | Daemon-based integrators cannot use semantic embeddings without embedding Rust crates. | Embedded Rust crates directly (ADR-001). | **Yes, medium priority.** Make daemon encoder configurable. |
| TP-6 | No general prose-to-`Schema` extractor or JSON Schema contract in Rust crates | `/api/analyze` takes raw text and needs entities, facts, valid time, and `qualifies`/`supersedes` edges. **Real LongMemEval evidence:** local `qwen2.5:7b` fell back on **61.5% (`88/143`)** of turns (`tidepool-longmemeval.json`; live relayer log inspection during the run showed top-level `valid`/`cites` and duplicate `ops` rejections, `1,500`-token `EOF` truncations, and `30 s` timeouts, though `sample_fallback_reasons` in JSON was empty due to a log-filter casing mismatch fixed afterward). | Custom `TidepoolSchemaExtractor` in `src/tidepool/extractor.rs` with deterministic flat-fact fallback. | **Yes, medium-high priority.** Provide an official JSON Schema / structured-output contract and lenient top-level parsing or a reference extractor. |
| TP-7 | No first-class opaque `external_ref` on `Node::Blob` or `Assertion` | Mapping recalled nodes back to Walrus `blob_id` requires tracking external IDs without altering rendered text. | Append-only `<dir>/walrus_refs.jsonl` sidecar linked to `Fact` and `Blob` nodes. | **Nice to have.** Optional metadata field removes sidecar bookkeeping. |
| TP-8 | Undeclared predicates silently inherit `Class::TOP` (`Secret`) (`fold.rs:205`) | Open-vocabulary LLM extraction produces invisible facts under `Private` readers with no obvious error. **Real LongMemEval evidence:** `54/143 (37.8%)` turns emitted non-empty compiler diagnostics, heavily populated by `proposal [resolve]` undeclared-predicate warnings (`previous_fishing_trip`, `occupation`, `interest_in`, etc.) alongside `error [admit]` malformed-class errors (`unknown variant 'action'`). | Declare `"memory"` at `Private` on bootstrap and pass `.at_clearance(Class::Private)`. | **Yes, DX fix.** Require explicit clearance on `WriteContext` or emit a clear diagnostic when a predicate elevates to `Secret`. |
| TP-9 | `Store::open` replays the full journal on stale `graph.json` (`flush_every = 64`) or encoder-ID mismatch (`persist.rs:68,266`) | Cold reopen under an external embedder zeroes vectors if replay runs without pre-embedded texts; forcing `flush()` on every write tripled synthetic ingest latency (14.87 ms to 44.29–50.26 ms). | Call `store.flush()` after every commit/prune and match cached encoder stamp via `peek_cached_encoder_id`. | **Yes, high priority (paired with TP-1/TP-3).** Append vector index deltas or support batched re-encoding on open. |
| TP-10 | **Bug:** `recall::from_spans` resurrects retired/superseded facts (`crates/tidepool-query/src/recall.rs:167-177`) | When a live `TranscriptSpan` seeds a recall, `from_spans` appends every citing `dependent` without checking `record.liveness == Liveness::Live`, returning superseded facts at distance 0 (`relevance = 1.0`). | Filter `record.liveness != Liveness::Live` post-walk in `TidepoolService::recall`. Note: post-walk filtering still lets resurrected facts seed `walk::run` and consume token `budget` in `select()`, so this is not a full fix under tight budgets. | **Yes, correctness bug.** Add `graph.record(dependent).is_some_and(\|r\| r.liveness == Liveness::Live)` inside `from_spans`. |
| TP-11 | `recall::select` discards dense/hybrid similarity scores among entry points (`crates/tidepool-query/src/recall.rs:302`) | All distance-0 entry points receive `relevance = 1.0` and break ties by token cost and random per-store BLAKE3 `NodeId`, causing non-deterministic top-1 ordering (`supersedes_update` top-1 passed 3/5 runs even though `Austin` was retired on 5/5 runs). | Documented; not patched in Tidepool core. | **Yes, high priority for retrieval quality.** Combine entry similarity score with walk distance instead of collapsing every seed to `1.0`. |
| TP-12 | `Encoder` trait lacks a `: Sync` supertrait (`crates/tidepool-memory/src/encoder.rs:41`) | Holding `&dyn Encoder` across `.await` breaks `Send` on Axum handlers and `tokio::spawn`. | Bounded `&(dyn Encoder + Sync)` in `TidepoolStorePool::get_or_open`. | **Yes, small Rust ergonomics fix.** Add `Send + Sync` or `Sync` supertrait (or provide async-friendly API). |
| TP-13 | `render::full` omits `valid` temporal intervals from rendered recall text | **Real LoCoMo evidence (`conv-26/q-0000`):** `tidepool_openai_graph` rendered `Caroline attended "LGBTQ support group"` without `valid.from`, forcing the answer model to output `"yesterday"` instead of the absolute date `"7 May 2023"` (even though the local 7B judge still scored that answer `80.0`). | Documented; Walrus `RecallResult` only has a single `text` field. | **Yes, medium-high priority.** Include optional valid-time metadata on recalled view items or in `render::full` so temporal QA keeps absolute dates. |

## 7. Verification and benchmark results

### Automated Rust test suites (verified in main workspace)

- `cargo check --manifest-path services/server/Cargo.toml`: exit 0 (default build without `tidepool` unaffected).
- `cargo test --manifest-path services/server/Cargo.toml --features tidepool tidepool`: exit 0 (`16 passed` in `src/lib.rs`, `19 passed` in `src/main.rs`, including HTTP router wire-contract, multi-tenant isolation, and stateless repeat recall tests).
- `cargo build --release --manifest-path services/server/Cargo.toml --features tidepool --bin memwal-server`: exit 0.

### Live local end-to-end verification (11/11 passed, 0 errors)

Executed with `services/server/scripts/tidepool-local-e2e.mjs` against the release `memwal-server` binary (with full boot-time onchain SEAL policy and `AccountRegistry` type-origin verification active), Docker PostgreSQL 17 + `pgvector`, Docker Redis 7, and an isolated local Sui 1.80.1 node publishing `services/contract` with two real onchain `MemWalAccount`s and Ed25519 delegate keys:

1. `GET /health` returned HTTP 200 with unchanged schema (`mode: "benchmark"`).
2. Unsigned `POST /api/recall` rejected with HTTP 401.
3. Unregistered Ed25519 delegate key rejected with HTTP 401 by real Sui onchain lookup.
4. `POST /api/analyze` ingested 8 turns carrying `occurred_at` (`encoder_cache_misses=0`, `diagnostics=[]` on all turns after first-open vocabulary bootstrap).
5. `POST /api/recall` for `"restaurant to eat at in Manhattan"` returned both `Cameron favorite_restaurant Peter Luger` and `Cameron diet vegetarian` via the `qualifies` edge in unchanged `RecallResponse` JSON.
6. Repeated identical `POST /api/recall` returned identical non-empty results (ADR-005).
7. `POST /api/recall` for `"Where does Cameron live now?"` returned `Cameron location Denver` and omitted superseded `Cameron location Austin` (with TP-10 workaround active).
8. Owner B calling `POST /api/recall` on the identical namespace received `total: 0` (ADR-002).
9. Owner A calling `POST /api/recall` on a different namespace received `total: 0`.
10. `POST /api/ask` returned an answer grounded in 5 Tidepool memories.
11. `POST /api/forget` wiped PostgreSQL rows, deleted `<dir>/journal.jsonl` on disk, and dropped subsequent recall to `total: 0`.

### Benchmark taxonomy: what was run vs what remains

Keep three distinct benchmarks separate when interpreting results:

1. **Local synthetic E2E and latency micro-benchmark (run today, `services/server/scripts/tidepool-local-e2e.mjs`).**
   - **No real neural embedding model or LLM was called yet** (`OPENAI_API_KEY` was unset locally). `tidepool_trigrams` used Tidepool's built-in CPU `HashedTrigrams`; `baseline_pgvector` and `tidepool_openai_graph` called a deterministic local OpenAI stub (`deterministicEmbedding`, 1536-dim vectors built from 8 orthogonal concept groups + lexical tie-breakers) and deterministic flat/graph extractors. This exercises the real `OpenAiEmbedder` HTTP client and `BridgeEncoder` pre-embedding path with zero API cost or network jitter, without measuring real neural embedding or GPT-4o-mini extraction accuracy.
   - **Where the 8 turns and 4 queries come from.** Hand-authored inside `services/server/scripts/tidepool-local-e2e.mjs` (not rows from LoCoMo or LongMemEval), adapted from Tidepool's own Peter Luger + vegetarian `qualifies` demo (`demo/sessions/food.json`) plus the four core retrieval failure modes:
     - `single_hop_lexical`: exact-term recall (`"favorite coffee roaster"` -> `"Blue Bottle"`).
     - `semantic_synonym`: meaning match with zero trigram overlap (`"backend services in Rust"` vs `"systems programming language ... server code"`).
     - `multi_hop_qualifies`: restaurant query (`"restaurant to eat at in Manhattan"`) must return both `"Peter Luger"` and the qualifying `"vegetarian"` diet fact.
     - `supersedes_update`: knowledge-update contradiction test. Turn 5 states `"Cameron currently lives in Austin"` (Feb 2026); Turn 6 states `"Update: Cameron relocated to Denver permanently"` (Apr 2026). Query `"Where does Cameron live now?"` (`limit = 3`) passes only when `"Denver"` is returned, `"Austin"` is retired (absent), and `"Denver"` ranks first.
   - **Meaning of "overall pass".** Each mode runs the 4 queries across 5 interleaved trials (`4 × 5 = 20` query checks). `15/20 (75%)` means 3 categories passed 5/5 and `supersedes_update` failed 0/5; `18/20 (90%)` means `single_hop`, `semantic_synonym`, and `multi_hop_qualifies` passed 5/5 while `supersedes_update` retired `Austin` 5/5 and ranked `Denver` #1 on 3/5 (the 2 misses exposed TP-11).
2. **Walrus Memory AI retrieval-quality benchmarks (stratified real slices run locally via `services/server/benchmarks/run_tidepool_local_eval.py`; full OpenAI GPT-4o sweep remains for cloud key).**
   - **LoCoMo** (`benchmarks/locomo.py`): real `locomo10.json` (`conv-26`, sessions 1–3, 58 turns, 20 QA pairs across `single_hop`, `temporal`, `multi_hop`, and `open_domain`). Full dataset is 10 conversations / 5,882 turns / 1,986 queries.
   - **LongMemEval** (`benchmarks/longmemeval.py`): real `longmemeval_oracle.json` (12 conversations, 144 turns, 12 QA pairs — 2 per category across all 6 categories: `knowledge_update`, `multi_session`, `preference`, `single_session_assistant`, `single_session_user`, `temporal`). Full oracle dataset is 500 queries / 10,960 turns.
   - Both slices ran through the unchanged `POST /api/analyze`, `POST /api/recall`, and `POST /api/forget` endpoints using real neural embeddings (`LM Studio text-embedding-nomic-embed-text-v1.5`, 768-dim L2-normalized and zero-padded to 1536-dim via `local-llm-proxy.mjs` to preserve exact cosine similarity for Postgres `vector(1536)`) and a real local LLM (`Ollama qwen2.5:7b`) for extraction, answer generation, and LLM-as-Judge. Flat extraction responses were cached across modes (`--cache-flat-extract`) on identical message histories (`58/58` hits on LoCoMo; `144/144` on LongMemEval `tidepool_trigrams`, `126/144` on LongMemEval `tidepool_openai_graph` due to the `[:60]` namespace-collision caveat noted below).
3. **Walrus Memory storage latency scripts (`services/server/scripts/bench-*.ts`).** Measure Walrus upload/download throughput and Seal decryption concurrency rather than retrieval quality; relevant once tested against a live Walrus + Seal deployment or `devstack`.

### 3-mode interleaved benchmark (5 alternating runs per mode, release build)

Environment: Apple Silicon 18 cores (`sysctl -n hw.ncpu = 18`), host load average `2.35 2.62 2.53`, 0 HTTP errors across all 180 benchmark requests, deterministic local OpenAI stub (1536-dim semantic concept vectors + deterministic flat/graph extractors).

| Mode | Overall pass | `single_hop` | `semantic_synonym` | `multi_hop_qualifies` | `supersedes_update` | Ingest median (range) | Recall median (range) | Store disk (8 turns) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `baseline_pgvector` | 15/20 (75.0%) | 5/5 | 5/5 | 5/5* | 0/5 | 14.87 ms (10.28–27.06 ms) | 3.91 ms (2.50–6.04 ms) | 0 B (in PG) |
| `tidepool_trigrams` | 15/20 (75.0%) | 5/5 | 5/5* | 5/5* | 0/5 | 44.29 ms (36.82–68.04 ms) | 3.00 ms (1.86–5.31 ms) | 121.9 KB |
| `tidepool_openai_graph` | 18/20 (90.0%) | 5/5 | 5/5 | 5/5 | 3/5** | 50.26 ms (38.02–83.99 ms) | 3.38 ms (1.96–5.28 ms) | 460.7 KB |

### Response size, egress, storage, and upstream LLM cost profile

Derived from the exact recalled payloads in run 1 of the 5-run benchmark (`task-328.log`) and the per-route call paths (`tidepool-local-e2e.mjs` now also records live `egress_bytes` on subsequent runs):

| Mode | Recall text across 4 queries | Approx LLM prompt tokens (4 queries) | Est. avg `/api/recall` JSON egress | Ingest LLM chat calls / turn | Ingest embed calls / turn | Local disk / 8 turns |
| --- | --- | --- | --- | --- | --- | --- |
| `baseline_pgvector` | 645 chars | ~162 tokens | ~590 B (853 B at `limit=5`) | 1 (`LlmExtractor`) | ~2 (dedup + fact) | 0 B (stored in PG) |
| `tidepool_trigrams` | 1,425 chars (**+121%**) | ~357 tokens (**2.2×**) | ~761 B (**+29%**) | 1 (`LlmExtractor`) | ~2 (PG only; trigrams CPU) | 121.9 KB |
| `tidepool_openai_graph` | 479 chars (**-26%**) | ~120 tokens (**-26%**) | ~459 B (**-22%**; 508 B vs 853 B on `multi_hop`, **-40%**) | 2 (`LlmExtractor` + `TidepoolExtractor` in dual-write) | ~6–8 (PG + prior recall + source blob + entities/predicate/fact) | 460.7 KB (~57.6 KB/turn) |

**Cost drivers and quick wins:**

- **Recall egress and downstream prompt tokens shrink with structured Tidepool graphs (-22% JSON egress, -26% prompt tokens, -40% on `multi_hop_qualifies`)** because Tidepool returns compact triples (`"Cameron diet vegetarian"`) and returns only graph-reached hits instead of padding out to `limit = 5` with unrelated memories. With stateful sessions (page-table deltas), repeat-turn recall egress would drop further toward zero.
- **Flat-fact fallback (`tidepool_trigrams`) bloats egress (+29%) and prompt tokens (2.2×)** because `schema_from_flat_facts` uses the 66-character `0x...` Sui owner address as the rendered entity subject (`"0x5ad4... memory \"...\""`), adding ~76 wasted bytes per hit. Using a short subject alias (such as `"user"`) immediately removes that bloat.
- **Dual-write ingest amplifies upstream LLM and embedding costs (2× chat calls, 3–4× embed calls)** because the prototype runs both Walrus Memory's `LlmExtractor` and `TidepoolSchemaExtractor` per `/api/analyze` turn, and embeds each entity, predicate, fact, and blob individually. Making Tidepool extraction primary (1× chat call) and batching node texts into a single `/v1/embeddings` array request eliminates most of that amplification.
- **On-disk vector storage scales poorly in `graph.json` (`460.7 KB` for 8 turns = ~57.6 KB/turn)** because 1536-dim `f32` vectors are serialized as decimal JSON arrays (~16 KB/vector vs 6.1 KB binary `f32`). At 1,000 turns per namespace, JSON vector storage would grow to tens of megabytes per store unless Tidepool switches to binary vector storage (TP-3).

**Verdict and limiters:**

- **Ingest latency is 3.0x to 3.4x slower with Tidepool enabled** (`14.87 ms` baseline vs `44.29 ms` trigrams and `50.26 ms` OpenAI graph, median of 40 samples/mode). Two factors bound this prototype number: (a) Tidepool's `graph.json` stores 1536-dim vectors as full JSON arrays (`460.7 KB` for just 8 turns) and rewrites the whole file on flush (TP-3/TP-9), and (b) our prototype currently amplifies that by flushing twice per `/api/analyze` turn (`record_text` + schema commit) and re-parsing `graph.json` via `peek_cached_encoder_id` even when the store is already warm in the LRU pool. Fixing the prototype's redundant flush and warm-pool peek would cut part of the overhead, while Tidepool's full-file JSON vector cache remains the scaling bottleneck.
- **Recall latency shows no measurable difference vs baseline** on small warm namespaces (`3.91 ms` baseline vs `3.38 ms` OpenAI graph, overlapping ranges `2.50–6.04 ms` vs `1.96–5.28 ms`, 20 samples/mode). In production, upstream embedding HTTP RTT will dominate both paths.
- **Superseding updates work only in `tidepool_openai_graph`**, which retired `Austin` on 5/5 runs while `baseline_pgvector` and `tidepool_trigrams` returned `Austin` at rank #1 on 5/5 runs. The `3/5` strict top-1 pass rate (`**`) directly exposed TP-11: Tidepool collapsed all distance-0 seeds to `relevance = 1.0` and broke ties by token cost and per-store random BLAKE3 `NodeId`.
- **Scope caveats (`*`):** On an 8-turn namespace with `limit = 5`, `baseline_pgvector` passed `multi_hop_qualifies` by returning 5 of 8 rows (low precision), whereas `tidepool_openai_graph` returned only the 2 graph-linked facts plus source span. Likewise `tidepool_trigrams` matched `"Cameron"` on `semantic_synonym`; true zero-overlap synonym failure of `HashedTrigrams` is pinned separately in `tidepool::service::tests::cached_openai_bridge_encoder_with_mock_embedder`.

### Real-dataset benchmarks (LoCoMo & LongMemEval with LM Studio `nomic-embed` + Ollama `qwen2.5:7b`)

Executed against the release `memwal-server` binary (`--features tidepool`), real Postgres 17 + `pgvector`, Redis 7, local Sui 1.80.1 onchain auth, real neural embeddings (`LM Studio nomic-embed`, 768-dim L2-normalized and zero-padded to 1536), and local `Ollama qwen2.5:7b` for extraction, answering, and LLM-as-Judge (`0` HTTP/server errors across all 606 turns and 96 queries; `1` query unjudged on LongMemEval baseline due to a judge JSON key typo).

#### Model configuration & comparison to prior Walrus Memory baselines (`5a92871d`)

| Dimension | Prior Walrus Memory cloud benchmark (`5a92871d`, `extract.v4`) | This local Tidepool spike run |
| --- | --- | --- |
| Embedding model | OpenAI `text-embedding-3-small` (native 1536-dim) | LM Studio `text-embedding-nomic-embed-text-v1.5` (`nomic-embed`, 768-dim L2-normalized & zero-padded to 1536) |
| Fact / graph extractor LLM | OpenAI `gpt-4o-mini` (flat facts only) | Ollama `qwen2.5:7b` (Q4_K_M, 7.6B; used for both flat facts and Tidepool L0 graph schemas) |
| Answer generation LLM | `openai/gpt-4o-mini` (`config.example.yaml`) | Ollama `qwen2.5:7b` |
| LLM-as-Judge | `openai/gpt-4o` (`config.example.yaml`) | Ollama `qwen2.5:7b` |
| Dataset scope | Full LoCoMo (10 convs, 5,882 turns, all 5 categories incl. `adversarial`); full LongMemEval oracle (500 queries, 10,960 turns) | Stratified slices: LoCoMo `conv-26` S1–S3 (58 turns, 20 queries, excl. `adversarial`); LongMemEval 2/category × 6 categories (144 turns, 12 queries) |
| **LoCoMo J-score** | **68.5** (`single_hop 67.3`, `multi_hop 56.7`, `open_domain 71.5`, `adversarial 82.4`, `temporal 45.8`) | `baseline_pgvector` **46.50** / `tidepool_trigrams` **39.25** / `tidepool_openai_graph` **45.50** |
| **LongMemEval J-score** | **76.0** (`single_session_user 96.1`, `knowledge_update 86.5`, `multi_session 82.5`, `preference 80.2`, `temporal 59.5`, `single_session_assistant 57.6`) | `baseline_pgvector` **51.36*** (`55.42` adj) / `tidepool_trigrams` **52.08** / `tidepool_openai_graph` **46.67**† |

**Why every local mode scored ~20–25 points lower than `5a92871d`:** Even unmodified `baseline_pgvector` dropped from `68.5 -> 46.5` on LoCoMo and `76.0 -> 51.36/55.42` on LongMemEval. That shift is driven by four local-eval factors rather than a Walrus Memory regression: (1) local 7B extraction, answering, and judging (`qwen2.5:7b`) vs `gpt-4o-mini`/`gpt-4o` (including `"User"`/`"Assistant"` confusion on LoCoMo and `61.5%` schema fallback on LongMemEval); (2) local 768-dim `nomic-embed` vs native 1536-dim `text-embedding-3-small`; (3) excluding `adversarial` on LoCoMo (which previously scored `82.4` and lifted the overall mean); and (4) `LLMJudge.generate_answer` omitting LongMemEval's `question_date` reference date on `temporal` queries (`20–25` locally vs `59.5`). Published references in `reference_scores/{locomo,longmemeval}.yaml` for context: Mem0 v2 LoCoMo `67.1/51.2/55.5/72.9`; LongMemEval Supermemory `85.4`, Zep `63.8`, baseline `49.0`.

#### LoCoMo slice (`conv-26` sessions 1–3: 58 turns, 136 PG facts, 20 QA pairs, `recall_limit = 10`)

| Mode | J-score (judged) | Token F1 | Recall@10 | MRR | NDCG@10 | Recall p50 (p95) | Median HTTP egress | Recalled prompt tokens (20q) | `TIDEPOOL_DATA_DIR` disk | Embed calls (ingest) | Uncached ingest LLM tokens |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `baseline_pgvector` | **46.50** (20/20) | **0.1198** | 0.0825 | **0.6746** | 0.4513 | 21.54 ms (30.81 ms) | 2,073 B (41.9 KB tot) | **3,634** | 0 B | 192 | 0 (58/58 flat cached) |
| `tidepool_trigrams` | 39.25 (20/20) | 0.0956 | 0.0957 | 0.5039 | 0.3488 | **3.93 ms** (6.26 ms) | 2,226 B (44.6 KB tot) | 6,554 (**1.80×**) | 655 KB | 192 (PG only) | 0 (58/58 flat cached) |
| `tidepool_openai_graph` | 45.50 (20/20) | 0.0825 | **0.1380** (**+67%**) | 0.6692 | **0.5547** (**+23%**) | 16.72 ms (24.98 ms) | **1,827 B** (**-12%**, 36.6 KB tot) | 4,432 (1.22×) | **3.17 MB** (`54.7 KB/turn`) | **561** (**2.9×**) | **128,452** (55 graph calls, ingest p50 `8.38 s`) |

LoCoMo per-category J-score: `multi_hop` (n=1): baseline `20.0`, trigrams `60.0`, graph **`65.0`**; `open_domain` (n=9): baseline **`53.89`**, trigrams `38.89`, graph `51.11`; `single_hop` (n=3): baseline `35.0`, trigrams **`50.0`**, graph `28.33`; `temporal` (n=7): baseline **`45.71`**, trigrams `32.14`, graph `42.86`. Note: LoCoMo ran prior to the ANSI-stripping log parser fix, so `tidepool-locomo.json` recorded `tidepool_ingests: 0` (per-turn LoCoMo fallback/diagnostic counts were not captured in JSON, though recalled `0x... memory "..."` hits confirm partial fallback occurred).

#### LongMemEval slice (12 conversations across all 6 categories, 2/cat: 144 turns, 1,018 PG facts on baseline/trigrams and 1,002 on graph†, 12 QA pairs, `recall_limit = 10`)

| Mode | J-score (judged) | Token F1 | Recall@10 | MRR | NDCG@10 | Recall p50 (p95) | Median HTTP egress | Recalled prompt tokens (12q) | `TIDEPOOL_DATA_DIR` disk | Embed calls (ingest) | Uncached ingest LLM tokens |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `baseline_pgvector` | 51.36* (11/12) | **0.1473** | **0.1855** | **1.0000** | **1.0000** | 33.08 ms (39.49 ms) | 1,983 B (23.9 KB tot) | **1,874** | 0 B | 1,150 | 528,842 (144 uncached flat calls) |
| `tidepool_trigrams` | **52.08** (12/12) | 0.1135 | **0.1855** | **1.0000** | **1.0000** | **3.89 ms** (5.50 ms) | 2,146 B (25.7 KB tot) | 3,663 (**1.95×**) | 5.13 MB (`35.6 KB/turn`) | 1,150 (PG only) | 0 (144/144 flat cached) |
| `tidepool_openai_graph`† | 46.67 (12/12) | 0.1311 | 0.1265 | 0.9444 | 0.9189 | 22.59 ms (33.56 ms) | **1,712 B** (**-14%**, 20.3 KB tot) | 2,324 (1.24×) | **20.76 MB** (`144.2 KB/turn`) | **2,871** (**2.5×**) | **607,720**† (143 graph + 18 uncached flat calls; ingest p50 `28.60 s`) |

`*` On LongMemEval `577d4d32` (`single_session_user`, ground truth `"7 pm"`), `baseline_pgvector` answered `"You stop checking work emails and messages by 7 pm to separate work and personal life."` (`f1 = 0.2222`), and `tidepool-longmemeval.json` recorded `j_score: null` (stdout log `task-511.log` showed `qwen2.5:7b` judge misspelled `"contextual_appropriatenetness"`). Scoring that query `100.0` raises `baseline_pgvector` to **`55.42`** overall.

`†` **LongMemEval `tidepool_openai_graph` namespace-truncation caveat (caught by trail audit and fixed afterward in `run_tidepool_local_eval.py`):** During the run, `[:60]` truncated both `2311e44b` and `2311e44b_abs` (`multi_session`, 18 turns each) to the same 60-char namespace **only** in `tidepool_openai_graph` (because `"tidepool_openai_graph"` is longer than `"baseline_pgvector"` and `"tidepool_trigrams"`). That caused three artifacts in `tidepool-longmemeval.json`: (1) `11` Tidepool stores opened instead of `12`, producing `363 = 11 × 33` bootstrap `encoder_cache_misses` and `0` actual post-bootstrap misses (the runner's old `sum(misses[1:])` miscounted stores 2–11's `10 × 33 = 330` bootstrap misses as post-first-turn misses); (2) `2311e44b_abs`'s 18 turns saw `2311e44b`'s prior PG memories, causing `18/144` flat-extract cache misses (`1,002` PG facts vs `1,018`) whose tokens are included in the `607,720` uncached ingest token total; and (3) `tidepool_openai_graph`'s `multi_session` results (`2311e44b` `J=30.0`, `2311e44b_abs` `J=100.0`) ran on a shared store rather than two isolated namespaces.

LongMemEval per-category J-score (n=2 each): `knowledge_update`: baseline `62.5`, trigrams **`100.0`**, graph `62.5` (both Tidepool modes scored `100.0` on `5c40ec5b` `"twice"` vs baseline `45.0` `"four times"`); `multi_session`: baseline `75.0`, trigrams **`80.0`**, graph `65.0`†; `preference`: baseline `37.5`, trigrams **`62.5`**, graph `52.5`; `single_session_assistant`: baseline `32.5`, trigrams `27.5`, graph **`60.0`** (graph scored `100.0` on `1903aded` `"Transcriptionist"` vs baseline `40.0`); `single_session_user`: baseline **`100.0`** (1 judged, 2/2 correct answers), trigrams `20.0`, graph `20.0`; `temporal`: baseline **`25.0`**, trigrams `22.5`, graph `20.0`.

#### What the real-dataset numbers explain (`Explain the Number`)

1. **Why `tidepool_openai_graph` beat baseline on LoCoMo IR (`+67%` Recall@10, `+23%` NDCG@10) yet trailed by `1.0` J-score (`45.50` vs `46.50`):** Tidepool extracted cleaner named entities (`Caroline`, `Melanie`) than baseline's `"User"`/`"Assistant"`, lifting `multi_hop` (`65.0` vs `20.0`), while trailing on `single_hop` (`28.33` vs `35.0`) and `temporal` (`42.86` vs `45.71`, missing retrieval on `q-0005` `20.0` vs `40.0` and `q-0008` `20.0` vs `60.0`). On `q-0000`, `render::full` also omitted `valid.from` (`TP-13`), returning `Caroline attended "LGBTQ support group"` with no date and forcing `"yesterday"` instead of `"7 May 2023"` (though the 7B judge still scored `q-0000` `80.0` vs baseline `50.0`).
2. **Why `tidepool_openai_graph` underperformed on LongMemEval (`46.67` J-score, `0.1265` Recall@10):** Three factors compounded on long multi-paragraph turns (dataset slice p90 turn length `2,847 chars`, max `3,336 chars`):
   - **61.5% LLM schema fallback rate (`88/143` turns, `TP-6`):** Live relayer log inspection during the run showed `qwen2.5:7b` repeatedly failing with `deny_unknown_fields` top-level `valid`/`cites` and duplicate `ops` errors, `1,500`-token `EOF` truncations, and `30 s` HTTP timeouts (corroborated by `ingest_p95 = 30.90 s` in JSON).
   - **37.8% turns with compiler diagnostics (`54/143`, `TP-8`):** `sample_diagnostics` shows both `proposal [resolve]` undeclared-predicate warnings (`previous_fishing_trip`, `occupation`, `interest_in`) and `error [admit]` malformed-class errors (`unknown variant 'action'`).
   - **Namespace collision (`†`) on `multi_session` (`2311e44b` / `2311e44b_abs`),** plus weak entity-only graph queries missing flat facts (e.g., `10e09553` returning `user location Illinois` and `3b6f954b` returning `Todoist complements Google_Calendar`).
3. **Why `tidepool_trigrams` was `5.5×–8.5×` faster on recall (`3.89–3.93 ms`) yet bloated tokens `1.80×–1.95×`:** In-memory CPU trigrams skip both the embedding RTT and Postgres query, and beat baseline on exact-phrase `knowledge_update` (`100.0`) and `preference` (`62.5`), but miss paraphrases (`single_session_user` `20.0` vs `100.0`; LoCoMo `open_domain` `38.89` vs `53.89`) and waste ~76 bytes/hit printing the `0x...` Sui owner address as the rendered subject.
4. **Disk and upstream cost reality (`TP-3`):** On 144 LongMemEval turns, `tidepool_openai_graph` consumed **`20.76 MB`** across `TIDEPOOL_DATA_DIR` (`144.2 KB/turn`), **`2.5×`** embedding calls (`2,871` vs `1,150`), and **`607,720`** uncached ingest LLM tokens (`143` graph calls + `18` uncached flat calls; `ingest_p50 = 28.60 s` on local 7B). Meanwhile, recall HTTP egress stayed **`12%–14%` smaller** than baseline on both datasets (`1,827 B` vs `2,073 B`; `1,712 B` vs `1,983 B`).
5. **Methodology note on LongMemEval `temporal` (`20–25` across all 3 modes):** `LLMJudge.generate_answer` does not inject LongMemEval's `question_date` reference date into the answer prompt, so even when `baseline_pgvector` retrieved the exact event date (`1 Nov 2023`, `9 Mar 2022`), the answer LLM could not subtract from the dataset's reference date. Scores here are apples-to-apples across our 3 modes (subject to caveat `†`), not directly comparable to published GPT-4o full-dataset J-scores.

### Wrapper hardening & OpenRouter cloud benchmarks (`openai/text-embedding-3-small`, `openai/gpt-4o-mini`, `openai/gpt-4o` judge)

After the local 7B run, we applied four production wrapper improvements in `services/server/src/tidepool/` (zero edits to Tidepool core crates):

1. **Short `"user"` subject alias (`extractor.rs`):** Map 66-char `0x...` Sui owner addresses to `"user"` in `schema_from_flat_facts`.
2. **Cosine-similarity tie-breaking (`service.rs`, wrapper fix for `TP-11`):** Precompute `encoder.encode(query)` and sort equal-relevance nodes by `query_embedding.cosine(node_emb)` descending instead of random per-store BLAKE3 `NodeId`.
3. **Temporal `[YYYY-MM-DD]` prefixing (`service.rs`, wrapper fix for `TP-13`):** Surface the latest live visible assertion's `valid.from` date onto `RecallResult.text` when not already present.
4. **LLM schema hardening (`extractor.rs`):** Force `response_format: { type: "json_object" }`, bump `max_tokens` to `2048`, pass Walrus Memory's already-extracted dated flat facts alongside `raw_text`, and sanitize common L0 quirks in `sanitize_schema_json` (strip stray top-level keys, strip invalid `class` enum strings, replace accidental `{"id": ...}`/hex fact subjects with the inferred speaker name, deduplicate repeated `"as"` labels, and drop `from == to` self-edges).

#### Synthetic 3-mode verification after wrapper hardening (5 runs/mode, release build, `0` errors)

- **`tidepool_openai_graph` jumped from `18/20 (90.0%)` to `20/20 (100.0%)`** (`single_hop: 5/5`, `semantic_synonym: 5/5`, `multi_hop_qualifies: 5/5`, `supersedes_update: 5/5`), cutting total recall egress `29.6%` below baseline (`9,170 B` vs `13,023 B`, median `487 B` vs `557 B`).
- **`tidepool_trigrams` median recall egress dropped from `~761 B` to `556 B`** (`11,990 B` total vs `13,023 B` baseline, `-7.9%`) after removing the `0x...` owner prefix.

#### OpenRouter benchmark configuration (exact runtime parameters)

| Mode | `TIDEPOOL_ENABLED` | `TIDEPOOL_ENCODER` | `TIDEPOOL_RANKING` | `TIDEPOOL_LLM_EXTRACT` | `depth` / `budget` / `seeds` / `SEED_CUTOFF` | `recall_limit` | Models (embed / extract / answer / judge) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `baseline_pgvector` | `false` | n/a | pgvector cosine | n/a (`extract.v7`) | n/a | 10 | `openai/text-embedding-3-small` / `openai/gpt-4o-mini` / `openai/gpt-4o-mini` / `openai/gpt-4o` |
| `tidepool_trigrams` | `true` | `trigrams` | `hybrid` (BM25+RRF) | `false` (uses `extract.v7` facts) | `4` / `512 tok` / `3` / `0.5` | 10 | PG dual-write `text-embedding-3-small` (recall: CPU trigrams) / `gpt-4o-mini` / `gpt-4o-mini` / `gpt-4o` |
| `tidepool_openai_graph` | `true` | `openai` (1536-dim) | `hybrid` (BM25+RRF) | `true` (dual-write after `extract.v7`) | `4` / `512 tok` / `3` / `0.5` | 10 | `openai/text-embedding-3-small` / `gpt-4o-mini` (×2 in dual-write) / `gpt-4o-mini` / `gpt-4o` |

#### OpenRouter LoCoMo (`conv-26` sessions 1–3: 58 turns, 20 QA pairs, `0` errors)

| Mode (OpenRouter cloud) | J-score (judged) | Token F1 | Recall@10 | MRR | NDCG@10 | `temporal` | `open_domain` | `multi_hop` | `single_hop` | Recall p50 | Median egress | `TIDEPOOL_DATA_DIR` disk | Embed calls (ingest) | Tidepool graph LLM tokens | Fallback % |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `baseline_pgvector` | **80.00** (20/20) | 0.3013 | **0.1897** | **0.9500** | 0.6750 | 82.14 | 76.11 | **90.0** | **83.33** | 750.54 ms | 2,013 B (40.9 KB tot) | 0 B | 150 | 0 | n/a |
| `tidepool_trigrams` | 64.25 (20/20) | 0.2488 | 0.1673 | 0.7833 | 0.5097 | 83.57 | 51.11 | **90.0** | 50.00 | **3.91 ms** | 2,062 B (40.9 KB tot) | 519 KB | 140 (PG only) | 0 | 0.0% (0/42) |
| `tidepool_openai_graph` v1 (pre subject-ID fix) | 60.50 (20/20) | 0.1857 | 0.0870 | 0.5687 | 0.3447 | 75.71 | 63.89 | 25.0 | 26.67 | 745.18 ms | 2,281 B | 1.67 MB | 316 | 57,661 (43 calls) | 0.0% (0/43) |
| `tidepool_openai_graph` v2 (subject fix, pre dup-`"as"` fix) | 59.75 (20/20) | 0.1662 | 0.1844 | 0.8931 | 0.6073 | 62.86 | 65.56 | **90.0** | 25.00 | 758.78 ms | 2,113 B | 3.02 MB | 459 | 81,466 (43 calls) | 0.0% (0/43) |
| `tidepool_openai_graph` v3 (subject + dup-`"as"` fix) | **79.50** (20/20) | **0.3043** | 0.1890 | 0.9250 | **0.6755** | **90.71** | **78.89** | **90.0** | 51.67 | 747.07 ms | **1,998 B** (39.7 KB tot) | **3.99 MB** (`68.8 KB/turn`) | **443** (`2.95×`) | **84,593** (43 calls, `0` post-boot misses) | **0.0%** (0/43) |

#### OpenRouter LongMemEval (12 conversations across all 6 categories, 2/cat: 144 turns, 12 QA pairs, `0` errors, zero namespace collisions)

| Mode (OpenRouter cloud) | J-score (judged) | Token F1 | Recall@10 | MRR | NDCG@10 | `knowledge_update` | `multi_session` | `preference` | `single_sess_asst` | `single_sess_user` | `temporal` | Recall p50 | Median egress | `TIDEPOOL_DATA_DIR` disk | Embed calls (ingest) | Tidepool graph LLM tokens | Fallback % |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `baseline_pgvector` | 75.83 (12/12) | 0.2037 | **0.3057** | **1.0000** | 1.0000 | **100.0** | **100.0** | **92.5** | 35.0 | **100.0** | 27.5 | 777.08 ms | 2,231 B (24.5 KB tot) | 0 B | 781 | 0 | n/a |
| `tidepool_trigrams` | **81.25** (12/12) | **0.2282** | 0.2799 | **1.0000** | 1.0473‡ | 85.0 | **100.0** | 82.5 | **100.0** | **100.0** | 20.0 | **3.47 ms** | 2,169 B (26.6 KB tot) | 4.23 MB (`29.4 KB/turn`) | 739 (PG only) | 0 | 0.0% (0/135) |
| `tidepool_openai_graph` v3 | 57.92 (12/12) | 0.2029 | 0.2291 | **1.0000** | 0.9887 | 65.0 | 25.0 | 60.0 | 67.5 | **100.0** | **30.0** | 742.76 ms | **1,785 B** (**-20% med** / -7.8% tot, 22.6 KB tot) | **30.25 MB** (`210.1 KB/turn`) | **2,363** (`3.03×`) | **327,301** (134 calls, `0` post-boot misses) | **3.0%** (4/134) |

#### Multi-factor decision scorecard (OpenRouter cloud runs + 4-stage pipeline diagnosis)

| Factor | `baseline_pgvector` | `tidepool_trigrams` (`llm_extract=false`) | `tidepool_openai_graph` v3 (`llm_extract=true`) | Missing 4th cell (`tidepool_openai_flat`, untested) |
| --- | --- | --- | --- | --- |
| Accuracy (LoCoMo / LongMemEval J) | **80.00** / 75.83 | 64.25 / **81.25** | 79.50 / 57.92 | Expected ~80+ / ~80+ (dense vectors + complete facts + spans) |
| Recall speed (p50, cloud) | 751–777 ms (embed RTT) | **3.47–3.91 ms** (local CPU) | 743–747 ms (embed RTT) | ~745 ms (local embed or OpenAI RTT) |
| Ingest LLM calls / turn | 1 (`extract.v7`) | 1 (`extract.v7`) | **2** (redundant dual-write: `extract.v7` + L0 graph) | 1 (unified extractor) |
| Ingest embed calls (LME 144t) | 781 | 739 (PG only) | **2,363** (`3.03×`) | ~900–1,000 (facts + spans only) |
| Recall egress (LME med / tot) | 2,231 B / 24.5 KB | 2,169 B / 26.6 KB | **1,785 B** (-20%) / **22.6 KB** (-7.8%) | ~2,000–2,100 B |
| Local disk (LME 144t) | 0 B (in PG) | 4.23 MB (`29 KB/turn`) | **30.25 MB** (`210 KB/turn`) | ~12–15 MB (until TP-3 binary vectors) |
| Schema fallback % (7B / 4o-mini) | n/a | 0.0% / 0.0% | 61.5% (LME) / 0.0% (LoCoMo) & 3.0% (LME) | 0.0% |

**Why the current 4-stage pipeline config hurt `tidepool_openai_graph` on LongMemEval (`57.92` vs `trigrams` `81.25`):**

- **`query.seeds = 3` (`recall.rs:57`) vs `limit = 10`, combined with `depth = 4` and `default_budget = 512` tokens (`tidepool/mod.rs:101-102`).** Tidepool only picks `3` semantic entry points (`SEED_CUTOFF = 0.5`) and lets the 4-hop graph walk fill the remaining 7 slots. In `tidepool_openai_graph`, `User` is a super-hub entity connected to 50+ fragmented triples, so walking `depth = 4` from `User` fills the tiny `512`-token budget with unrelated `User` triples instead of semantic matches #4–#10.
- **Information loss at write time:** `tidepool_trigrams` stored complete, self-contained `extract.v7` sentences (`"User caught 7 largemouth bass with Alex on 10 July 2023"`), whereas LLM L0 extraction broke turns into tiny lossy triples (`User caught 7`, detached `440 pages`, `User improved "the bike's performance"`). Raising `seeds` (e.g., `8–10`), raising `budget` (e.g., `2,048–4,096` tokens), and tightening walk `depth` (e.g., `1–2` along `qualifies`/`grounds` rather than unconstrained `depth = 4` across super-hubs) is expected to materially improve graph precision on LongMemEval.

`‡` `tidepool_trigrams` `ndcg_at_10_mean = 1.0473` exceeds `1.0` because Tidepool links both a `Fact` node and its `TranscriptSpan` `Blob` to the same `walrus_blob_id`, and `core/metrics.py::compute_ndcg` iterates over `retrieved[:k]` without deduplicating repeated IDs (`compute_recall_at_k` deduplicates via `set(...)`).

**Flat-extraction variance caveat across OpenRouter modes:** Because `gpt-4o-mini` flat extraction is slightly non-deterministic and alters `<related_memories>` on later turns, `--cache-flat-extract` hit only partially on OpenRouter (`8/58`–`20/58` on LoCoMo, `46/144`–`47/144` on LongMemEval), yielding slightly different PG fact counts per mode (LoCoMo: `95` baseline, `85` trigrams, `88`/`90`/`85` graph v1/v2/v3; LongMemEval: `651` baseline, `609` trigrams, `653` graph v3). That flat-extraction variance confounds small cross-mode deltas (notably LongMemEval `18dcd5a5`).

#### What the OpenRouter cloud benchmarks prove (`Explain the Number`)

1. **Model stack validated against Walrus Memory's historical baseline (`5a92871d`):** `baseline_pgvector` jumped from `46.50 -> 80.00` on LoCoMo and `51.36 -> 75.83` on LongMemEval (within `0.17` points of `5a92871d`'s `76.0`), confirming our OpenRouter harness matches Walrus Memory's official evaluation methodology.
2. **Why `tidepool_trigrams` scored `81.25` vs `baseline_pgvector` `75.83` (`+5.42` pts) on LongMemEval at `3.47 ms` recall:** The `+65`-point jump on `single_session_assistant` (`100.0` vs `35.0`) came from two distinct causes:
   - **Verbatim `TranscriptSpan` provenance (`1903aded`, `40.0 -> 100.0` in BOTH `trigrams` and `graph`):** `baseline_pgvector`'s flat summary misnumbered item #7 (`"social media manager"` vs `"Transcriptionist"`), whereas Tidepool pulled the verbatim `transcript_span` containing the 15-item list back directly.
   - **Uncached flat-extraction variance (`18dcd5a5`, `30.0 -> 100.0`):** `tidepool_trigrams` returned `10` granular `user memory` facts (`2,143 B`, not the `3,079`-char raw span) vs baseline's `4` coarse facts (`recall_at_10 = 0.4762` vs `1.0`). On paraphrased LoCoMo `open_domain` queries, lexical trigrams still trailed dense embeddings (`51.11` vs `76.11`).
3. **Why `tidepool_openai_graph` v3 matched baseline on LoCoMo (`79.50` vs `80.00`, beating it on `temporal` `90.71` vs `82.14` and `open_domain` `78.89` vs `76.11`) yet dropped to `57.92` on LongMemEval:** On LongMemEval (`3.0%` fallback = `4/134` EOF truncations at ~6,000 chars, `0` post-bootstrap cache misses across all `12` stores = `396 = 12 × 33`), three graph-extraction failure modes hurt QA:
   - **Lossy triple compression & mis-predication (`knowledge_update` `10e09553`, `J = 30.0` vs `100.0`):** The earlier fishing trip was still live at rank #3, but compressed to `[2023-07-10] User caught 7` (dropping `"largemouth bass"`, `"with Alex"`, and `"Lake Michigan"`) alongside a mis-predicated `[2023-08-11] User favorite_restaurant "Lake Michigan"`.
   - **Over-fragmented triples losing entity/numeric grounding (`multi_session` `2311e44b` & `2311e44b_abs`, `J = 25.0` vs `100.0`):** A detached `440 pages` triple caused the answer model to hallucinate `440 pages` for `'Sapiens'` (an unanswerable abstention test) while missing `"page 250"` for `'The Nightingale'`.
   - **Lossy compression on detailed turns (`preference` `1d4e3b97`, `J = 50.0` vs `90.0`):** `"replaced the chain and cassette"` was compressed to `User improved "the bike's performance"`.
4. **Cost and storage tradeoff stays decisive:** Even with `gpt-4o-mini`, `tidepool_openai_graph` v3 required **`3.03×` ingest embedding calls** (`2,363` vs `781`), **`+327,301` extra LLM tokens**, and **`30.25 MB`** on disk for 144 LongMemEval turns (`210.1 KB/turn`, `TP-3`), while cutting **median** recall HTTP egress **`-20.0%`** (`1,785 B` vs `2,231 B`) and **total** recall HTTP egress **`-7.8%`** (`22,567 B` vs `24,488 B`).
5. **Recommended integration architecture emerging from the data (validated by the 7-combo matrix below):** Unify extraction behind a single-pass minimal JSON contract compiled deterministically in Rust into Tidepool L0 ops (`TIDEPOOL_UNIFIED_EXTRACT=true`), paired with `TIDEPOOL_ENCODER=openai`, `TIDEPOOL_RANKING=hybrid`, `TIDEPOOL_DEFAULT_SEEDS=10`, `TIDEPOOL_DEFAULT_DEPTH=2`, and `TIDEPOOL_DEFAULT_BUDGET=2048`.

### 7-combo multi-dimensional matrix: pipeline tuning, Cell 4 control, unified 1-pass extractor & cross-model comparison

Executed in parallel via `services/server/benchmarks/run_tidepool_matrix.py` (invoked with `--parallel-combos 3 --conv-workers 4 --query-workers 4`, `20m 3s` total wall time in the runner stdout log; per-run `ingest_wall_s`/`eval_wall_s`, `0` HTTP/server errors, and `0` post-bootstrap encoder cache misses across all 14 runs recorded in `services/server/benchmarks/results/tidepool-matrix-openrouter.json`). Only new/affected Tidepool combinations were run; unchanged OpenRouter `baseline_pgvector` (`LoCoMo 80.00` / `LongMemEval 75.83`) and default `tidepool_trigrams` (`64.25` / `81.25`) serve as fixed references. Embedder = `openai/text-embedding-3-small`, answer LLM = `openai/gpt-4o-mini`, judge = `openai/gpt-4o`, `recall_limit = 10`, isolated per-combo proxy (no cross-combo flat-extract caching).

#### Matrix configuration & combined 2-benchmark summary

| Combo ID | Encoder | Extract mode & model | Pipeline (`seeds / depth / budget / ranking`) | LoCoMo J | LongMemEval J | **2-bench Avg J** | LoCoMo fb % (turn / persisted) | LME fb % (turn / persisted) | LME ingest LLM tok | LME ingest embeds | LME disk |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| *Ref: `baseline_pgvector`* | *pgvector* | *`extract.v7` (`gpt-4o-mini`)* | *pgvector cosine* | *80.00* | *75.83* | *77.92* | *n/a* | *n/a* | *492,148* | *781* | *0 B* |
| *Ref: `tidepool_trigrams` def* | *`trigrams`* | *flat `extract.v7` (`gpt-4o-mini`)* | *`3 / 4 / 512 / hybrid`* | *64.25* | *81.25* | *72.75* | *n/a / 0.0%* | *n/a / 0.0%* | *336,009†* | *739* | *4.23 MB* |
| *Ref: dual-write `graph v3`* | *`openai`* | *dual `extract.v7` + L0 (`gpt-4o-mini`)* | *`3 / 4 / 512 / hybrid`* | *79.50* | *57.92* | *68.71* | *n/a / 0.0% (0/43)* | *n/a / 3.0% (4/134)* | *666,774†* | *2,363* | *30.25 MB* |
| **`C5_unified_claude_haiku45`** | `openai` | **unified 1-pass** (`anthropic/claude-haiku-4.5`) | `10 / 2 / 2048 / hybrid` | **79.25** | 85.42 | **82.34** (**#1**, `+4.42` vs PG) | 43.1% (25/58) / 13.5% (5/37) | 30.6% (44/144) / 29.1% (39/134) | 389,382 | 1,439 | 20.39 MB |
| **`C3_openai_flat_tuned`** | `openai` | flat `extract.v7` (`gpt-4o-mini`) | `10 / 1 / 2048 / hybrid` | 65.25 | 85.42 | 75.34 | n/a / **0.0%** (0/40) | n/a / **0.0%** (0/135) | 495,385 | 1,803 | 21.09 MB |
| **`C4_unified_gpt4omini_tuned`** | `openai` | **unified 1-pass** (`openai/gpt-4o-mini`) | `10 / 2 / 2048 / hybrid` | 59.00 | **89.17** (**#1 LME**, `+13.34` vs PG) | 74.09 | **0.0%** (0/58) / **0.0%** (0/18) | **0.0%** (0/144) / **0.0%** (0/106) | **190,769** (`-61%` vs PG) | **1,175** | **15.89 MB** |
| **`C2_openai_flat_default`** | `openai` | flat `extract.v7` (`gpt-4o-mini`) | `3 / 4 / 512 / hybrid` | 71.25 | 72.92 | 72.09 | n/a / **0.0%** (0/39) | n/a / **0.0%** (0/135) | 495,919 | 1,873 | 21.88 MB |
| **`C6_unified_llama33_70b`** | `openai` | **unified 1-pass** (`meta-llama/llama-3.3-70b-instruct`) | `10 / 2 / 2048 / hybrid` | 67.50 | 75.83 | 71.67 | 6.9% (4/58) / 8.7% (4/46) | 5.6% (8/144) / 5.8% (8/139) | 223,574 | 1,351 | 18.92 MB |
| **`C1_trigrams_tuned`** | `trigrams` | flat `extract.v7` (`gpt-4o-mini`) | `10 / 1 / 2048 / hybrid` | 56.00 | 77.08 | 66.54 | n/a / **0.0%** (0/37) | n/a / **0.0%** (0/135) | 496,743 | 753 | **4.28 MB** |
| **`C7_unified_gpt4omini_dense`** | `openai` | **unified 1-pass** (`openai/gpt-4o-mini`) | `10 / 2 / 2048 / dense` | 65.00 | 67.08 | 66.04 | **0.0%** (0/58) / **0.0%** (0/17) | **0.0%** (0/144) / **0.0%** (0/105) | 191,275 | 1,168 | **15.89 MB** |

`†` Reference `tidepool_trigrams` (`336,009`) and dual-write `graph v3` (`666,774`) had partial flat-extract proxy caching (`46–47/144` cached); all 7 matrix combos (`C1`–`C7`) ran with uncached isolated proxies (`0` cached flat calls). Fallback columns report **both** per-turn fallback calls (`upstream_ingest.chat_calls_flat_extract / turns_ingested`, which includes turns where fallback `LlmExtractor` returned zero facts) and persisted fallback rate (`used_fallback_count / tidepool_ingests`, which counts only turns that persisted ≥1 fact into Tidepool). On `C5`, 20 of the 25 LoCoMo fallback calls (`43.1%` per-turn) returned zero facts and were skipped before Tidepool ingest, leaving `5/37` (`13.5%`) persisted fallbacks.

#### Full matrix metrics: LoCoMo (58 turns, 20 QA pairs) & LongMemEval (144 turns, 12 QA pairs)

| Benchmark / Combo | J-score | Token F1 | Recall@10 | MRR | NDCG@10 | PG facts | Recall p50 | Median / Total egress | Ingest wall | Ingest LLM tok (unified + fallback flat) | Non-empty diag |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| LoCoMo · `C1_trigrams_tuned` | 56.00 | 0.1895 | 0.1888 | 0.6946 | 0.4516 | 75 | **2.86 ms** | 2,092 B / 41.9 KB | **148.3 s** | 179,577 (0 + 179,577) | 0 |
| LoCoMo · `C2_openai_flat_default` | 71.25 | 0.2584 | 0.2116 | 0.8750 | **0.5771** | 80 | 740.7 ms | 2,109 B / 41.9 KB | 208.9 s | 179,668 (0 + 179,668) | 0 |
| LoCoMo · `C3_openai_flat_tuned` | 65.25 | 0.2360 | 0.1841 | 0.8833 | 0.5733 | 78 | 756.0 ms | **2,082 B** / **41.7 KB** | 211.5 s | 178,353 (0 + 178,353) | 0 |
| LoCoMo · `C4_unified_gpt4omini_tuned` | 59.00 | 0.1874 | 0.3931 | 0.8171 | 0.5134 | 27 | 782.1 ms | 2,308 B / 45.3 KB | 174.2 s | 51,564 (51,564 + 0) | 17 |
| LoCoMo · `C5_unified_claude_haiku45` | **79.25** | **0.2927** | 0.2726 | **0.9333** | 0.5738 | 57 | 758.7 ms | 2,634 B / 52.2 KB | 289.3 s | 141,923 (68,765 + 73,158) | 32 |
| LoCoMo · `C6_unified_llama33_70b` | 67.50 | 0.2436 | 0.2295 | 0.8750 | 0.5486 | 63 | 741.5 ms | 2,282 B / 45.7 KB | 298.8 s | 70,495 (58,476 + 12,019) | 40 |
| LoCoMo · `C7_unified_gpt4omini_dense` | 65.00 | 0.2354 | **0.5046** | 0.7996 | 0.5335 | 19 | 773.6 ms | 2,496 B / 49.1 KB | 160.0 s | **50,888** (50,888 + 0) | 16 |
| LME · `C1_trigrams_tuned` | 77.08 | **0.2632** | 0.3125 | **1.0000** | **1.0000** | 623 | **3.54 ms** | 2,316 B / 29.7 KB | **154.8 s** | 496,743 (0 + 496,743) | 0 |
| LME · `C2_openai_flat_default` | 72.92 | 0.2158 | 0.2837 | **1.0000** | 0.9528 | 669 | 733.2 ms | **2,149 B** / **24.1 KB** | 236.5 s | 495,919 (0 + 495,919) | 0 |
| LME · `C3_openai_flat_tuned` | 85.42 | 0.2378 | 0.2927 | **1.0000** | 0.9470 | 634 | 721.6 ms | 2,324 B / 31.0 KB | 229.0 s | 495,385 (0 + 495,385) | 0 |
| LME · `C4_unified_gpt4omini_tuned` | **89.17** | 0.2431 | **0.4329** | **1.0000** | 0.9149 | 313 | 760.1 ms | 2,815 B / 36.7 KB | 233.0 s | **190,769** (190,769 + 0) | 102 |
| LME · `C5_unified_claude_haiku45` | 85.42 | 0.2369 | 0.3698 | **1.0000** | 0.9409 | 375 | 768.3 ms | 2,754 B / 35.0 KB | 271.8 s | 389,382 (252,710 + 136,672) | 95 |
| LME · `C6_unified_llama33_70b` | 75.83 | 0.2018 | 0.3456 | **1.0000** | 0.8580 | 329 | 749.3 ms | 2,842 B / 34.2 KB | 277.3 s | 223,574 (197,436 + 26,138) | 130 |
| LME · `C7_unified_gpt4omini_dense` | 67.08 | 0.2049 | 0.3441 | 0.9167 | 0.8347 | 305 | 763.9 ms | 2,658 B / 34.8 KB | 233.4 s | 191,275 (191,275 + 0) | 103 |

#### Key findings from the 7-combo matrix (`Explain the Number`)

1. **Unified 1-pass extraction (`C4` & `C5`) transformed graph performance, cost, and speed:**
   - On LongMemEval, `C4_unified_gpt4omini_tuned` jumped **`+31.25` points** over old dual-write `graph v3` (`57.92 -> 89.17`) and **`+13.34` points** over `baseline_pgvector` (`75.83 -> 89.17`), scoring `100.0` on `multi_session`, `100.0` on `single_session_assistant`, `100.0` on `single_session_user`, `95.0` on `knowledge_update`, `80.0` on `preference`, and `60.0` on `temporal`, while cutting ingest LLM tokens **`-61%` vs baseline** (`190,769` vs `492,148`), cutting ingest embeds **`-50%` vs dual-write** (`1,175` vs `2,363`), cutting disk **`-47%`** (`15.89 MB` vs `30.25 MB`), and hitting **`0.0%` fallback** (`0/106`).
   - Across **both** benchmarks combined, `C5_unified_claude_haiku45` ranked **#1 overall (`82.34` avg vs baseline `77.92`, `+4.42` pts)** (`79.25` LoCoMo, `85.42` LongMemEval) while using fewer total ingest LLM tokens than baseline (`-20%` on LoCoMo, `-21%` on LongMemEval).
   - **Why `C4` (`gpt-4o-mini`) trailed `C5` (`claude-haiku-4.5`) on LoCoMo (`59.0` vs `79.25`):** On casual chat turns, `gpt-4o-mini` over-filtered small talk (`27` facts extracted vs Haiku's `57` and baseline's `95`), whereas on LongMemEval's dense user-assistant turns `gpt-4o-mini` extracted `313` rich, lossless facts (`89.17`).
2. **4-stage pipeline tuning (`seeds`, `depth`, `budget`, `ranking`) had massive, measurable impact:**
   - **LongMemEval (`C3` vs `C2`):** Raising `seeds=3 -> 10`, `budget=512 -> 2048`, `depth=4 -> 1` jumped `openai_flat` by **`+12.50` points (`72.92 -> 85.42`)**, lifting `single_session_assistant` (`65.0 -> 100.0`) and `preference` (`52.5 -> 85.0`).
   - **Walk depth sweet spot (`depth = 2` vs `1` vs `4`):** Setting `depth = 1` (`C1`, `C3`) broke LoCoMo `multi_hop` (`90.0 -> 25.0`), whereas **`depth = 2`** (`C4`, `C5`, `C6`, `C7`) kept LoCoMo `multi_hop = 90.0` on **4/4 combos** while preventing `depth = 4` super-hub flooding on LongMemEval.
   - **Ranking (`hybrid` `C4` vs `dense` `C7`):** `hybrid` (BM25 + vector RRF) crushed `dense`-only on LongMemEval by **`+22.09` points (`89.17` vs `67.08`)** (`knowledge_update 95 vs 65`, `multi_session 100 vs 62.5`, `single_session_assistant 100 vs 60`), while `dense` gained `+6.0` on short paraphrased LoCoMo (`65.0` vs `59.0`). `hybrid` wins decisively overall (`74.09` vs `66.04` mean).
3. **Cross-model portability confirmed (`OpenAI` vs `Anthropic` vs `Meta Llama`):**
   - Compiling the minimal unified JSON contract deterministically in Rust produced **zero Tidepool `admit`/`link` compiler errors across all 40 sampled non-empty diagnostic entries** (out of `535` total non-empty diagnostic turns across `C4`–`C7`, where `sample_diagnostics` records the first 5 per run and `compile_unified_to_schema` structurally prevents duplicate labels, hex node-ID subjects, and self-edges) and **zero post-bootstrap encoder cache misses** across all three model families (`C4`, `C5`, `C6`).
   - Remaining model-dependent fallbacks were JSON parsing failures before compilation (not Tidepool L0 compiler rejections):
     - `anthropic/claude-haiku-4.5` (`C5`) triggered per-turn fallback calls on **`43.1%` (`25/58`) LoCoMo** (`13.5% = 5/37` persisted) and **`30.6%` (`44/144`) LME** (`29.1% = 39/134` persisted); sampled fallback errors were `5/5` `trailing characters` on LoCoMo and `3/5` `trailing characters` plus `2/5` `expected value at line 1 column 1` (leading non-JSON prose or empty output) on LME.
     - `meta-llama/llama-3.3-70b-instruct` (`C6`) triggered per-turn fallback calls on **`6.9%` (`4/58`) LoCoMo** (`8.7% = 4/46` persisted) and **`5.6%` (`8/144`) LME** (`5.8% = 8/139` persisted); sampled fallback errors were **`4/4` LoCoMo and `4/5` LME malformed JSON (`invalid type: string ":[{"`)**, plus **`1/5` LME** string `"null"` for `updates_prior_index`.
     - Extracting the first balanced `{...}` span addresses Claude's trailing/leading prose (though not empty responses), while Llama's malformed `":[{"` output requires a retry or stricter JSON-schema constraint in addition to accepting `"null"` in serde.
4. **Egress & disk tradeoff under `budget = 2048`:** Raising `budget` from `512` to `2048` increased median LongMemEval recall egress across all 6 tuned Tidepool combos to **`2,316–2,842 B`** (`C1` `2,316 B`, `C3` `2,324 B`, `C7` `2,658 B`, `C5` `2,754 B`, `C4` `2,815 B`, `C6` `2,842 B`), which is **`+7.8%` to `+32.2%`** above Tidepool's own `budget = 512` control `C2` (`2,149 B`, and old `graph v3` `1,785 B`), and **`+3.8%` to `+27.4%`** above PG baseline (`2,231 B`), because more full facts fit inside the higher budget, while disk usage on `C4` (`15.89 MB` = `110 KB/turn`) remained bounded by Tidepool's JSON vector storage (`TP-3`).
5. **Exact USD `$` ingest cost inverts the raw token ranking (live OpenRouter rates):** Pricing separate prompt and completion tokens from `tidepool-matrix-openrouter.json` against live OpenRouter rates (`openai/gpt-4o-mini` `$0.15/$0.60`, `anthropic/claude-haiku-4.5` `$1.00/$5.00`, `meta-llama/llama-3.3-70b-instruct` `$0.59/$0.79` per 1M tokens) reveals a stark cost-per-quality difference that raw token totals hid:

| Combo | Extractor model ($/1M in / out) | LoCoMo ingest LLM `$` (`$/1K turns`) | LongMemEval ingest LLM `$` (`$/1K turns`) | Relative LME `$` vs PG baseline |
| --- | --- | ---: | ---: | ---: |
| *Ref: `baseline_pgvector`* | `openai/gpt-4o-mini` (`$0.15 / $0.60`) | `$0.0274` (`$0.47`) | `$0.0808` (`$0.56`) | `1.00×` |
| `C1` / `C2` / `C3` (flat modes) | `openai/gpt-4o-mini` (`$0.15 / $0.60`) | `$0.0273–$0.0276` (`$0.47–$0.48`) | `$0.0809–$0.0814` (`$0.56`) | `1.00×` |
| **`C4` / `C7` (unified `gpt-4o-mini`)** | `openai/gpt-4o-mini` (`$0.15 / $0.60`) | **`$0.0082–$0.0085`** (**`$0.14–$0.15`**) | **`$0.0378–$0.0380`** (**`$0.26`**) | **`0.47×` (`-53%`)** |
| `C6` (unified `llama-3.3-70b`) | `meta-llama/llama-3.3-70b-instruct` (`$0.59 / $0.79`) | `$0.0371` (`$0.64`) | `$0.1257` (`$0.87`) | `1.56×` (`+56%`) |
| `C5` (unified `claude-haiku-4.5`) | `anthropic/claude-haiku-4.5` (`$1.00 / $5.00`) | `$0.1074` (`$1.85`) | `$0.4385` (`$3.05`) | **`5.43×` (`+443%`)** |

   - Even though `C5` used `-21%` fewer LongMemEval tokens than `baseline_pgvector`, its actual USD ingest cost was **`5.43×` higher than baseline** and **`11.6×` higher than `C4`**, while `C4` cut real USD ingest cost by **`-53%` on LongMemEval** and **`-68%` on LoCoMo** vs baseline. Every future model benchmark must therefore report live USD `$` cost (`$/run` and `$/1K turns`, including embedding cost) alongside accuracy, latency, egress, and disk.

### Fresh-Slate V2: 14-combo × 4-competitor-benchmark matrix (zero fallback, diagnostic retry, full graph ops, exact USD `$`)

To evaluate Tidepool without silent flat-extractor fallback masking graph behavior, and to benchmark directly against competitor suites identified in `Walrus Memory Market Competition + Features Parity - Comparison.pdf` (`mem0`, `Zep`, `Supermemory`, `Cognee`, `AWS AgentCore Memory`, `Google Memory Bank`), we ran a fresh-slate **56-run matrix (`14 combos × 4 benchmarks`)** via `services/server/benchmarks/run_tidepool_slate_v2.py` (`services/server/benchmarks/results/tidepool-slate-v2-openrouter.json`, **`0/0` HTTP and eval errors across all 56 runs**, **`0` post-bootstrap encoder cache misses**, total OpenRouter spend **`$7.914`** = `$7.010` ingest + `$0.904` answer/judge eval, measured live from OpenRouter `usage.cost`).

#### Datasets (447 turns, 56 QA pairs per combo)

| Benchmark | Competitors using it | Slice size | Categories tested |
| --- | --- | --- | --- |
| **LoCoMo** | `mem0`, `Supermemory`, `Zep`, `Cognee` | `58` turns, `20` QA (`conv-26` S1–S3) | `single_hop`, `multi_hop`, `temporal`, `open_domain` |
| **LongMemEval** | `Zep` (`63.8`), `Supermemory` (`85.4`), `mem0` | `144` turns, `12` QA (`2` per category) | `knowledge_update`, `multi_session`, `preference`, `single_session_assistant`, `single_session_user`, `temporal` |
| **ConvoMem** (`Salesforce/ConvoMem`) | `Supermemory` MemoryBench | `125` turns (`12` convs), `12` QA (`2` per category) | `changing_evidence`, `implicit_connection_evidence`, `user_evidence`, `assistant_facts_evidence`, `preference_evidence`, `abstention_evidence` |
| **HotpotQA Multi-Hop** (`distractor/val`) | `Cognee`, GraphRAG | `120` distractor Wikipedia paragraphs, `12` QA | `bridge` (`6`), `comparison` (`6`) |

#### Ranking, extraction & response pipeline configurations

- **Shared response pipeline (all 56 runs):** `embed_model = openai/text-embedding-3-small` (`1536`-dim, `$0.02/1M` tok), `recall_limit = 10`, `answer_model = openai/gpt-4o-mini` (`temperature = 0.0`, `max_tokens = 256`), `judge_model = openai/gpt-4o` (`temperature = 0.0`), isolated per-combo `local-llm-proxy.mjs` (`0` flat-extract proxy caching).
- **Ranking pipeline configs:**
  - `S01_baseline_pgvector`: Walrus Memory PG `pgvector` cosine (`TIDEPOOL_ENABLED=false`).
  - `S02_trigrams_default`: Tidepool `encoder = trigrams`, `ranking = hybrid`, `seeds = 3`, `depth = 4`, `budget = 512`, `TP-10` liveness guard, `TP-11` cosine tie-break, `TP-13` `[YYYY-MM-DD]` date prefix.
  - `S03`–`S06`, `S08`–`S14`: Tidepool `encoder = openai`, `ranking = hybrid` (BM25 + dense RRF), `seeds = 10`, `depth = 2`, `budget = 2048`, `TP-10`/`TP-11`/`TP-13` active.
  - `S07_rich_graph_gpt4omini_dense`: Tidepool `encoder = openai`, `ranking = dense` (vector-only ablation), `seeds = 10`, `depth = 2`, `budget = 2048`.
- **Extraction & safety ops policies (`S04`–`S14`):** `TIDEPOOL_ALLOW_FALLBACK=false` (zero silent fallback to flat `LlmExtractor`), `TIDEPOOL_EXTRACT_RETRIES=2` (up to 3 total attempts with exact parse/policy rejection feedback, matching Tidepool's Pi extension pattern), Pi-partial dangerous-op policy blocking `declare_kind`, `declare_floor`, `blob`, `same_as`, and unverified `supersedes` targets:
  - `unified` (`S04`): minimal 1-pass JSON (`facts` + `supersedes`/`qualifies`) compiled deterministically in Rust.
  - `rich_graph` (`S05`, `S07`–`S14`): full 1-pass LLM-derived graph (`entities`, temporally bounded `facts`, and all 12 non-destructive Tidepool edge kinds + guarded `supersedes` targeting verified `prior:<idx>` facts only) compiled deterministically in Rust.
  - `raw_l0` (`S06`): direct LLM-authored Tidepool L0 `{"ops": [...]}` validated by `validate_and_filter_raw_l0`.

#### Complete 14-combo × 4-benchmark leaderboard (sorted by 4-benchmark Avg J)

| Combo ID | Model (`$/1M` in/out) | Mode & Rank | **4B Avg J** | LoCoMo | LME | ConvoMem | HotpotQA | Ingest `$/1K turns` | 4B Ingest `$` | 4B Disk | Mean 4B Med Egress | Med p50 | Ret / Drop / FB | Edges | A/L Err |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`S13_rich_graph_gemini3_flash`** | `gemini-3-flash-preview` (`$0.50/$3.00`) | `rich_graph` · `hybrid` | **82.06** (**#1**) | **85.75** | 70.42 | 85.00 | 87.08 | `$2.88` | `$1.286` | 133.6 MB | 2,334 B | 735.0 ms | `3 / 0 / 0` | 2,368 | 3 |
| **`S03_openai_flat_tuned`** | `gpt-4o-mini` (`$0.15/$0.60`) | `flat` · `hybrid` | **81.73** (**#2**) | 70.25 | **86.25** | 85.00 | 85.42 | `$0.36` | `$0.161` | 63.0 MB | 2,190 B | 734.9 ms | `0 / 0 / 0` | 0 | 0 |
| **`S07_rich_graph_gpt4omini_dense`** | `gpt-4o-mini` (`$0.15/$0.60`) | `rich_graph` · `dense` | **81.71** (**#3**) | 81.00 | 67.92 | **94.58** | 83.33 | `$0.43` | `$0.194` | 102.3 MB | 2,356 B | 758.0 ms | `1 / 0 / 0` | 717 | 15 |
| **`S01_baseline_pgvector`** | `gpt-4o-mini` (`$0.15/$0.60`) | PG `cosine` | **81.44** | 68.25 | 75.00 | 92.08 | **90.42** | `$0.36` | `$0.160` | **0.0 MB** | 2,192 B | 744.1 ms† | `0 / 0 / 0` | 0 | 0 |
| `S14_rich_graph_claude_haiku45` | `claude-haiku-4.5` (`$1.00/$5.00`) | `rich_graph` · `hybrid` | 81.29 | 78.50 | 72.92 | 93.33 | 80.42 | `$5.57` | `$2.492` | 150.2 MB | 2,469 B | 740.5 ms | `3 / 0 / 0` | 2,267 | **0** |
| `S12_rich_graph_gpt41_mini` | `gpt-4.1-mini` (`$0.40/$1.60`) | `rich_graph` · `hybrid` | 81.29 | 84.75 | 74.58 | 80.83 | 85.00 | `$1.75` | `$0.783` | 145.9 MB | 2,608 B | 759.4 ms | `10 / 10 / 0` | 2,862 | 2 |
| **`S04_unified_gpt4omini_hybrid`** | `gpt-4o-mini` (`$0.15/$0.60`) | `unified` · `hybrid` | 79.31 | 68.50 | 77.50 | 85.42 | 85.83 | **`$0.28`** (**lowest**) | **`$0.124`** | 58.0 MB | 2,544 B | 732.8 ms | `0 / 0 / 0` | 139 | 2 |
| `S09_rich_graph_gpt41_nano` | `gpt-4.1-nano` (`$0.10/$0.40`) | `rich_graph` · `hybrid` | 79.00 | 72.25 | 75.83 | 90.42 | 77.50 | `$0.52` | `$0.233` | 140.8 MB | 2,372 B | 751.5 ms | `26 / 6 / 0` | 2,363 | 28 |
| `S10_rich_graph_gemini25_lite` | `gemini-2.5-flash-lite` (`$0.10/$0.40`) | `rich_graph` · `hybrid` | 77.23 | 69.75 | 67.92 | 85.83 | 85.42 | `$0.88` | `$0.394` | 137.7 MB | 2,148 B | 758.9 ms | `37 / 54 / 0` | 3,569 | 31 |
| `S05_rich_graph_gpt4omini_hybrid` | `gpt-4o-mini` (`$0.15/$0.60`) | `rich_graph` · `hybrid` | 77.21 | 73.00 | 62.92 | 89.17 | 83.75 | `$0.43` | `$0.192` | 101.9 MB | 2,450 B | 737.3 ms | `0 / 0 / 0` | 671 | 14 |
| `S06_raw_l0_gpt4omini_hybrid` | `gpt-4o-mini` (`$0.15/$0.60`) | `raw_l0` · `hybrid` | 75.29 | 73.25 | 60.42 | 92.08 | 75.42 | `$0.40` | `$0.179` | 78.3 MB | 2,155 B | 736.2 ms | `10 / 3 / 0` | 425 | 150 |
| `S11_rich_graph_deepseek_v32` | `deepseek-v3.2` (`$0.26/$0.38`) | `rich_graph` · `hybrid` | 75.19 | 69.50 | 68.33 | 85.83 | 77.08 | `$0.71` | `$0.317` | 67.0 MB | 2,410 B | 786.0 ms | `1 / 178* / 0` | 1,417 | 0 |
| `S02_trigrams_default` | `gpt-4o-mini` (`$0.15/$0.60`) | `trigrams` · `hybrid` | 71.23 | 62.00 | 75.00 | 77.50 | 70.42 | `$0.36` | `$0.160` | **11.7 MB** | **2,057 B** | **3.0 ms** | `0 / 0 / 0` | 0 | 0 |
| `S08_rich_graph_qwen3_235b` | `qwen3-235b-a22b-2507` (`$0.09/$0.55`) | `rich_graph` · `hybrid` | 69.84 | 74.75 | 64.17 | 74.17 | 66.25 | `$0.75` | `$0.334` | 85.9 MB | 2,599 B | 759.1 ms | `2 / 138* / 0` | 2,173 | 3 |

`†` `S01_baseline_pgvector` hit Walrus Memory's shared Redis query-embedding cache on LongMemEval (`9.8 ms`) from the aborted wave 1 warmup; its uncached recall p50 across LoCoMo (`784.4 ms`), ConvoMem (`735.2 ms`), and HotpotQA (`753.0 ms`) matched Tidepool `openai` (`~730–760 ms`), which is dominated by OpenRouter's embedding RTT.  
`*` In `sample_failures` (capped at the first `5` drops per benchmark run in `run_tidepool_slate_v2.py:423-424`), `100%` of sampled drops on `S08` (`138/447` total) and `S11` (`178/447` total) were `TidepoolService`'s `30 s` `reqwest` client timeout on slower OpenRouter providers (`error sending request for url`), NOT JSON syntax failures (`S12` had `10/447` total drops across both causes: `6/9` sampled drops were `30 s` timeouts and `3/9` were JSON errors). By contrast, `S10` `gemini-2.5-flash-lite` (`54/447` drops, `37` retries) failed genuine JSON generation (`no valid JSON object {...} found in output`), and `S06` `raw_l0` had `3` pre-commit drops (`NodeRef` enum typecheck failures on LoCoMo) plus `150` Tidepool compiler `admit` errors (`malformed: not a node id: "f0"/"f1"` and `duplicate label`).

#### Key Slate V2 findings (`Explain the Number` & model-quality scaling)

1. **Full graph utilization confirmed across all 13 allowed Tidepool edge kinds with zero silent fallback:** Balanced `{...}` extraction + 2 diagnostic retries eliminated fallback completely (`FB = 0` on all 11 graph combos) and drove `claude-haiku-4.5` (`S14`) from `43.1%/30.6%` fallback down to **`0` drops, `3` retries, `0` `admit`/`link` errors**, emitting `2,267` edges across all 13 kinds (`about: 927`, `refines: 370`, `grounds: 292`, `isa: 191`, `qualifies: 189`, `because: 96`, `action: 88`, `outcome: 64`, `supersedes: 25`, `contradicts: 12`, `chose: 6`, `question: 4`, `rejected: 3`). `gemini-3-flash` (`S13`) similarly emitted `2,368` edges across all 13 kinds with `0` drops and `3` retries.
2. **Model quality directly governs `rich_graph` accuracy (and deterministic Rust compilation beats raw L0):**
   - Holding the exact same `gpt-4o-mini` model and `10/2/2048/hybrid` pipeline constant: `S04` `unified` (`79.31` avg, `2` `admit`/`link` errors, `$0.28/1Kt`) > `S05` `rich_graph` (`77.21` avg, `14` errors, `$0.43/1Kt`) > `S06` `raw_l0` (`75.29` avg, **`150` `admit`/`link` errors**, `$0.40/1Kt`). Asking a weak/cheap model to author raw L0 IR directly degraded both compiler reliability and QA accuracy.
   - Upgrading the model inside `rich_graph` (`10/2/2048/hybrid`) climbed cleanly with model capability: `gpt-4o-mini` (`77.21`) -> `gpt-4.1-nano` (`79.00`) -> `gpt-4.1-mini` (`81.29`, LoCoMo `84.75`) & `claude-haiku-4.5` (`81.29`, ConvoMem `93.33`) -> **`gemini-3-flash-preview` (`82.06`, #1 overall, LoCoMo `85.75`, HotpotQA `87.08`)**.
3. **Why `rich_graph` crushed LoCoMo (`+13` to `+17.5` over PG) and ConvoMem (`94.58` #1) yet trailed `S03_openai_flat_tuned` (`86.25`) on LongMemEval (`62.9–75.8`):**
   - Forensic inspection of LongMemEval `2311e44b` (`"How many pages left in The Nightingale?"`) and `18dcd5a5` (`"How many mummies?"`) reveals two concrete mechanisms:
     - **Recall-window crowding under dense graphs (`2311e44b`):** `rich_graph` emitted `256–1,047` edges on LongMemEval (`2×` to `2.5×` more nodes/disk than flat/unified), causing the `depth = 2` walk to pack the `limit = 10` recall window with loosely connected `about`/`refines` neighbor facts (e.g., `"15,200 pages to reach 50-book goal"`) and push out `"currently on page 250"`, dropping `S05` to `25.0` and `S13` to `40.0` while `S03` flat and `S04` unified both scored `100.0`.
     - **Model-dependent detail retention (`18dcd5a5`):** `S05` (`gpt-4o-mini`) dropped `"4 mummies"` down to `"Mummies have AC 11 and HP 45"` (`35.0`), whereas `S13` (`gemini-3-flash`) preserved `"4 Mummies, 2 Construct Guardians, and 6 Skeletal Warriors"` (`100.0`).
   - Meanwhile, on **ConvoMem** (`S07` `94.58` vs PG `92.08`), `rich_graph` hit `100` on `changing_evidence`, `100` on `abstention_evidence`, `100` on `user_evidence`, `95` on `assistant_facts_evidence`, and `95` on `preference_evidence`.
4. **Pareto frontier (Accuracy vs USD `$` Cost vs Disk vs Latency, competitor readiness):**
   - **Best Overall Accuracy:** `S13_rich_graph_gemini3_flash` (**`82.06`** avg, `0` drops) at **`$2.88/1K turns`** (`8.0×` PG baseline `$`) and `133.6 MB` disk (`299 KB/turn`).
   - **Best Production Value (Tidepool):** `S03_openai_flat_tuned` (**`81.73`** avg, `#1` LongMemEval `86.25` on our 12-QA slice vs Supermemory's published full-dataset `85.4` and Zep's `63.8` — see slice-vs-full caveat below; `0` drops, `0` compiler errors) at **`$0.36/1K turns`** (`1.0×` PG baseline `$`, `8.0×` cheaper than Gemini 3 Flash, `15.5×` cheaper than Claude Haiku 4.5), `63.0 MB` disk (`141 KB/turn`).
   - **Best Value Graph:** `S07_rich_graph_gpt4omini_dense` (**`81.71`** avg, `#1` ConvoMem `94.58`, LoCoMo `81.00`, `#1` HotpotQA `R@10 0.824`, `0` drops) at **`$0.43/1K turns`** (`1.2×` PG baseline `$`), `102.3 MB` disk (`229 KB/turn`).
   - **Lowest Cost Overall:** `S04_unified_gpt4omini_hybrid` (`79.31` avg, `0` drops) at **`$0.28/1K turns`** LLM-only ingest cost (`-22%` cheaper than PG baseline `$0.36/1K turns`, before Walrus + Seal onchain storage cost; Section 11 benchmarks onchain WAL/SUI unit reductions separately from live USD spot prices), `58.0 MB` disk (`130 KB/turn`).
   - **Why Tidepool is NOT a drop-in win over `baseline_pgvector` (`81.44` avg, `$0.36/1Kt`, `0 B` extra disk) yet:** Across all 4 benchmarks, `S03` (`+0.29` pts) and `S13` (`+0.62` pts) edged out `baseline_pgvector` while paying `63–150 MB` of extra JSON-vector disk (`TP-3`), and `S01` PG still led HotpotQA (`90.42` vs `87.08`). Where Tidepool shines is **conversational memory + fact updates + provenance** (LoCoMo `+17.5` pts on `S13`, LongMemEval `+11.25` pts on `S03`, ConvoMem `+2.5` pts on `S07`). Raising the extractor HTTP timeout from `30 s` to `90 s` (to unblock `qwen3-235b` and `deepseek-v3.2`) and capping `about`-edge fanout during `depth = 2` walks (so `rich_graph` stops crowding LongMemEval's `limit = 10` window) are the two highest-leverage next steps alongside Tidepool's upstream `TP-3`/`TP-1`/`TP-4` blockers.

#### Side-by-side comparison vs market competitors (scores, features, and unit cost)

> **Scope caveat:** Published competitor scores below come from full-dataset evaluations (`reference_scores/locomo.yaml` arXiv:2504.19413 v2 and `reference_scores/longmemeval.yaml` MemoryBench / arXiv:2410.10813), while our Fresh-Slate V2 numbers come from our 447-turn / 56-QA stratified slices (LoCoMo `conv-26` S1–S3 `20` QA excluding `adversarial`; LongMemEval `12` QA `2`/category; ConvoMem `12` QA `2`/category; HotpotQA `12` QA). Direct rankings hold strictly within our slice; full-dataset sweeps are required before external marketing claims. Pricing and feature-parity figures come from `Walrus Memory Market Competition + Features Parity - Comparison.pdf`.

| System | LoCoMo J (single / multi / temp / open) | LongMemEval J | ConvoMem J | HotpotQA J | Fact updates + Hybrid + Graph | Crypto ownership / provenance | Unit write / storage cost |
| --- | --- | ---: | ---: | ---: | --- | --- | --- |
| **Walrus Memory + Tidepool `S13`** (`rich_graph`, `gemini-3-flash`) | **85.75** (`73.3 / 90.0 / 97.1 / 80.6`) | 70.42 | 85.00 | 87.08 | Yes · Yes · Yes (13 edge kinds) | Yes (Sui + Walrus + Seal) | `$2.88/1K` turns (LLM only; + Walrus in §11) |
| **Walrus Memory + Tidepool `S03`** (`flat`, `gpt-4o-mini`) | 70.25 (`73.3 / 25.0 / 80.0 / 66.7`) | **86.25** | 85.00 | 85.42 | Supersedes via PG · Yes · Flat | Yes (Sui + Walrus + Seal) | `$0.36/1K` turns (LLM only; + Walrus in §11) |
| **Walrus Memory + Tidepool `S07`** (`rich_graph` dense, `gpt-4o-mini`) | 81.00 (`75.0 / 90.0 / 75.0 / 86.7`) | 67.92 | **94.58** | 83.33 | Yes · Dense · Yes | Yes (Sui + Walrus + Seal) | `$0.43/1K` turns (LLM only; + Walrus in §11) |
| **Walrus Memory + Tidepool `S04`** (`unified`, `gpt-4o-mini`) | 68.50 (`46.7 / 90.0 / 77.1 / 66.7`) | 77.50 | 85.42 | 85.83 | Yes · Yes · Light | Yes (Sui + Walrus + Seal) | **`$0.28/1K` turns** (LLM only; `-22%` vs PG) |
| **Walrus Memory `S01` (`baseline_pgvector`)** | 68.25 (`56.7 / 90.0 / 71.4 / 67.2`) | 75.00 | 92.08 | **90.42** | Skip-only · Vector-only · No | Yes (Sui + Walrus + Seal) | `$0.36/1K` LLM; internal total `$11.30/1K` writes (`$0.0113`/write), `$0.0015`/rec/mo |
| *Walrus Memory prior full baseline (`5a92871d`)* | *68.5* (`67.3 / 56.7 / 45.8 / 71.5`, adv `82.4`) | *76.0* | — | — | Skip-only · Vector-only · No | Yes | Same as `S01` |
| **Supermemory** (published full) | — | **85.4** | MemoryBench suite | — | Yes (`isLatest`) · Yes · Yes | No (AES-256 at rest) | Pro `$19/mo` (`$20` credits); `$0.005/1K` tok top-up |
| **Zep** (published full) | — | 63.8 | — | — | Yes (`valid_at`/`invalid_at`) · Yes · Yes | No (non-crypto traceability) | Flex `$0.005/write` (`$5.00/1K` at 489 B median) |
| **mem0 (flat / graph)** (published full, arXiv:2504.19413 v2) | `67.1 / 51.2 / 55.5 / 72.9` (graph `65.7 / 47.2 / 58.1 / 75.7`) | *49.0* (LME paper baseline) | — | — | Dream updates · Yes · Custom tier | No (encrypted at rest) | Free `50K` adds/mo (BYOK) |
| **Cognee** | — | — | — | GraphRAG suite | Yes · Yes · Yes | No (opt-in AES, non-crypto provenance) | `$1/1M` tokens + `$5/workspace/mo` |
| **AWS AgentCore Memory** | — | — | — | — | Yes · Semantic/Episodic · No | No (KMS at rest) | `$0.75/1K` records/mo (`$0.00075`/rec vs our `$0.0015`), `$0.50/1K` reads |
| **Google Memory Bank** | — | — | — | — | Yes · Metadata/time · No | No (CMEK) | `$0.30/GiB-mo`, `$0.085/1M` writes, `$0.028/1M` reads (+ model tokens) |

- **Strategic read against the competitor PDF:** Every product gap cited against Walrus Memory in the comparison PDF (`fact updates`, `keyword/hybrid search`, `temporal knowledge graph`, and `source provenance`) is directly closed by Tidepool (`S13`, `S03`, `S07`, `S04`), while Walrus + Sui + Seal remains the **only** product in the table with cryptographic storage and onchain ownership. However, our current per-fact Walrus write cost (`$0.0113/write` = `2.26×` Zep Flex's `$0.005/write`, and `$0.0015/rec/mo` = `2.0×` AWS AgentCore's `$0.00075`) is an onchain storage bottleneck, NOT an LLM bottleneck (`$0.28–$0.43/1K turns`). Section 11 tests whether batching Tidepool journals into Seal-encrypted Walrus checkpoints eliminates that storage cost gap.

## 8. Local end-to-end reproduction guide

### Prerequisites

- Rust toolchain (`rustc 1.98.0` tested), Node.js 24+, Docker (OrbStack or Docker Desktop), and `sui` CLI (`1.80.1` tested) or `@mysten-incubation/devstack`.
- Local Tidepool checkout at `/Users/daniellam258/Developer/mysten/tidepool` (revision `d8c45b9`).

### Steps

1. Start local PostgreSQL 17 (`pgvector`) and Redis 7:

	```bash
	docker compose -f services/server/docker-compose.yml up -d
	```

2. Build the release relayer binary with Tidepool enabled:

	```bash
	cargo build --release --manifest-path services/server/Cargo.toml --features tidepool --bin memwal-server
	```

3. Boot an isolated local Sui network (or a `devstack` instance) and publish `services/contract`:

	```bash
	sui genesis -f --working-dir /tmp/memwal-sui-local
	sui start --network.config /tmp/memwal-sui-local
	```

	Publish a temporary copy of `services/contract` with `sui client test-publish --build-env testnet --pubfile-path /tmp/memwal-sui-local/pubfile.toml`, call `pin_allowlist_root` (0 expected imports) and `finalize_migration`, then call `create_account` and `add_delegate_key` for two owners and save `{ suiRpcUrl, packageId, registryId, ownerA, ownerB }` to `/tmp/memwal-sui-local/stack.json`. (For full local Walrus and Seal sidecar testing beyond `BENCHMARK_MODE`, boot a local Sui + Walrus + Seal stack via `@mysten-incubation/devstack`.)

4. Run the live E2E verification and 5-run 3-mode benchmark:

	```bash
	node services/server/scripts/tidepool-local-e2e.mjs \
		--stack /tmp/memwal-sui-local/stack.json \
		--bin services/server/target/release/memwal-server \
		--runs 5
	```

5. Run the real-dataset LoCoMo and LongMemEval 3-mode slices with local LM Studio (`nomic-embed`) + Ollama (`qwen2.5:7b`):

	```bash
	# Terminal 1: start the local OpenAI-compatible gateway (768->1536 padded nomic-embed + qwen2.5:7b)
	node services/server/scripts/local-llm-proxy.mjs --port 18080 --cache-flat-extract

	# Terminal 2: run LoCoMo (58 turns, 20 queries) and LongMemEval (144 turns, 12 queries)
	services/server/benchmarks/.venv/bin/python services/server/benchmarks/run_tidepool_local_eval.py \
		--benchmarks locomo --locomo-sessions 3 --out services/server/benchmarks/results/tidepool-locomo.json
	services/server/benchmarks/.venv/bin/python services/server/benchmarks/run_tidepool_local_eval.py \
		--benchmarks longmemeval --lme-per-cat 2 --out services/server/benchmarks/results/tidepool-longmemeval.json
	```

6. Run the Fresh-Slate V2 14-combo × 4-competitor-benchmark matrix on OpenRouter (LoCoMo, LongMemEval, ConvoMem, HotpotQA):

	```bash
	OPENROUTER_API_KEY="$OPENROUTER_API_KEY" \
	services/server/benchmarks/.venv/bin/python -u services/server/benchmarks/run_tidepool_slate_v2.py \
		--benchmarks locomo,longmemeval,convomem,hotpotqa \
		--parallel-combos 5 --conv-workers 4 --query-workers 4 --resume \
		--out services/server/benchmarks/results/tidepool-slate-v2-openrouter.json
	```

7. Run the Rust unit and HTTP handler tests directly:

	```bash
	cargo test --manifest-path services/server/Cargo.toml --features tidepool tidepool
	```

### What remains unverified

- Full-scale dataset sweeps (full LoCoMo `5,882` turns / `1,986` queries, full LongMemEval `10,960` turns / `500` queries, full ConvoMem, full HotpotQA validation) beyond our 447-turn / 56-QA stratified slices.
- Production `WalrusSealEngine` + Seal sidecar `POST /api/remember`, async `POST /api/analyze`, `jobs.rs` `job_id -> blob_id` reconciliation, and `POST /api/restore` against a live local `devstack` Walrus/Seal deployment (`BENCHMARK_MODE` bypassed Seal/Walrus).
- Large-namespace scaling (`1,000+` turns per namespace), where `TP-3` `TIDEPOOL_DATA_DIR` growth (`130` to `336 KB/turn` observed in Slate V2 across `unified`/`flat`/`rich_graph`) projects to `130` to `336 MB` per namespace.
- Re-testing slower OpenRouter models (`qwen3-235b`, `deepseek-v3.2`) after raising `TidepoolService`'s `30 s` `reqwest` client timeout to `90 s`, and capping `about`-edge walk fanout so `rich_graph` stops crowding LongMemEval's `limit = 10` recall window.
- Replacing local `/Users/daniellam258/Developer/mysten/tidepool` path dependencies in `services/server/Cargo.toml` with a git/registry dependency before merging to shared CI.

## 9. Model-specific Tidepool L0 schema quirks & follow-up checklist

Asking an LLM to directly author Tidepool's low-level compiler IR (`Schema` L0: `"op"` unions, unique `"as"` labels, `{"ref": ...}` vs `{"id": "<64-char-blake3-hex>"}`, `"cites"`, `"class"`, `deny_unknown_fields`) produces **model-dependent failure modes**. Fixing quirks one model at a time in `sanitize_schema_json` works for a spike, but switching to another model (Claude, Gemini, Llama, Mistral) risks hitting new L0 compiler rejections.

| Model tested | Observed L0 failure mode | Runtime impact | Spike mitigation in `extractor.rs` |
| --- | --- | --- | --- |
| Ollama `qwen2.5:7b` | Placed `valid`/`cites` at top level beside `ops` (`deny_unknown_fields`), invented `"class": "action"`, truncated JSON at `max_tokens: 1500`, timed out at `30 s` | `61.5%` (`88/143`) LongMemEval turns fell back to flat facts; `54/143` turns emitted compiler diagnostics | Strip unknown top-level keys, strip invalid `class` values, force `response_format: json_object`, bump `max_tokens` to `2048` |
| OpenRouter `openai/gpt-4o-mini` (run v1) | Passed `0%` parse fallback, but copied prior fact IDs into `"subject": {"id": "3aad9d53..."}` on new facts and truncated 64-char hex IDs to 42 chars | Rendered subjects as `3aad9d53` (hiding speaker `Caroline`/`Melanie` from answer LLM, e.g., `q-0088`), triggered `error [admit]: not a node id`, dropped LoCoMo `graph` to `60.5` vs baseline `80.0` | Forbid node-ID fact subjects in prompt, replace `{"id": ...}`/hex fact subjects with inferred speaker name in `sanitize_schema_json`, pass dated flat facts into prompt |
| OpenRouter `openai/gpt-4o-mini` (run v2) | Reused `"as": "Caroline"` / `"as": "Melanie"` across multiple fact ops in the same turn, and emitted self-referential edges (`from == to`) | `35/43` (`81.4%`) turns emitted non-empty diagnostics (including `error [admit]: duplicate label`, `error [link]` self-edges, and `proposal [resolve]`), dropping later facts like `"adoption agencies"`, `"charity race"`, and `"camping"` despite `Recall@10` doubling (`0.087 -> 0.184`); v3 dropped non-empty diagnostics to `25/43` (`proposal [resolve]` only in samples) and jumped J-score to `79.50` | Deduplicate repeated `"as"` labels (`{label}_{idx}`) and drop `from == to` self-edges in `sanitize_schema_json` |
| `anthropic/claude-haiku-4.5` (unified 1-pass, `C5`) | Appended prose after closing `}` (`trailing characters`, `5/5` LoCoMo & `3/5` LME samples) or emitted leading non-JSON / empty output (`expected value at line 1 column 1`, `2/5` LME samples) despite `response_format: json_object` | Per-turn fallback: `43.1%` (`25/58`) LoCoMo / `30.6%` (`44/144`) LME (`13.5%` = `5/37` / `29.1%` = `39/134` persisted); still won **#1 overall (`82.34` avg J)** with zero `admit`/`link` errors in sampled diagnostics | Follow-up: extract balanced `{...}` JSON span before `serde_json::from_str` and retry on empty output |
| `meta-llama/llama-3.3-70b-instruct` (unified 1-pass, `C6`) | Predominantly malformed JSON syntax (`invalid type: string ":[{"`, `4/4` LoCoMo & `4/5` LME samples) and occasionally string `"null"` instead of JSON `null` for `updates_prior_index` (`1/5` LME samples) | Per-turn fallback: `6.9%` (`4/58`) LoCoMo / `5.6%` (`8/144`) LME (`8.7%` = `4/46` / `5.8%` = `8/139` persisted); `67.50` LoCoMo / `75.83` LME with zero `admit`/`link` errors in sampled diagnostics | Follow-up: strict JSON-schema / retry on malformed syntax plus custom serde deserializer treating `"null"` / `""` as `None` |

### Architectural analysis: fallback masking, why Pi restricts ops, and LLM-derived full graph schemas

1. **Why silent fallback to flat `LlmExtractor` distorts graph evaluation:** Falling back to Walrus Memory's flat extractor (`C5` fell back on `43.1%` of LoCoMo turns and `30.6%` of LongMemEval turns) mixes flat-fact recall with graph recall, hiding how fully utilizing Tidepool's graph model actually affects retrieval quality. Instead of silent fallback, the right pattern is **bounded retry with the exact parse or compiler rejection diagnostic** (matching Tidepool's own Pi extension at `integrations/pi/tidepool.ts:1165-1236`, which retries once with the rejection message and drops failed turns rather than falling back to opaque prose).
2. **Why Tidepool's Pi coding-agent example (`integrations/pi/tidepool.ts`) allows only `entity` and `fact` ops:** Inspecting `integrations/pi/tidepool.ts:82-85,166-168,218-221,1152-1154`, `docs/pi.md:72`, `docs/evaluation.md:100`, and `crates/tidepool-schema/src/lib.rs:29-37,189-204` clarifies why Pi blocks the other 4 ops in Tidepool L0:
   - **`declare_kind` and `declare_floor`** are host-only trust acts (`tidepool-schema/src/lib.rs:189,198`); letting an extraction LLM invent destructive edge kinds (`destroys: true`) or lower IFC floors would violate Tidepool's security lattice.
   - **`blob`** is redundant because the host already retains each raw source turn as a cited `TranscriptSpan`; permitting model-emitted `blob` ops lets the model dump unstructured prose instead of atomic mutable facts.
   - **`edge`** is blocked in Pi (and ForgetEval's structurer) primarily as a conservative guard against accidental retirements (`supersedes` on the wrong node ID) and compiler `link` errors on cross-turn references.
   - **Tradeoff:** Blocking `edge` prevents the LLM from using Tidepool's core semantic graph edge types. Tidepool's own MCP `observe` tool (`crates/tidepool/src/mcp.rs:222`) and live extractor benchmark (`docs/evaluation.md:46-90`, `demo/sessions/extractor.json`) expose all **14 edge kinds** (`about`, `isa`, `qualifies`, `contradicts`, `refines`, `grounds`, `because`, `supersedes`, `same_as`, `question`, `chose`, `rejected`, `action`, `outcome`), and our `UnifiedExtraction` (`C4`–`C7`) only used `supersedes` and `qualifies`.
3. **Deriving the full schema contract via the LLM (model-quality dependent):** Letting the LLM derive richer graph structures (entities, atomic facts, temporal `valid` bounds, and all 14 Tidepool edge kinds while still blocking host-only `declare_kind`/`declare_floor` and redundant `blob`) is the right path to measure Tidepool's true graph ceiling. Because both syntax validity and semantic edge quality depend strongly on model capability, this must be evaluated with **zero silent fallback + diagnostic retry** across multiple model tiers priced in exact **USD `$`**, so we can see where higher-capability models justify their dollar cost over cheap fast models.

### Follow-up checklist (post-spike hardening)

- [x] **Unify extraction when Tidepool is active (eliminate redundant dual LLM call):** Implemented `TIDEPOOL_UNIFIED_EXTRACT=true` (`extract_unified` + `commit_unified` in `service.rs` and `routes/analyze.rs`), cutting LongMemEval ingest LLM tokens `-61%` vs baseline on `C4` and jumping LongMemEval J-score from `57.92 -> 89.17`.
- [x] **Decouple LLM extraction from Tidepool L0 IR (permanent fix for `TP-6` model fragility):** Implemented `UnifiedExtraction` + deterministic `compile_unified_to_schema` in `extractor.rs`, eliminating Tidepool `admit`/`link` compiler errors across all 40 sampled non-empty diagnostic entries (out of 535 total across `C4`–`C7`) and structurally preventing duplicate labels, hex subjects, and self-edges across OpenAI, Anthropic, and Meta Llama.
- [x] **Tune Tidepool recall pipeline & benchmark the missing 4th cell (`tidepool_openai_flat`):** Exposed `TIDEPOOL_DEFAULT_SEEDS` and benchmarked all 7 matrix combos (`C1`–`C7`), identifying `seeds=10, depth=2, budget=2048, ranking=hybrid` as the sweet spot (`+12.5` on LongMemEval `openai_flat`, `+31.25` on unified graph, `+22.09` `hybrid` over `dense`).
- [x] **Replace silent fallback with diagnostic retry & full-graph schema mode:** Implemented `TIDEPOOL_ALLOW_FALLBACK=false`, `TIDEPOOL_EXTRACT_RETRIES=2`, balanced `{...}` JSON extraction, `"null"` serde tolerance, and `TIDEPOOL_EXTRACT_MODE={unified,rich_graph,raw_l0}` enforcing the Pi-partial dangerous-op guard (blocking `declare_kind`, `declare_floor`, `blob`, `same_as`, and unverified `supersedes` targets). Verified zero fallback (`FB = 0`) across all 11 graph combos in Slate V2.
- [x] **Expand multi-model benchmark with exact USD `$` cost accounting:** Captured live OpenRouter `usage.cost` across 6 model families (`qwen3-235b`, `gpt-4.1-nano`, `gemini-2.5-flash-lite`, `gpt-4o-mini`, `deepseek-v3.2`, `gpt-4.1-mini`, `gemini-3-flash-preview`, `claude-haiku-4.5`) in `local-llm-proxy.mjs` and `run_tidepool_slate_v2.py` (`$0.28` to `$5.57` per 1K turns).
- [x] **Add additional competitor benchmarks:** Added `Salesforce/ConvoMem` (all 6 Supermemory MemoryBench categories) and `HotpotQA` distractor multi-hop (Cognee/GraphRAG) alongside LoCoMo and LongMemEval, completing all 56 fresh-slate runs with `0/0` HTTP/eval errors.
- [ ] **Raise extractor HTTP timeout (`30 s -> 90 s`) & cap `about`-edge walk fanout:** Unblock slow OpenRouter providers (`qwen3-235b` `138` timeout drops, `deepseek-v3.2` `178` timeout drops) and stop `rich_graph`'s high-degree `about` edges from crowding LongMemEval's `limit = 10` recall window.
- [ ] **Model-switching regression test:** Add a golden-output unit test suite in `services/server/src/tidepool/extractor.rs` verifying zero parse/compiler errors across representative outputs from OpenAI, Anthropic, Gemini, DeepSeek, Qwen, and Llama before switching extractor models in production.
- [x] **Upstream Tidepool fixes:** Opened 10 stacked, zero-conflict PRs on `MystenLabs/tidepool` across three disjoint chains (`fmt`, `clippy -D warnings`, and `cargo test --workspace` passing on all 10): Chain A (`#20` `TP-10` -> `#25` `TP-11` -> `#27` `TP-13`), Chain B (`#21` `TP-1`/`TP-12` -> `#26` `TP-3`/`TP-9` -> `#28` `TP-4`, and `#29` `TP-5` + Brain bytes), Chain C (`#22` `TP-6`, `#23` `TP-7`, `#24` `TP-8`). `TP-2` compartments deferred pending Product collaboration decision.

## 10. Journey log

Full append-only decision trail with evidence pointers is kept locally in `decisions.tsv` (excluded from git via `.git/info/exclude`).

- **2026-12-18 (Architecture):** Selected Shape B (embedded Tidepool crates behind optional `tidepool` Cargo feature) to preserve client SDKs and relayer APIs with zero Tidepool core edits. Confirmed `internal/reference/` avoids Mintlify public docs import.
- **2026-12-18 (Unit 1, `852f319f`):** Built `services/server/src/tidepool/` (`13/13` tests green). Uncovered undeclared-predicate `Secret` floor (TP-8), `Channel` requirement for `Trusted` writes, `render::full` debug-quote formatting (TP-1), `flush_every = 64` cache replay hazard (TP-9), shared-entity safety on `forget_by_blob_id`, and `Query::text` depth 3 vs documented 4.
- **2026-12-18 (Daemon DX smoke check):** Verified live `tidepool serve` marks newly recorded spans `already` in the session window (`delivered: []` on the first recall), confirming ADR-005.
- **2026-12-18 (Unit 2, `ed163bb3`):** Wired `analyze`, `remember`, `remember_bulk`, `recall`, `ask`, `forget`, and `restore` (`16 lib + 19 bin` tests green). Uncovered missing `Encoder: Sync` supertrait (TP-12), async `job_id` vs `blob_id` timing, and `POST /api/remember/manual` plaintext absence.
- **2026-12-18 (Unit 3, live E2E + benchmark):** Booted isolated local Sui 1.80.1 with published `services/contract` and two onchain `MemWalAccount`s. Caught and fixed stateless `prior_facts` missing recent live `Fact` nodes (ADR-006), discovered real Tidepool core bug TP-10 (`from_spans` resurrecting retired facts in `recall.rs:167-177`), caught our own OpenAI stub `find` vs `findLast` bug via `benchmark-checklist` output inspection, and measured TP-11 (`relevance = 1.0` seed tie-breaking) plus TP-3/TP-9 `460.7 KB` `graph.json` flush overhead across 5 interleaved runs (`11/11` E2E passed, `0` errors).
- **2026-12-18 (Real LoCoMo & LongMemEval slices + trail audit):** Ran real LoCoMo (`58` turns, `20` queries) and LongMemEval (`144` turns, `12` queries across all 6 categories) across all 3 modes with LM Studio `nomic-embed` (768->1536 zero-padded) and Ollama `qwen2.5:7b` (`0` HTTP/server errors, `1` unjudged query on LME baseline `577d4d32`). Empirical results exposed `TP-13` (`render::full` omitting `valid.from` on LoCoMo `q-0000`), quantified `TP-6` (`61.5%` 7B schema fallback on LongMemEval), quantified compiler diagnostics (`54/143` turns with undeclared-predicate `TP-8` warnings and malformed-class errors), and measured `TIDEPOOL_DATA_DIR` growth (`3.17 MB` for 58 turns, `20.76 MB` for 144 turns) alongside recall speed (`5.5×–8.5×` faster for trigrams, `22%–32%` faster for graph) and HTTP egress savings (`-12%` to `-14%` for graph). Independent trail audit caught a `[:60]` namespace-truncation collision between `2311e44b` and `2311e44b_abs` in `tidepool_openai_graph` (which explained `363 = 11 × 33` bootstrap misses with `0` actual post-bootstrap misses and `18` uncached flat-extract calls); fixed in `run_tidepool_local_eval.py` and documented cleanly.
- **2026-12-20 (Wrapper hardening + `20/20` synthetic + OpenRouter cloud LoCoMo & LongMemEval + trail audit):** Implemented four production wrapper fixes in `extractor.rs` and `service.rs` (`"user"` subject alias, `TP-11` cosine tie-breaking, `TP-13` `[YYYY-MM-DD]` `valid.from` prefixing, and `sanitize_schema_json` + dated-fact pass-through). Synthetic 5-run benchmark jumped to `20/20 (100.0%)` for `tidepool_openai_graph` (`-29.6%` total egress) and cut `tidepool_trigrams` egress `-7.9%`. Ran OpenRouter cloud benchmarks (`openai/text-embedding-3-small`, `openai/gpt-4o-mini`, `openai/gpt-4o` judge, `0` errors; partial flat-extract cache hits noted): LoCoMo `baseline 80.0`, `trigrams 64.25` (`3.91 ms`), `graph` climbed `60.50 -> 59.75 -> 79.50` after fixing `gpt-4o-mini`'s `3aad9d53` node-ID subject and duplicate-`"as"` L0 quirks (`temporal 90.71` vs `82.14`, `F1 0.3043` vs `0.3013`, `egress 1,998 B` vs `2,013 B`, `3.99 MB` disk). LongMemEval (zero namespace collisions, `12` stores): `baseline 75.83` (matching `5a92871d`'s `76.0`), `trigrams 81.25` (`+5.42` over baseline via `1903aded` verbatim `TranscriptSpan` provenance + `18dcd5a5` flat-extraction variance, `3.47 ms` recall), `graph 57.92` (`-20.0%` median / `-7.8%` total egress, `30.25 MB` disk, `3.0%` fallback, `0` post-bootstrap misses; hurt by lossy triple compression `User caught 7` on `10e09553` and detached `440 pages` on `multi_session`). Logged Section 9 model-quirk checklist and verified via trail audit.
- **2026-12-20 (Unified 1-pass extractor + 7-combo parallel OpenRouter matrix + trail audit):** Built `TIDEPOOL_UNIFIED_EXTRACT` (`extract_unified` + deterministic `compile_unified_to_schema` + `commit_unified`) and `TIDEPOOL_DEFAULT_SEEDS`, eliminating the redundant Walrus `LlmExtractor` call in Tidepool unified mode. Ran all 7 new/affected Tidepool combos (`C1`–`C7`) in parallel (`20m 3s` runner stdout wall time with `--parallel-combos 3 --conv-workers 4 --query-workers 4`, `0` errors, `0` post-bootstrap cache misses) across OpenAI `gpt-4o-mini`, Anthropic `claude-haiku-4.5`, and Meta `llama-3.3-70b-instruct`: `C4_unified_gpt4omini_tuned` (`seeds=10, depth=2, budget=2048, hybrid`) hit **`89.17`** on LongMemEval (`+31.25` over old dual-write graph, `+13.34` over baseline, `-61%` LLM tokens vs baseline, `0.0%` fallback, `15.89 MB` disk); `C5_unified_claude_haiku45` won **#1 combined 2-benchmark average (`82.34` vs baseline `77.92`)** (`79.25` LoCoMo, `85.42` LongMemEval, with `43.1%` LoCoMo / `30.6%` LME per-turn fallback calls from trailing/leading prose or empty responses); `C3_openai_flat_tuned` beat `C2` default by `+12.5` on LongMemEval (`85.42` vs `72.92`); and `hybrid` (`C4`) beat `dense` (`C7`) by `+22.09` on LongMemEval (`89.17` vs `67.08`). Trail audit caught the distinction between persisted vs per-turn fallback rates on `C5`, malformed `":[{"` JSON as the main `C6` failure mode, the `40/535` sampled-diagnostics qualifier, and the full `budget = 2048` egress range (`2,316–2,842 B`); all corrected and verified.
- **2026-12-20 (Fresh-Slate V2: 14 combos × 4 competitor benchmarks, zero fallback, diagnostic retry, full graph ops, exact USD `$`):** Implemented `TIDEPOOL_ALLOW_FALLBACK=false`, `TIDEPOOL_EXTRACT_RETRIES=2`, balanced `{...}` extraction, `"null"` tolerance, and `TIDEPOOL_EXTRACT_MODE={unified,rich_graph,raw_l0}` enforcing the Pi-partial dangerous-op filter (blocking `declare_kind`, `declare_floor`, `blob`, `same_as`, and unverified `supersedes`), plus live OpenRouter `usage.cost` USD accounting in `local-llm-proxy.mjs`. Added `Salesforce/ConvoMem` (6 Supermemory MemoryBench categories) and `HotpotQA` distractor multi-hop (Cognee/GraphRAG) alongside LoCoMo and LongMemEval (`447` turns, `56` QA per combo) and ran all 56 fresh runs (`0/0` HTTP/eval errors, `0` post-bootstrap cache misses, `$7.914` total OpenRouter spend): `S13_rich_graph_gemini3_flash` won **#1 overall (`82.06` 4B avg, `#1` LoCoMo `85.75`, HotpotQA `87.08`, `0` drops, `2,368` edges, `$2.88/1K turns`)**; `S03_openai_flat_tuned` ranked **#2 (`81.73` avg, `#1` LME `86.25`, `$0.36/1K turns`, `63.0 MB`)**; `S07_rich_graph_gpt4omini_dense` ranked **#3 (`81.71` avg, `#1` ConvoMem `94.58`, LoCoMo `81.00`, `$0.43/1K turns`)**; `S01_baseline_pgvector` scored `81.44` (`#1` HotpotQA `90.42`, `$0.36/1K turns`, `0 B` Tidepool disk); `S14_rich_graph_claude_haiku45` (`81.29`, `$5.57/1Kt`) hit `0` drops and `0` `admit`/`link` errors; `S04_unified_gpt4omini_hybrid` (`79.31`) was cheapest overall at **`$0.28/1K turns`** (`-22%` vs baseline); `S06_raw_l0` (`75.29`, `150` `admit`/`link` errors) proved deterministic Rust compilation beats raw L0; and failure forensics isolated `30 s` `reqwest` client timeouts on `qwen3-235b` (`138` drops) and `deepseek-v3.2` (`178` drops) vs genuine JSON failures on `gemini-2.5-flash-lite` (`54` drops).
- **2026-12-21 (Walrus × Tidepool live local devstack speed & cost benchmark, `SuiGrpcClient`, Codex Astra 6.3 audit):** Booted full local `@mysten-incubation/devstack@0.9.0` (Sui gRPC, 4-node 100-shard Walrus `testnet-v1.49.1`, local Seal key server, published `memwal` Move package) and ran `bench-walrus-tidepool.ts` (`266.77 s`, `0` errors, all downloaded bytes direct + aggregator SHA-256 verified, all 9 gzip checkpoints verified via fresh-directory Rust `Store::open_with` cold restore). Discovered via Codex Astra 6.3 review that Tidepool checkpoints must bundle the 64-byte hex `key` (32-byte keyed-BLAKE3 `AddressKey`) + `config.json` alongside `journal.jsonl` for fresh-directory replay. Proved onchain why per-fact Walrus Memory is expensive (`292 B` fact -> `663.4 KB` minimum RedStuff encoded floor, `6 FROST` WAL + `0.005075 SUI` gas + `4,527.8 ms` p50 per fact) and how batched Tidepool checkpoints cut WAL `-84.62%` to `-99.65%` (`-96.15%` to `-99.65%` for `journal_gzip`), cut SUI gas `-96.15%` to `-99.93%`, hydrate a full 500-turn (`1,974`-node) graph in `147.6–217.4 ms` via aggregator (`219.6–537.5 ms` direct), and break even vs `fetch_batch(10)` (`133.2 ms` agg / `619.5 ms` direct) in `1–2` queries.
- **2026-12-21 (All 4 Walrus × Tidepool use cases implemented in `memwal-server`, hardened via Codex Astra 6.3 audit, & proven live E2E):** Built `transport.rs`, `registry.rs`, `checkpoint.rs`, `compact.rs` (coordinator) in parallel with `provenance.rs` and `brain.rs` (Codex Astra 6.3 Orca worker `ctx_1eb58b300c45`), registered Postgres migrations `033_tidepool_walrus.sql`, `034_tidepool_checkpoint_generation.sql`, `035_tidepool_namespace_epochs.sql`, and `036_tidepool_provenance_ciphertext_bytes.sql`, wired 8 authenticated HTTP routes (`routes/tidepool_walrus.rs`) plus stateless cold auto-hydration in `routes/recall.rs`. Hardened across Codex Astra 6.3 audit passes (`42/42` lib + `45/45` bin tests green including live-Postgres lineage CAS, durable `reset_epoch` fencing, cross-pod warm invalidation, real paused-upload/delayed-embedding regressions, and end-to-end storage quota enforcement across all four paid Walrus write routes, default non-Tidepool build clean). Verified all 4 use cases live against real release `memwal-server` + local devstack (`e2e-memwal-server-walrus.ts`, `23.12 s`, `0` errors).
- **2026-12-21 (Automatic background checkpointing `739062d2`, Codex Astra 6.3 live E2E audit + hardening `0e7e5785`, 10 stacked Tidepool PRs `#20`–`#29`, 5-page Notion team report, ELI5 explainer video):** Shipped `scheduler.rs` (`48/48` lib + `51/51` bin tests green). Codex Astra 6.3 (`ctx_65c014c66832`) verified turn-threshold auto-checkpoint, idle timeout, `SIGTERM` shutdown flush, cold auto-hydration, `402` quota rejection, and `503` `WRITES_PAUSED` on live local Sui/Seal/Walrus/Postgres/Redis, and surfaced 3 concurrency/edge bugs fixed in `0e7e5785` (cold-write auto-hydration + conflict guard, single-statement MVCC snapshot in `admit_storage_reservations`, `consume_dirty_turns` inside `same_store`, and `0/0` SIGTERM flush). Opened 10 stacked upstream PRs on `MystenLabs/tidepool` (`#20`–`#29`) from clean worktrees under `/Users/daniellam258/Developer/mysten/tidepool-worktrees/`. Published the executive root Notion report (`https://app.notion.com/p/43d6d9dcb4e980e68c27f6bbe6733eca`) plus 4 team deep-dive sub-pages (Engineering, Benchmarks, Product & Security, Tidepool Core). Installed `ai-video-maker` MCP and rendered the 80-second `1920×1080` ELI5 explainer video (`/Users/daniellam258/Movies/AI Video Maker/projects/walrus-memory-tidepool-eli5/videos/creative-80/out/walrus-memory-tidepool-eli5-creative-80.mp4`).

## 11. Meaningful Walrus × Tidepool architecture, ownership split, and speed/cost benchmark plan

### Reality check on Shape B today

In the Shape B prototype, Walrus is only used by Walrus Memory's pre-existing `WalrusSealEngine` uploading individual Seal-encrypted flat facts as blobs while Tidepool writes a local `walrus_refs.jsonl` sidecar pointing back to those IDs. Tidepool itself never reads from or writes to Walrus, and Walrus is **not** a fit for hot interactive graph walks or mutable per-turn vector queries (those must run in RAM inside a local client, self-hosted node, or Nautilus TEE).

### Where Walrus + Sui + Seal meaningfully upgrade Tidepool (and where each piece should live)

Keep Tidepool **chain- and storage-agnostic** (pure engine traits and byte-level APIs), and implement all Walrus, Seal, Sui, Quilt, gas-pool, and epoch lifecycle logic inside **Walrus Memory**.

| Capability | Owned by **Tidepool** (chain-agnostic seam) | Owned by **Walrus Memory** (Walrus + Sui + Seal) | Concrete value unlocked |
| --- | --- | --- | --- |
| **1. Encrypted journal checkpoints & hydration (`TP-3`)** *(proposed post-spike evolution superseding ADR-003 per-fact blobs)* | Add a pluggable byte-level `JournalStorage` trait (`tidepool-memory/src/persist.rs`), incremental journal-segment export (`JournalPos` ranges), and a compact binary vector cache (`f16`/`f32` instead of 16 KB JSON arrays). | Implement `WalrusJournalStorage`: batch `journal.jsonl` + Tidepool's 64-byte `key` (`AddressKey`, required for fresh-directory address verification in `persist.rs:172-175,196`) + `config.json` segments/checkpoints (or Walrus Quilts), Seal-encrypt them, upload to Walrus, anchor `(checkpoint_blob_id, head_pos, head_hash)` on Sui `MemWalAccount`, and hydrate stateless relayer pods, TEE enclaves, or local clients on cold start. | Eliminates stranded local relayer disk, gives users portable Seal-encrypted ownership of their full knowledge graph (entities, edges, valid time, retirements), and slashes Walrus writes from `~2.8–5` blobs/turn down to `1` batched checkpoint blob per N turns or session close. |
| **2. Heavy provenance `Blob` offloading (`TP-7`)** | Allow `Node::Blob` (`transcript_span`, `file`, `tool_output`, `image`) to carry an opaque `external_ref` (`uri`/`blob_id` + content hash) plus optional short preview text instead of inlining full raw payloads into `journal.jsonl`. | Upload heavy raw evidence as Seal-encrypted Walrus blobs, pass `walrus://<blob_id>` into Tidepool, and lazily fetch + Seal-decrypt from Walrus only when a user inspects provenance or runs restore. | Keeps Tidepool's hot journal and RAM footprint small while providing cryptographic provenance on Walrus (a gap Zep and Cognee do not cover). |
| **3. Shared / published Brains (`tidepool-brain`)** | Expose byte-slice `offer_bytes` / `accept_bytes` alongside existing file-based `write_new` (`crates/tidepool-brain/src/lib.rs:48`). | Seal-encrypt exported `Bundle` bytes, upload to Walrus, gate access with Sui allowlists/Seal policies, and expose publish/import endpoints for cross-agent or team memory packs. | Turns Tidepool's local file-based Brain bundles into decentralized, encrypted, access-controlled (or monetizable) shared knowledge packs. |
| **4. Hard deletion / compaction (`TP-4`)** | Add logical journal compaction in `tidepool-memory` that emits a fresh compacted snapshot omitting pruned/retired payloads. | Upload the new Seal-encrypted compacted snapshot to Walrus, update the Sui checkpoint pointer, and handle deletable-blob deletion / epoch expiry. Note: `access_counter_version` rotation (`account.move:1124-1133`) is **forward-only** (it blocks removed delegates from decrypting future checkpoints, not historical blobs already written under an earlier counter; retroactive removal requires deleting deletable blobs or epoch expiry). | Aligns Tidepool's append-only journal with Walrus Memory's `security_delete.rs` compliance requirements without overstating Seal key-rotation guarantees. |

### Live local devstack benchmark: Walrus-in-the-loop speed, bytes, and onchain WAL/SUI cost

Executed against a live local `@mysten-incubation/devstack@0.9.0` stack (`services/server/scripts/walrus-tidepool-bench/devstack.config.ts`) running **Sui localnet via `SuiGrpcClient` (`@mysten/sui/grpc`, zero deprecated JSON-RPC)**, a **4-node / 100-shard Walrus cluster (`testnet-v1.49.1`, `upload-relay` + `aggregator` + direct storage nodes, `storage_price = 5 FROST/unit`, `write_price = 1 FROST/unit`, `epochs = 1`)**, a **local Seal key server (`local-keygen`)**, and the **published `services/contract` `memwal` Move package** (`memwal::account::seal_approve` 3-arg policy with live `access_counter_version` read from chain). Fixtures (`10`–`500` turns, `1536`-dim normalized deterministic PRNG vectors with realistic float entropy, IEEE-754 binary16 `f16` export) were generated by `services/server/examples/tidepool_storage_fixtures.rs` and benchmarked by `services/server/scripts/walrus-tidepool-bench/bench-walrus-tidepool.ts` (`services/server/benchmarks/results/walrus-tidepool-devstack-bench.json`, **`266.77 s` total, `0` errors**; direct + aggregator SHA-256 roundtrip verified on all `9` gzip checkpoints in Test 2, all `10` fact blobs × `5` iterations in Test 3, and all `5` raw heavy payloads in Test 4, while raw checkpoints and gzip heavy uploads were write-verified only).

> **Architectural gotcha verified live:** Tidepool stores a 32-byte keyed-BLAKE3 `AddressKey` (`id.rs:63`, persisted as `64` hex characters in `key`) and `config.json` (`272 B`) alongside `journal.jsonl` (`persist.rs:172-175,196`). Replaying `journal.jsonl` into a fresh empty directory without `key` generates a different address key and fails node-address verification. Every checkpoint encoding below bundles `key` + `config.json` + `journal.jsonl` (+ optional vectors) inside the Seal-encrypted blob, and all `9` gzip checkpoints at `50`/`200`/`500` turns are proven via real unpack + fresh-directory Rust `Store::open_with` + live hybrid recall in Test 2.

#### Test 1: Write-path latency, storage amplification, and exact onchain WAL/SUI cost

**Baseline — Existing Walrus Memory per-fact blobs (`30` real extracted facts, `1` Seal encrypt + `1` Walrus upload + `2` Sui txs per fact):**
- Avg plaintext `292.1 B` -> Seal ciphertext `584.1 B` -> **encoded Walrus storage `663,400 B` (`647.9 KiB`, `1,136×` RedStuff minimum-unit floor amplification)**.
- Per-fact latency: Seal encrypt **`18.76 ms` p50**, Walrus upload + Sui register/certify **`4,506.81 ms` p50** (`4,890.43 ms` lower-quantile p95 in JSON; `4,947.51 ms` nearest-rank p95), total **`4,527.78 ms` p50** (`4,907.62 ms` lower-quantile p95; `4,966.27 ms` nearest-rank p95).
- Per-fact onchain cost (measured via exact `getBalance` deltas): **`6 FROST` WAL** (`180 FROST` / 30 facts) and **`5,074,748 MIST` (`0.005075 SUI`)** gas (`152,242,440 MIST` / 30 facts).
- Projected per **1,000 turns** at the 500-turn corpus density (`1,415 / 500 = 2.83` facts/turn = `2,830` blobs/1K turns): **`16,980 FROST` WAL**, **`14.3615 SUI` gas**, **`11,656 s` (`3.24 hr`)** sequential write time.

**Tidepool + Walrus batched Seal-encrypted checkpoints (`key` + `config.json` + `journal.jsonl` [+ vectors], savings computed unrounded against each fixture's exact matched fact density `facts / turns`):**

| Batch (turns / facts / nodes) | Encoding | Raw -> Payload (`gzip×`) | Encoded Walrus | Write ms (`comp+enc+up`) | WAL (`FROST`) | WAL / 1K turns (`vs baseline`) | SUI / 1K turns (`vs baseline`) | Blob reduction |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **10t** (`26` f / `82` n) | `journal_raw` | `122.7 -> 122.7 KB` (`1.00×`) | `1,180.5 KB` | `3,270.2 ms` | `12 F` | `1,200 F` (`-92.31%`) | `0.5075` (`-96.15%`) | `26×` |
| **10t** (`26` f / `82` n) | **`journal_gzip`** | `122.7 -> 22.6 KB` (`5.43×`) | `746.5 KB` | `3,540.7 ms` | **`6 F`** | **`600 F` (`-96.15%`)** | **`0.5075` (`-96.15%`)** | `26×` |
| **10t** (`26` f / `82` n) | `journal_plus_f16_gzip` | `371.3 -> 246.9 KB` (`1.50×`) | `1,732.8 KB` | `3,413.4 ms` | `12 F` | `1,200 F` (`-92.31%`) | `0.5075` (`-96.15%`) | `26×` |
| **10t** (`26` f / `82` n) | `journal_plus_graph_json_gzip` | `1,750.5 -> 620.0 KB` (`2.82×`) | `3,389.8 KB` | `3,360.0 ms` | `24 F` | `2,400 F` (`-84.62%`) | `0.5075` (`-96.15%`) | `26×` |
| **50t** (`140` f / `249` n) | `journal_raw` | `532.8 -> 532.8 KB` (`1.00×`) | `2,995.3 KB` | `3,562.3 ms` | `18 F` | `360 F` (`-97.86%`) | `0.1015` (`-99.29%`) | `140×` |
| **50t** (`140` f / `249` n) | **`journal_gzip`** | `532.8 -> 92.3 KB` (`5.77×`) | `1,042.4 KB` | `5,104.2 ms` | **`12 F`** | **`240 F` (`-98.57%`)** | **`0.1015` (`-99.29%`)** | `140×` |
| **50t** (`140` f / `249` n) | **`journal_plus_f16_gzip`** (`TP-3`) | `1,287.6 -> 772.8 KB` (`1.67×`) | `4,060.5 KB` | `3,314.8 ms` | **`24 F`** | **`480 F` (`-97.14%`)** | **`0.1015` (`-99.29%`)** | `140×` |
| **50t** (`140` f / `249` n) | `journal_plus_graph_json_gzip` | `5,608.8 -> 1,939.0 KB` (`2.89×`) | `9,228.9 KB` | `5,970.9 ms` | `60 F` | `1,200 F` (`-92.86%`) | `0.1015` (`-99.29%`) | `140×` |
| **100t** (`271` f / `429` n) | `journal_gzip` | `1,055.3 -> 181.5 KB` (`5.81×`) | `1,436.9 KB` | `3,644.2 ms` | `12 F` | `120 F` (`-99.26%`) | `0.0507` (`-99.63%`) | `271×` |
| **100t** (`271` f / `429` n) | `journal_plus_f16_gzip` (`TP-3`) | `2,355.8 -> 1,354.7 KB` (`1.74×`) | `6,644.7 KB` | `4,809.2 ms` | `42 F` | `420 F` (`-97.42%`) | `0.0507` (`-99.63%`) | `271×` |
| **100t** (`271` f / `429` n) | `journal_plus_graph_json_gzip` | `9,888.3 -> 3,403.4 KB` (`2.91×`) | `15,718.9 KB` | `5,341.6 ms` | `96 F` | `960 F` (`-94.10%`) | `0.0507` (`-99.63%`) | `271×` |
| **200t** (`557` f / `816` n) | `journal_gzip` | `2,012.0 -> 336.9 KB` (`5.97×`) | `2,127.3 KB` | `3,607.9 ms` | `18 F` | `90 F` (`-99.46%`) | `0.0254` (`-99.82%`) | `557×` |
| **200t** (`557` f / `816` n) | `journal_plus_f16_gzip` (`TP-3`) | `4,485.6 -> 2,567.3 KB` (`1.75×`) | `12,030.1 KB` | `3,329.2 ms` | `72 F` | `360 F` (`-97.85%`) | `0.0254` (`-99.82%`) | `557×` |
| **200t** (`557` f / `816` n) | `journal_plus_graph_json_gzip` | `18,820.1 -> 6,490.5 KB` (`2.90×`) | `29,409.2 KB` | `5,428.0 ms` | `174 F` | `870 F` (`-94.79%`) | `0.0254` (`-99.82%`) | `557×` |
| **500t** (`1,415` f / `1,974` n) | `journal_raw` | `5,038.1 -> 5,038.1 KB` (`1.00×`) | `22,978.3 KB` | `5,168.1 ms` | `138 F` | `276 F` (`-98.37%`) | `0.0101` (`-99.93%`) | `1,415×` |
| **500t** (`1,415` f / `1,974` n) | **`journal_gzip`** | `5,038.1 -> 834.2 KB` (`6.04×`) | `4,336.7 KB` | `3,025.2 ms` | **`30 F`** | **`60 F` (`-99.65%`)** | **`0.0101` (`-99.93%`)** | **`1,415×`** |
| **500t** (`1,415` f / `1,974` n) | **`journal_plus_f16_gzip`** (`TP-3`) | `11,021.9 -> 6,227.5 KB` (`1.77×`) | `28,245.3 KB` | `3,611.7 ms` | **`168 F`** | **`336 F` (`-98.02%`)** | **`0.0101` (`-99.93%`)** | **`1,415×`** |
| **500t** (`1,415` f / `1,974` n) | `journal_plus_graph_json_gzip` | `45,867.9 -> 15,780.8 KB` (`2.91×`) | `70,598.2 KB` | `5,084.1 ms` | `414 F` | `828 F` (`-95.12%`) | `0.0101` (`-99.93%`) | `1,415×` |

- **Localnet pricing caveat & structural scaling:** Across all 20 cells, batched checkpoints reduced localnet WAL by **`-84.62%` to `-99.65%`** (`-96.15%` to `-99.65%` for `journal_gzip`, `-92.31%` to `-98.02%` for `journal_plus_f16_gzip`, `-84.62%` to `-95.12%` for `journal_plus_graph_json_gzip`), SUI gas by **`-96.15%` to `-99.93%`**, and blob count by **`26×` to `1,415×`**. Local devstack sets Walrus unit prices to `5` storage + `1` write `FROST/MiB`, so raw FROST totals are localnet-specific and exact mainnet/testnet percentages require live network pricing; structurally, however, eliminating the `647.9 KiB` RedStuff minimum encoded floor per fact and amortizing register/certify Sui txs over `N` turns drives the reduction on any network.
- **Concrete `TP-3` impact on Walrus:** At `500` turns, replacing JSON `graph.json` (`15.78 MB` gzip) with compact binary `f16` vectors (`6.23 MB` gzip) cuts Walrus payload bytes **`-60.5%`** and WAL cost **`-59.4%`** (`414 F -> 168 F`).

#### Test 2: Real end-to-end cold-start hydration into fresh empty directories

Every row downloads the real Walrus blob (measuring both direct storage nodes and HTTP aggregator, verifying SHA-256 on both), executes a **true cold Seal decrypt** (fresh `SessionKey` + fresh `SealClient` + `memwal::account::seal_approve` key-server fetch; `Total Cold (Agg)` combines aggregator download with the same cold Seal decrypt, gunzip, unpack, and Rust open timings), gunzips, unpacks `key` + `config.json` + `journal.jsonl` (+ `graph.json`/`vectors_f16.bin`) into a brand-new `/tmp` directory, and invokes `tidepool_storage_fixtures --restore` to execute real Rust `Store::open_with`, confirm exact `node_count`, and run a live `Ranking::Hybrid` recall query.

| Turns | Encoding | Direct read | Agg read | Cold Seal (`sess+fetch+dec`) | Gunzip + Unpack | Fresh Rust `Store::open` | Restored nodes (hits) | **Total Cold (Direct)** | **Total Cold (Agg)** |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: |
| **50** | `journal_gzip` | `83.6 ms` | `41.6 ms` | `78.7 ms` (`2.6+76.1`) | `1.1 ms` | `8.1 ms` | `249` (`58`) | **`171.5 ms`** | **`129.5 ms`** |
| **50** | `journal_plus_f16_gzip`† | `98.8 ms` | `27.4 ms` | `74.2 ms` (`2.5+71.7`) | `3.0 ms` | `4.3 ms` | `249` (`58`) | **`180.2 ms`** | **`108.8 ms`** |
| **50** | `journal_plus_graph_json_gzip` | `165.2 ms` | `45.1 ms` | `79.0 ms` (`2.6+76.5`) | `10.2 ms` | `11.4 ms` | `249` (`58`) | `265.8 ms` | `145.7 ms` |
| **200** | `journal_gzip` | `71.5 ms` | `20.1 ms` | `73.2 ms` (`2.3+70.9`) | `2.3 ms` | `15.8 ms` | `816` (`32`) | **`162.8 ms`** | **`111.4 ms`** |
| **200** | `journal_plus_f16_gzip`† | `201.6 ms` | `33.2 ms` | `71.8 ms` (`4.6+67.2`) | `8.4 ms` | `15.4 ms` | `816` (`32`) | **`297.1 ms`** | **`128.7 ms`** |
| **200** | `journal_plus_graph_json_gzip` | `421.3 ms` | `66.9 ms` | `72.1 ms` (`2.0+70.1`) | `32.7 ms` | `37.0 ms` | `816` (`32`) | `563.1 ms` | `208.6 ms` |
| **500** | `journal_gzip` | `97.0 ms` | `25.0 ms` | `79.5 ms` (`2.6+76.8`) | `5.1 ms` | `38.0 ms` | `1,974` (`34`) | **`219.6 ms`** | **`147.6 ms`** |
| **500** | `journal_plus_f16_gzip`† | `408.3 ms` | `88.3 ms` | `72.0 ms` (`2.3+69.6`) | `20.3 ms` | `36.9 ms` | `1,974` (`34`) | **`537.5 ms`** | **`217.4 ms`** |
| **500** | `journal_plus_graph_json_gzip` | `948.1 ms` | `129.1 ms` | `74.9 ms` (`2.4+72.5`) | `79.1 ms` | `89.0 ms` | `1,974` (`34`) | `1,191.2 ms` | `372.1 ms` |

`†` `journal_plus_f16_gzip` is a `TP-3` transfer-size proxy (`f16_native_load = false`): Tidepool does not yet natively deserialize binary `f16` caches, so Rust restored from `journal.jsonl` + `key` + `config.json` with `Deterministic1536Encoder` standing in for pre-cached binary vector load. Pure `journal_gzip` without a vector cache would additionally pay HTTP embedding RTT on cold rebuild unless vectors are cached (`TP-3`).

#### Test 3: Warm vs cold `/api/recall` crossover (`limit = 10`, storage/crypto transport layer)

*Scope:* Isolates the storage and crypto transport layer (`5` alternating iterations of `10` concurrent real Seal-encrypted fact blobs fetched + decrypted vs Rust Tidepool in-RAM `Ranking::Hybrid` recall with `0` Walrus reads and `0` Seal decrypts; excludes PG index, HTTP API routing, and query embedding RTT). Break-even `N* = ceil(cold_hydration_ms / (memwal_warm_p50_ms - tidepool_ram_p50_ms))` compares one-time cold hydration against steady-state warm MemWal `fetch_batch(10)`:
- **Existing Walrus Memory `fetch_batch(10)` p50:** **`133.16 ms`** via HTTP Aggregator (warm Seal session), **`619.45 ms`** via Direct storage nodes (warm Seal session), **`701.05 ms`** via Direct storage nodes (cold `SessionKey` + `SealClient` first query). All direct and aggregator bytes SHA-256 verified.

| Namespace size | Tidepool warm RAM recall p50 | Warm speedup vs MemWal Agg (`133.2 ms`) | Warm speedup vs MemWal Direct (`619.5 ms`) | Break-even `N*` (`journal_gzip`, Agg / Direct) | Break-even `N*` (`f16_gzip`, Agg / Direct) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| **50 turns** (`249` nodes) | **`0.735 ms`** | **`181.2×`** | **`842.8×`** | **`1` / `1` query** | **`1` / `1` query** |
| **200 turns** (`816` nodes) | **`2.765 ms`** | **`48.2×`** | **`224.0×`** | **`1` / `1` query** | **`1` / `1` query** |
| **500 turns** (`1,974` nodes) | **`8.040 ms`** | **`16.56×`** | **`77.05×`** | **`2` / `1` queries** | **`2` / `1` queries** |

- **Takeaway:** Hydrating an entire 500-turn Seal-encrypted Tidepool checkpoint via Aggregator (`147.6 ms` journal / `217.4 ms` with `f16` vectors) takes roughly the same time as `1` to `2` MemWal `fetch_batch(10)` queries (`133.2 ms` each), and every subsequent recall in the session runs in `0.74–8.04 ms` with zero Walrus reads and zero Seal decrypts.

#### Test 4: Heavy provenance `Blob` (`TP-7`) & `tidepool-brain` `Bundle` transfer (`10 KB` to `4 MB`)

*(Note: `Raw read+dec Agg` adds aggregator download ms to the measured warm Seal decrypt ms on the identical ciphertext; both direct and aggregator raw bytes were decrypted and SHA-256 verified.)*

| Payload size | Raw write ms (`enc+up`) | Raw read+dec Direct / Agg | Raw WAL (`FROST`) | Raw SUI gas | Gzipped size (`ratio`) | Gzipped write ms | Gzipped WAL (`savings`) |
| ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: |
| **10 KB** | `3,445.1 ms` (`15.1 + 3,429.9`) | `77.8 ms` / `33.9 ms` | `6 F` | `0.0051` | `1.9 KiB` (`5.38×`) | `4,919.0 ms` | `6 F` (`0%`, floor) |
| **100 KB** | `4,891.6 ms` (`17.2 + 4,874.5`) | `77.9 ms` / `30.9 ms` | `12 F` | `0.0051` | `16.2 KB` (`6.19×`) | `3,515.6 ms` | `6 F` (`-50.0%`) |
| **500 KB** | `3,695.1 ms` (`18.4 + 3,676.7`) | `101.7 ms` / `57.6 ms` | `18 F` | `0.0051` | `78.9 KB` (`6.34×`) | `5,057.3 ms` | `6 F` (`-66.7%`) |
| **1 MB** | `3,495.3 ms` (`15.5 + 3,479.8`) | `146.4 ms` / `41.5 ms` | `36 F` | `0.0051` | `161.0 KB` (`6.36×`) | `3,643.5 ms` | `12 F` (`-66.7%`) |
| **4 MB** | `4,982.5 ms` (`20.0 + 4,962.5`) | `301.5 ms` / `54.6 ms` | `114 F` | `0.0051` | `641.1 KB` (`6.39×`) | `4,703.8 ms` | `24 F` (`-78.9%`) |

- **What remains untested on Walrus:** Multi-run checkpoint/heavy write latency percentiles (Test 1B and Test 4 are single-sample uploads per cell; Test 1A has `n = 30` and Test 3 has `n = 5`), `1,000+` turn namespaces, live mainnet/testnet WAL/SUI USD spot pricing, and native Tidepool binary `f16` deserialization (`TP-3`).

### Live `memwal-server` implementation & E2E verification of all four Walrus × Tidepool use cases

All four Walrus × Tidepool use cases plus automatic background checkpointing are now implemented inside `services/server` (zero Tidepool core edits, `48/48` lib tests + `51/51` bin tests passing, default non-Tidepool `cargo check` clean) behind migrations `033_tidepool_walrus.sql` (`tidepool_checkpoints`, `tidepool_provenance_blobs`, `tidepool_brains`), `034_tidepool_checkpoint_generation.sql` (monotonic `generation` CAS column), `035_tidepool_namespace_epochs.sql` (durable `reset_epoch` fencing across `/api/forget`), and `036_tidepool_provenance_ciphertext_bytes.sql` (exact provenance ciphertext accounting in `admit_storage_reservations`), `services/server/src/tidepool/{transport,registry,checkpoint,provenance,brain,compact,scheduler}.rs`, and eight authenticated HTTP routes in `services/server/src/routes/tidepool_walrus.rs` (plus cold auto-hydration in `routes/recall.rs`, `WRITES_PAUSED` guards, `StorageQuotaEnforcer` atomic pre-upload reservations returning HTTP `402 QuotaExceeded` before any Seal/Walrus upload, and automatic turn/idle/graceful-shutdown background checkpointing in `scheduler.rs` + `main.rs`).

Verified end-to-end against the real compiled release `memwal-server` binary, live Postgres, live Redis, and live local devstack (`SuiGrpcClient` + Rust `sui-rpc` gRPC + 4-node Walrus + local Seal `memwal::account::seal_approve` + onchain Ed25519 delegate-key auth) via `services/server/scripts/walrus-tidepool-bench/e2e-memwal-server-walrus.ts` (`services/server/benchmarks/results/walrus-tidepool-server-e2e.json`, **`23.12 s`, `0` errors**):

| Use case | Live `memwal-server` endpoints verified | Measured payload & bytes | Measured live HTTP latency | Onchain WAL / SUI | Proven invariant |
| --- | --- | --- | --- | --- | --- |
| **1. Encrypted checkpoints & stateless cold auto-hydration** | `POST /api/tidepool/checkpoint`, `POST /api/recall` (fresh empty `TIDEPOOL_DATA_DIR`), `POST /api/tidepool/hydrate` | `41,121 B` raw -> `9,912 B` gzip (`10,204 B` Seal, `34` `f16` vecs) | Checkpoint `3,380.96 ms`; cold pod first `/api/recall` **`179.07 ms`** -> warm second **`3.24 ms`**; explicit hydrate **`64.01 ms`** (`18` dl + `36` seal + `4` unpack + `0` open) | `6 F` WAL / `0.0051 SUI` | Cold checkpoint over existing remote pointer rejected (`409 Conflict`); fresh stateless `memwal-server` pod auto-hydrated `34` nodes from Walrus + Seal on first `/api/recall` passing keyed-BLAKE3 `AddressKey` checks (`0o600` key creation and post-swap rollback verified in Rust unit tests). |
| **2. Heavy provenance `Blob` offloading (wrapper for `TP-7`)** | `POST /api/tidepool/provenance`, `POST /api/tidepool/provenance/fetch` | `102,400 B` raw -> `12,186 B` gzip (`12,478 B` Seal); hot `journal.jsonl` stayed `37,327 B` | Ingest `3,505.91 ms`; lazy fetch **`73.03 ms`** (`26` dl + `42` seal) | `6 F` WAL / `0.0051 SUI` | `100 KiB` (`102,400 B`) transcript offloaded out of hot journal into `[walrus-ref:walrus://...]` stub; lazy fetch returned byte-identical SHA-256 verified plaintext. |
| **3. Shared / published Brains (`tidepool-brain`)** | `POST /api/tidepool/brains/publish`, `GET /api/tidepool/brains`, `POST /api/tidepool/brains/import`, `POST /api/recall` | `2,869 B` JSON `Bundle` -> `1,054 B` gzip (`1,346 B` Seal, `2` nodes) | Publish `3,419.79 ms`; import **`83.77 ms`** | `6 F` WAL / `0.0051 SUI` | Real `tidepool_brain::offer` + `review` + `accept` imported `2` nodes into a brand-new namespace (`2` live recall hits); re-import idempotent (`0` new, `2` dup). |
| **4. Hard deletion / live-only compaction (wrapper for `TP-4`)** | `POST /api/tidepool/compact` (`prune_blob_ids`), `POST /api/tidepool/hydrate`, `POST /api/tidepool/provenance/fetch`, `POST /api/recall` | `journal.jsonl` shrunk `34,903 B -> 32,794 B` (`33 -> 32` nodes, `1` pruned) | Compact + upload `3,553.57 ms` | `6 F` WAL / `0.0051 SUI` | Erased marker physically absent from compacted `journal.jsonl`, re-hydrated Walrus checkpoint, AND Postgres `tidepool_provenance_blobs` (`404` on `node_id` fetch) while surviving fact remained recallable (`Class` and `Tier::Agent` integrity preservation verified in Rust unit tests). |

- **Current prototype boundaries:**
  - Checkpoint/brain/provenance pointers live in Postgres (`033_tidepool_walrus.sql`, `034_tidepool_checkpoint_generation.sql`) rather than an onchain Sui `MemWalAccount` field yet (so zero Move contract schema changes were required).
  - Direct `POST /api/tidepool/provenance/fetch` with an explicit `blob_id` remains authorized for the owner until the underlying Walrus deletable blob is explicitly deleted or expires (matching the forward-only `access_counter_version` model), whereas `node_id` lookups return `404` immediately after forget/compaction.
  - `TIDEPOOL_WALRUS_CHECKPOINT_ENABLED` defaults to `false` to preserve backwards compatibility. When enabled, `AutoCheckpointTracker` (`services/server/src/tidepool/scheduler.rs`) automatically triggers Seal-encrypted Walrus checkpoints on `TIDEPOOL_CHECKPOINT_EVERY_TURNS` (default `50`, `0` disables), `TIDEPOOL_CHECKPOINT_IDLE_SECS` (default `300`, `0` disables), and graceful shutdown (after HTTP drain and before stopping the Walrus/Seal sidecar), with snapshot-safe dirty-turn subtraction, `WRITES_PAUSED` gating, and exponential backoff on `Conflict`/`QuotaExceeded`/transient errors. `TIDEPOOL_WALRUS_CHECKPOINT_ONLY` is parsed in `TidepoolConfig` (`false` by default) and remains reserved for disabling legacy per-fact Walrus dual-write once an operator opts into checkpoint-only durability.
  - `vectors_f16.bin` is packed and verified on disk inside checkpoints (`TP-3` format), while Tidepool itself still rebuilds embeddings on cold open under `CachedOpenAi` (emitting zero vectors for cache misses until pre-embedded) until Tidepool implements native binary `f16` deserialization (`TP-3`); the live E2E exercises `TIDEPOOL_ENCODER=trigrams` where cold open completes in `< 1 ms`.
  - Production multi-tenant rollout should still replace the two-rename local directory swap (`dest -> backup`, `staging -> dest`) with a crash-recoverable startup/open pointer or symlink indirection if single-host sudden power-loss recovery is required, and wire `TIDEPOOL_CHECKPOINT_EVERY_TURNS` background scheduling.
  - `e2e-memwal-server-walrus.ts` uses an embedded local devstack Seal/Walrus HTTP bridge matching `SidecarWalrusTransport`'s exact `/seal/{encrypt,decrypt}` and `/walrus/upload` contract so local-keygen Seal (`verifyKeyServers: false`) and Traefik node routing work cleanly without modifying production sidecar TLS defaults.

### Remaining production-readiness gaps (yet to solve)

| Gap | Owner | Status | Why it matters / tradeoff |
| --- | --- | --- | --- |
| **1. Onchain checkpoint pointer anchoring (`MemWalAccount`)** | Walrus Memory (`services/contract` + `services/server`) | Open | Today Postgres (`033`–`035`) stores the lookup table `(owner, namespace) -> latest checkpoint_blob_id`, provenance mappings, and Brain catalog so zero Move changes were needed. If Postgres were wiped, users could not discover their latest checkpoint blob ID from Sui alone without anchoring a dynamic field on `MemWalAccount`. |
| **2. Legacy per-fact Walrus dual-write cutoff (`TIDEPOOL_WALRUS_CHECKPOINT_ONLY`)** | Walrus Memory (`services/server`) | Open (background checkpointing **Solved**) | Automatic background checkpointing (`scheduler.rs`: turn threshold, idle timeout, graceful-shutdown flush, concurrent-write preservation, error backoff, `WRITES_PAUSED` respect) is now implemented and tested (`6` unit tests). Legacy per-fact Walrus dual-write in `routes/analyze.rs` and `routes/remember.rs` still runs by default so `AnalyzeAcceptedResponse.facts[].id` and `/api/restore` keep legacy per-fact blob IDs; wiring `TIDEPOOL_WALRUS_CHECKPOINT_ONLY=true` to short-circuit per-fact uploads remains optional once checkpoint-only recovery is chosen. |
| **3. Native binary `f16` vector cache load (`TP-3`)** | Tidepool (`tidepool-memory`) | Open (upstream) | Checkpoints already bundle verified IEEE-754 binary16 `vectors_f16.bin` (`-60.5%` payload vs `graph.json`), but Tidepool core does not natively deserialize binary `f16` vectors on cold open yet; `CachedOpenAi` cold opens re-embed or emit zero vectors for cache misses until `TP-3` lands. |
| **4. Crash-recoverable single-host swap & multi-pod WAL** | Walrus Memory (`services/server`) | Open | Local directory replacement uses two `rename` calls (`dest -> backup`, `staging -> dest`). A hard power loss between the two renames needs startup/open recovery (or atomic symlink/pointer indirection) rather than relying solely on cold Walrus re-hydration. |
| **5. Legacy non-unified `ingest_analyzed` recall error propagation** | Walrus Memory (`services/server/src/tidepool/service.rs`) | Open (minor) | Unified extraction (`extract_unified`) already propagates `recall` epoch-check errors, whereas legacy non-unified `ingest_analyzed` still calls `.unwrap_or_default()` on `self.recall` before sending recent facts to the LLM (Codex Astra 6.3 follow-up on `220a5fc8`). |
| **6. Live network WAL/SUI pricing & `1,000+` turn scale** | Benchmark | **Testnet solved** (mainnet & `1,000+` turns open) | Full 4-test live testnet run completed (`bench-walrus-tidepool-testnet.ts`, epoch `616`, `1,000` shards, `99` nodes, 2-of-2 Mysten Seal, `0` retries, `0` errors); mainnet spot USD pricing and `1,000+` turn compaction p95 latencies remain to be measured. |
| **7. Paid Walrus upload quota & `WRITES_PAUSED` guards** | Walrus Memory (`services/server`) | **Solved** (`036_tidepool_provenance_ciphertext_bytes.sql`) | Wired `StorageQuotaEnforcer` pre-upload reservations (`402 QuotaExceeded` before Seal/Walrus), cross-table ciphertext accounting in `admit_storage_reservations`, guaranteed post-commit/on-error release, and `reject_if_writes_paused` across all paid Tidepool Walrus write routes. |

### Live Sui + Walrus + Seal Testnet benchmark (`epoch 616`, `1,000` shards, `99` nodes, 2-of-2 Seal)

Executed `services/server/scripts/walrus-tidepool-bench/bench-walrus-tidepool-testnet.ts` (`services/server/benchmarks/results/walrus-tidepool-testnet-bench.json`, **`1,055.62 s`**, **`0` retries**, **`0` errors**, **`0.3054 SUI`** + **`0.0582 WAL`** total spend across `60` live blobs) against live Sui Testnet (`SuiGrpcClient`), 1,000-shard Walrus Testnet (`upload-relay.testnet.walrus.space`, `aggregator.walrus-testnet.walrus.space`, direct storage nodes; `4,760` storage + `9,531` write `FROST/MiB`, `epochs = 1`), 2-of-2 Mysten Seal testnet key servers (`0x73d05d62...`, `0xf5d14a81...`), and freshly published `memwal` package `0x41117c0fc564b4fc01b5282a077d0715065c268fb17c5c3d088695c91c377d20` (`MemWalAccount` `0x2f019e42...`).

- **Test 1A — Per-fact baseline (`30` real extracted facts):** Avg `292.1 B` plaintext -> `649.1 B` 2-of-2 Seal ciphertext -> **`66,034,000 B` (`63.0 MiB`) encoded size** on 1,000 shards (`101,727×` ciphertext amplification). Per-fact cost: **`900,333 FROST` (`0.000900 WAL`)**, **`0.005006 SUI`** gas, **`8.94 s` p50** (`11.17 s` p95) write time. Projected per 1,000 turns (`2,830` blobs): **`2.548 WAL`** and **`14.17 SUI`**.
- **Test 1B — Batched checkpoints (key results, matched fact density):**
  - `50t` `journal_gzip` (`92 KB`): `63.0 MiB` encoded, `0.000900 WAL` (`0.0180 WAL/1Kt`, **`-99.29%`**), `0.1001 SUI/1Kt` (**`-99.29%`**), `10.89 s` write.
  - `50t` `journal_plus_f16_gzip` (`773 KB`): `64.9 MiB` encoded, `0.000929 WAL` (`0.0186 WAL/1Kt`, **`-99.26%`**), `0.1001 SUI/1Kt` (**`-99.29%`**), `8.84 s` write.
  - `500t` `journal_gzip` (`834 KB`): `64.9 MiB` encoded, `0.000929 WAL` (`0.00186 WAL/1Kt`, **`-99.93%`**), `0.0100 SUI/1Kt` (**`-99.93%`**), `9.59 s` write.
  - `500t` `journal_plus_f16_gzip` (`6,227 KB`): `89.7 MiB` encoded, `0.001286 WAL` (`0.00257 WAL/1Kt`, **`-99.90%`**), `0.0100 SUI/1Kt` (**`-99.93%`**), `11.91 s` write.
  - `500t` `journal_plus_graph_json_gzip` (`15,781 KB`): `131.7 MiB` encoded, `0.001886 WAL` (`0.00377 WAL/1Kt`, **`-99.85%`**), `0.0100 SUI/1Kt` (**`-99.93%`**), `13.40 s` write.
- **Test 2 — Real cold-start hydration (public aggregator / direct nodes, fresh Rust `Store::open_with` + live hybrid recall, SHA-256 verified):**
  - `50t`: `journal_gzip` **`2.61 s`** agg / `6.24 s` direct; `f16_gzip` **`3.07 s`** agg / `5.19 s` direct.
  - `200t`: `journal_gzip` **`3.04 s`** agg / `5.45 s` direct; `f16_gzip` **`3.50 s`** agg / `5.26 s` direct.
  - `500t`: `journal_gzip` **`2.97 s`** agg (`1.90 s` agg download + `1.03 s` cold 2-of-2 Seal + `41 ms` gunzip/unpack/Rust open) / `5.37 s` direct; `f16_gzip` **`3.74 s`** agg / `5.54 s` direct.
- **Test 3 — Recall crossover (`limit = 10`, `5` iterations):** Existing `fetch_batch(10)` measured **`380.3 ms` p50** via cached public aggregator (`10.90 s` iter 1 uncached; `229–464 ms` cached iters 2–5), **`1.05 s` p50** cold 2-of-2 Seal aggregator, and **`32.9 s` p50** direct nodes (3-way bounded concurrency). Warm Tidepool in-RAM recall (`0.74–8.04 ms`) ran **`47×` to `517×` faster** than cached aggregator fetches, breaking even in **`7–11` queries** against cached aggregator reads (**`1` query** against uncached aggregator or direct reads).
- **Test 4 — Heavy provenance blobs (`10 KB` to `4 MB`):** Flat `8.6–11.0 s` uploads across all sizes; aggregator read + warm 2-of-2 Seal decrypt `1.66–2.57 s`; at `4 MB`, gzip cut WAL by `19.8%` (`0.001158 -> 0.000929 WAL`) and download bytes `6.4×`.
