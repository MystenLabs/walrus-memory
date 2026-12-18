# WALM-1148: Tidepool integration journal for Walrus Memory

Status: active prototype on branch `daniellam/walm-1148-spike-assess-tidepool-readiness-for`.
Tested revisions: Walrus Memory `8fd616fa`, Tidepool `d8c45b9` at `/Users/daniellam258/Developer/mysten/tidepool`.

## 1. What this integration is about

This spike tests whether Tidepool can act as the graph memory and retrieval layer inside the Walrus Memory relayer (`services/server`) without changing client SDKs, breaking existing HTTP endpoints, or modifying Tidepool core crates up front.

Walrus Memory provides wallet-linked ownership, onchain delegate verification, Seal encryption, and Walrus blob durability. Today its relayer stores flat text facts in PostgreSQL with `pgvector` cosine search, an ADD-only fact extractor (`services/server/src/services/extractor.rs`), a three-signal reranker (`services/server/src/services/ranker.rs`), and an empty consolidation placeholder (`services/server/src/services/consolidator.rs`).

Tidepool provides a structured claim graph (`Entity`, `Fact`, `Blob`), explicit provenance assertions, typed relationships (`about`, `isa`, `qualifies`, `grounds`, `supersedes`), valid-time intervals, session overlays, and bounded reader views. The goal is to wire Tidepool behind the existing relayer endpoints (`POST /api/remember`, `POST /api/analyze`, `POST /api/recall`, `POST /api/ask`, `POST /api/forget`, `POST /api/restore`), run the integration locally end to end, benchmark retrieval behavior, and record every gap and required change in Tidepool.

## 2. Mental-model alignment

| Walrus Memory concept | Tidepool mapping | Status | Notes |
| --- | --- | --- | --- |
| `owner` + `namespace` | One Tidepool `Store` directory at `<TIDEPOOL_DATA_DIR>/<sha256(owner)>/<sha256(namespace)>` | Mapped with isolation wrapper | `Class::Private` is a clearance level, not an owner ACL. Sharing one store across owners leaks private records. |
| `AuthInfo.owner` (Sui address) | `Trusted` operator `Principal` | Direct fit | Ed25519 signature and onchain delegate checks stay in `services/server/src/auth.rs`. |
| `AuthInfo.public_key` (delegate key) | `Agent` writer `Principal` for extracted claims, `Trusted` operator for commit and `forget` | Partial mismatch | Walrus delegates have full write and delete authority across all account namespaces. Tidepool `Agent` cannot supersede or prune a `Trusted` assertion. |
| Stateless `/api/recall` | Fresh `Reader` with empty page table per HTTP request | Partial mismatch | `RecallRequest` has no session ID. Reusing one Tidepool session makes repeated identical recalls return zero new items via the page table. |
| Flat `RecallResult` (`blob_id`, `text`, `distance`, `score`, `created_at`) | Full `Fact` and `Blob` nodes from Tidepool `View` | Lossy projection | `distance = (1.0 - relevance).clamp(0.0, 1.0)`. Deferred stubs, redacted counts, and edge metadata flatten to text. |
| `AnalyzeRequest.occurred_at` | Assertion `at` and `valid.from` | Direct win | Maps optional RFC-3339 timestamps into Tidepool world valid time with no API change. |
| `/api/forget` and security delete | `Store::prune` with `Trusted` authority | Hard mismatch | Tidepool `prune` appends a retirement event and retains history in `journal.jsonl`. Hard deletion requires store rebuild or journal compaction. |
| Walrus + Seal persistence and `/api/restore` | Existing `MemoryEngine` plus local `journal.jsonl` | Split persistence | `MemoryEngine` keeps persisting Seal blobs to Walrus. Restoring Tidepool after local disk loss requires replaying restored blobs or storing encrypted journal snapshots on Walrus. |
| Async `OpenAiEmbedder` | Synchronous infallible `Encoder` trait | Workaround needed | `Encoder::encode(&self, text: &str) -> Embedding` cannot `await` or fail. Prototype pre-embeds asynchronously into a request cache before invoking Tidepool. |

## 3. Changes made in Walrus Memory

This section updates as each verifiable unit lands.

- Completed Unit 1 (`services/server/Cargo.toml`, `services/server/Cargo.lock`, `services/server/src/lib.rs`, `services/server/src/tidepool/`): Added optional `tidepool` Cargo feature referencing local Tidepool crates (`edition = "2024"`, `resolver = "3"`) inside `memwal-server` (`edition = "2021"`). Added `mod.rs` (`TidepoolConfig`, `EncoderKind`, `RankingKind`, `StoreKey`, `chrono`/`jiff` helpers), `encoder.rs` (`BridgeEncoder`, `pre_embed_texts`), `pool.rs` (`TidepoolStorePool`, `<dir>/walrus_refs.jsonl`, bootstrap + `"memory"` floor, `peek_cached_encoder_id`), `extractor.rs` (`schema_from_flat_facts`, `extract_graph_schema_llm`, `collect_candidate_texts`), and `service.rs` (`TidepoolService` + 13 unit tests). Default build without `--features tidepool` stays unchanged.
- Next Unit 2: Add `TIDEPOOL_ENABLED`, `TIDEPOOL_DATA_DIR`, `TIDEPOOL_ENCODER`, `TIDEPOOL_RANKING`, and `TIDEPOOL_LLM_EXTRACT` config fields in `services/server/src/types.rs` and `services/server/src/main.rs`, and hook `TidepoolService` into `routes/analyze.rs`, `routes/remember.rs`, `routes/recall.rs`, and `routes/admin.rs` without changing any HTTP request or response schema.
- Next Unit 3: Local end-to-end verification script against a live running relayer with Docker Postgres and Redis (plus optional local Sui/Walrus devstack) and benchmark comparison between flat recall, Tidepool `HashedTrigrams`, and Tidepool `CachedOpenAi`.

## 4. Architecture decision records

### ADR-001: Embed Tidepool Rust crates inside `services/server` instead of spawning `tidepool serve` daemons

- Status: Accepted.
- Context: We need zero client changes, zero breaking relayer API changes, and zero core Tidepool edits up front, plus the ability to benchmark real semantic embeddings alongside Tidepool's default `HashedTrigrams`.
- Alternatives considered:
  - Out-of-process `tidepool serve` Unix socket pool per `(owner, namespace)`. Zero Cargo coupling, but `crates/tidepool/src/main.rs` hardcodes `HashedTrigrams::default()` and spawns one OS process per active namespace.
  - Client-side Tidepool adapter using `MemWalManual`. Keeps relayer blind to plaintext, but requires client changes and excludes most current relayer users.
- Decision: Embed `tidepool-memory`, `tidepool-knowledge`, `tidepool-compiler`, `tidepool-query`, and `tidepool-schema` behind an optional Cargo feature `tidepool` and runtime flag `TIDEPOOL_ENABLED`.
- Consequences: Default `memwal-server` builds stay unchanged. A single process manages per-namespace stores in an LRU pool and can inject `text-embedding-3-small` via `Encoder` without editing Tidepool core.

### ADR-002: One Tidepool `Store` per `(owner, namespace)`

- Status: Accepted.
- Context: Tidepool exposes three confidentiality classes (`Public`, `Private`, `Secret`) with no owner ACL or compartment isolation in revision `d8c45b9`. Any `Private` reader in a store sees all `Private` assertions in that store.
- Decision: Partition stores by `sha256(owner) / sha256(namespace)` on disk and guard each open store with its own `Arc<tokio::sync::Mutex<Store>>`.
- Consequences: Eliminates cross-tenant leakage and cross-tenant write lock contention without modifying Tidepool. Creates operational overhead for store count, file descriptors, and cold-open replay latency in multi-tenant deployments.

### ADR-003: Keep Walrus `MemoryEngine` as the durable blob store and run Tidepool as the graph index layer

- Status: Accepted.
- Context: Existing Walrus Memory contracts (`blob_id` identity, Walrus durability, Seal encryption, storage quotas, and async upload jobs) depend on `MemoryEngine`.
- Decision: Keep existing `MemoryEngine` persistence intact on write paths and record each stored `blob_id` alongside Tidepool nodes so `RecallResult.blob_id` returns real Walrus or benchmark IDs when available.
- Consequences: Preserves API compatibility and Walrus durability. Introduces dual-write consistency and `restore` synchronization requirements documented in Section 5.

### ADR-004: Bridge async `Embedder` into Tidepool's sync `Encoder` via pre-embedding cache

- Status: Accepted for prototype.
- Context: Tidepool's `Encoder::encode(&self, text: &str) -> Embedding` is synchronous and infallible. Walrus Memory's `Embedder::embed` is async HTTP and returns `Result<Vec<f32>, AppError>`.
- Decision: Implement `BridgeEncoder` with two modes: `HashedTrigrams` (default Tidepool) and `CachedOpenAi` (pre-embeds known inputs and rendered candidate strings asynchronously before compiling or querying, with explicit cache-miss metrics).
- Consequences: Requires zero Tidepool core edits to benchmark semantic retrieval. Fragile for production because Tidepool computes embeddings over internally rendered node strings (`tidepool_memory::render::full`) that callers cannot always predict before `compile`.

### ADR-005: Stateless `Reader` per `/api/recall` request

- Status: Accepted for API compatibility.
- Context: `RecallRequest` has no session identifier. Tidepool's page table suppresses previously delivered nodes within a session.
- Decision: Construct a fresh `Reader` with an empty page table for every `/api/recall` call and use `tidepool_query::recall::with_ranking` (configurable `Dense` or `Hybrid`).
- Consequences: Matches existing stateless recall expectations for SDKs and benchmarks. Leaves Tidepool's cross-turn token-budget savings unused until an optional `session_id` parameter is introduced.

## 5. Gotchas and security or privacy boundary changes

- **Plaintext at rest on the relayer (major privacy shift).** Today the managed relayer sees plaintext transiently in transit while Postgres stores only vectors and metadata. Tidepool does not encrypt `journal.jsonl` or `graph.json` (`<store>/key` only keys BLAKE3 content addresses). Running Tidepool inside the relayer puts plaintext entities, facts, edges, and source blobs on relayer disk and in RAM. Production use requires either self-hosting or a Nautilus TEE enclave with encrypted persistence on Walrus and verified client attestation.
- **Hard delete vs append-only `prune` (`forget` and `security_delete`).** Tidepool `prune` appends a retirement event to `journal.jsonl` so `undo` and historical `at` queries keep working. That conflicts with Walrus Memory's `forget` and `security_delete` guarantees, where deleted content must disappear from indexed storage.
- **Tier authority conflict on updates (`supersedes`).** Recording raw user text on `Channel::Operator` binds it at `Tier::Trusted`. If an `Agent`-tier extraction later emits a `supersedes` edge targeting a `Trusted` fact or blob, Tidepool refuses retirement. Extracted facts must either sit at `Agent` tier while citing `Trusted` source blobs, or superseding updates must carry `operator` authority.
- **Dual-write drift between `MemoryEngine` and Tidepool.** If Walrus upload or Postgres write succeeds and Tidepool commit fails (or the reverse), index state diverges until reconciled.
- **Process crash or stateless container restarts.** Local `TIDEPOOL_DATA_DIR` files are ephemeral on stateless relayer pods unless backed by durable volumes or Seal-encrypted Walrus journal checkpoints.
- **Entity name case sensitivity and aliasing.** Tidepool's `Name::new` collapses whitespace and preserves case (`"cam"` and `"Cam"` get different `NodeId`s unless linked with `same_as`), which affects graph walk connectivity when an LLM varies capitalization across turns.
- **Undeclared predicates silently default to `Class::Secret` (`fold.rs:205`).** Any fact whose predicate is not declared via `declare_floor` inherits `WriteContext.clearance`, which defaults to `Class::TOP` (`Class::Secret`). Without explicitly declaring `"memory"` at `Class::Private` on store bootstrap and calling `.at_clearance(Class::Private)` on `WriteContext`, flat facts and open-vocabulary LLM facts are silently invisible to `Private` readers.
- **Trusted writes require an explicit `Channel` (`fold.rs:152`).** Even a `Principal::new(owner, Tier::Trusted)` writer folds uncited assertions down to `Tier::Untrusted` unless `.on_channel(Channel::Operator)` or `Channel::Rule` is attached.
- **Exact `render::full` string coupling for external embedders (`render.rs:26,45`).** Tidepool's L7 embedding pass calls `Encoder::encode` on `"{subject} {predicate} {text:?}"` (with Rust debug quotes on text literals) for facts and `"{kind}: {text}"` for blobs. Any async pre-embedding cache must mirror Tidepool's internal formatter byte for byte to avoid cache misses.
- **`Store::open` cache stamp invalidation and `flush_every` (`persist.rs:68,266`).** Tidepool flushes `graph.json` only every 64 events by default and discards the cache whenever `cache.encoder != encoder.id()` or the stamp lags, triggering a full journal replay. With a pre-embedded `CachedOpenAi` encoder, replaying from disk without pre-embedded vectors would zero out prior embeddings; the relayer must call `store.flush()` after every write/prune and match the cached encoder stamp when reopening for read or admin calls.
- **Shared entity pruning hazard on `forget_by_blob_id`.** Linking `walrus_blob_id` to shared `Entity` nodes (such as subject `"Alice"` or predicate `"memory"`) causes pruning one blob to retire entities needed by other live facts. External blob links must attach to `Fact` and `Blob` nodes only.
- **Walk depth doc vs default mismatch (`recall.rs:38-55`).** `Query::text` documents depth 4 for a 2-level taxonomy plus qualifying constraint (`restaurant -> steakhouse -> Peter Luger -> favorite_restaurant -> diet`), while its constructor sets `depth: 3`.

## 6. Gaps and required changes in Tidepool

Each gap includes why Walrus Memory needs it and whether changing Tidepool core makes sense.

| ID | Gap in Tidepool (`d8c45b9`) | Why Walrus Memory needs it | Workaround in prototype | Assessment: should Tidepool change? |
| --- | --- | --- | --- | --- |
| TP-1 | `Encoder::encode` is sync and infallible (`crates/tidepool-memory/src/encoder.rs:41-51`) | Production relayers call async fallible embedding APIs (OpenAI, OpenRouter, local gRPC) and Tidepool internally renders node text before calling `encode`. | Pre-embed asynchronously into `BridgeEncoder` cache, fallback to deterministic hash or blocking call on cache miss. | **Yes, high priority.** Make `Encoder` fallible (`Result<Embedding, E>`) and support async or batched pre-encoding in the compiler and query passes. |
| TP-2 | No tenant or compartment isolation inside one `Store` (`Class::Private` is global within a store) | Multi-tenant relayer serves thousands of `(owner, namespace)` spaces. | One `Store` directory and file lock per `(owner, namespace)` in an LRU pool. | **Depends on product direction.** Keep per-tenant stores if each user owns an independent portable journal, or add compartments if one shared team graph needs fine-grained ACLs. |
| TP-3 | Local-filesystem-only `Persist` with exclusive file lock (`crates/tidepool-memory/src/persist.rs`) | Stateless relayer pods and Nautilus TEE enclaves cannot keep plaintext `journal.jsonl` on local host disk and need Seal-encrypted Walrus or Postgres persistence. | Local `TIDEPOOL_DATA_DIR` directory per namespace for local E2E and `BENCHMARK_MODE`. | **Yes, high priority for Walrus Memory.** Extract a pluggable `JournalStorage` trait (load/append/snapshot bytes) so Tidepool can run purely in enclave RAM backed by encrypted Walrus blobs or Postgres. |
| TP-4 | No hard-delete / redaction-compaction path for `journal.jsonl` | Walrus Memory `forget` and `security_delete` must remove sensitive plaintext from server storage rather than only marking nodes retired. | Call `Store::prune` and document that `journal.jsonl` still retains historical bytes until store deletion. | **Yes, required for production compliance.** Add journal compaction or cryptographic erasure for pruned blobs and assertions while keeping auditability where allowed. |
| TP-5 | `tidepool serve` hardcodes `HashedTrigrams::default()` (`crates/tidepool/src/main.rs:267`) | External daemon integrators cannot get semantic recall without embedding Rust crates. | Bypass daemon by embedding crates in `services/server` (ADR-001). | **Yes, medium priority.** Expose pluggable encoder configuration in `tidepool serve`. |
| TP-6 | No built-in structured extractor in Rust crates for general prose to `Schema` ops (including edges) | Walrus Memory `/api/analyze` accepts raw conversation text and expects automatic extraction of facts, entities, valid time, and `qualifies`/`supersedes` edges. | Custom `TidepoolExtractor` prompt in `services/server/src/tidepool/extractor.rs` using `tidepool_schema::FORMAT_HELP`. | **Optional for Tidepool core.** Extraction prompts are model- and domain-specific, so owning extraction in Walrus Memory makes sense, though shipping a reference extractor contract with edge support in Tidepool helps adoption. |
| TP-7 | External reference linking (`blob_id` provenance) is not first-class on `Node::Blob` or `Assertion` | Walrus Memory needs every recalled memory to map cleanly back to its Walrus `blob_id` (and Postgres `id`) without polluting rendered fact text. | Store Walrus `blob_id` in `<dir>/walrus_refs.jsonl` attached only to `Fact` and `Blob` nodes (never shared `Entity` nodes). | **Nice to have.** An optional opaque `external_ref` metadata field on `Blob` or `Assertion` avoids extra sidecar files. |
| TP-8 | Undeclared predicates default to `WriteContext.clearance` (`Class::TOP` / `Secret`) with no loud warning on `Private` reads (`fold.rs:205`) | Open-vocabulary LLM extraction produces new predicates on the fly; silently hiding them from `Private` readers causes empty recalls that look like retrieval bugs. | Declare `"memory"` at `Class::Private` on bootstrap and bind `WriteContext::at_clearance(Class::Private)`. | **Yes, DX improvement.** Default `WriteContext::new` clearance to an explicit parameter or document/surface undeclared-predicate visibility drops clearly in diagnostics. |
| TP-9 | `Store::open` replays full journal on stale `graph.json` or encoder mismatch without async/batched re-encoding (`persist.rs:68,266`) | Any external embedding provider fails or zeroes vectors during cold-open replay after a crash or process eviction. | Force `store.flush()` after every commit/prune and preserve cached encoder ID via `peek_cached_encoder_id` on read/admin opens. | **Yes, part of TP-1 and TP-3.** Persist embeddings alongside journal or support batched async re-encoding on open. |

## 7. Journey log and observations

Entries are appended chronologically as we build, test, and benchmark. Full append-only decision trail is in `decisions.tsv`.

- **2026-12-18 (Setup):** Confirmed `rustc 1.98.0` and prebuilt `tidepool` binary exist locally. Confirmed OrbStack is installed for local Postgres and Redis (`services/server/docker-compose.yml`), and `sui` plus `walrus` binaries are installed at `~/.local/bin/`. Confirmed `internal/reference/` is the correct non-published location because `docs.wal.app` imports everything under `docs/`.
- **2026-12-18 (Unit 1):** Built `services/server/src/tidepool/` behind optional `tidepool` Cargo feature with zero edits to Tidepool crates. Verified Rust `edition = "2024"` / `resolver = "3"` Tidepool path crates compile cleanly inside `memwal-server` (`edition = "2021"`). Discovered and resolved 6 subtle Tidepool integration behaviors: undeclared-predicate `Secret` floor (`fold.rs:205`), `Channel` requirement for `Trusted` writes (`fold.rs:152`), exact `render::full` debug-quote formatting (`render.rs:26,45`), `graph.json` `flush_every = 64` + encoder-stamp replay (`persist.rs:68,266`), shared-entity safety on `forget_by_blob_id`, and `Query::text` doc-vs-code walk depth (4 vs 3). Also verified in `routes/admin.rs:63-88` that `POST /api/forget` deletes an entire `(owner, namespace)` (mapping cleanly to `TidepoolService::reset_namespace`, which hard-deletes `<dir>`), whereas per-memory deletion lives in `security_delete.rs` (hitting TP-4 `prune` journal retention).
