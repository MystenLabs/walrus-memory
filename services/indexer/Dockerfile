# ============================================================
# Walrus Memory Indexer — checkpoint-ingestion (sui-indexer-alt-framework)
# Reads static checkpoint files from a public bucket; no fullnode event API.
# ============================================================

FROM rust:1-bookworm AS builder
WORKDIR /app
# libpq-dev: diesel/postgres links pq-sys at build. cmake: aws-lc-sys (framework TLS).
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq-dev pkg-config cmake \
    && rm -rf /var/lib/apt/lists/*
# crates.io + the Sui git dep flake on HTTP/2 framing under load; retry + disable mux.
ENV CARGO_NET_RETRY=10 CARGO_HTTP_MULTIPLEXING=false

# Dep-cache layer: compile the (heavy) dependency graph against a dummy main so a
# source-only change reuses it instead of recompiling the Sui git deps.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo "fn main() {}" > src/main.rs && cargo build --release && rm -rf src
COPY src/ src/
COPY migrations/ migrations/
RUN touch src/main.rs && cargo build --release

# ── Runtime ─────────────────────────────────────────────────
FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates libpq5 \
    && rm -rf /var/lib/apt/lists/*
# USER is numeric so Kubernetes runAsNonRoot can verify it (a name cannot be
# checked, and Pod Security "restricted" refuses the pod).
RUN useradd -ms /bin/bash -u 10001 appuser
USER 10001
WORKDIR /app
COPY --from=builder --chown=appuser:appuser /app/target/release/memwal-indexer ./memwal-indexer

# Testnet-safe defaults. Production overrides the first two with the mainnet
# checkpoint bucket and a checkpoint before the mainnet package publish.
# `--first-checkpoint` only seeds a pipeline with no row in the `watermarks`
# table (`accounts_v1`, `account_owner_deactivations_v1`); with a row,
# including on a restored database, it resumes at the watermark's
# checkpoint + 1.
# INDEXER_DB_POOL_SIZE caps connections on the database shared with the
# relayer; without the flag the framework opens up to 100.
ENV INDEXER_REMOTE_STORE_URL=https://checkpoints.testnet.sui.io \
    INDEXER_FIRST_CHECKPOINT=360074900 \
    INDEXER_DB_POOL_SIZE=10
CMD ["sh", "-c", "exec ./memwal-indexer --remote-store-url \"$INDEXER_REMOTE_STORE_URL\" --first-checkpoint \"$INDEXER_FIRST_CHECKPOINT\" --db-connection-pool-size \"$INDEXER_DB_POOL_SIZE\""]
