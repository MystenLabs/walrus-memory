-- WALM-1148: Walrus + Seal persistence tables for embedded Tidepool stores.
--
-- 1. `tidepool_checkpoints`: latest Seal-encrypted Walrus checkpoint blob per
--    `(owner, namespace)` so stateless relayer pods, TEEs, or new devices can
--    cold-hydrate a full Tidepool knowledge graph (`key` + `config.json` +
--    `journal.jsonl` + optional `vectors_f16.bin`).
-- 2. `tidepool_provenance_blobs`: heavy raw evidence blobs offloaded from
--    Tidepool's hot journal onto Seal-encrypted Walrus blobs (wrapper for TP-7).
-- 3. `tidepool_brains`: published Seal-encrypted `tidepool-brain` portable
--    knowledge bundles stored on Walrus for cross-namespace/cross-agent import.

CREATE TABLE IF NOT EXISTS tidepool_checkpoints (
    owner              TEXT        NOT NULL,
    namespace          TEXT        NOT NULL,
    checkpoint_blob_id TEXT        NOT NULL,
    head_pos           BIGINT      NOT NULL DEFAULT 0,
    raw_bytes          BIGINT      NOT NULL,
    gzip_bytes         BIGINT      NOT NULL,
    ciphertext_bytes   BIGINT      NOT NULL,
    payload_sha256     TEXT        NOT NULL,
    includes_f16       BOOLEAN     NOT NULL DEFAULT FALSE,
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (owner, namespace)
);

CREATE TABLE IF NOT EXISTS tidepool_provenance_blobs (
    owner          TEXT        NOT NULL,
    namespace      TEXT        NOT NULL,
    node_id        TEXT        NOT NULL,
    walrus_blob_id TEXT        NOT NULL,
    content_sha256 TEXT        NOT NULL,
    raw_bytes      BIGINT      NOT NULL,
    gzip_bytes     BIGINT      NOT NULL,
    preview_text   TEXT        NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (owner, namespace, node_id)
);

CREATE INDEX IF NOT EXISTS idx_tidepool_provenance_blob
    ON tidepool_provenance_blobs (owner, namespace, walrus_blob_id);

CREATE TABLE IF NOT EXISTS tidepool_brains (
    brain_id       TEXT        PRIMARY KEY,
    owner          TEXT        NOT NULL,
    namespace      TEXT        NOT NULL,
    topic          TEXT        NOT NULL,
    title          TEXT        NOT NULL,
    walrus_blob_id TEXT        NOT NULL,
    fingerprint    TEXT        NOT NULL,
    node_count     INTEGER     NOT NULL,
    edge_count     INTEGER     NOT NULL,
    raw_bytes      BIGINT      NOT NULL,
    gzip_bytes     BIGINT      NOT NULL,
    ciphertext_bytes BIGINT    NOT NULL,
    payload_sha256 TEXT        NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_tidepool_brains_owner
    ON tidepool_brains (owner, created_at DESC);
