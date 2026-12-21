-- WALM-1148: Track exact Seal ciphertext byte size on offloaded provenance blobs
-- so per-owner storage quota accounting sums actual Walrus ciphertext bytes across
-- `vector_entries`, `tidepool_checkpoints`, `tidepool_provenance_blobs`, and `tidepool_brains`.

ALTER TABLE tidepool_provenance_blobs
    ADD COLUMN IF NOT EXISTS ciphertext_bytes BIGINT NOT NULL DEFAULT 0;
