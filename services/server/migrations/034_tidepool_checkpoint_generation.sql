-- WALM-1148: Monotonic compaction generation fencing for Tidepool checkpoints.
-- Compaction increments `generation` (1 -> 2 -> ...) so stale pre-compaction
-- checkpoint uploads from another pod (even with a higher old `head_pos`) are
-- rejected with HTTP 409 Conflict instead of resurrecting deleted data.

ALTER TABLE tidepool_checkpoints
    ADD COLUMN IF NOT EXISTS generation BIGINT NOT NULL DEFAULT 1;
