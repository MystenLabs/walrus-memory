-- WALM-1148: Durable namespace reset epoch fencing table.
-- Deleting `tidepool_checkpoints` and `tidepool_provenance_blobs` on `/api/forget`
-- increments `reset_epoch` here so in-flight checkpoint or provenance publications
-- from before the reset cannot re-insert rows and resurrect forgotten data.

CREATE TABLE IF NOT EXISTS tidepool_namespace_epochs (
    owner       TEXT NOT NULL,
    namespace   TEXT NOT NULL,
    reset_epoch BIGINT NOT NULL DEFAULT 1,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (owner, namespace)
);
