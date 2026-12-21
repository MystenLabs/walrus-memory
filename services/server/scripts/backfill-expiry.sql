-- psql -X -f backfill-expiry.sql                         (read-only preview)
-- psql -X -v snapshot=on -f backfill-expiry.sql          (once before rollout)
-- psql -X -v enqueue=on -f backfill-expiry.sql           (after migration 033)
-- psql -X -v report=on -f backfill-expiry.sql            (aggregate only)
-- Snapshot mode requires CREATE on schema public with the default search path.
-- With a local snapshot, load (id, blob_id) into a session-local TEMP table
-- named expiry_backfill_cohort and skip snapshot mode. Keep the same session.
-- Use a restricted operations role. Drop expiry_backfill_cohort after verification.
-- The relayer processes 100 rows per 5 minutes, including regular refreshes.
-- Repeat enqueue as needed. The ordinary sweep also reaches unqueued rows.
\set ON_ERROR_STOP on
SELECT count(*) AS blank, count(DISTINCT owner) AS owners,
       count(*) FILTER (WHERE expiry_synced_at IS NULL) AS never_scheduled
FROM vector_entries WHERE end_epoch IS NULL;

\if :{?snapshot}
\if :snapshot
BEGIN;
CREATE TABLE IF NOT EXISTS expiry_backfill_cohort AS
SELECT id, blob_id FROM vector_entries WHERE end_epoch IS NULL;
REVOKE ALL ON expiry_backfill_cohort FROM PUBLIC;
COMMIT;
\endif
\endif

\if :{?enqueue}
\if :enqueue
-- Leave never-scheduled rows first. Skip in-flight attempts, settled reasons
-- and previously queued rows. Interrupted attempts requalify after one day.
WITH batch AS (
    SELECT v.id FROM vector_entries v JOIN expiry_backfill_cohort USING (id, blob_id)
    WHERE end_epoch IS NULL AND (expiry_reason IS NULL OR expiry_reason = 'lookup_failed')
      AND expiry_synced_at < now() - interval '24 hours'
      AND expiry_synced_at > '-infinity'
    ORDER BY owner, v.id LIMIT 1000 FOR UPDATE OF v SKIP LOCKED
)
UPDATE vector_entries v SET expiry_synced_at = '-infinity'
FROM batch WHERE batch.id = v.id;
\endif
\endif

\if :{?report}
\if :report
WITH cohort AS (
    SELECT v.id, owner, end_epoch, expires_at, expiry_reason
    FROM expiry_backfill_cohort c LEFT JOIN vector_entries v USING (id, blob_id)
)
SELECT count(*) AS original, count(*) FILTER (WHERE id IS NULL) AS removed_from_index,
       count(end_epoch) AS filled, min(expires_at) AS earliest_expiry,
       count(*) FILTER (WHERE end_epoch IS NULL AND expiry_reason = 'nonexistent') AS gone,
       count(*) FILTER (WHERE end_epoch IS NULL AND expiry_reason = 'no_verified_lease') AS unverified,
       count(*) FILTER (WHERE end_epoch IS NULL AND expiry_reason = 'lookup_failed') AS failed,
       count(*) FILTER (WHERE id IS NOT NULL AND end_epoch IS NULL AND expiry_reason IS NULL) AS pending
FROM cohort;

-- Distribution of per-owner counts. Never export owner or memory identifiers.
WITH per_owner AS (
    SELECT owner, count(*) AS gone
    FROM expiry_backfill_cohort JOIN vector_entries USING (id, blob_id)
    WHERE end_epoch IS NULL AND expiry_reason = 'nonexistent'
    GROUP BY owner
)
SELECT gone, count(*) AS owners FROM per_owner GROUP BY gone ORDER BY gone;
\endif
\endif
