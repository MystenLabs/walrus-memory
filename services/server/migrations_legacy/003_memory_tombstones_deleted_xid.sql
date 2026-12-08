-- Ensure `memory_tombstones.deleted_xid` exists on LEGACY_DB_URL when it
-- points at an isolated V1 database that does not run `migrations/030`.
--
-- `security_delete_store::finalize_batch_deleted` updates `deleted_xid` on
-- conflict so incremental sync observes tombstones written by security-delete
-- on shared-database deployments. Guarded with `to_regclass` and
-- `pg_attribute` so shared-database deployments (where migration 030 already
-- added the column) and minimal schemas without `memory_tombstones` skip
-- `ALTER TABLE` without taking a lock.
DO $$
DECLARE
    tombstones_rel regclass := to_regclass('memory_tombstones');
BEGIN
    IF tombstones_rel IS NOT NULL
       AND NOT EXISTS (
           SELECT 1
           FROM pg_attribute
           WHERE attrelid = tombstones_rel
             AND attname = 'deleted_xid'
             AND NOT attisdropped
       )
    THEN
        ALTER TABLE memory_tombstones
            ADD COLUMN IF NOT EXISTS deleted_xid xid8 NOT NULL DEFAULT '3'::xid8;
        ALTER TABLE memory_tombstones
            ALTER COLUMN deleted_xid SET DEFAULT pg_current_xact_id();
    END IF;
END $$;
