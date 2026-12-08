-- services/server/migrations/030_memory_sync_xid.sql
--
-- Record the 64-bit PostgreSQL transaction ID (`xid8`) that last mutated each
-- `vector_entries` row or wrote each `memory_tombstones` row.
--
-- Incremental sync reads pair the keyset watermark with `pg_current_snapshot()`
-- inside a `REPEATABLE READ READ ONLY` transaction. Checking whether any row
-- behind the previous watermark carries an `xid8` not visible in the previous
-- snapshot detects overlapping out-of-order commits without write-path advisory
-- locks or row rewrites.
--
-- Existing rows receive the constant `'3'::xid8` (FirstNormalTransactionId),
-- which PostgreSQL 11+ applies metadata-only without rewriting the table or
-- scanning for `NOT NULL`, and which is always visible to every normal
-- snapshot. The column default is then switched to `pg_current_xact_id()` so
-- every new insert stamps its committing transaction ID automatically.
--
-- Guarded with `pg_attribute` on `'<table>'::regclass` (matching 015's
-- search_path resolution) so subsequent boots skip `ALTER TABLE` and take no
-- lock on `vector_entries` or `memory_tombstones`.

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_attribute
        WHERE attrelid = 'vector_entries'::regclass
          AND attname = 'updated_xid'
          AND NOT attisdropped
    ) THEN
        ALTER TABLE vector_entries
            ADD COLUMN IF NOT EXISTS updated_xid xid8 NOT NULL DEFAULT '3'::xid8;
        ALTER TABLE vector_entries
            ALTER COLUMN updated_xid SET DEFAULT pg_current_xact_id();
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_attribute
        WHERE attrelid = 'memory_tombstones'::regclass
          AND attname = 'deleted_xid'
          AND NOT attisdropped
    ) THEN
        ALTER TABLE memory_tombstones
            ADD COLUMN IF NOT EXISTS deleted_xid xid8 NOT NULL DEFAULT '3'::xid8;
        ALTER TABLE memory_tombstones
            ALTER COLUMN deleted_xid SET DEFAULT pg_current_xact_id();
    END IF;
END $$;
