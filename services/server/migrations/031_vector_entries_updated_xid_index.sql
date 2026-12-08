-- services/server/migrations/031_vector_entries_updated_xid_index.sql
--
-- Supports the incremental-sync late-commit check on `vector_entries`, which
-- filters by `owner = $1 AND updated_xid >= pg_snapshot_xmin($2::pg_snapshot)`
-- and tests `(updated_at, id) <= ($3, $4)` without touching the heap when the
-- visibility map allows an index-only scan.
--
-- Own file: `CREATE INDEX CONCURRENTLY` cannot run inside a transaction block
-- (sqlx::raw_sql wraps a multi-statement file in one). Registered in
-- `CONCURRENTLY_BUILT_INDEXES` for invalid-index recovery on restart.

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_vector_entries_owner_updated_xid
    ON vector_entries (owner, updated_xid, updated_at, id);
