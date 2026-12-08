-- services/server/migrations/032_memory_tombstones_deleted_xid_index.sql
--
-- Supports the incremental-sync late-commit check on `memory_tombstones`, which
-- filters by `owner = $1 AND deleted_xid >= pg_snapshot_xmin($2::pg_snapshot)`
-- and tests `(deleted_at, memory_id) <= ($3, $4)` without touching the heap
-- when the visibility map allows an index-only scan.
--
-- Own file: `CREATE INDEX CONCURRENTLY` cannot run inside a transaction block
-- (sqlx::raw_sql wraps a multi-statement file in one). Registered in
-- `CONCURRENTLY_BUILT_INDEXES` for invalid-index recovery on restart.

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_memory_tombstones_owner_deleted_xid
    ON memory_tombstones (owner, deleted_xid, deleted_at, memory_id);
