/* ============================================================================
 * Dedicated Least-Privilege PostgreSQL Role: "tools-renewal"
 * ============================================================================
 *
 * PURPOSE
 * -------
 * Provisions the dedicated PostgreSQL login role "tools-renewal" used by
 * @memwal/internal-renewal (tools/internal-renewal/) via the
 * TOOLS_RENEWAL_DATABASE_URL environment variable for production/testnet
 * `plan`, `run`, and `verify` operations.
 *
 * Separating this role from the high-privilege application DATABASE_URL lets
 * operators store both URLs side by side in a secret manager (1Password,
 * Doppler, etc.) while enforcing strict least privilege on renewal runs.
 *
 * WHAT THIS ROLE CAN DO
 * ---------------------
 * - Connect to the current database and hold session-level Postgres advisory
 *   locks (pg_try_advisory_lock / pg_advisory_unlock / pg_locks heartbeat,
 *   which are built-in functions available to any role with CONNECT).
 * - Read (SELECT) only the 4 tables required by cohort discovery, tombstone /
 *   deletion filtering, chain watermark validation, row locking, and post-run
 *   verification.
 * - On `run --execute`, lock matching rows (`SELECT ... FOR UPDATE`) and
 *   UPDATE only the 5 expiry-metadata columns on public.vector_entries
 *   (cannot modify owner, blob_id, namespace, embedding, plaintext, importance,
 *   or metadata_synced_at).
 *
 * WHAT THIS ROLE CANNOT DO
 * ------------------------
 * - No SUPERUSER, CREATEDB, CREATEROLE, INHERIT, or REPLICATION privileges.
 * - No INSERT, DELETE, TRUNCATE, or DDL (CREATE/ALTER/DROP) anywhere.
 * - No access (not even SELECT) to remember_jobs, apalis.*, accounts,
 *   delegate_key_cache, mcp_oauth_*, or app_auth_clients.
 * - Intentionally omits INSERT/DELETE on vector_entries/memory_tombstones and
 *   UPDATE(importance), which are only used by testnet-only `rehearsal-seed`
 *   and `e2e` harness modes against disposable non-production databases.
 *
 * USAGE & IDEMPOTENCY
 * -------------------
 * 1. Replace the password placeholder in the CREATE ROLE statement below with a
 *    strong generated password (it is the only placeholder in this file).
 * 2. Run this script while connected to the target database (e.g. memwal or
 *    neondb) as the database/table owner (e.g. neondb_owner on Neon).
 * 3. Safe to re-run: creates "tools-renewal" only if it does not already exist
 *    (preserving any existing password), resets role attributes, revokes
 *    direct grants on managed schema/tables, and re-applies the exact minimal
 *    privilege set inside a single transaction.
 * ============================================================================
 */

BEGIN;

-- Create the dedicated login role only if it does not already exist so re-runs
-- are idempotent and never clobber an already-provisioned password.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tools-renewal') THEN
        CREATE ROLE "tools-renewal" WITH LOGIN PASSWORD '<password>';
    END IF;
END
$$;

-- Enforce minimal non-privileged role flags on every run without requiring
-- superuser privileges (safe under Neon's neondb_owner / CREATEROLE role).
ALTER ROLE "tools-renewal" WITH LOGIN NOCREATEDB NOCREATEROLE NOINHERIT;

-- Allow the role to connect to whichever database this script is executed
-- against (resolved dynamically via current_database() with no placeholder).
DO $$
BEGIN
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO "tools-renewal"', current_database());
END
$$;

-- Revoke any prior direct grants on managed schema and tables so re-running
-- this script always converges to the exact minimal privilege set below.
REVOKE ALL ON SCHEMA public FROM "tools-renewal";
REVOKE ALL ON TABLE
    public.vector_entries,
    public.memory_tombstones,
    public.delete_blobs_tracking,
    public.watermarks
FROM "tools-renewal";

-- Schema resolution (USAGE only; intentionally no CREATE so DDL is blocked):
-- Resolve MemWal renewal tables in public during plan, run, and verify.
GRANT USAGE ON SCHEMA public TO "tools-renewal";

-- Read-only (SELECT) table privileges required across plan, run, and verify:
-- Scan expiring memories/owners/blobs, resolve non-canonical owner spellings, lock target rows (SELECT ... FOR UPDATE), and verify renewed expiry metadata.
GRANT SELECT ON TABLE public.vector_entries TO "tools-renewal";
-- Exclude tombstoned memories from candidate scans and distinguish concurrent user deletions during verification.
GRANT SELECT ON TABLE public.memory_tombstones TO "tools-renewal";
-- Skip blobs already tracked in deleting, deleted, or deleted_external states (fetchDeleteTrackedKeys).
GRANT SELECT ON TABLE public.delete_blobs_tracking TO "tools-renewal";
-- Verify watermarks.chain_id matches --network (mainnet/testnet) before spending gas or mutating Postgres.
GRANT SELECT ON TABLE public.watermarks TO "tools-renewal";

-- Minimal write privilege required ONLY by `run --execute` (tools/internal-renewal/src/db.ts updateRenewedEntries):
-- Column-restricted UPDATE on public.vector_entries: advances renewed Walrus expiry metadata (and permits SELECT ... FOR UPDATE row locking) without allowing edits to owner, blob_id, namespace, embedding, plaintext, importance, or metadata_synced_at.
GRANT UPDATE (
    end_epoch,        -- Monotonically advance renewed Walrus blob end_epoch via GREATEST(...).
    expires_at,       -- Update wall-clock expiry timestamp corresponding to the renewed epoch.
    expiry_synced_at, -- Stamp NOW() so server expiry sync recognizes the row as freshly synced.
    updated_at,       -- Advance modification timestamp when end_epoch / expires_at advances.
    updated_xid       -- Advance pg_current_xact_id() cursor for incremental sync clients when expiry advances.
) ON TABLE public.vector_entries TO "tools-renewal";

COMMIT;
