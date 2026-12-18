/* ============================================================================
 * Dedicated Least-Privilege PostgreSQL Role: "tools-replay"
 * ============================================================================
 *
 * PURPOSE
 * -------
 * Provisions the dedicated PostgreSQL login role "tools-replay" used by
 * @memwal/internal-replay (tools/internal-replay/) via the
 * TOOLS_REPLAY_DATABASE_URL environment variable.
 *
 * Separating this role from the high-privilege application DATABASE_URL lets
 * operators store both URLs side by side in a secret manager (1Password,
 * Doppler, etc.) while enforcing strict least privilege on replay operations.
 *
 * WHAT THIS ROLE CAN DO
 * ---------------------
 * - Connect to the current database and hold session-level Postgres advisory
 *   locks (pg_try_advisory_lock / pg_advisory_unlock / pg_locks heartbeat,
 *   which are built-in functions available to any role with CONNECT).
 * - Read (SELECT) only the 9 tables required by audit, dry-run, execute, and
 *   verify safety fences.
 * - On `run --execute`, atomically:
 *     1. UPDATE only the 9 replay-reset columns on public.remember_jobs
 *        (cannot modify owner, namespace, blob_id, blob_object_id,
 *        prepare_claim_token, idempotency_key, or request_fingerprint).
 *     2. INSERT new Pending wallet_jobs rows into apalis.jobs (append-only;
 *        cannot UPDATE or DELETE existing queue rows).
 *
 * WHAT THIS ROLE CANNOT DO
 * ------------------------
 * - No SUPERUSER, CREATEDB, CREATEROLE, INHERIT, or REPLICATION privileges.
 * - No DELETE, TRUNCATE, or DDL (CREATE/ALTER/DROP) anywhere.
 * - No write access to vector_entries, memory_tombstones, watermarks, or any
 *   safety-fence table.
 * - No access (not even SELECT) to unrelated tables such as accounts,
 *   delegate_key_cache, mcp_oauth_*, or app_auth_clients.
 *
 * USAGE, PASSWORD GENERATION & IDEMPOTENCY
 * ----------------------------------------
 * 1. Zero placeholders — run this script as-is while connected to the target
 *    database (e.g. memwal or neondb) as the database/table owner (e.g.
 *    neondb_owner on Neon).
 * 2. On first run, Postgres generates a 64-char URL-safe hex password (244 bits
 *    of CSPRNG entropy via built-in gen_random_uuid(), zero extensions needed)
 *    and returns it ONCE in the final SELECT result row. Save it into your
 *    secret manager as TOOLS_REPLAY_DATABASE_URL and clear your SQL result tab.
 * 3. Safe to re-run (or to run after creating the role in Neon Console): if
 *    "tools-replay" already exists, its password is NOT overwritten (final row
 *    returns NULL), role attributes are normalized, direct grants on managed
 *    schemas/tables are revoked, and the exact minimal grant set is re-applied.
 * ============================================================================
 */

BEGIN;

-- Create the dedicated login role with a Postgres-generated 244-bit CSPRNG
-- password only if it does not already exist, so re-runs are idempotent and
-- never overwrite an already-provisioned (or Neon-managed) password.
DO $$
DECLARE
    v_password text;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tools-replay') THEN
        v_password := replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', '');
        EXECUTE format('CREATE ROLE "tools-replay" WITH LOGIN PASSWORD %L', v_password);
        -- Stash the one-time password in a session GUC so the post-COMMIT SELECT can return and wipe it.
        PERFORM set_config('tools_role.replay_password', v_password, false);
    ELSE
        -- Clear any stale GUC value when the role already exists so password is reported as unchanged.
        PERFORM set_config('tools_role.replay_password', '', false);
    END IF;
END
$$;

-- Enforce minimal non-privileged role flags on every run without requiring
-- superuser privileges (safe under Neon's neondb_owner / CREATEROLE role).
ALTER ROLE "tools-replay" WITH LOGIN NOCREATEDB NOCREATEROLE NOINHERIT;

-- Allow the role to connect to whichever database this script is executed
-- against (resolved dynamically via current_database() with no placeholder).
DO $$
BEGIN
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO "tools-replay"', current_database());
END
$$;

-- Revoke any prior direct grants on managed schemas and tables so re-running
-- this script always converges to the exact minimal privilege set below.
REVOKE ALL ON SCHEMA public, apalis FROM "tools-replay";
REVOKE ALL ON TABLE
    public.remember_jobs,
    public.vector_entries,
    public.memory_tombstones,
    public.storage_reservations,
    public.account_owner_deactivations,
    public.deletion_batches,
    public.delete_blobs_tracking,
    public.watermarks,
    apalis.jobs
FROM "tools-replay";

-- Schema resolution (USAGE only; intentionally no CREATE so DDL is blocked):
-- Resolve MemWal tables in public during audit, run, and verify.
GRANT USAGE ON SCHEMA public TO "tools-replay";
-- Resolve apalis.jobs and allow its AFTER INSERT trigger apalis.notify_new_jobs() to run.
GRANT USAGE ON SCHEMA apalis TO "tools-replay";

-- Read-only (SELECT) table privileges required across audit, run, and verify:
-- Scan failed jobs in the outage window, check (owner, namespace) idempotency_key/request_fingerprint dedup fences, and verify final done + blob_id state.
GRANT SELECT ON TABLE public.remember_jobs TO "tools-replay";
-- Project per-owner storage usage against quota, skip jobs that already have a vector row, and verify 1:1 vector parity with zero duplicates.
GRANT SELECT ON TABLE public.vector_entries TO "tools-replay";
-- Fence out deleted memories and (owner, namespace) tombstones so forgotten user data is never resurrected.
GRANT SELECT ON TABLE public.memory_tombstones TO "tools-replay";
-- Include active reservations in owner quota projection and verify zero leaked reservations remain after replay settles.
GRANT SELECT ON TABLE public.storage_reservations TO "tools-replay";
-- Fence out owners whose MemWal account has been deactivated on-chain.
GRANT SELECT ON TABLE public.account_owner_deactivations TO "tools-replay";
-- Fence out owners with an active or recorded account deletion batch.
GRANT SELECT ON TABLE public.deletion_batches TO "tools-replay";
-- Fence out owners with blobs tracked for deletion.
GRANT SELECT ON TABLE public.delete_blobs_tracking TO "tools-replay";
-- Verify watermarks.chain_id matches --network (mainnet/testnet) before executing any mutation.
GRANT SELECT ON TABLE public.watermarks TO "tools-replay";
-- Read original Killed wallet_jobs JSONB payloads + SEAL ciphertext headers, check deterministic ULID idempotency, and audit post-window requeues vs duplicates.
GRANT SELECT ON TABLE apalis.jobs TO "tools-replay";

-- Minimal write privileges required ONLY by `run --execute` (tools/internal-replay/src/sql-batch.ts):
-- Column-restricted UPDATE on public.remember_jobs: resets eligible failed rows back to running without allowing edits to owner, namespace, blob_id, prepare_claim_token, or idempotency keys.
GRANT UPDATE (
    status,                      -- Transition eligible failed row from 'failed' to 'running' when re-enqueuing.
    error_msg,                   -- Clear previous outage error_msg (SET NULL) on replay reset.
    upload_wallet_index,         -- Clear stale pre-outage uploader wallet index (SET NULL).
    upload_wallet_address,       -- Clear stale pre-outage uploader wallet address (SET NULL).
    upload_execution_identity,   -- Clear uncommitted upload execution identity journal (SET NULL).
    upload_resume_step,          -- Clear stale pre-outage upload resume checkpoint (SET NULL).
    upload_register_transaction, -- Clear uncommitted register tx field (SET NULL; non-NULL rows are fenced out in WHERE).
    prepare_claimed_at,          -- Clear stale prepare claim timestamp (SET NULL) while keeping prepare_claim_token untouched.
    updated_at                   -- Stamp NOW() when resetting the row to 'running'.
) ON TABLE public.remember_jobs TO "tools-replay";

-- Append-only INSERT on apalis.jobs to enqueue deterministic-ULID Pending wallet_jobs rows (ON CONFLICT (id) DO NOTHING); no UPDATE or DELETE allowed on the queue.
GRANT INSERT ON TABLE apalis.jobs TO "tools-replay";

COMMIT;

-- Return the one-time generated password as the final query result (displayed
-- cleanly by Neon SQL Editor, psql, and GUI clients) and immediately wipe the
-- session GUC in the same statement.
WITH captured AS MATERIALIZED (
    SELECT NULLIF(current_setting('tools_role.replay_password', true), '') AS pw
)
SELECT
    'tools-replay' AS role_name,
    CASE
        WHEN pw IS NOT NULL THEN 'created'
        ELSE 'already_exists (password unchanged)'
    END AS status,
    pw AS generated_password
FROM captured
WHERE set_config('tools_role.replay_password', '', false) = '';
