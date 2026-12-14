import { normalizeSuiAddress } from '@mysten/sui/utils';
import postgres from 'postgres';

// Deterministic 64-bit Postgres session advisory lock key ("MEMWALRE").
export const RENEWAL_ADVISORY_LOCK_KEY = '5567943435898061381';

// Matches services/server/src/storage/db.rs:240: only the three states where
// the Walrus Blob is actively being deleted or already gone. 'expired' is NOT
// filtered because the reconciler sets it EXPIRY_MARGIN_EPOCHS (~14d on mainnet)
// ahead of real expiry; authoritative on-chain expiry check runs separately.
export const DELETE_TRACKING_SKIP_STATES = ['deleting', 'deleted', 'deleted_external'] as const;
const VERIFY_DB_ID_CHUNK_SIZE = 1_000;

export interface VectorCandidateRow {
  id: string;
  owner: string;
  namespace: string;
  blob_id: string;
  end_epoch: number | null;
  blob_size_bytes: number;
}

export interface VectorVerificationRow {
  id: string;
  owner: string;
  namespace: string;
  blob_id: string;
  end_epoch: number | null;
  expires_at: string | null;
  created_at: string;
}

export interface RenewalDb {
  serverVersion(): Promise<string>;
  fetchDeleteTrackedKeys(pairs: Array<{ owner: string; blobId: string }>): Promise<Set<string>>;
  fetchCandidateBatch(params: {
    afterId: string | null;
    limit: number;
    maxEndEpoch: number | null;
    owners?: string[];
  }): Promise<VectorCandidateRow[]>;
  fetchCandidateOwners?(params: {
    afterOwner: string | null;
    limit: number;
    maxEndEpoch: number | null;
    owners?: string[];
  }): Promise<string[]>;
  fetchOwnerCandidateBlobIds?(params: {
    owners: string[];
    maxEndEpoch: number | null;
  }): Promise<string[]>;
  updateRenewedEntries(params: {
    vectorEntryIds: string[];
    owner: string;
    blobId: string;
    newEndEpoch: number;
    expiresAt: Date;
  }): Promise<{ updatedIds: string[]; missingIds: string[]; mismatchedIds: string[] }>;
  fetchEntriesByIds(ids: string[]): Promise<VectorVerificationRow[]>;
  fetchTombstoneIds(ids: string[]): Promise<Set<string>>;
  close(): Promise<void>;
}

export function normalizeOwnerKey(raw: string): string {
  return /^0x[0-9a-fA-F]{1,64}$/.test(raw) ? normalizeSuiAddress(raw) : raw;
}

export function ownerBlobKey(owner: string, blobId: string): string {
  return `${normalizeOwnerKey(owner)}\0${blobId}`;
}

export interface PostgresAdvisoryLockOptions {
  heartbeatMs?: number;
  heartbeatTimeoutMs?: number;
  unlockTimeoutMs?: number;
  sqlFactory?: typeof postgres;
}

const TIMEOUT_SENTINEL = Symbol('timeout');

async function raceTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T | typeof TIMEOUT_SENTINEL> {
  let timer: NodeJS.Timeout | undefined;
  // Prevent unhandled rejections if the timeout wins before the underlying query rejects.
  promise.catch(() => {});
  try {
    return await Promise.race([
      promise,
      new Promise<typeof TIMEOUT_SENTINEL>((resolve) => {
        timer = setTimeout(() => resolve(TIMEOUT_SENTINEL), timeoutMs);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/**
 * Holds a session-scoped Postgres advisory lock on a dedicated direct connection
 * (`max_lifetime: 0`, TCP keep-alive, close detection + bounded lock heartbeat)
 * so two operators cannot concurrently pay to renew the same cohort, and any
 * dropped or blackholed socket aborts the run immediately rather than continuing unlocked.
 */
export class PostgresAdvisoryLock {
  private sql: ReturnType<typeof postgres> | null = null;
  private reserved: Awaited<ReturnType<ReturnType<typeof postgres>['reserve']>> | null = null;
  private heartbeatTimer: NodeJS.Timeout | null = null;
  private heartbeatInFlight = false;
  private acquired = false;
  private releasing = false;
  private lost = false;
  private readonly heartbeatMs: number;
  private readonly heartbeatTimeoutMs: number;
  private readonly unlockTimeoutMs: number;
  private readonly sqlFactory: typeof postgres;

  constructor(
    private readonly databaseUrl: string,
    private readonly onLoss?: (reason: string) => void,
    optionsOrHeartbeatMs: number | PostgresAdvisoryLockOptions = 15_000,
  ) {
    if (typeof optionsOrHeartbeatMs === 'number') {
      this.heartbeatMs = optionsOrHeartbeatMs;
      this.heartbeatTimeoutMs = 10_000;
      this.unlockTimeoutMs = 3_000;
      this.sqlFactory = postgres;
    } else {
      this.heartbeatMs = optionsOrHeartbeatMs.heartbeatMs ?? 15_000;
      this.heartbeatTimeoutMs = optionsOrHeartbeatMs.heartbeatTimeoutMs ?? 10_000;
      this.unlockTimeoutMs = optionsOrHeartbeatMs.unlockTimeoutMs ?? 3_000;
      this.sqlFactory = optionsOrHeartbeatMs.sqlFactory ?? postgres;
    }
  }

  get isLost(): boolean {
    return this.lost;
  }

  private notifyLoss(reason: string): void {
    if (this.releasing || this.lost) return;
    this.lost = true;
    this.stopHeartbeat();
    this.onLoss?.(reason);
  }

  private stopHeartbeat(): void {
    if (this.heartbeatTimer) {
      clearTimeout(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
  }

  private scheduleHeartbeat(): void {
    this.stopHeartbeat();
    if (this.releasing || this.lost || !this.acquired) return;
    this.heartbeatTimer = setTimeout(() => {
      this.heartbeatTimer = null;
      void this.checkLockHeld();
    }, this.heartbeatMs);
    this.heartbeatTimer.unref();
  }

  async acquire(): Promise<void> {
    this.releasing = false;
    this.lost = false;
    this.acquired = false;
    this.heartbeatInFlight = false;
    this.sql = this.sqlFactory(this.databaseUrl, {
      max: 1,
      idle_timeout: 0,
      max_lifetime: 0,
      keep_alive: 30,
      onclose: () => {
        this.notifyLoss('Postgres advisory lock connection closed unexpectedly');
      },
    });
    this.reserved = await this.sql.reserve();
    const rows = await this.reserved`
      SELECT pg_try_advisory_lock(${RENEWAL_ADVISORY_LOCK_KEY}::bigint) AS acquired
    `;
    if (!rows[0]?.acquired) {
      await this.release();
      throw new Error(
        'Another renewal run holds the Postgres session advisory lock; wait for it to finish before starting a concurrent run',
      );
    }
    this.acquired = true;
    this.scheduleHeartbeat();
  }

  private async checkLockHeld(): Promise<void> {
    if (this.releasing || this.lost || !this.reserved || !this.acquired || this.heartbeatInFlight) {
      return;
    }
    this.heartbeatInFlight = true;
    try {
      const query = this.reserved`
        SELECT EXISTS (
          SELECT 1 FROM pg_locks
          WHERE locktype = 'advisory'
            AND objsubid = 1
            AND pid = pg_backend_pid()
            AND granted = true
            AND ((classid::bigint << 32) | (objid::bigint & 4294967295)) = ${RENEWAL_ADVISORY_LOCK_KEY}::bigint
        ) AS held
      `;
      const outcome = await raceTimeout(query, this.heartbeatTimeoutMs);
      if (outcome === TIMEOUT_SENTINEL) {
        this.notifyLoss('Postgres advisory lock heartbeat timed out');
        const stuckSql = this.sql;
        this.reserved = null;
        this.sql = null;
        if (stuckSql) {
          void stuckSql.end({ timeout: 1 }).catch(() => {});
        }
        return;
      }
      if (!outcome[0]?.held) {
        this.notifyLoss('Postgres session advisory lock is no longer held by this session');
      }
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      this.notifyLoss(`Postgres advisory lock heartbeat failed: ${msg}`);
    } finally {
      this.heartbeatInFlight = false;
      if (!this.releasing && !this.lost && this.acquired) {
        this.scheduleHeartbeat();
      }
    }
  }

  async release(): Promise<void> {
    this.releasing = true;
    this.stopHeartbeat();
    const reserved = this.reserved;
    const wasAcquired = this.acquired;
    const wasLost = this.lost;
    this.reserved = null;
    this.acquired = false;

    // Never touch `reserved` after connection loss: in postgres@3.4.8 its internal
    // socket is null and queueing a write throws an uncaught TypeError on setImmediate.
    if (reserved && !wasLost) {
      if (wasAcquired) {
        try {
          await raceTimeout(
            reserved`SELECT pg_advisory_unlock(${RENEWAL_ADVISORY_LOCK_KEY}::bigint)`,
            this.unlockTimeoutMs,
          );
        } catch {
          // Best-effort unlock before closing the session.
        }
      }
      try {
        reserved.release();
      } catch {
        // Ignore release errors.
      }
    }

    const sql = this.sql;
    this.sql = null;
    if (sql) {
      try {
        await sql.end({ timeout: 5 });
      } catch {
        // Ignore shutdown errors.
      }
    }
  }
}

/**
 * Zero-DDL Postgres client for reading vector_entries and committing renewed
 * expiry metadata without touching metadata_synced_at or failing on concurrent
 * user updates (e.g. importance) or deletes.
 */
export class PostgresRenewalDb implements RenewalDb {
  private readonly sql: ReturnType<typeof postgres>;
  private hasDeleteTrackingTable: boolean | null = null;
  private hasUpdatedXidColumn: boolean | null = null;
  private nonCanonicalOwnersPromise: Promise<Map<string, string[]>> | null = null;

  constructor(databaseUrl: string, maxConnections = 8, sqlFactory: typeof postgres = postgres) {
    this.sql = sqlFactory(databaseUrl, { max: Math.max(2, maxConnections), idle_timeout: 20 });
  }

  /**
   * Cache any non-canonical raw `vector_entries.owner` spellings (uppercase or unpadded hex)
   * keyed by canonical Sui address so `v.owner = ANY($ownerFilter)` keeps using
   * `idx_vector_entries_owner` while matching every raw spelling in Postgres (including on
   * resume when SQLite only persisted the canonical address).
   */
  private loadNonCanonicalOwnersByCanonical(): Promise<Map<string, string[]>> {
    if (!this.nonCanonicalOwnersPromise) {
      this.nonCanonicalOwnersPromise = (async () => {
        const rows = await this.sql`
          SELECT DISTINCT owner
          FROM vector_entries
          WHERE owner !~ '^0x[0-9a-f]{64}$'
        `;
        const byNorm = new Map<string, string[]>();
        for (const row of rows) {
          const raw = String(row.owner);
          const norm = normalizeOwnerKey(raw);
          const list = byNorm.get(norm);
          if (list) list.push(raw);
          else byNorm.set(norm, [raw]);
        }
        return byNorm;
      })().catch((error) => {
        this.nonCanonicalOwnersPromise = null;
        throw error;
      });
    }
    return this.nonCanonicalOwnersPromise;
  }

  private async expandOwnerFilter(owners: string[]): Promise<string[]> {
    const out = new Set<string>();
    const nonCanonical = await this.loadNonCanonicalOwnersByCanonical();
    for (const o of owners) {
      const norm = normalizeOwnerKey(o);
      out.add(o);
      out.add(norm);
      const aliases = nonCanonical.get(norm);
      if (aliases) {
        for (const raw of aliases) out.add(raw);
      }
    }
    return [...out];
  }

  async serverVersion(): Promise<string> {
    const [row] = await this.sql`SELECT version()`;
    return String(row?.version ?? '');
  }

  /**
   * Bounded lookup against delete_blobs_tracking for only the current batch's blob_ids.
   * Probes to_regclass once so v1-new DBs without the legacy table never fail.
   */
  async fetchDeleteTrackedKeys(
    pairs: Array<{ owner: string; blobId: string }>,
  ): Promise<Set<string>> {
    if (pairs.length === 0) return new Set();
    if (this.hasDeleteTrackingTable === null) {
      const [probe] = await this.sql`
        SELECT to_regclass('delete_blobs_tracking') IS NOT NULL AS exists
      `;
      this.hasDeleteTrackingTable = Boolean(probe?.exists);
    }
    if (!this.hasDeleteTrackingTable) return new Set();

    const uniqueOwners = await this.expandOwnerFilter(pairs.map((p) => p.owner));
    const uniqueBlobIds = [...new Set(pairs.map((p) => p.blobId))];
    const rows = await this.sql`
      SELECT owner, blob_id
      FROM delete_blobs_tracking
      WHERE owner = ANY(${uniqueOwners})
        AND blob_id = ANY(${uniqueBlobIds})
        AND state = ANY(${DELETE_TRACKING_SKIP_STATES as unknown as string[]})
    `;
    const set = new Set<string>();
    for (const row of rows) {
      set.add(ownerBlobKey(String(row.owner), String(row.blob_id)));
    }
    return set;
  }

  async fetchCandidateBatch(params: {
    afterId: string | null;
    limit: number;
    maxEndEpoch: number | null;
    owners?: string[];
  }): Promise<VectorCandidateRow[]> {
    const ownerFilter =
      params.owners && params.owners.length > 0
        ? await this.expandOwnerFilter(params.owners)
        : null;
    const rows = ownerFilter
      ? await this.sql`
          SELECT v.id,
                 v.owner,
                 v.namespace,
                 v.blob_id,
                 v.end_epoch,
                 COALESCE(v.blob_size_bytes, 0)::bigint AS blob_size_bytes
          FROM vector_entries v
          LEFT JOIN memory_tombstones t ON t.memory_id = v.id
          WHERE t.memory_id IS NULL
            AND v.owner = ANY(${ownerFilter})
            AND (${params.afterId}::text IS NULL OR v.id > ${params.afterId})
            AND (${params.maxEndEpoch}::int IS NULL OR v.end_epoch IS NULL OR v.end_epoch <= ${params.maxEndEpoch})
          ORDER BY v.id ASC
          LIMIT ${params.limit}
        `
      : await this.sql`
          SELECT v.id,
                 v.owner,
                 v.namespace,
                 v.blob_id,
                 v.end_epoch,
                 COALESCE(v.blob_size_bytes, 0)::bigint AS blob_size_bytes
          FROM vector_entries v
          LEFT JOIN memory_tombstones t ON t.memory_id = v.id
          WHERE t.memory_id IS NULL
            AND (${params.afterId}::text IS NULL OR v.id > ${params.afterId})
            AND (${params.maxEndEpoch}::int IS NULL OR v.end_epoch IS NULL OR v.end_epoch <= ${params.maxEndEpoch})
          ORDER BY v.id ASC
          LIMIT ${params.limit}
        `;
    return rows.map((r: any) => ({
      id: String(r.id),
      owner: String(r.owner),
      namespace: String(r.namespace),
      blob_id: String(r.blob_id),
      end_epoch: r.end_epoch === null || r.end_epoch === undefined ? null : Number(r.end_epoch),
      blob_size_bytes: Number(r.blob_size_bytes ?? 0),
    }));
  }

  async fetchCandidateOwners(params: {
    afterOwner: string | null;
    limit: number;
    maxEndEpoch: number | null;
    owners?: string[];
  }): Promise<string[]> {
    const nonCanonical = await this.loadNonCanonicalOwnersByCanonical();
    const normAfterOwner =
      params.afterOwner !== null ? normalizeOwnerKey(params.afterOwner) : null;

    if (nonCanonical.size === 0) {
      const ownerFilter =
        params.owners && params.owners.length > 0
          ? [...new Set(params.owners.flatMap((o) => [o, normalizeOwnerKey(o)]))]
          : null;
      const rows = ownerFilter
        ? await this.sql`
            SELECT DISTINCT v.owner
            FROM vector_entries v
            LEFT JOIN memory_tombstones t ON t.memory_id = v.id
            WHERE t.memory_id IS NULL
              AND v.owner = ANY(${ownerFilter})
              AND (${normAfterOwner}::text IS NULL OR v.owner > ${normAfterOwner})
              AND (${params.maxEndEpoch}::int IS NULL OR v.end_epoch IS NULL OR v.end_epoch <= ${params.maxEndEpoch})
            ORDER BY v.owner ASC
            LIMIT ${params.limit}
          `
        : await this.sql`
            SELECT DISTINCT v.owner
            FROM vector_entries v
            LEFT JOIN memory_tombstones t ON t.memory_id = v.id
            WHERE t.memory_id IS NULL
              AND (${normAfterOwner}::text IS NULL OR v.owner > ${normAfterOwner})
              AND (${params.maxEndEpoch}::int IS NULL OR v.end_epoch IS NULL OR v.end_epoch <= ${params.maxEndEpoch})
            ORDER BY v.owner ASC
            LIMIT ${params.limit}
          `;
      return rows.map((r: any) => String(r.owner));
    }

    const ownerFilter =
      params.owners && params.owners.length > 0
        ? await this.expandOwnerFilter(params.owners)
        : null;
    const rows = ownerFilter
      ? await this.sql`
          SELECT canonical_owner
          FROM (
            SELECT DISTINCT
              CASE
                WHEN v.owner ~ '^0x[0-9a-fA-F]{1,64}$'
                THEN '0x' || lpad(lower(substring(v.owner FROM 3)), 64, '0')
                ELSE v.owner
              END AS canonical_owner
            FROM vector_entries v
            LEFT JOIN memory_tombstones t ON t.memory_id = v.id
            WHERE t.memory_id IS NULL
              AND v.owner = ANY(${ownerFilter})
              AND (${params.maxEndEpoch}::int IS NULL OR v.end_epoch IS NULL OR v.end_epoch <= ${params.maxEndEpoch})
          ) owners
          WHERE (${normAfterOwner}::text IS NULL OR owners.canonical_owner > ${normAfterOwner})
          ORDER BY owners.canonical_owner ASC
          LIMIT ${params.limit}
        `
      : await this.sql`
          SELECT canonical_owner
          FROM (
            SELECT DISTINCT
              CASE
                WHEN v.owner ~ '^0x[0-9a-fA-F]{1,64}$'
                THEN '0x' || lpad(lower(substring(v.owner FROM 3)), 64, '0')
                ELSE v.owner
              END AS canonical_owner
            FROM vector_entries v
            LEFT JOIN memory_tombstones t ON t.memory_id = v.id
            WHERE t.memory_id IS NULL
              AND (${params.maxEndEpoch}::int IS NULL OR v.end_epoch IS NULL OR v.end_epoch <= ${params.maxEndEpoch})
          ) owners
          WHERE (${normAfterOwner}::text IS NULL OR owners.canonical_owner > ${normAfterOwner})
          ORDER BY owners.canonical_owner ASC
          LIMIT ${params.limit}
        `;
    return rows.map((r: any) => String(r.canonical_owner));
  }

  async fetchOwnerCandidateBlobIds(params: {
    owners: string[];
    maxEndEpoch: number | null;
  }): Promise<string[]> {
    const ownerFilter = await this.expandOwnerFilter(params.owners);
    if (ownerFilter.length === 0) return [];
    const rows = await this.sql`
      SELECT DISTINCT v.blob_id
      FROM vector_entries v
      LEFT JOIN memory_tombstones t ON t.memory_id = v.id
      WHERE t.memory_id IS NULL
        AND v.owner = ANY(${ownerFilter})
        AND (${params.maxEndEpoch}::int IS NULL OR v.end_epoch IS NULL OR v.end_epoch <= ${params.maxEndEpoch})
    `;
    return rows.map((r: any) => String(r.blob_id));
  }

  /**
   * Commit renewed expiry metadata for ALL vector_entries rows sharing (owner, blob_id),
   * including trailing sibling rows that fell past a --count/page boundary.
   * - Never touches metadata_synced_at (preserves NULL for server metadata backfill).
   * - Never fails on concurrent user updates to mutable columns (e.g. importance).
   * - Tolerates concurrent user deletion (reports missingIds instead of crashing after payment).
   * - Only advances end_epoch monotonically (never regresses a higher end_epoch).
   */
  async updateRenewedEntries(params: {
    vectorEntryIds: string[];
    owner: string;
    blobId: string;
    newEndEpoch: number;
    expiresAt: Date;
  }): Promise<{ updatedIds: string[]; missingIds: string[]; mismatchedIds: string[] }> {
    const normOwner = normalizeOwnerKey(params.owner);
    return this.sql.begin(async (tx: any) => {
      // Lock all rows matching this blob_id plus any requested vectorEntryIds in deterministic id order.
      const locked = (await tx`
        SELECT id, owner, blob_id, end_epoch
        FROM vector_entries
        WHERE blob_id = ${params.blobId} OR id = ANY(${params.vectorEntryIds})
        ORDER BY id ASC
        FOR UPDATE
      `) as Array<{ id: string; owner: string; blob_id: string; end_epoch: number | null }>;

      const byId = new Map(locked.map((r) => [String(r.id), r]));
      const missingIds: string[] = [];
      const mismatchedIds: string[] = [];
      const eligibleIdSet = new Set<string>();

      for (const id of params.vectorEntryIds) {
        const row = byId.get(id);
        if (!row) {
          missingIds.push(id);
          continue;
        }
        if (normalizeOwnerKey(String(row.owner)) !== normOwner || String(row.blob_id) !== params.blobId) {
          mismatchedIds.push(id);
          continue;
        }
        eligibleIdSet.add(id);
      }

      if (mismatchedIds.length > 0) {
        throw new Error(
          `Immutable owner/blob_id mismatch on vector_entries [${mismatchedIds.join(', ')}] during db_commit`,
        );
      }

      // Also include any sibling rows sharing the exact canonical (owner, blob_id).
      for (const row of locked) {
        if (normalizeOwnerKey(String(row.owner)) === normOwner && String(row.blob_id) === params.blobId) {
          eligibleIdSet.add(String(row.id));
        }
      }

      const eligibleIds = [...eligibleIdSet];
      const updatedIds: string[] = [];
      if (eligibleIds.length > 0) {
        if (this.hasUpdatedXidColumn === null) {
          const [probe] = (await tx`
            SELECT EXISTS (
              SELECT 1 FROM pg_attribute
              WHERE attrelid = 'vector_entries'::regclass
                AND attname = 'updated_xid'
                AND NOT attisdropped
            ) AS exists
          `) as Array<{ exists?: boolean }>;
          this.hasUpdatedXidColumn = Boolean(probe?.exists);
        }

        const updated = this.hasUpdatedXidColumn
          ? ((await tx`
              UPDATE vector_entries
              SET end_epoch = GREATEST(COALESCE(end_epoch, ${params.newEndEpoch}), ${params.newEndEpoch}),
                  expires_at = CASE
                    WHEN end_epoch IS NULL
                      OR end_epoch < ${params.newEndEpoch}
                      OR (end_epoch = ${params.newEndEpoch} AND expires_at IS NULL)
                    THEN ${params.expiresAt}
                    ELSE expires_at
                  END,
                  expiry_synced_at = NOW(),
                  updated_at = CASE
                    WHEN end_epoch IS NULL
                      OR end_epoch < ${params.newEndEpoch}
                      OR (end_epoch = ${params.newEndEpoch} AND expires_at IS NULL)
                    THEN NOW()
                    ELSE updated_at
                  END,
                  updated_xid = CASE
                    WHEN end_epoch IS NULL
                      OR end_epoch < ${params.newEndEpoch}
                      OR (end_epoch = ${params.newEndEpoch} AND expires_at IS NULL)
                    THEN pg_current_xact_id()
                    ELSE updated_xid
                  END
              WHERE id = ANY(${eligibleIds})
                AND blob_id = ${params.blobId}
              RETURNING id
            `) as Array<{ id: string }>)
          : ((await tx`
              UPDATE vector_entries
              SET end_epoch = GREATEST(COALESCE(end_epoch, ${params.newEndEpoch}), ${params.newEndEpoch}),
                  expires_at = CASE
                    WHEN end_epoch IS NULL
                      OR end_epoch < ${params.newEndEpoch}
                      OR (end_epoch = ${params.newEndEpoch} AND expires_at IS NULL)
                    THEN ${params.expiresAt}
                    ELSE expires_at
                  END,
                  expiry_synced_at = NOW(),
                  updated_at = CASE
                    WHEN end_epoch IS NULL
                      OR end_epoch < ${params.newEndEpoch}
                      OR (end_epoch = ${params.newEndEpoch} AND expires_at IS NULL)
                    THEN NOW()
                    ELSE updated_at
                  END
              WHERE id = ANY(${eligibleIds})
                AND blob_id = ${params.blobId}
              RETURNING id
            `) as Array<{ id: string }>);
        for (const r of updated) updatedIds.push(String(r.id));
      }

      return { updatedIds, missingIds, mismatchedIds };
    });
  }

  async fetchEntriesByIds(ids: string[]): Promise<VectorVerificationRow[]> {
    if (ids.length === 0) return [];
    const out: VectorVerificationRow[] = [];
    for (let i = 0; i < ids.length; i += VERIFY_DB_ID_CHUNK_SIZE) {
      const chunk = ids.slice(i, i + VERIFY_DB_ID_CHUNK_SIZE);
      const rows = await this.sql`
        SELECT id, owner, namespace, blob_id, end_epoch, expires_at, created_at
        FROM vector_entries
        WHERE id = ANY(${chunk})
      `;
      for (const r of rows) {
        out.push({
          id: String(r.id),
          owner: String(r.owner),
          namespace: String(r.namespace),
          blob_id: String(r.blob_id),
          end_epoch: r.end_epoch === null || r.end_epoch === undefined ? null : Number(r.end_epoch),
          expires_at: r.expires_at ? new Date(r.expires_at).toISOString() : null,
          created_at: new Date(r.created_at).toISOString(),
        });
      }
    }
    return out;
  }

  async fetchTombstoneIds(ids: string[]): Promise<Set<string>> {
    if (ids.length === 0) return new Set();
    const out = new Set<string>();
    for (let i = 0; i < ids.length; i += VERIFY_DB_ID_CHUNK_SIZE) {
      const chunk = ids.slice(i, i + VERIFY_DB_ID_CHUNK_SIZE);
      const rows = await this.sql`
        SELECT memory_id FROM memory_tombstones WHERE memory_id = ANY(${chunk})
      `;
      for (const r of rows) out.add(String(r.memory_id));
    }
    return out;
  }

  async close(): Promise<void> {
    await this.sql.end({ timeout: 5 });
  }
}
