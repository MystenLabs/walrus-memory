import postgres from 'postgres';
import { LocalRunLock, type LocalRunLockOptions } from './local-lock.js';
import {
  assertDatabaseHostAllowed,
  NETWORK_DEFAULTS,
  resolveDatabaseConnectionTarget,
  type NetworkName,
} from './network.js';

export { LocalRunLock, type LocalRunLockOptions };

export type SqlQueryable = (
  strings: TemplateStringsArray,
  ...values: unknown[]
) => Promise<Array<Record<string, unknown>>>;

export interface PostgresAdvisoryLockOptions {
  toolLabel?: string;
  heartbeatMs?: number;
  heartbeatTimeoutMs?: number;
  unlockTimeoutMs?: number;
  env?: NodeJS.ProcessEnv;
  sqlFactory?: typeof postgres;
}

const TIMEOUT_SENTINEL = Symbol('timeout');

async function raceTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
): Promise<T | typeof TIMEOUT_SENTINEL> {
  let timer: NodeJS.Timeout | undefined;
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
 * so concurrent runs cannot overlap and any dropped/blackholed socket aborts immediately.
 */
export class PostgresAdvisoryLock {
  private sql: ReturnType<typeof postgres> | null = null;
  private reserved: Awaited<ReturnType<ReturnType<typeof postgres>['reserve']>> | null = null;
  private heartbeatTimer: NodeJS.Timeout | null = null;
  private heartbeatInFlight = false;
  private acquired = false;
  private releasing = false;
  private lost = false;
  private readonly toolLabel: string;
  private readonly heartbeatMs: number;
  private readonly heartbeatTimeoutMs: number;
  private readonly unlockTimeoutMs: number;
  private readonly env?: NodeJS.ProcessEnv;
  private readonly sqlFactory: typeof postgres;

  constructor(
    private readonly databaseUrl: string,
    private readonly lockKey: string,
    private readonly onLoss?: (reason: string) => void,
    optionsOrHeartbeatMs: number | PostgresAdvisoryLockOptions = 15_000,
  ) {
    if (!/^-?\d+$/.test(lockKey.trim())) {
      throw new Error(
        `Invalid Postgres advisory lockKey ${JSON.stringify(lockKey)}; expected 64-bit integer string`,
      );
    }
    if (typeof optionsOrHeartbeatMs === 'number') {
      this.toolLabel = 'tool';
      this.heartbeatMs = optionsOrHeartbeatMs;
      this.heartbeatTimeoutMs = 10_000;
      this.unlockTimeoutMs = 3_000;
      this.sqlFactory = postgres;
    } else {
      this.toolLabel = optionsOrHeartbeatMs.toolLabel ?? 'tool';
      this.heartbeatMs = optionsOrHeartbeatMs.heartbeatMs ?? 15_000;
      this.heartbeatTimeoutMs = optionsOrHeartbeatMs.heartbeatTimeoutMs ?? 10_000;
      this.unlockTimeoutMs = optionsOrHeartbeatMs.unlockTimeoutMs ?? 3_000;
      this.env = optionsOrHeartbeatMs.env;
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
    assertDatabaseHostAllowed(this.databaseUrl, true, true, '--allow-production', this.env);
    const target = resolveDatabaseConnectionTarget(this.databaseUrl, this.env);
    this.sql = this.sqlFactory(this.databaseUrl, {
      ...target.connectionOptions,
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
      SELECT pg_try_advisory_lock(${this.lockKey}::bigint) AS acquired
    `;
    if (!rows[0]?.acquired) {
      await this.release();
      throw new Error(
        `Another ${this.toolLabel} run holds the Postgres session advisory lock; wait for it to finish before starting a concurrent run`,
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
            AND ((classid::bigint << 32) | (objid::bigint & 4294967295)) = ${this.lockKey}::bigint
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
            reserved`SELECT pg_advisory_unlock(${this.lockKey}::bigint)`,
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

export interface AssertDatabaseChainWatermarkOptions {
  requireTable?: boolean;
  actionLabel?: string;
}

/**
 * Verify Postgres `watermarks.chain_id` matches `expectedNetwork` and rejects the opposite network.
 */
export async function assertDatabaseChainWatermark(
  sql: SqlQueryable,
  expectedNetwork: NetworkName,
  options: AssertDatabaseChainWatermarkOptions = {},
): Promise<string | null> {
  const expected = NETWORK_DEFAULTS[expectedNetwork];
  const opposite = NETWORK_DEFAULTS[expectedNetwork === 'mainnet' ? 'testnet' : 'mainnet'];
  const action = options.actionLabel ?? 'operate';
  const requireTable = options.requireTable ?? true;

  const [hasWatermarks] = await sql`
    SELECT to_regclass('watermarks') IS NOT NULL AS exists
  `;
  if (!hasWatermarks?.exists) {
    if (requireTable) {
      throw new Error(
        `REFUSING to ${action} against a database without a watermarks table (cannot verify ${expectedNetwork} watermarks.chain_id)`,
      );
    }
    return null;
  }

  const rows = await sql`
    SELECT DISTINCT encode(chain_id, 'hex') AS hex_chain_id
    FROM watermarks
  `;
  if (rows.length === 0) {
    throw new Error(
      `REFUSING to ${action} against a database with an empty watermarks table (cannot verify ${expectedNetwork} watermarks.chain_id)`,
    );
  }
  const nonNullHexes: string[] = [];
  for (const row of rows) {
    if (row.hex_chain_id === null || row.hex_chain_id === undefined) continue;
    const hex = String(row.hex_chain_id).trim().toLowerCase();
    if (hex) nonNullHexes.push(hex);
  }
  if (nonNullHexes.length === 0) {
    throw new Error(
      `REFUSING to ${action} against a database with NULL watermarks.chain_id (cannot verify ${expectedNetwork} chain_id)`,
    );
  }
  for (const hex of nonNullHexes) {
    if (hex.startsWith(opposite.shortChainId)) {
      throw new Error(
        `REFUSING to ${action} against a ${opposite.network.toUpperCase()} database (watermarks.chain_id starts with ${opposite.shortChainId})`,
      );
    }
    if (!hex.startsWith(expected.shortChainId)) {
      throw new Error(
        `REFUSING to ${action} against a non-${expectedNetwork} database (watermarks.chain_id ${JSON.stringify(hex)} does not match ${expectedNetwork} ${expected.shortChainId})`,
      );
    }
  }
  return expected.shortChainId;
}
