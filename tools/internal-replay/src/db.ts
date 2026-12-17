import postgres from 'postgres';
import {
  assertDatabaseHostAllowed,
  resolveDatabaseConnectionTarget,
  type NetworkName,
} from '@memwal/tools-shared/network';
import {
  PostgresAdvisoryLock,
  assertDatabaseChainWatermark,
  type PostgresAdvisoryLockOptions,
  type SqlQueryable,
} from '@memwal/tools-shared/pg-lock';

// Deterministic 64-bit Postgres session advisory lock key distinct from renewal's key.
export const REPLAY_ADVISORY_LOCK_KEY = '5928374619204817263';
export const REPLAY_DATABASE_URL_ENV = 'TOOLS_REPLAY_DATABASE_URL';

export interface ReplayDb {
  readonly identity: string;
  queryJson<T = Record<string, unknown>>(sqlQuery: string): Promise<T[]>;
  assertChainWatermark(expectedNetwork: NetworkName, actionLabel?: string): Promise<string | null>;
  close(): Promise<void>;
}

export interface AdvisoryLockHandle {
  readonly isLost: boolean;
  acquire(): Promise<void>;
  release(): Promise<void>;
}

export interface CreateReplayDbOptions {
  databaseUrl: string;
  allowProduction: boolean;
  requireDirectForAdvisoryLock: boolean;
  expectedDbIdentity?: string;
  env?: NodeJS.ProcessEnv;
  sqlFactory?: typeof postgres;
}

function parseJsonRowsValue<T>(raw: unknown): T[] {
  if (Array.isArray(raw)) return raw as T[];
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    return (trimmed ? JSON.parse(trimmed) : []) as T[];
  }
  return [];
}

/**
 * Create a typed Postgres client backed by `postgres@3.4.8`.
 * Enforces non-localhost `--allow-production` and direct-host (`-pooler`) guards,
 * verifies `watermarks.chain_id`, and never logs `databaseUrl`.
 */
export function createReplayDb(options: CreateReplayDbOptions): ReplayDb {
  const databaseUrl = options.databaseUrl?.trim() ?? '';
  if (!databaseUrl) {
    throw new Error(
      `${REPLAY_DATABASE_URL_ENV} is required (inject via secret manager CLI / environment or enter via interactive prompt)`,
    );
  }
  assertDatabaseHostAllowed(
    databaseUrl,
    options.allowProduction,
    options.requireDirectForAdvisoryLock,
    '--allow-production',
    options.env,
  );
  const target = resolveDatabaseConnectionTarget(databaseUrl, options.env);
  if (options.expectedDbIdentity && target.identity !== options.expectedDbIdentity) {
    throw new Error(
      `Database identity mismatch: expected ${options.expectedDbIdentity}, resolved ${target.identity}`,
    );
  }
  const identity = target.identity;
  const sqlFactory = options.sqlFactory ?? postgres;
  const sql = sqlFactory(databaseUrl, {
    ...target.connectionOptions,
    max: 4,
    idle_timeout: 20,
    max_lifetime: 300,
  });

  return {
    identity,
    async queryJson<T = Record<string, unknown>>(sqlQuery: string): Promise<T[]> {
      const rows = (await sql.unsafe(sqlQuery)) as unknown as Array<Record<string, unknown>>;
      const first = Array.isArray(rows) ? rows[0] : undefined;
      if (!first) return [];
      if ('rows_json' in first) {
        return parseJsonRowsValue<T>(first.rows_json);
      }
      return rows as unknown as T[];
    },
    async assertChainWatermark(
      expectedNetwork: NetworkName,
      actionLabel = 'execute replay',
    ): Promise<string | null> {
      return assertDatabaseChainWatermark(sql as unknown as SqlQueryable, expectedNetwork, {
        requireTable: true,
        actionLabel,
      });
    },
    async close(): Promise<void> {
      await sql.end({ timeout: 5 });
    },
  };
}

export function createReplayAdvisoryLock(
  databaseUrl: string,
  onLoss?: (reason: string) => void,
  options: PostgresAdvisoryLockOptions = {},
): PostgresAdvisoryLock {
  assertDatabaseHostAllowed(databaseUrl, true, true, '--allow-production', options.env);
  return new PostgresAdvisoryLock(databaseUrl, REPLAY_ADVISORY_LOCK_KEY, onLoss, {
    toolLabel: 'replay',
    ...options,
  });
}
