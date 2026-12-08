import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import postgres from 'postgres';
import { RENEWAL_ADVISORY_LOCK_KEY } from '../../src/db.js';
import { RenewalStore } from '../../src/store.js';
import { buildSanitizedChildEnv } from './secrets.js';

export {
  assertNoSecretOrPlaintextLeak,
  buildSanitizedChildEnv,
  extractDatabasePasswordTokens,
  scrubSecrets,
} from './secrets.js';

const PACKAGE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const CLI_ENTRY = path.join(PACKAGE_ROOT, 'src', 'cli.ts');
const TSX_LOADER = path.join(PACKAGE_ROOT, 'node_modules', 'tsx', 'dist', 'esm', 'index.mjs');

export interface CliRunResult {
  exitCode: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
  events: Array<Record<string, unknown>>;
}

export interface SpawnRenewalOptions {
  args: string[];
  env?: NodeJS.ProcessEnv;
  stopAfterMigrated?: number;
  stopSignal?: NodeJS.Signals;
  onEvent?: (event: Record<string, unknown>) => void;
  signal?: AbortSignal;
  graceMs?: number;
  killMs?: number;
  /** Internal test hook: override spawned command/args instead of default renewal CLI. */
  commandOverride?: { command: string; args: string[]; cwd?: string };
}

/**
 * Spawn `src/cli.ts` as a real Node subprocess, parsing NDJSON stdout lines live,
 * stripping E2E client secrets from the environment, and cleanly tearing down the
 * child on `AbortSignal` (`SIGINT` -> `SIGTERM` -> `SIGKILL`).
 */
export async function spawnRenewalCli(opts: SpawnRenewalOptions): Promise<CliRunResult> {
  if (opts.signal?.aborted) {
    throw new Error('Renewal CLI spawn aborted before start');
  }

  return new Promise((resolve, reject) => {
    const cmd = opts.commandOverride?.command ?? process.execPath;
    const cmdArgs = opts.commandOverride?.args ?? ['--import', TSX_LOADER, CLI_ENTRY, ...opts.args];
    const child = spawn(cmd, cmdArgs, {
      cwd: opts.commandOverride?.cwd ?? PACKAGE_ROOT,
      env: buildSanitizedChildEnv(opts.env),
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    let stdout = '';
    let stderr = '';
    let lineBuf = '';
    const events: Array<Record<string, unknown>> = [];
    let migratedCount = 0;
    let signalSent = false;
    let settled = false;
    let termTimer: ReturnType<typeof setTimeout> | null = null;
    let killTimer: ReturnType<typeof setTimeout> | null = null;

    const cleanupTimersAndListeners = () => {
      if (termTimer) clearTimeout(termTimer);
      if (killTimer) clearTimeout(killTimer);
      termTimer = null;
      killTimer = null;
      if (opts.signal) opts.signal.removeEventListener('abort', onAbort);
    };

    const requestShutdown = (sig: NodeJS.Signals) => {
      if (settled || child.exitCode !== null || child.signalCode !== null) return;
      child.kill(sig);
      if (!termTimer) {
        termTimer = setTimeout(() => {
          if (!settled && child.exitCode === null && child.signalCode === null) {
            child.kill('SIGTERM');
          }
          killTimer = setTimeout(() => {
            if (!settled && child.exitCode === null && child.signalCode === null) {
              child.kill('SIGKILL');
            }
          }, opts.killMs ?? 5_000);
          killTimer.unref?.();
        }, opts.graceMs ?? 10_000);
        termTimer.unref?.();
      }
    };

    const onAbort = () => {
      signalSent = true;
      requestShutdown('SIGINT');
    };

    if (opts.signal) {
      opts.signal.addEventListener('abort', onAbort, { once: true });
    }

    const handleLine = (line: string) => {
      const trimmed = line.trim();
      if (!trimmed.startsWith('{')) return;
      try {
        const parsed = JSON.parse(trimmed) as Record<string, unknown>;
        events.push(parsed);
        opts.onEvent?.(parsed);
        if (parsed.event === 'migrated') {
          migratedCount += 1;
          if (
            opts.stopAfterMigrated !== undefined &&
            !signalSent &&
            migratedCount >= opts.stopAfterMigrated
          ) {
            signalSent = true;
            requestShutdown(opts.stopSignal ?? 'SIGINT');
          }
        }
      } catch {
        // Ignore non-JSON stdout lines.
      }
    };

    child.stdout.on('data', (chunk: Buffer) => {
      const text = chunk.toString('utf8');
      stdout += text;
      lineBuf += text;
      let nl = lineBuf.indexOf('\n');
      while (nl !== -1) {
        handleLine(lineBuf.slice(0, nl));
        lineBuf = lineBuf.slice(nl + 1);
        nl = lineBuf.indexOf('\n');
      }
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
    });
    child.on('error', (err) => {
      settled = true;
      cleanupTimersAndListeners();
      reject(err);
    });
    child.on('close', (exitCode, signal) => {
      settled = true;
      cleanupTimersAndListeners();
      if (lineBuf.trim()) handleLine(lineBuf);
      resolve({ exitCode, signal, stdout, stderr, events });
    });
  });
}

export interface VectorChecksumRow {
  blobId: string;
  namespace: string;
  endEpoch: number | null;
  expiresAt: string | null;
  importance: number | null;
  embeddingMd5: string;
}

/** Single shared Postgres connection pool for an entire live E2E run. */
export class E2eDb {
  private readonly sql: ReturnType<typeof postgres>;

  constructor(databaseUrl: string) {
    this.sql = postgres(databaseUrl, { max: 2, idle_timeout: 10 });
  }

  async isRenewalAdvisoryLockHeld(): Promise<boolean> {
    const rows = await this.sql`
      SELECT EXISTS (
        SELECT 1 FROM pg_locks
        WHERE locktype = 'advisory'
          AND objsubid = 1
          AND granted = true
          AND ((classid::bigint << 32) | (objid::bigint & 4294967295)) = ${RENEWAL_ADVISORY_LOCK_KEY}::bigint
      ) AS held
    `;
    return Boolean(rows[0]?.held);
  }

  async updateVectorImportance(ids: string[], importance: number): Promise<number> {
    const rows = await this.sql`
      UPDATE vector_entries
      SET importance = ${importance}, updated_at = NOW()
      WHERE id = ANY(${ids})
      RETURNING id
    `;
    return rows.length;
  }

  async resetExpirySyncedAt(ids: string[]): Promise<number> {
    const rows = await this.sql`
      UPDATE vector_entries
      SET expiry_synced_at = NULL
      WHERE id = ANY(${ids})
      RETURNING id
    `;
    return rows.length;
  }

  async fetchVectorChecksums(
    owner: string,
    namespaces: string[],
  ): Promise<Map<string, VectorChecksumRow>> {
    const rows = await this.sql`
      SELECT id,
             blob_id,
             namespace,
             end_epoch,
             expires_at,
             importance,
             md5(embedding::text) AS embedding_md5
      FROM vector_entries
      WHERE owner = ${owner}
        AND namespace = ANY(${namespaces})
    `;
    const map = new Map<string, VectorChecksumRow>();
    for (const r of rows) {
      map.set(String(r.id), {
        blobId: String(r.blob_id),
        namespace: String(r.namespace),
        endEpoch: r.end_epoch === null ? null : Number(r.end_epoch),
        expiresAt: r.expires_at ? new Date(r.expires_at).toISOString() : null,
        importance: r.importance === null ? null : Number(r.importance),
        embeddingMd5: String(r.embedding_md5),
      });
    }
    return map;
  }

  async close(): Promise<void> {
    await this.sql.end({ timeout: 5 });
  }
}

/**
 * Verify every renewed `(owner, blob_id)` in SQLite journal executed at most one
 * finalized `renew.register` and one finalized `renew.certify_transfer`.
 */
export function assertExactlyOnceRenewalJournal(
  stateDir: string,
  runId: string,
): { migrated: number; finalizedRegisters: number; finalizedCertifies: number } {
  const store = new RenewalStore(stateDir, { readOnly: true });
  try {
    const memories = store.listMemories(runId);
    let finalizedRegisters = 0;
    let finalizedCertifies = 0;
    for (const m of memories) {
      const regs = store.getJournalEntries(runId, m.owner, m.blobId, 'renew.register', 'finalized');
      const certs = store.getJournalEntries(
        runId,
        m.owner,
        m.blobId,
        'renew.certify_transfer',
        'finalized',
      );
      if (regs.length > 1) {
        throw new Error(`Double register detected for ${m.owner}/${m.blobId}: ${regs.length} txs`);
      }
      if (certs.length > 1) {
        throw new Error(`Double certify detected for ${m.owner}/${m.blobId}: ${certs.length} txs`);
      }
      finalizedRegisters += regs.length;
      finalizedCertifies += certs.length;
    }
    return {
      migrated: memories.filter((m) => m.stage === 'migrated').length,
      finalizedRegisters,
      finalizedCertifies,
    };
  } finally {
    store.close();
  }
}
