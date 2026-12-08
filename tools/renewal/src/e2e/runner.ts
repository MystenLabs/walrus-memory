import { spawn } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import postgres from 'postgres';
import { RENEWAL_ADVISORY_LOCK_KEY } from '../db.js';
import { RenewalStore } from '../store.js';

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
}

/**
 * Spawn `src/cli.ts` as a real Node subprocess, parsing NDJSON stdout lines live
 * and optionally sending `SIGINT`/`SIGTERM` once `stopAfterMigrated` items finish.
 */
export async function spawnRenewalCli(opts: SpawnRenewalOptions): Promise<CliRunResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--import', TSX_LOADER, CLI_ENTRY, ...opts.args], {
      cwd: PACKAGE_ROOT,
      env: { ...process.env, ...(opts.env ?? {}) },
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    let stdout = '';
    let stderr = '';
    let lineBuf = '';
    const events: Array<Record<string, unknown>> = [];
    let migratedCount = 0;
    let signalSent = false;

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
            child.kill(opts.stopSignal ?? 'SIGINT');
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
    child.on('error', reject);
    child.on('close', (exitCode, signal) => {
      if (lineBuf.trim()) handleLine(lineBuf);
      resolve({ exitCode, signal, stdout, stderr, events });
    });
  });
}

export async function isRenewalAdvisoryLockHeld(databaseUrl: string): Promise<boolean> {
  const sql = postgres(databaseUrl, { max: 1, idle_timeout: 5 });
  try {
    const rows = await sql`
      SELECT EXISTS (
        SELECT 1 FROM pg_locks
        WHERE locktype = 'advisory'
          AND objsubid = 1
          AND granted = true
          AND ((classid::bigint << 32) | (objid::bigint & 4294967295)) = ${RENEWAL_ADVISORY_LOCK_KEY}::bigint
      ) AS held
    `;
    return Boolean(rows[0]?.held);
  } finally {
    await sql.end({ timeout: 5 });
  }
}

export async function updateVectorImportance(
  databaseUrl: string,
  ids: string[],
  importance: number,
): Promise<number> {
  const sql = postgres(databaseUrl, { max: 1, idle_timeout: 5 });
  try {
    const rows = await sql`
      UPDATE vector_entries
      SET importance = ${importance}, updated_at = NOW()
      WHERE id = ANY(${ids})
      RETURNING id
    `;
    return rows.length;
  } finally {
    await sql.end({ timeout: 5 });
  }
}

export async function resetExpirySyncedAt(databaseUrl: string, ids: string[]): Promise<number> {
  const sql = postgres(databaseUrl, { max: 1, idle_timeout: 5 });
  try {
    const rows = await sql`
      UPDATE vector_entries
      SET expiry_synced_at = NULL
      WHERE id = ANY(${ids})
      RETURNING id
    `;
    return rows.length;
  } finally {
    await sql.end({ timeout: 5 });
  }
}

export async function fetchVectorChecksums(
  databaseUrl: string,
  owner: string,
  namespaces: string[],
): Promise<
  Map<
    string,
    {
      blobId: string;
      namespace: string;
      endEpoch: number | null;
      expiresAt: string | null;
      importance: number | null;
      embeddingMd5: string;
    }
  >
> {
  const sql = postgres(databaseUrl, { max: 1, idle_timeout: 5 });
  try {
    const rows = await sql`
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
    const map = new Map<
      string,
      {
        blobId: string;
        namespace: string;
        endEpoch: number | null;
        expiresAt: string | null;
        importance: number | null;
        embeddingMd5: string;
      }
    >();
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
  } finally {
    await sql.end({ timeout: 5 });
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

/**
 * Scan logs and output files to prove zero private keys, bearer tokens, or
 * user plaintext sentinels leaked into artifacts or console logs.
 */
export async function assertNoSecretOrPlaintextLeak(
  sources: Array<{ label: string; content?: string; filePath?: string }>,
  forbiddenTokens: string[],
): Promise<void> {
  const checks = forbiddenTokens.filter((t) => t && t.length >= 8);
  const secretRegexes = [/suiprivkey1[a-z0-9]+/i, /Bearer\s+[A-Za-z0-9._-]{20,}/];
  for (const src of sources) {
    const body = src.content ?? (src.filePath ? await readFile(src.filePath, 'utf8') : '');
    for (const rx of secretRegexes) {
      if (rx.test(body)) {
        throw new Error(`Secret pattern ${rx} leaked in ${src.label}`);
      }
    }
    for (const token of checks) {
      if (body.includes(token)) {
        throw new Error(`Sensitive/plaintext token leaked in ${src.label}`);
      }
    }
  }
}
