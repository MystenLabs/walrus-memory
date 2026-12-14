import {
  chmodSync,
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { normalizeSuiAddress } from '@mysten/sui/utils';
import { resolveDefaultStateDir } from './env.js';
import type { NetworkName } from './network.js';
import { jsonStableScrubbed, scrubCredentials } from './ui.js';
import type { WriterSpec } from './writers.js';

export type MemoryStage = 'seeded' | 'migrated' | 'skipped' | 'failed_after_payment';

export type JournalState =
  | 'planned'
  | 'encoded'
  | 'prepared'
  | 'registered'
  | 'uploaded'
  | 'certified'
  | 'finalized'
  | 'failed_on_chain'
  | 'expired_unsubmitted'
  | 'aborted_before_submit'
  | 'db_committed';

export type RunMode = 'blob' | 'account';

export interface RunRecord {
  runId: string;
  network: NetworkName;
  runMode: RunMode;
  dbIdentity: string | null;
  renewalEpochs: number;
  maxEndEpoch: number | null;
  targetCount: number;
  targetOwners: string[];
  writersFingerprint: string;
  writers: WriterSpec[];
  status: 'running' | 'complete' | 'failed';
  pipelineCompleted: boolean | null;
  createdAt: string;
  completedAt: string | null;
  lastError: string | null;
}

export interface RunAccountRecord {
  runId: string;
  owner: string;
  accountSeq: number;
  status: 'running' | 'complete';
  eligibleBlobs: number;
  createdAt: string;
  completedAt: string | null;
}

export interface MemoryRecord {
  runId: string;
  seq: number;
  owner: string;
  blobId: string;
  vectorEntryIds: string[];
  namespace: string;
  sourceObjectId: string;
  sourceEndEpoch: number;
  ciphertextSha256: string;
  ciphertextBytes: number;
  sourceMetadata: Record<string, string>;
  writerAddress: string;
  stage: MemoryStage;
  newObjectId: string | null;
  newEndEpoch: number | null;
  registerDigest: string | null;
  certifyDigest: string | null;
  registerGasMist: string | null;
  certifyGasMist: string | null;
  suiTipMist: string | null;
  walCostFrost: string | null;
  skipReason: string | null;
  lastError: string | null;
  createdAt: string;
  updatedAt: string;
  migratedAt: string | null;
}

export interface JournalRecord {
  id: number;
  runId: string;
  owner: string;
  blobId: string;
  phase: string;
  state: JournalState;
  digest: string | null;
  payload: Record<string, unknown>;
  createdAt: string;
}

export interface SkipRecord {
  id: number;
  runId: string;
  vectorEntryId: string;
  owner: string;
  blobId: string;
  reason: string;
  detail: Record<string, unknown>;
  createdAt: string;
}

export type RunPhaseName = 'preflight' | 'reconcile' | 'prepare' | 'migrate' | 'verify';

export interface PhaseTimingRecord {
  id: number;
  runId: string;
  phase: RunPhaseName;
  startedAt: string;
  endedAt: string;
  durationMs: number;
  itemsProcessed: number;
  detail: Record<string, unknown>;
}

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS runs (
  run_id TEXT PRIMARY KEY,
  network TEXT NOT NULL,
  run_mode TEXT NOT NULL DEFAULT 'blob',
  db_identity TEXT NULL,
  renewal_epochs INTEGER NOT NULL,
  max_end_epoch INTEGER NULL,
  target_count INTEGER NOT NULL,
  target_owners_json TEXT NULL,
  writers_fingerprint TEXT NOT NULL,
  writers_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'running',
  pipeline_completed INTEGER NULL,
  created_at TEXT NOT NULL,
  completed_at TEXT NULL,
  last_error TEXT NULL
);

CREATE TABLE IF NOT EXISTS memories (
  run_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  owner TEXT NOT NULL,
  blob_id TEXT NOT NULL,
  namespace TEXT NOT NULL,
  source_object_id TEXT NOT NULL,
  source_end_epoch INTEGER NOT NULL,
  ciphertext_sha256 TEXT NOT NULL,
  ciphertext_bytes INTEGER NOT NULL,
  source_metadata_json TEXT NOT NULL,
  writer_address TEXT NOT NULL,
  stage TEXT NOT NULL DEFAULT 'seeded',
  new_object_id TEXT NULL,
  new_end_epoch INTEGER NULL,
  register_digest TEXT NULL,
  certify_digest TEXT NULL,
  register_gas_mist TEXT NULL,
  certify_gas_mist TEXT NULL,
  sui_tip_mist TEXT NULL,
  wal_cost_frost TEXT NULL,
  skip_reason TEXT NULL,
  last_error TEXT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  migrated_at TEXT NULL,
  PRIMARY KEY (run_id, owner, blob_id),
  FOREIGN KEY (run_id) REFERENCES runs(run_id)
);

CREATE INDEX IF NOT EXISTS idx_memories_run_seq ON memories(run_id, seq);
CREATE INDEX IF NOT EXISTS idx_memories_owner_blob_stage ON memories(owner, blob_id, stage);

CREATE TABLE IF NOT EXISTS memory_vector_entries (
  run_id TEXT NOT NULL,
  vector_entry_id TEXT NOT NULL,
  owner TEXT NOT NULL,
  blob_id TEXT NOT NULL,
  PRIMARY KEY (run_id, vector_entry_id),
  FOREIGN KEY (run_id, owner, blob_id) REFERENCES memories(run_id, owner, blob_id)
);

CREATE INDEX IF NOT EXISTS idx_mve_owner_blob ON memory_vector_entries(run_id, owner, blob_id);

CREATE TABLE IF NOT EXISTS journal (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL,
  owner TEXT NOT NULL,
  blob_id TEXT NOT NULL,
  phase TEXT NOT NULL,
  state TEXT NOT NULL,
  digest TEXT NULL,
  payload_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  FOREIGN KEY (run_id) REFERENCES runs(run_id)
);

CREATE INDEX IF NOT EXISTS idx_journal_lookup ON journal(run_id, owner, blob_id, phase, state);
CREATE INDEX IF NOT EXISTS idx_journal_digest ON journal(run_id, phase, digest);

CREATE TABLE IF NOT EXISTS skips (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL,
  vector_entry_id TEXT NOT NULL,
  owner TEXT NOT NULL,
  blob_id TEXT NOT NULL,
  reason TEXT NOT NULL,
  detail_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  FOREIGN KEY (run_id) REFERENCES runs(run_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_skips_unique ON skips(run_id, vector_entry_id);

CREATE TABLE IF NOT EXISTS phase_timings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL,
  phase TEXT NOT NULL,
  started_at TEXT NOT NULL,
  ended_at TEXT NOT NULL,
  duration_ms INTEGER NOT NULL,
  items_processed INTEGER NOT NULL DEFAULT 0,
  detail_json TEXT NOT NULL DEFAULT '{}',
  FOREIGN KEY (run_id) REFERENCES runs(run_id)
);

CREATE INDEX IF NOT EXISTS idx_phase_timings_run ON phase_timings(run_id, id);

CREATE TABLE IF NOT EXISTS run_accounts (
  run_id TEXT NOT NULL,
  owner TEXT NOT NULL,
  account_seq INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'running',
  eligible_blobs INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  completed_at TEXT NULL,
  PRIMARY KEY (run_id, owner),
  FOREIGN KEY (run_id) REFERENCES runs(run_id)
);

CREATE INDEX IF NOT EXISTS idx_run_accounts_seq ON run_accounts(run_id, account_seq);
`;

const SAFE_RUN_ID_RE = /^[a-zA-Z0-9._-]{1,128}$/;

export function validateRunId(runId: string): string {
  const trimmed = runId.trim();
  if (!SAFE_RUN_ID_RE.test(trimmed) || trimmed === '.' || trimmed === '..' || trimmed.includes('..')) {
    throw new Error(
      `Invalid --run-id ${JSON.stringify(runId)}; must match ${SAFE_RUN_ID_RE} without '..'`,
    );
  }
  return trimmed;
}

export function jsonStable(value: unknown): string {
  return JSON.stringify(value, (_k, v) => (typeof v === 'bigint' ? v.toString() : v));
}

function nowIso(): string {
  return new Date().toISOString();
}

export function resolveStateDir(
  override?: string,
  env: NodeJS.ProcessEnv = process.env,
  startDirs?: string[],
): string {
  const envDir = env.MEMWAL_RENEWAL_STATE_DIR?.trim();
  const base = override?.trim() || envDir || resolveDefaultStateDir(startDirs);
  return path.resolve(base);
}

/** Exclusive local lock file inside stateDir to guard against overlapping local processes. */
export class LocalRunLock {
  private fd: number | null = null;
  readonly lockPath: string;

  constructor(stateDir: string) {
    mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    this.lockPath = path.join(stateDir, 'run.lock');
  }

  acquire(): void {
    try {
      this.fd = openSync(this.lockPath, 'wx', 0o600);
      writeFileSync(this.fd, JSON.stringify({ pid: process.pid, startedAt: nowIso() }) + '\n');
    } catch (error: any) {
      if (error?.code === 'EEXIST') {
        throw new Error(
          `Another local renewal process holds ${this.lockPath}; stop it or remove a stale lock file only after confirming no process is running`,
        );
      }
      throw error;
    }
  }

  release(): void {
    if (this.fd !== null) {
      try {
        closeSync(this.fd);
      } catch {
        // Ignore close errors during cleanup.
      }
      this.fd = null;
      try {
        if (existsSync(this.lockPath)) unlinkSync(this.lockPath);
      } catch {
        // Ignore unlink errors during cleanup.
      }
    }
  }
}

export class RenewalStore {
  private readonly db: DatabaseSync | null;
  readonly dbPath: string;
  readonly readOnly: boolean;

  constructor(stateDir: string, options: { readOnly?: boolean } = {}) {
    this.readOnly = Boolean(options.readOnly);
    this.dbPath = path.join(stateDir, 'renewal.sqlite');

    if (this.readOnly) {
      if (!existsSync(this.dbPath)) {
        this.db = null;
        return;
      }
      this.db = new DatabaseSync(this.dbPath, { readOnly: true });
      this.db.exec('PRAGMA busy_timeout = 5000;');
      return;
    }

    mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    this.db = new DatabaseSync(this.dbPath);
    if (existsSync(this.dbPath)) {
      try {
        chmodSync(this.dbPath, 0o600);
      } catch {
        // Best-effort permission tightening.
      }
    }
    // Set busy_timeout BEFORE switching journal_mode so lock contention waits cleanly.
    this.db.exec('PRAGMA busy_timeout = 5000;');
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA synchronous = FULL;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.db.exec(SCHEMA_SQL);
    const runCols = this.db.prepare(`PRAGMA table_info(runs)`).all() as Array<{ name: string }>;
    if (!runCols.some((c) => c.name === 'target_owners_json')) {
      this.db.exec(`ALTER TABLE runs ADD COLUMN target_owners_json TEXT NULL;`);
    }
    if (!runCols.some((c) => c.name === 'run_mode')) {
      this.db.exec(`ALTER TABLE runs ADD COLUMN run_mode TEXT NOT NULL DEFAULT 'blob';`);
    }
    if (!runCols.some((c) => c.name === 'pipeline_completed')) {
      this.db.exec(`ALTER TABLE runs ADD COLUMN pipeline_completed INTEGER NULL;`);
    }
    if (!runCols.some((c) => c.name === 'db_identity')) {
      this.db.exec(`ALTER TABLE runs ADD COLUMN db_identity TEXT NULL;`);
    }
  }

  private writableDb(): DatabaseSync {
    if (this.readOnly || !this.db) {
      throw new Error('RenewalStore was opened read-only');
    }
    return this.db;
  }

  private safeRollback(db: DatabaseSync): void {
    try {
      db.exec('ROLLBACK');
    } catch {
      // Avoid masking the original error if transaction was already rolled back.
    }
  }

  close(): void {
    this.db?.close();
  }

  createOrResumeRun(params: {
    runId: string;
    network: NetworkName;
    runMode?: RunMode;
    dbIdentity?: string | null;
    renewalEpochs: number;
    maxEndEpoch: number | null;
    targetCount: number;
    targetOwners?: string[];
    writersFingerprint: string;
    writers: WriterSpec[];
    pipelined?: boolean;
  }): { run: RunRecord; resumed: boolean } {
    const db = this.writableDb();
    validateRunId(params.runId);
    const runMode: RunMode = params.runMode ?? 'blob';
    const dbIdentity = params.dbIdentity?.trim() || null;
    const canonicalOwners = [...new Set((params.targetOwners ?? []).map((o) => normalizeSuiAddress(o)))].sort();
    const existing = this.getRun(params.runId);
    if (existing) {
      if (existing.status === 'complete') {
        throw new Error(
          `Saved run ${params.runId} is already complete; pass --new-run to start a new renewal cycle`,
        );
      }
      if (existing.network !== params.network) {
        throw new Error(
          `Saved run ${params.runId} is bound to network ${existing.network}, cannot resume with ${params.network}`,
        );
      }
      if (existing.runMode !== runMode) {
        throw new Error(
          `Saved run ${params.runId} is bound to mode=${existing.runMode}, cannot resume with --mode ${runMode}`,
        );
      }
      if (existing.dbIdentity && existing.dbIdentity !== dbIdentity) {
        throw new Error(
          `Saved run ${params.runId} is bound to database ${existing.dbIdentity}, cannot resume against ${dbIdentity ?? '(unspecified)'}; set DATABASE_URL to the original database before resuming`,
        );
      }
      if (existing.writersFingerprint !== params.writersFingerprint) {
        throw new Error(
          `Saved run ${params.runId} writer set differs from configured writers; restore original writers before resuming`,
        );
      }
      if (existing.renewalEpochs !== params.renewalEpochs) {
        throw new Error(
          `Saved run ${params.runId} is bound to renewalEpochs=${existing.renewalEpochs}, got ${params.renewalEpochs}`,
        );
      }
      if (existing.maxEndEpoch !== params.maxEndEpoch) {
        throw new Error(
          `Saved run ${params.runId} is bound to maxEndEpoch=${existing.maxEndEpoch}, got ${params.maxEndEpoch}; repeat the original --max-end-epoch when resuming`,
        );
      }
      if (existing.targetCount !== params.targetCount) {
        throw new Error(
          `Saved run ${params.runId} is bound to count=${existing.targetCount}, got ${params.targetCount}; repeat the original --count when resuming`,
        );
      }
      if (jsonStable(existing.targetOwners) !== jsonStable(canonicalOwners)) {
        throw new Error(
          `Saved run ${params.runId} is bound to targetOwners=${jsonStable(existing.targetOwners)}, got ${jsonStable(canonicalOwners)}; repeat the original --owner/--owners-file when resuming`,
        );
      }
      if (!existing.dbIdentity && dbIdentity) {
        db.prepare(`UPDATE runs SET db_identity = ? WHERE run_id = ? AND db_identity IS NULL`).run(
          dbIdentity,
          params.runId,
        );
        existing.dbIdentity = dbIdentity;
      }
      if (existing.status === 'failed') {
        db.prepare(`UPDATE runs SET status = 'running', last_error = NULL WHERE run_id = ?`).run(
          params.runId,
        );
        existing.status = 'running';
        existing.lastError = null;
      }
      if (params.pipelined) {
        db.prepare(`UPDATE runs SET pipeline_completed = 0 WHERE run_id = ?`).run(params.runId);
        existing.pipelineCompleted = false;
      }
      return { run: existing, resumed: true };
    }

    const createdAt = nowIso();
    const initialPipelineCompleted = params.pipelined ? 0 : null;
    db.prepare(
      `INSERT INTO runs (run_id, network, run_mode, db_identity, renewal_epochs, max_end_epoch, target_count, target_owners_json, writers_fingerprint, writers_json, status, pipeline_completed, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'running', ?, ?)`,
    ).run(
      params.runId,
      params.network,
      runMode,
      dbIdentity,
      params.renewalEpochs,
      params.maxEndEpoch,
      params.targetCount,
      canonicalOwners.length > 0 ? jsonStable(canonicalOwners) : null,
      params.writersFingerprint,
      jsonStable(params.writers),
      initialPipelineCompleted,
      createdAt,
    );
    return { run: this.getRun(params.runId)!, resumed: false };
  }

  getRun(runId: string): RunRecord | null {
    if (!this.db) return null;
    const row = this.db.prepare('SELECT * FROM runs WHERE run_id = ?').get(runId) as
      | Record<string, any>
      | undefined;
    if (!row) return null;
    const targetOwners =
      typeof row.target_owners_json === 'string' && row.target_owners_json.length > 0
        ? (JSON.parse(row.target_owners_json) as string[])
        : [];
    const runMode = row.run_mode === 'account' ? 'account' : 'blob';
    const dbIdentity =
      typeof row.db_identity === 'string' && row.db_identity.length > 0
        ? String(row.db_identity)
        : null;
    const pipelineCompleted =
      row.pipeline_completed === undefined || row.pipeline_completed === null
        ? null
        : Number(row.pipeline_completed) === 1;
    return {
      runId: String(row.run_id),
      network: row.network as NetworkName,
      runMode,
      dbIdentity,
      renewalEpochs: Number(row.renewal_epochs),
      maxEndEpoch: row.max_end_epoch === null ? null : Number(row.max_end_epoch),
      targetCount: Number(row.target_count),
      targetOwners,
      writersFingerprint: String(row.writers_fingerprint),
      writers: JSON.parse(String(row.writers_json)) as WriterSpec[],
      status: row.status as RunRecord['status'],
      pipelineCompleted,
      createdAt: String(row.created_at),
      completedAt: row.completed_at ? String(row.completed_at) : null,
      lastError: row.last_error ? String(row.last_error) : null,
    };
  }

  getLatestIncompleteRun(network: NetworkName): RunRecord | null {
    if (!this.db) return null;
    const row = this.db
      .prepare(
        `SELECT run_id FROM runs WHERE network = ? AND status != 'complete' ORDER BY created_at DESC LIMIT 1`,
      )
      .get(network) as { run_id?: string } | undefined;
    return row?.run_id ? this.getRun(row.run_id) : null;
  }

  getLatestRun(network: NetworkName): RunRecord | null {
    if (!this.db) return null;
    const row = this.db
      .prepare(`SELECT run_id FROM runs WHERE network = ? ORDER BY created_at DESC LIMIT 1`)
      .get(network) as { run_id?: string } | undefined;
    return row?.run_id ? this.getRun(row.run_id) : null;
  }

  markRunStatus(runId: string, status: RunRecord['status'], lastError: string | null = null): void {
    const db = this.writableDb();
    const completedAt = status === 'complete' ? nowIso() : null;
    const safeLastError = lastError !== null ? scrubCredentials(lastError) : null;
    db.prepare(
      `UPDATE runs SET status = ?, completed_at = COALESCE(?, completed_at), last_error = ? WHERE run_id = ?`,
    ).run(status, completedAt, safeLastError, runId);
  }

  markPipelineCompleted(runId: string, completed: boolean): void {
    const db = this.writableDb();
    db.prepare(`UPDATE runs SET pipeline_completed = ? WHERE run_id = ?`).run(
      completed ? 1 : 0,
      runId,
    );
  }

  priorRenewedEndEpoch(network: NetworkName, owner: string, blobId: string): number | null {
    if (!this.db) return null;
    const normOwner = normalizeSuiAddress(owner);
    const row = this.db
      .prepare(
        `SELECT MAX(m.new_end_epoch) AS max_end
         FROM memories m
         JOIN runs r ON r.run_id = m.run_id
         WHERE r.network = ? AND m.owner = ? AND m.blob_id = ? AND m.stage = 'migrated' AND m.new_end_epoch IS NOT NULL`,
      )
      .get(network, normOwner, blobId) as { max_end: number | null } | undefined;
    return row?.max_end !== null && row?.max_end !== undefined ? Number(row.max_end) : null;
  }

  countRunMemories(runId: string): number {
    if (!this.db) return 0;
    const row = this.db
      .prepare(`SELECT COUNT(*) AS c FROM memories WHERE run_id = ?`)
      .get(runId) as { c: number };
    return Number(row.c);
  }

  maxRunSeq(runId: string): number {
    if (!this.db) return -1;
    const row = this.db
      .prepare(`SELECT COALESCE(MAX(seq), -1) AS m FROM memories WHERE run_id = ?`)
      .get(runId) as { m: number };
    return Number(row.m);
  }

  /**
   * True when vector_entry_id is already tracked in this run (either seeded or already skipped),
   * preventing redundant aggregator downloads on resume.
   */
  hasVectorEntryInRun(runId: string, vectorEntryId: string): boolean {
    if (!this.db) return false;
    const inMem = this.db
      .prepare(`SELECT 1 AS ok FROM memory_vector_entries WHERE run_id = ? AND vector_entry_id = ?`)
      .get(runId, vectorEntryId) as { ok?: number } | undefined;
    if (inMem?.ok) return true;
    const inSkips = this.db
      .prepare(`SELECT 1 AS ok FROM skips WHERE run_id = ? AND vector_entry_id = ?`)
      .get(runId, vectorEntryId) as { ok?: number } | undefined;
    return Boolean(inSkips?.ok);
  }

  hasMemoryInRun(runId: string, owner: string, blobId: string): boolean {
    if (!this.db) return false;
    const normOwner = normalizeSuiAddress(owner);
    const row = this.db
      .prepare(`SELECT 1 AS ok FROM memories WHERE run_id = ? AND owner = ? AND blob_id = ?`)
      .get(runId, normOwner, blobId) as { ok?: number } | undefined;
    return Boolean(row?.ok);
  }

  seedMemory(input: {
    runId: string;
    seq: number;
    owner: string;
    blobId: string;
    vectorEntryIds: string[];
    namespace: string;
    sourceObjectId: string;
    sourceEndEpoch: number;
    ciphertextSha256: string;
    ciphertextBytes: number;
    sourceMetadata: Record<string, string>;
    writerAddress: string;
  }): boolean {
    const db = this.writableDb();
    const normOwner = normalizeSuiAddress(input.owner);
    const normWriter = normalizeSuiAddress(input.writerAddress);
    const now = nowIso();
    db.exec('BEGIN IMMEDIATE');
    try {
      const existing = db
        .prepare(`SELECT stage FROM memories WHERE run_id = ? AND owner = ? AND blob_id = ?`)
        .get(input.runId, normOwner, input.blobId) as { stage?: string } | undefined;

      if (existing) {
        // Never mutate an already-migrated or skipped row's vector entries on resume.
        if (existing.stage === 'migrated' || existing.stage === 'skipped') {
          db.exec('COMMIT');
          return false;
        }
        const insVec = db.prepare(
          `INSERT OR IGNORE INTO memory_vector_entries (run_id, vector_entry_id, owner, blob_id) VALUES (?, ?, ?, ?)`,
        );
        for (const vid of input.vectorEntryIds) {
          insVec.run(input.runId, vid, normOwner, input.blobId);
        }
        db.prepare(
          `UPDATE memories SET updated_at = ? WHERE run_id = ? AND owner = ? AND blob_id = ?`,
        ).run(now, input.runId, normOwner, input.blobId);
        db.exec('COMMIT');
        return false;
      }

      db.prepare(
        `INSERT INTO memories (
           run_id, seq, owner, blob_id, namespace,
           source_object_id, source_end_epoch, ciphertext_sha256, ciphertext_bytes,
           source_metadata_json, writer_address, stage, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'seeded', ?, ?)`,
      ).run(
        input.runId,
        input.seq,
        normOwner,
        input.blobId,
        input.namespace,
        input.sourceObjectId,
        input.sourceEndEpoch,
        input.ciphertextSha256,
        input.ciphertextBytes,
        jsonStable(input.sourceMetadata),
        normWriter,
        now,
        now,
      );
      const insVec = db.prepare(
        `INSERT OR IGNORE INTO memory_vector_entries (run_id, vector_entry_id, owner, blob_id) VALUES (?, ?, ?, ?)`,
      );
      for (const vid of input.vectorEntryIds) {
        insVec.run(input.runId, vid, normOwner, input.blobId);
      }
      db.exec('COMMIT');
      return true;
    } catch (error) {
      this.safeRollback(db);
      throw error;
    }
  }

  private vectorIdsByKey(runId: string): Map<string, string[]> {
    const out = new Map<string, string[]>();
    if (!this.db) return out;
    const rows = this.db
      .prepare(
        `SELECT owner, blob_id, vector_entry_id FROM memory_vector_entries WHERE run_id = ? ORDER BY vector_entry_id ASC`,
      )
      .all(runId) as Array<{ owner: string; blob_id: string; vector_entry_id: string }>;
    for (const r of rows) {
      const k = `${r.owner}\0${r.blob_id}`;
      const list = out.get(k) ?? [];
      list.push(String(r.vector_entry_id));
      out.set(k, list);
    }
    return out;
  }

  private mapMemoryRow(row: Record<string, any>, vectorEntryIds: string[]): MemoryRecord {
    return {
      runId: String(row.run_id),
      seq: Number(row.seq),
      owner: String(row.owner),
      blobId: String(row.blob_id),
      vectorEntryIds,
      namespace: String(row.namespace),
      sourceObjectId: String(row.source_object_id),
      sourceEndEpoch: Number(row.source_end_epoch),
      ciphertextSha256: String(row.ciphertext_sha256),
      ciphertextBytes: Number(row.ciphertext_bytes),
      sourceMetadata: JSON.parse(String(row.source_metadata_json)) as Record<string, string>,
      writerAddress: String(row.writer_address),
      stage: row.stage as MemoryStage,
      newObjectId: row.new_object_id ? String(row.new_object_id) : null,
      newEndEpoch: row.new_end_epoch !== null ? Number(row.new_end_epoch) : null,
      registerDigest: row.register_digest ? String(row.register_digest) : null,
      certifyDigest: row.certify_digest ? String(row.certify_digest) : null,
      registerGasMist: row.register_gas_mist ? String(row.register_gas_mist) : null,
      certifyGasMist: row.certify_gas_mist ? String(row.certify_gas_mist) : null,
      suiTipMist: row.sui_tip_mist ? String(row.sui_tip_mist) : null,
      walCostFrost: row.wal_cost_frost ? String(row.wal_cost_frost) : null,
      skipReason: row.skip_reason ? String(row.skip_reason) : null,
      lastError: row.last_error ? String(row.last_error) : null,
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
      migratedAt: row.migrated_at ? String(row.migrated_at) : null,
    };
  }

  listMemories(runId: string, stages?: MemoryStage[]): MemoryRecord[] {
    if (!this.db) return [];
    const vecMap = this.vectorIdsByKey(runId);
    const rows =
      stages && stages.length > 0
        ? (this.db
            .prepare(
              `SELECT * FROM memories WHERE run_id = ? AND stage IN (${stages.map(() => '?').join(',')}) ORDER BY seq ASC`,
            )
            .all(runId, ...stages) as Array<Record<string, any>>)
        : (this.db
            .prepare(`SELECT * FROM memories WHERE run_id = ? ORDER BY seq ASC`)
            .all(runId) as Array<Record<string, any>>);
    return rows.map((r) => this.mapMemoryRow(r, vecMap.get(`${r.owner}\0${r.blob_id}`) ?? []));
  }

  listMemoriesForOwner(runId: string, owner: string, stages?: MemoryStage[]): MemoryRecord[] {
    if (!this.db) return [];
    const normOwner = normalizeSuiAddress(owner);
    const rows =
      stages && stages.length > 0
        ? (this.db
            .prepare(
              `SELECT * FROM memories WHERE run_id = ? AND owner = ? AND stage IN (${stages.map(() => '?').join(',')}) ORDER BY seq ASC`,
            )
            .all(runId, normOwner, ...stages) as Array<Record<string, any>>)
        : (this.db
            .prepare(`SELECT * FROM memories WHERE run_id = ? AND owner = ? ORDER BY seq ASC`)
            .all(runId, normOwner) as Array<Record<string, any>>);
    if (rows.length === 0) return [];
    const vecMap = new Map<string, string[]>();
    const vecRows = this.db
      .prepare(
        `SELECT blob_id, vector_entry_id FROM memory_vector_entries WHERE run_id = ? AND owner = ? ORDER BY vector_entry_id ASC`,
      )
      .all(runId, normOwner) as Array<{ blob_id: string; vector_entry_id: string }>;
    for (const r of vecRows) {
      const bid = String(r.blob_id);
      const list = vecMap.get(bid) ?? [];
      list.push(String(r.vector_entry_id));
      vecMap.set(bid, list);
    }
    return rows.map((r) => this.mapMemoryRow(r, vecMap.get(String(r.blob_id)) ?? []));
  }

  getMemory(runId: string, owner: string, blobId: string): MemoryRecord | null {
    if (!this.db) return null;
    const normOwner = normalizeSuiAddress(owner);
    const row = this.db
      .prepare(`SELECT * FROM memories WHERE run_id = ? AND owner = ? AND blob_id = ?`)
      .get(runId, normOwner, blobId) as Record<string, any> | undefined;
    if (!row) return null;
    const vecRows = this.db
      .prepare(
        `SELECT vector_entry_id FROM memory_vector_entries WHERE run_id = ? AND owner = ? AND blob_id = ? ORDER BY vector_entry_id ASC`,
      )
      .all(runId, normOwner, blobId) as Array<{ vector_entry_id: string }>;
    return this.mapMemoryRow(
      row,
      vecRows.map((v) => String(v.vector_entry_id)),
    );
  }

  markMemoryMigrated(params: {
    runId: string;
    owner: string;
    blobId: string;
    newObjectId: string;
    newEndEpoch: number;
    registerDigest: string;
    certifyDigest: string;
    registerGasMist: string;
    certifyGasMist: string;
    suiTipMist: string;
    walCostFrost: string;
  }): void {
    const db = this.writableDb();
    const now = nowIso();
    db.prepare(
      `UPDATE memories
       SET stage = 'migrated',
           new_object_id = ?,
           new_end_epoch = ?,
           register_digest = ?,
           certify_digest = ?,
           register_gas_mist = ?,
           certify_gas_mist = ?,
           sui_tip_mist = ?,
           wal_cost_frost = ?,
           last_error = NULL,
           updated_at = ?,
           migrated_at = ?
       WHERE run_id = ? AND owner = ? AND blob_id = ?`,
    ).run(
      params.newObjectId,
      params.newEndEpoch,
      params.registerDigest,
      params.certifyDigest,
      params.registerGasMist,
      params.certifyGasMist,
      params.suiTipMist,
      params.walCostFrost,
      now,
      now,
      params.runId,
      normalizeSuiAddress(params.owner),
      params.blobId,
    );
  }

  markMemorySkipped(
    runId: string,
    owner: string,
    blobId: string,
    reason: string,
    errorMessage: string,
    vectorEntryIds: string[],
    detail: Record<string, unknown> = {},
  ): void {
    const db = this.writableDb();
    const normOwner = normalizeSuiAddress(owner);
    const safeErrorMessage = scrubCredentials(errorMessage);
    const now = nowIso();
    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare(
        `UPDATE memories SET stage = 'skipped', skip_reason = ?, last_error = ?, updated_at = ?
         WHERE run_id = ? AND owner = ? AND blob_id = ?`,
      ).run(reason, safeErrorMessage, now, runId, normOwner, blobId);
      for (const vid of vectorEntryIds) {
        this.recordSkipRaw(db, runId, vid, normOwner, blobId, reason, detail, now);
      }
      db.exec('COMMIT');
    } catch (error) {
      this.safeRollback(db);
      throw error;
    }
  }

  markMemoryFailedAfterPayment(
    runId: string,
    owner: string,
    blobId: string,
    errorMessage: string,
  ): void {
    const db = this.writableDb();
    db.prepare(
      `UPDATE memories SET stage = 'failed_after_payment', last_error = ?, updated_at = ?
       WHERE run_id = ? AND owner = ? AND blob_id = ?`,
    ).run(scrubCredentials(errorMessage), nowIso(), runId, normalizeSuiAddress(owner), blobId);
  }

  recordMemoryError(runId: string, owner: string, blobId: string, errorMessage: string): void {
    const db = this.writableDb();
    db.prepare(
      `UPDATE memories SET last_error = ?, updated_at = ? WHERE run_id = ? AND owner = ? AND blob_id = ?`,
    ).run(scrubCredentials(errorMessage), nowIso(), runId, normalizeSuiAddress(owner), blobId);
  }

  private recordSkipRaw(
    db: DatabaseSync,
    runId: string,
    vectorEntryId: string,
    normOwner: string,
    blobId: string,
    reason: string,
    detail: Record<string, unknown>,
    createdAt: string,
  ): void {
    db.prepare(
      `INSERT OR IGNORE INTO skips (run_id, vector_entry_id, owner, blob_id, reason, detail_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      runId,
      vectorEntryId,
      normOwner,
      blobId,
      reason,
      jsonStableScrubbed(detail, scrubCredentials, scrubCredentials),
      createdAt,
    );
  }

  recordSkip(params: {
    runId: string;
    vectorEntryId: string;
    owner: string;
    blobId: string;
    reason: string;
    detail?: Record<string, unknown>;
  }): void {
    const db = this.writableDb();
    const normOwner = /^0x[0-9a-fA-F]{1,64}$/.test(params.owner)
      ? normalizeSuiAddress(params.owner)
      : params.owner;
    this.recordSkipRaw(
      db,
      params.runId,
      params.vectorEntryId,
      normOwner,
      params.blobId,
      params.reason,
      params.detail ?? {},
      nowIso(),
    );
  }

  listSkips(runId: string): SkipRecord[] {
    if (!this.db) return [];
    const rows = this.db
      .prepare(`SELECT * FROM skips WHERE run_id = ? ORDER BY id ASC`)
      .all(runId) as Array<Record<string, any>>;
    return rows.map((row) => ({
      id: Number(row.id),
      runId: String(row.run_id),
      vectorEntryId: String(row.vector_entry_id),
      owner: String(row.owner),
      blobId: String(row.blob_id),
      reason: String(row.reason),
      detail: JSON.parse(String(row.detail_json)) as Record<string, unknown>,
      createdAt: String(row.created_at),
    }));
  }

  appendJournal(params: {
    runId: string;
    owner: string;
    blobId: string;
    phase: string;
    state: JournalState;
    digest?: string | null;
    payload: Record<string, unknown>;
  }): number {
    const db = this.writableDb();
    const result = db
      .prepare(
        `INSERT INTO journal (run_id, owner, blob_id, phase, state, digest, payload_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        params.runId,
        normalizeSuiAddress(params.owner),
        params.blobId,
        params.phase,
        params.state,
        params.digest ?? null,
        jsonStable(params.payload),
        nowIso(),
      );
    return Number(result.lastInsertRowid);
  }

  getJournalEntries(
    runId: string,
    owner: string,
    blobId: string,
    phase: string,
    state?: JournalState,
  ): JournalRecord[] {
    if (!this.db) return [];
    const normOwner = normalizeSuiAddress(owner);
    const rows = state
      ? (this.db
          .prepare(
            `SELECT * FROM journal WHERE run_id = ? AND owner = ? AND blob_id = ? AND phase = ? AND state = ? ORDER BY id ASC`,
          )
          .all(runId, normOwner, blobId, phase, state) as Array<Record<string, any>>)
      : (this.db
          .prepare(
            `SELECT * FROM journal WHERE run_id = ? AND owner = ? AND blob_id = ? AND phase = ? ORDER BY id ASC`,
          )
          .all(runId, normOwner, blobId, phase) as Array<Record<string, any>>);
    return rows.map((r) => this.mapJournalRow(r));
  }

  /**
   * Returns all on-chain terminal tx records (`finalized` and `failed_on_chain`)
   * so cost audits include gas spent on failed transactions as well as succeeded ones.
   */
  listOnChainJournal(runId: string): JournalRecord[] {
    if (!this.db) return [];
    const rows = this.db
      .prepare(
        `SELECT * FROM journal WHERE run_id = ? AND state IN ('finalized', 'failed_on_chain') ORDER BY id ASC`,
      )
      .all(runId) as Array<Record<string, any>>;
    return rows.map((r) => this.mapJournalRow(r));
  }

  listPendingPrepared(
    runId: string,
    filter?: { owner: string; blobId: string; phase: string },
  ): JournalRecord[] {
    if (!this.db) return [];
    const terminalStates = `('finalized', 'failed_on_chain', 'expired_unsubmitted', 'aborted_before_submit')`;
    if (filter) {
      const rows = this.db
        .prepare(
          `SELECT p.* FROM journal p
           WHERE p.run_id = ? AND p.owner = ? AND p.blob_id = ? AND p.phase = ? AND p.state = 'prepared'
             AND NOT EXISTS (
               SELECT 1 FROM journal t
               WHERE t.run_id = p.run_id AND t.owner = p.owner AND t.blob_id = p.blob_id
                 AND t.phase = p.phase AND t.digest = p.digest AND t.state IN ${terminalStates}
             )
           ORDER BY p.id ASC`,
        )
        .all(runId, normalizeSuiAddress(filter.owner), filter.blobId, filter.phase) as Array<
        Record<string, any>
      >;
      return rows.map((r) => this.mapJournalRow(r));
    }

    const rows = this.db
      .prepare(
        `SELECT p.* FROM journal p
         WHERE p.run_id = ? AND p.state = 'prepared'
           AND NOT EXISTS (
             SELECT 1 FROM journal t
             WHERE t.run_id = p.run_id AND t.owner = p.owner AND t.blob_id = p.blob_id
               AND t.phase = p.phase AND t.digest = p.digest AND t.state IN ${terminalStates}
           )
         ORDER BY p.id ASC`,
      )
      .all(runId) as Array<Record<string, any>>;
    return rows.map((r) => this.mapJournalRow(r));
  }

  recordPhaseTiming(params: {
    runId: string;
    phase: RunPhaseName;
    startedAt: string;
    endedAt: string;
    durationMs: number;
    itemsProcessed?: number;
    detail?: Record<string, unknown>;
  }): number {
    const db = this.writableDb();
    const result = db
      .prepare(
        `INSERT INTO phase_timings (run_id, phase, started_at, ended_at, duration_ms, items_processed, detail_json)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        params.runId,
        params.phase,
        params.startedAt,
        params.endedAt,
        Math.max(0, Math.round(params.durationMs)),
        Math.max(0, Math.round(params.itemsProcessed ?? 0)),
        jsonStableScrubbed(params.detail ?? {}, scrubCredentials, scrubCredentials),
      );
    return Number(result.lastInsertRowid);
  }

  listPhaseTimings(runId: string): PhaseTimingRecord[] {
    if (!this.db) return [];
    try {
      const rows = this.db
        .prepare(`SELECT * FROM phase_timings WHERE run_id = ? ORDER BY id ASC`)
        .all(runId) as Array<Record<string, any>>;
      return rows.map((row) => ({
        id: Number(row.id),
        runId: String(row.run_id),
        phase: row.phase as RunPhaseName,
        startedAt: String(row.started_at),
        endedAt: String(row.ended_at),
        durationMs: Number(row.duration_ms),
        itemsProcessed: Number(row.items_processed),
        detail: JSON.parse(String(row.detail_json || '{}')) as Record<string, unknown>,
      }));
    } catch (error) {
      if (error instanceof Error && /no such table:\s*phase_timings/i.test(error.message)) {
        return [];
      }
      throw error;
    }
  }

  createOrResumeAccount(params: {
    runId: string;
    owner: string;
    eligibleBlobs: number;
  }): RunAccountRecord {
    const db = this.writableDb();
    const normOwner = normalizeSuiAddress(params.owner);
    const existing = this.getRunAccount(params.runId, normOwner);
    if (existing) {
      if (params.eligibleBlobs > existing.eligibleBlobs) {
        db.prepare(
          `UPDATE run_accounts SET eligible_blobs = ?, status = 'running', completed_at = NULL WHERE run_id = ? AND owner = ?`,
        ).run(params.eligibleBlobs, params.runId, normOwner);
      } else if (existing.status === 'complete') {
        db.prepare(
          `UPDATE run_accounts SET status = 'running', completed_at = NULL WHERE run_id = ? AND owner = ?`,
        ).run(params.runId, normOwner);
      }
      return this.getRunAccount(params.runId, normOwner)!;
    }

    const row = db
      .prepare(`SELECT COALESCE(MAX(account_seq), 0) AS m FROM run_accounts WHERE run_id = ?`)
      .get(params.runId) as { m: number };
    const nextAccountSeq = Number(row.m) + 1;
    const now = nowIso();
    db.prepare(
      `INSERT INTO run_accounts (run_id, owner, account_seq, status, eligible_blobs, created_at)
       VALUES (?, ?, ?, 'running', ?, ?)`,
    ).run(params.runId, normOwner, nextAccountSeq, params.eligibleBlobs, now);
    return this.getRunAccount(params.runId, normOwner)!;
  }

  markAccountCompleted(runId: string, owner: string): void {
    const db = this.writableDb();
    db.prepare(
      `UPDATE run_accounts SET status = 'complete', completed_at = ? WHERE run_id = ? AND owner = ?`,
    ).run(nowIso(), runId, normalizeSuiAddress(owner));
  }

  getRunAccount(runId: string, owner: string): RunAccountRecord | null {
    if (!this.db) return null;
    try {
      const row = this.db
        .prepare(`SELECT * FROM run_accounts WHERE run_id = ? AND owner = ?`)
        .get(runId, normalizeSuiAddress(owner)) as Record<string, any> | undefined;
      return row ? this.mapRunAccountRow(row) : null;
    } catch (error) {
      if (error instanceof Error && /no such table:\s*run_accounts/i.test(error.message)) {
        return null;
      }
      throw error;
    }
  }

  listRunAccounts(runId: string): RunAccountRecord[] {
    if (!this.db) return [];
    try {
      const rows = this.db
        .prepare(`SELECT * FROM run_accounts WHERE run_id = ? ORDER BY account_seq ASC`)
        .all(runId) as Array<Record<string, any>>;
      return rows.map((r) => this.mapRunAccountRow(r));
    } catch (error) {
      if (error instanceof Error && /no such table:\s*run_accounts/i.test(error.message)) {
        return [];
      }
      throw error;
    }
  }

  private mapRunAccountRow(row: Record<string, any>): RunAccountRecord {
    return {
      runId: String(row.run_id),
      owner: String(row.owner),
      accountSeq: Number(row.account_seq),
      status: row.status === 'complete' ? 'complete' : 'running',
      eligibleBlobs: Number(row.eligible_blobs ?? 0),
      createdAt: String(row.created_at),
      completedAt: row.completed_at ? String(row.completed_at) : null,
    };
  }

  private mapJournalRow(row: Record<string, any>): JournalRecord {
    return {
      id: Number(row.id),
      runId: String(row.run_id),
      owner: String(row.owner),
      blobId: String(row.blob_id),
      phase: String(row.phase),
      state: row.state as JournalState,
      digest: row.digest ? String(row.digest) : null,
      payload: JSON.parse(String(row.payload_json)) as Record<string, unknown>,
      createdAt: String(row.created_at),
    };
  }
}
