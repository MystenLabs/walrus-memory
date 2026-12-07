import { existsSync, mkdirSync, openSync, closeSync, unlinkSync, chmodSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { normalizeSuiAddress } from '@mysten/sui/utils';
import type { NetworkName } from './network.js';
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

export interface RunRecord {
  runId: string;
  network: NetworkName;
  renewalEpochs: number;
  maxEndEpoch: number | null;
  targetCount: number;
  writersFingerprint: string;
  writers: WriterSpec[];
  status: 'running' | 'complete' | 'failed';
  createdAt: string;
  completedAt: string | null;
  lastError: string | null;
}

export interface MemoryRecord {
  runId: string;
  seq: number;
  owner: string;
  blobId: string;
  vectorEntryIds: string[];
  accountId: string;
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

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS runs (
  run_id TEXT PRIMARY KEY,
  network TEXT NOT NULL,
  renewal_epochs INTEGER NOT NULL,
  max_end_epoch INTEGER NULL,
  target_count INTEGER NOT NULL,
  writers_fingerprint TEXT NOT NULL,
  writers_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'running',
  created_at TEXT NOT NULL,
  completed_at TEXT NULL,
  last_error TEXT NULL
);

CREATE TABLE IF NOT EXISTS memories (
  run_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  owner TEXT NOT NULL,
  blob_id TEXT NOT NULL,
  vector_entry_ids_json TEXT NOT NULL,
  account_id TEXT NOT NULL,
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
`;

export function jsonStable(value: unknown): string {
  return JSON.stringify(value, (_k, v) => (typeof v === 'bigint' ? v.toString() : v));
}

function nowIso(): string {
  return new Date().toISOString();
}

export function resolveStateDir(override?: string): string {
  const envDir = process.env.MEMWAL_RENEWAL_STATE_DIR?.trim();
  const base = override?.trim() || envDir || path.resolve(process.cwd(), '.memwal-renewal');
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
  private readonly db: DatabaseSync;
  readonly dbPath: string;

  constructor(stateDir: string) {
    mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    this.dbPath = path.join(stateDir, 'renewal.sqlite');
    this.db = new DatabaseSync(this.dbPath);
    if (existsSync(this.dbPath)) {
      try {
        chmodSync(this.dbPath, 0o600);
      } catch {
        // Best-effort permission tightening.
      }
    }
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA synchronous = FULL;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.db.exec('PRAGMA busy_timeout = 5000;');
    this.db.exec(SCHEMA_SQL);
  }

  close(): void {
    this.db.close();
  }

  createOrResumeRun(params: {
    runId: string;
    network: NetworkName;
    renewalEpochs: number;
    maxEndEpoch: number | null;
    targetCount: number;
    writersFingerprint: string;
    writers: WriterSpec[];
  }): { run: RunRecord; resumed: boolean } {
    const existing = this.getRun(params.runId);
    if (existing) {
      if (existing.network !== params.network) {
        throw new Error(
          `Saved run ${params.runId} is bound to network ${existing.network}, cannot resume with ${params.network}`,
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
      if (existing.status === 'failed') {
        this.db
          .prepare(`UPDATE runs SET status = 'running', last_error = NULL WHERE run_id = ?`)
          .run(params.runId);
        existing.status = 'running';
        existing.lastError = null;
      }
      return { run: existing, resumed: true };
    }

    const createdAt = nowIso();
    this.db
      .prepare(
        `INSERT INTO runs (run_id, network, renewal_epochs, max_end_epoch, target_count, writers_fingerprint, writers_json, status, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, 'running', ?)`,
      )
      .run(
        params.runId,
        params.network,
        params.renewalEpochs,
        params.maxEndEpoch,
        params.targetCount,
        params.writersFingerprint,
        jsonStable(params.writers),
        createdAt,
      );
    return { run: this.getRun(params.runId)!, resumed: false };
  }

  getRun(runId: string): RunRecord | null {
    const row = this.db.prepare('SELECT * FROM runs WHERE run_id = ?').get(runId) as
      | Record<string, any>
      | undefined;
    if (!row) return null;
    return {
      runId: String(row.run_id),
      network: row.network as NetworkName,
      renewalEpochs: Number(row.renewal_epochs),
      maxEndEpoch: row.max_end_epoch === null ? null : Number(row.max_end_epoch),
      targetCount: Number(row.target_count),
      writersFingerprint: String(row.writers_fingerprint),
      writers: JSON.parse(String(row.writers_json)) as WriterSpec[],
      status: row.status as RunRecord['status'],
      createdAt: String(row.created_at),
      completedAt: row.completed_at ? String(row.completed_at) : null,
      lastError: row.last_error ? String(row.last_error) : null,
    };
  }

  getLatestIncompleteRun(network: NetworkName): RunRecord | null {
    const row = this.db
      .prepare(
        `SELECT run_id FROM runs WHERE network = ? AND status != 'complete' ORDER BY created_at DESC LIMIT 1`,
      )
      .get(network) as { run_id?: string } | undefined;
    return row?.run_id ? this.getRun(row.run_id) : null;
  }

  markRunStatus(runId: string, status: RunRecord['status'], lastError: string | null = null): void {
    const completedAt = status === 'complete' ? nowIso() : null;
    this.db
      .prepare(`UPDATE runs SET status = ?, completed_at = COALESCE(?, completed_at), last_error = ? WHERE run_id = ?`)
      .run(status, completedAt, lastError, runId);
  }

  /**
   * Cross-run deduplication: returns the latest completed new_end_epoch for (owner, blobId)
   * on the same network, or null if not previously renewed in this local store.
   */
  priorRenewedEndEpoch(network: NetworkName, owner: string, blobId: string): number | null {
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
    const row = this.db
      .prepare(`SELECT COUNT(*) AS c FROM memories WHERE run_id = ?`)
      .get(runId) as { c: number };
    return Number(row.c);
  }

  maxRunSeq(runId: string): number {
    const row = this.db
      .prepare(`SELECT COALESCE(MAX(seq), -1) AS m FROM memories WHERE run_id = ?`)
      .get(runId) as { m: number };
    return Number(row.m);
  }

  hasVectorEntryInRun(runId: string, vectorEntryId: string): boolean {
    const row = this.db
      .prepare(`SELECT 1 AS ok FROM memory_vector_entries WHERE run_id = ? AND vector_entry_id = ?`)
      .get(runId, vectorEntryId) as { ok?: number } | undefined;
    return Boolean(row?.ok);
  }

  seedMemory(input: {
    runId: string;
    seq: number;
    owner: string;
    blobId: string;
    vectorEntryIds: string[];
    accountId: string;
    namespace: string;
    sourceObjectId: string;
    sourceEndEpoch: number;
    ciphertextSha256: string;
    ciphertextBytes: number;
    sourceMetadata: Record<string, string>;
    writerAddress: string;
  }): boolean {
    const normOwner = normalizeSuiAddress(input.owner);
    const normWriter = normalizeSuiAddress(input.writerAddress);
    const now = nowIso();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const existing = this.db
        .prepare(`SELECT vector_entry_ids_json FROM memories WHERE run_id = ? AND owner = ? AND blob_id = ?`)
        .get(input.runId, normOwner, input.blobId) as { vector_entry_ids_json?: string } | undefined;

      if (existing) {
        const merged = [...new Set([...(JSON.parse(existing.vector_entry_ids_json!) as string[]), ...input.vectorEntryIds])];
        this.db
          .prepare(
            `UPDATE memories SET vector_entry_ids_json = ?, updated_at = ? WHERE run_id = ? AND owner = ? AND blob_id = ?`,
          )
          .run(jsonStable(merged), now, input.runId, normOwner, input.blobId);
        const insVec = this.db.prepare(
          `INSERT OR IGNORE INTO memory_vector_entries (run_id, vector_entry_id, owner, blob_id) VALUES (?, ?, ?, ?)`,
        );
        for (const vid of input.vectorEntryIds) {
          insVec.run(input.runId, vid, normOwner, input.blobId);
        }
        this.db.exec('COMMIT');
        return false;
      }

      this.db
        .prepare(
          `INSERT INTO memories (
             run_id, seq, owner, blob_id, vector_entry_ids_json, account_id, namespace,
             source_object_id, source_end_epoch, ciphertext_sha256, ciphertext_bytes,
             source_metadata_json, writer_address, stage, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'seeded', ?, ?)`,
        )
        .run(
          input.runId,
          input.seq,
          normOwner,
          input.blobId,
          jsonStable([...new Set(input.vectorEntryIds)]),
          input.accountId,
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
      const insVec = this.db.prepare(
        `INSERT OR IGNORE INTO memory_vector_entries (run_id, vector_entry_id, owner, blob_id) VALUES (?, ?, ?, ?)`,
      );
      for (const vid of input.vectorEntryIds) {
        insVec.run(input.runId, vid, normOwner, input.blobId);
      }
      this.db.exec('COMMIT');
      return true;
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  private mapMemoryRow(row: Record<string, any>): MemoryRecord {
    return {
      runId: String(row.run_id),
      seq: Number(row.seq),
      owner: String(row.owner),
      blobId: String(row.blob_id),
      vectorEntryIds: JSON.parse(String(row.vector_entry_ids_json)) as string[],
      accountId: String(row.account_id),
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
      walCostFrost: row.wal_cost_frost ? String(row.wal_cost_frost) : null,
      skipReason: row.skip_reason ? String(row.skip_reason) : null,
      lastError: row.last_error ? String(row.last_error) : null,
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
      migratedAt: row.migrated_at ? String(row.migrated_at) : null,
    };
  }

  listMemories(runId: string, stages?: MemoryStage[]): MemoryRecord[] {
    if (stages && stages.length > 0) {
      const placeholders = stages.map(() => '?').join(',');
      const rows = this.db
        .prepare(`SELECT * FROM memories WHERE run_id = ? AND stage IN (${placeholders}) ORDER BY seq ASC`)
        .all(runId, ...stages) as Array<Record<string, any>>;
      return rows.map((r) => this.mapMemoryRow(r));
    }
    const rows = this.db
      .prepare(`SELECT * FROM memories WHERE run_id = ? ORDER BY seq ASC`)
      .all(runId) as Array<Record<string, any>>;
    return rows.map((r) => this.mapMemoryRow(r));
  }

  getMemory(runId: string, owner: string, blobId: string): MemoryRecord | null {
    const row = this.db
      .prepare(`SELECT * FROM memories WHERE run_id = ? AND owner = ? AND blob_id = ?`)
      .get(runId, normalizeSuiAddress(owner), blobId) as Record<string, any> | undefined;
    return row ? this.mapMemoryRow(row) : null;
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
    walCostFrost: string;
  }): void {
    const now = nowIso();
    this.db
      .prepare(
        `UPDATE memories
         SET stage = 'migrated',
             new_object_id = ?,
             new_end_epoch = ?,
             register_digest = ?,
             certify_digest = ?,
             register_gas_mist = ?,
             certify_gas_mist = ?,
             wal_cost_frost = ?,
             last_error = NULL,
             updated_at = ?,
             migrated_at = ?
         WHERE run_id = ? AND owner = ? AND blob_id = ?`,
      )
      .run(
        params.newObjectId,
        params.newEndEpoch,
        params.registerDigest,
        params.certifyDigest,
        params.registerGasMist,
        params.certifyGasMist,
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
    const normOwner = normalizeSuiAddress(owner);
    const now = nowIso();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db
        .prepare(
          `UPDATE memories SET stage = 'skipped', skip_reason = ?, last_error = ?, updated_at = ?
           WHERE run_id = ? AND owner = ? AND blob_id = ?`,
        )
        .run(reason, errorMessage, now, runId, normOwner, blobId);
      for (const vid of vectorEntryIds) {
        this.recordSkipRaw(runId, vid, normOwner, blobId, reason, detail, now);
      }
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  markMemoryFailedAfterPayment(
    runId: string,
    owner: string,
    blobId: string,
    errorMessage: string,
  ): void {
    this.db
      .prepare(
        `UPDATE memories SET stage = 'failed_after_payment', last_error = ?, updated_at = ?
         WHERE run_id = ? AND owner = ? AND blob_id = ?`,
      )
      .run(errorMessage, nowIso(), runId, normalizeSuiAddress(owner), blobId);
  }

  recordMemoryError(runId: string, owner: string, blobId: string, errorMessage: string): void {
    this.db
      .prepare(
        `UPDATE memories SET last_error = ?, updated_at = ? WHERE run_id = ? AND owner = ? AND blob_id = ?`,
      )
      .run(errorMessage, nowIso(), runId, normalizeSuiAddress(owner), blobId);
  }

  private recordSkipRaw(
    runId: string,
    vectorEntryId: string,
    normOwner: string,
    blobId: string,
    reason: string,
    detail: Record<string, unknown>,
    createdAt: string,
  ): void {
    this.db
      .prepare(
        `INSERT OR IGNORE INTO skips (run_id, vector_entry_id, owner, blob_id, reason, detail_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(runId, vectorEntryId, normOwner, blobId, reason, jsonStable(detail), createdAt);
  }

  recordSkip(params: {
    runId: string;
    vectorEntryId: string;
    owner: string;
    blobId: string;
    reason: string;
    detail?: Record<string, unknown>;
  }): void {
    const normOwner = /^0x[0-9a-fA-F]{1,64}$/.test(params.owner)
      ? normalizeSuiAddress(params.owner)
      : params.owner;
    this.recordSkipRaw(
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
    const result = this.db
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

  listFinalizedJournal(runId: string): JournalRecord[] {
    const rows = this.db
      .prepare(`SELECT * FROM journal WHERE run_id = ? AND state = 'finalized' ORDER BY id ASC`)
      .all(runId) as Array<Record<string, any>>;
    return rows.map((r) => this.mapJournalRow(r));
  }

  /**
   * Unresolved `prepared` transactions: neither finalized nor marked
   * failed_on_chain / expired_unsubmitted / aborted_before_submit.
   */
  listPendingPrepared(runId: string, filter?: { owner: string; blobId: string; phase: string }): JournalRecord[] {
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
