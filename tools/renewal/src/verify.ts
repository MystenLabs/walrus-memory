import assert from 'node:assert/strict';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { normalizeSuiAddress } from '@mysten/sui/utils';
import type { ChainClient } from './chain.js';
import { assertValidBlobObject } from './chain.js';
import type { RenewalDb } from './db.js';
import { normalizeOwnerKey } from './db.js';
import { SystemicRunError, cleanError, isConfirmedNotFoundError } from './retry.js';
import type { MemoryRecord, PhaseTimingRecord, RenewalStore, RunPhaseName } from './store.js';
import { jsonStableScrubbed, scrubCredentials } from './ui.js';

export interface SizeMixSummary {
  count: number;
  totalBytes: number;
  avgBytes: number;
  minBytes: number;
  p50Bytes: number;
  p95Bytes: number;
  p99Bytes: number;
  maxBytes: number;
}

export interface RunPerformanceSummary {
  phaseDurationsMs: Record<RunPhaseName, number> & { totalActive: number };
  segments: Array<{
    phase: RunPhaseName;
    startedAt: string;
    endedAt: string;
    durationMs: number;
    itemsProcessed: number;
    detail: Record<string, unknown>;
  }>;
  migratedMemoriesPerMinute: number | null;
  endToEndMemoriesPerMinute: number | null;
  sizeMix: SizeMixSummary;
}

export interface WriterCostSummary {
  writerAddress: string;
  registerTxCount: number;
  certifyTxCount: number;
  failedTxCount: number;
  suiGasMist: string;
  suiTipMist: string;
  totalSuiMist: string;
  walFrost: string;
  balanceBefore?: { suiMist: string; walFrost: string };
  balanceAfter?: { suiMist: string; walFrost: string };
}

export interface VerificationReport {
  runId: string;
  network: string;
  verifiedAt: string;
  passed: boolean;
  pipelineCompleted: boolean | null;
  counts: {
    totalSeeded: number;
    migrated: number;
    skipped: number;
    failedAfterPayment: number;
    pendingSeeded: number;
    pendingPrepared: number;
    incompleteAccounts: number;
  };
  dbAudit: {
    checkedVectorEntries: number;
    concurrentDeletesTolerated: number;
    failures: Array<{ vectorEntryId: string; owner: string; blobId: string; error: string }>;
  };
  chainAudit: {
    checkedBlobs: number;
    deletedBlobsTolerated: number;
    failures: Array<{ owner: string; blobId: string; objectId: string; error: string }>;
  };
  costAudit: {
    totalSuiGasMist: string;
    totalSuiTipMist: string;
    totalSuiMist: string;
    totalSui: string;
    totalWalFrost: string;
    totalWal: string;
    writers: WriterCostSummary[];
  };
  performance: RunPerformanceSummary;
  skipsByReason: Record<string, number>;
  records: Array<{
    owner: string;
    blobId: string;
    vectorEntryIds: string[];
    oldObjectId: string;
    newObjectId: string | null;
    oldEndEpoch: number;
    newEndEpoch: number | null;
    registerDigest: string | null;
    certifyDigest: string | null;
    registerGasMist: string | null;
    certifyGasMist: string | null;
    suiTipMist: string | null;
    walCostFrost: string | null;
    stage: string;
    skipReason: string | null;
  }>;
}

const DEFAULT_CHAIN_AUDIT_CONCURRENCY = 8;

function percentileSorted(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(p * sorted.length) - 1));
  return sorted[idx];
}

function summarizeSizeMix(memories: MemoryRecord[]): SizeMixSummary {
  if (memories.length === 0) {
    return {
      count: 0,
      totalBytes: 0,
      avgBytes: 0,
      minBytes: 0,
      p50Bytes: 0,
      p95Bytes: 0,
      p99Bytes: 0,
      maxBytes: 0,
    };
  }
  const sizes = memories.map((m) => m.ciphertextBytes).sort((a, b) => a - b);
  const totalBytes = sizes.reduce((acc, n) => acc + n, 0);
  return {
    count: sizes.length,
    totalBytes,
    avgBytes: Math.round((totalBytes / sizes.length) * 10) / 10,
    minBytes: sizes[0],
    p50Bytes: percentileSorted(sizes, 0.5),
    p95Bytes: percentileSorted(sizes, 0.95),
    p99Bytes: percentileSorted(sizes, 0.99),
    maxBytes: sizes[sizes.length - 1],
  };
}

function summarizePerformance(
  timings: PhaseTimingRecord[],
  migratedCount: number,
  memories: MemoryRecord[],
): RunPerformanceSummary {
  const phaseDurationsMs: Record<RunPhaseName, number> & { totalActive: number } = {
    preflight: 0,
    reconcile: 0,
    prepare: 0,
    migrate: 0,
    verify: 0,
    totalActive: 0,
  };
  let migrateItemsTimed = 0;
  for (const seg of timings) {
    if (seg.phase in phaseDurationsMs) {
      phaseDurationsMs[seg.phase] += seg.durationMs;
    }
    if (seg.phase === 'migrate') {
      migrateItemsTimed += seg.itemsProcessed;
    }
    phaseDurationsMs.totalActive += seg.durationMs;
  }
  const effectiveTimedMigrated = migrateItemsTimed > 0 ? migrateItemsTimed : migratedCount;
  const migratedMemoriesPerMinute =
    effectiveTimedMigrated > 0 && phaseDurationsMs.migrate > 0
      ? Math.round((effectiveTimedMigrated / (phaseDurationsMs.migrate / 60_000)) * 10) / 10
      : null;
  const endToEndMemoriesPerMinute =
    migratedCount > 0 && phaseDurationsMs.totalActive > 0
      ? Math.round((migratedCount / (phaseDurationsMs.totalActive / 60_000)) * 10) / 10
      : null;
  return {
    phaseDurationsMs,
    segments: timings.map((t) => ({
      phase: t.phase,
      startedAt: t.startedAt,
      endedAt: t.endedAt,
      durationMs: t.durationMs,
      itemsProcessed: t.itemsProcessed,
      detail: t.detail,
    })),
    migratedMemoriesPerMinute,
    endToEndMemoriesPerMinute,
    sizeMix: summarizeSizeMix(memories),
  };
}

function getExpectedMetadata(
  store: RenewalStore,
  runId: string,
  m: MemoryRecord,
): Record<string, string> {
  const encodedEntries = store.getJournalEntries(runId, m.owner, m.blobId, 'renew.flow', 'encoded');
  return (
    (encodedEntries[0]?.payload?.metadata as Record<string, string> | undefined) ?? m.sourceMetadata
  );
}

function validateRenewedBlobObject(
  m: MemoryRecord,
  obj: any,
  currentEpoch: number,
  walrusPackageId: string,
): void {
  if (obj instanceof Error) throw obj;
  if (!obj) {
    throw Object.assign(new Error(`Object ${m.newObjectId} not found`), { code: 'NOT_FOUND' });
  }
  const endEpoch = assertValidBlobObject(
    obj,
    {
      objectId: m.newObjectId!,
      owner: m.owner,
      size: m.ciphertextBytes,
      blobId: m.blobId,
      walrusPackageId,
    },
    currentEpoch,
  );
  if (endEpoch < m.newEndEpoch!) {
    throw new Error(`On-chain end_epoch ${endEpoch} < recorded ${m.newEndEpoch}`);
  }
  if (endEpoch <= m.sourceEndEpoch) {
    throw new Error(`On-chain end_epoch ${endEpoch} <= sourceEndEpoch ${m.sourceEndEpoch}`);
  }
}

function validateRenewedBlobMetadata(
  liveMeta: Record<string, string> | Error | undefined,
  expectedMetadata: Record<string, string>,
): void {
  if (liveMeta instanceof Error) throw liveMeta;
  assert.deepEqual(liveMeta ?? {}, expectedMetadata, 'On-chain Blob metadata does not match original');
}

export interface RunSummarySnapshot {
  runId: string;
  network: string;
  runMode: 'blob' | 'account';
  status: 'running' | 'complete' | 'failed';
  pipelineCompleted?: boolean | null;
  lastError: string | null;
  targetCount: number;
  counts: {
    totalSeeded: number;
    migrated: number;
    skipped: number;
    failedAfterPayment: number;
    pendingSeeded: number;
    pendingPrepared: number;
    incompleteAccounts: number;
  };
  ownersTouched: number;
  accounts?: {
    total: number;
    completed: number;
    running: number;
  };
  costAudit: VerificationReport['costAudit'];
  performance: RunPerformanceSummary;
  skipsByReason: Record<string, number>;
  audit?: {
    passed: boolean;
    dbChecked: number;
    dbFailures: number;
    chainChecked: number;
    chainFailures: number;
    deletedTolerated: number;
  };
}

export function summarizeWriterCosts(params: {
  writers: Array<{ fundingAddress: string }>;
  onChainJournal: Array<{
    phase: string;
    state: string;
    payload: Record<string, unknown>;
  }>;
  balancesBefore?: Record<string, { suiMist: string; walFrost: string }>;
  balancesAfter?: Record<string, { suiMist: string; walFrost: string }>;
}): VerificationReport['costAudit'] {
  const perWriter = new Map<
    string,
    {
      registerTxCount: number;
      certifyTxCount: number;
      failedTxCount: number;
      suiGasMist: bigint;
      suiTipMist: bigint;
      walFrost: bigint;
    }
  >();
  for (const w of params.writers) {
    perWriter.set(normalizeSuiAddress(w.fundingAddress), {
      registerTxCount: 0,
      certifyTxCount: 0,
      failedTxCount: 0,
      suiGasMist: 0n,
      suiTipMist: 0n,
      walFrost: 0n,
    });
  }

  let totalSuiGasMist = 0n;
  let totalSuiTipMist = 0n;
  let totalWalFrost = 0n;

  for (const j of params.onChainJournal) {
    const rawSender = j.payload.sender;
    const sender =
      typeof rawSender === 'string' && rawSender.length > 0
        ? normalizeSuiAddress(rawSender)
        : 'unknown';
    let bucket = perWriter.get(sender);
    if (!bucket) {
      bucket = {
        registerTxCount: 0,
        certifyTxCount: 0,
        failedTxCount: 0,
        suiGasMist: 0n,
        suiTipMist: 0n,
        walFrost: 0n,
      };
      perWriter.set(sender, bucket);
    }
    const gas = BigInt(String(j.payload.netGasMist ?? '0'));
    bucket.suiGasMist += gas;
    totalSuiGasMist += gas;

    if (j.state === 'failed_on_chain') {
      bucket.failedTxCount += 1;
      continue;
    }

    const tip = BigInt(String(j.payload.suiTipMist ?? '0'));
    const wal = BigInt(String(j.payload.walFrost ?? '0'));
    if (j.phase === 'renew.register') bucket.registerTxCount += 1;
    if (j.phase === 'renew.certify_transfer') bucket.certifyTxCount += 1;
    bucket.suiTipMist += tip;
    bucket.walFrost += wal;
    totalSuiTipMist += tip;
    totalWalFrost += wal;
  }

  const totalSuiMist = totalSuiGasMist + totalSuiTipMist;
  const writers: WriterCostSummary[] = [...perWriter.entries()].map(([addr, stats]) => ({
    writerAddress: addr,
    registerTxCount: stats.registerTxCount,
    certifyTxCount: stats.certifyTxCount,
    failedTxCount: stats.failedTxCount,
    suiGasMist: stats.suiGasMist.toString(),
    suiTipMist: stats.suiTipMist.toString(),
    totalSuiMist: (stats.suiGasMist + stats.suiTipMist).toString(),
    walFrost: stats.walFrost.toString(),
    balanceBefore: params.balancesBefore?.[addr],
    balanceAfter: params.balancesAfter?.[addr],
  }));

  return {
    totalSuiGasMist: totalSuiGasMist.toString(),
    totalSuiTipMist: totalSuiTipMist.toString(),
    totalSuiMist: totalSuiMist.toString(),
    totalSui: (Number(totalSuiMist) / 1e9).toFixed(6),
    totalWalFrost: totalWalFrost.toString(),
    totalWal: (Number(totalWalFrost) / 1e9).toFixed(6),
    writers,
  };
}

export function buildRunSummarySnapshot(params: {
  store: RenewalStore;
  runId: string;
  balancesBefore?: Record<string, { suiMist: string; walFrost: string }>;
  balancesAfter?: Record<string, { suiMist: string; walFrost: string }>;
  report?: VerificationReport;
}): RunSummarySnapshot | null {
  const run = params.store.getRun(params.runId);
  if (!run) return null;
  const memories = params.store.listMemories(params.runId);
  const skips = params.store.listSkips(params.runId);
  const onChainJournal = params.store.listOnChainJournal(params.runId);
  const pendingPrepared = params.store.listPendingPrepared(params.runId);
  const accountsList = params.store.listRunAccounts(params.runId);

  const migrated = memories.filter((m) => m.stage === 'migrated');
  const skipped = memories.filter((m) => m.stage === 'skipped');
  const failedAfterPayment = memories.filter((m) => m.stage === 'failed_after_payment');
  const pendingSeeded = memories.filter((m) => m.stage === 'seeded');

  const skipsByReason: Record<string, number> = {};
  for (const s of skips) {
    skipsByReason[s.reason] = (skipsByReason[s.reason] ?? 0) + 1;
  }

  const fallbackOwners = new Set(memories.map((m) => normalizeOwnerKey(m.owner)));
  const isAccountMode = run.runMode === 'account';
  const totalAccounts = isAccountMode
    ? accountsList.length > 0
      ? accountsList.length
      : fallbackOwners.size
    : 0;
  const completedAccounts = isAccountMode
    ? accountsList.filter((a) => a.status === 'complete').length
    : 0;
  const runningAccounts = isAccountMode ? Math.max(0, totalAccounts - completedAccounts) : 0;
  const ownersTouched = isAccountMode ? totalAccounts : fallbackOwners.size;

  return {
    runId: run.runId,
    network: run.network,
    runMode: run.runMode,
    status: run.status,
    pipelineCompleted: params.report?.pipelineCompleted ?? run.pipelineCompleted,
    lastError: run.lastError,
    targetCount: run.targetCount,
    counts: params.report?.counts ?? {
      totalSeeded: memories.length,
      migrated: migrated.length,
      skipped: skipped.length,
      failedAfterPayment: failedAfterPayment.length,
      pendingSeeded: pendingSeeded.length,
      pendingPrepared: pendingPrepared.length,
      incompleteAccounts: runningAccounts,
    },
    ownersTouched,
    ...(isAccountMode
      ? {
          accounts: {
            total: totalAccounts,
            completed: completedAccounts,
            running: runningAccounts,
          },
        }
      : {}),
    costAudit:
      params.report?.costAudit ??
      summarizeWriterCosts({
        writers: run.writers,
        onChainJournal,
        balancesBefore: params.balancesBefore,
        balancesAfter: params.balancesAfter,
      }),
    performance:
      params.report?.performance ??
      summarizePerformance(
        params.store.listPhaseTimings(params.runId),
        migrated.length,
        migrated.length > 0 ? migrated : memories,
      ),
    skipsByReason,
    ...(params.report
      ? {
          audit: {
            passed: params.report.passed,
            dbChecked: params.report.dbAudit.checkedVectorEntries,
            dbFailures: params.report.dbAudit.failures.length,
            chainChecked: params.report.chainAudit.checkedBlobs,
            chainFailures: params.report.chainAudit.failures.length,
            deletedTolerated: params.report.chainAudit.deletedBlobsTolerated,
          },
        }
      : {}),
  };
}

export interface VerifyProgressUpdate {
  step: 'db_audit' | 'chain_audit';
  phase:
    | 'fetch_rows'
    | 'fetch_tombstones'
    | 'validate_rows'
    | 'fetch_epoch'
    | 'batch_objects'
    | 'batch_metadata'
    | 'batch_done'
    | 'item_done';
  checked: number;
  total: number;
  failures: number;
  deletedTolerated: number;
  batchIndex?: number;
  totalBatches?: number;
  batchSize?: number;
  activeBatches?: string[];
  latestOwner?: string;
  latestBlobId?: string;
  latestObjectId?: string;
  missingIds?: number;
}

/**
 * Live-capable verification across Postgres, Sui on-chain Blob objects + metadata,
 * and multi-writer SUI (gas + upload-relay tips + failed txs) / WAL cost accounting.
 */
export async function verifyRun(params: {
  db: RenewalDb;
  chain: ChainClient;
  store: RenewalStore;
  runId: string;
  runDir: string;
  chainAuditConcurrency?: number;
  balancesBefore?: Record<string, { suiMist: string; walFrost: string }>;
  balancesAfter?: Record<string, { suiMist: string; walFrost: string }>;
  recordTiming?: boolean;
  signal?: AbortSignal;
  scrub?: (text: string) => string;
  onStep?: (step: 'db_audit' | 'chain_audit' | 'write_report', status: 'started' | 'completed', detail?: Record<string, unknown>) => void;
  onProgress?: (update: VerifyProgressUpdate) => void;
}): Promise<VerificationReport> {
  const effectiveScrub = params.scrub ?? scrubCredentials;
  const verifyStartedAt = new Date().toISOString();
  const verifyStartMs = Date.now();
  const run = params.store.getRun(params.runId);
  if (!run) throw new Error(`Run ${params.runId} not found in local SQLite store`);

  // Prevent cross-network verification from checking the wrong RPC and overwriting report.json.
  if (run.network !== params.chain.network.network) {
    throw new Error(
      `Run ${params.runId} belongs to network ${run.network}, cannot verify against --network ${params.chain.network.network}`,
    );
  }
  if (params.signal?.aborted) {
    throw new SystemicRunError('Verification aborted by signal');
  }

  const memories = params.store.listMemories(params.runId);
  const skips = params.store.listSkips(params.runId);
  const onChainJournal = params.store.listOnChainJournal(params.runId);
  const pendingPrepared = params.store.listPendingPrepared(params.runId);

  const migrated = memories.filter((m) => m.stage === 'migrated');
  const skipped = memories.filter((m) => m.stage === 'skipped');
  const failedAfterPayment = memories.filter((m) => m.stage === 'failed_after_payment');
  const pendingSeeded = memories.filter((m) => m.stage === 'seeded');

  // 1. Live Postgres verification.
  params.onStep?.('db_audit', 'started', { memories: migrated.length });
  const allMigratedVectorIds = migrated.flatMap((m) => m.vectorEntryIds);
  params.onProgress?.({
    step: 'db_audit',
    phase: 'fetch_rows',
    checked: 0,
    total: allMigratedVectorIds.length,
    failures: 0,
    deletedTolerated: 0,
  });
  const dbRows = await params.db.fetchEntriesByIds(allMigratedVectorIds);
  const dbById = new Map(dbRows.map((r) => [r.id, r]));

  const missingVectorIds = allMigratedVectorIds.filter((id) => !dbById.has(id));
  if (missingVectorIds.length > 0) {
    params.onProgress?.({
      step: 'db_audit',
      phase: 'fetch_tombstones',
      checked: 0,
      total: allMigratedVectorIds.length,
      failures: 0,
      deletedTolerated: 0,
      missingIds: missingVectorIds.length,
    });
  }
  const tombstoneIds =
    missingVectorIds.length > 0 ? await params.db.fetchTombstoneIds(missingVectorIds) : new Set<string>();

  const dbFailures: VerificationReport['dbAudit']['failures'] = [];
  let concurrentDeletesTolerated = 0;
  let checkedVectorCount = 0;
  const fullyDeletedMemories = new Set<string>();

  for (let mIdx = 0; mIdx < migrated.length; mIdx++) {
    const m = migrated[mIdx];
    if (m.newEndEpoch === null || m.newEndEpoch <= m.sourceEndEpoch) {
      dbFailures.push({
        vectorEntryId: m.vectorEntryIds[0] ?? '',
        owner: m.owner,
        blobId: m.blobId,
        error: `Renewed end_epoch (${m.newEndEpoch}) did not advance past sourceEndEpoch (${m.sourceEndEpoch})`,
      });
    }

    const dbCommits = params.store.getJournalEntries(
      params.runId,
      m.owner,
      m.blobId,
      'db_commit',
      'db_committed',
    );
    const knownDeleted = new Set<string>(
      dbCommits.flatMap((c) =>
        Array.isArray(c.payload.concurrentlyDeletedVectorEntryIds)
          ? (c.payload.concurrentlyDeletedVectorEntryIds as string[])
          : [],
      ),
    );

    let confirmedDeletedForMemory = 0;
    for (const vid of m.vectorEntryIds) {
      checkedVectorCount += 1;
      const row = dbById.get(vid);
      if (!row) {
        if (knownDeleted.has(vid) || tombstoneIds.has(vid)) {
          concurrentDeletesTolerated += 1;
          confirmedDeletedForMemory += 1;
        } else {
          dbFailures.push({
            vectorEntryId: vid,
            owner: m.owner,
            blobId: m.blobId,
            error: `Vector entry ${vid} missing from Postgres without a tombstone or recorded concurrent delete`,
          });
        }
        continue;
      }
      if (normalizeOwnerKey(row.owner) !== normalizeOwnerKey(m.owner)) {
        dbFailures.push({
          vectorEntryId: vid,
          owner: m.owner,
          blobId: m.blobId,
          error: `Owner drifted in DB: expected ${m.owner}, got ${row.owner}`,
        });
      }
      if (row.blob_id !== m.blobId) {
        dbFailures.push({
          vectorEntryId: vid,
          owner: m.owner,
          blobId: m.blobId,
          error: `blob_id drifted in DB: expected ${m.blobId}, got ${row.blob_id}`,
        });
      }
      if (m.newEndEpoch !== null && (row.end_epoch === null || row.end_epoch < m.newEndEpoch)) {
        dbFailures.push({
          vectorEntryId: vid,
          owner: m.owner,
          blobId: m.blobId,
          error: `end_epoch in DB (${row.end_epoch}) < renewed end_epoch (${m.newEndEpoch})`,
        });
      }
      if (!row.expires_at) {
        dbFailures.push({
          vectorEntryId: vid,
          owner: m.owner,
          blobId: m.blobId,
          error: `expires_at is NULL in Postgres after renewal`,
        });
      }
    }

    if (m.vectorEntryIds.length > 0 && confirmedDeletedForMemory === m.vectorEntryIds.length) {
      fullyDeletedMemories.add(`${m.owner}\0${m.blobId}`);
    }

    if ((mIdx + 1) % 200 === 0 || mIdx === migrated.length - 1) {
      params.onProgress?.({
        step: 'db_audit',
        phase: 'validate_rows',
        checked: checkedVectorCount,
        total: allMigratedVectorIds.length,
        failures: dbFailures.length,
        deletedTolerated: concurrentDeletesTolerated,
        latestOwner: m.owner,
        latestBlobId: m.blobId,
      });
    }
  }
  params.onStep?.('db_audit', 'completed', {
    checked: allMigratedVectorIds.length,
    failures: dbFailures.length,
  });

  // 2. Live on-chain verification (Blob fields + metadata attributes, bounded concurrency).
  params.onStep?.('chain_audit', 'started', { blobs: migrated.length });
  const chainFailures: VerificationReport['chainAudit']['failures'] = [];
  let checkedBlobs = 0;
  let deletedBlobsTolerated = 0;
  const auditConcurrency = Math.max(
    1,
    Math.min(32, params.chainAuditConcurrency ?? DEFAULT_CHAIN_AUDIT_CONCURRENCY),
  );

  const handleBlobError = (m: MemoryRecord, error: unknown): void => {
    if (params.signal?.aborted) return;
    if (isConfirmedNotFoundError(error) && fullyDeletedMemories.has(`${m.owner}\0${m.blobId}`)) {
      deletedBlobsTolerated += 1;
      return;
    }
    chainFailures.push({
      owner: m.owner,
      blobId: m.blobId,
      objectId: m.newObjectId ?? '',
      error: effectiveScrub(cleanError(error)),
    });
  };

  if (migrated.length > 0 && !params.signal?.aborted) {
    params.onProgress?.({
      step: 'chain_audit',
      phase: 'fetch_epoch',
      checked: 0,
      total: migrated.length,
      failures: 0,
      deletedTolerated: 0,
    });
    const schedule = await params.chain.getEpochSchedule();
    const walrusPackageId = params.chain.network.walrusPackageId;

    if (params.chain.getObjectsBatch && params.chain.fetchBlobMetadataBatch) {
      const BATCH_SIZE = 50;
      const validToBatch: MemoryRecord[] = [];
      for (const m of migrated) {
        if (!m.newObjectId || m.newEndEpoch === null) {
          chainFailures.push({
            owner: m.owner,
            blobId: m.blobId,
            objectId: m.newObjectId ?? '',
            error: 'Migrated record missing newObjectId or newEndEpoch',
          });
        } else {
          validToBatch.push(m);
        }
      }

      const chunks: MemoryRecord[][] = [];
      for (let i = 0; i < validToBatch.length; i += BATCH_SIZE) {
        chunks.push(validToBatch.slice(i, i + BATCH_SIZE));
      }
      let chunkIdx = 0;
      const batchWorkers = Math.max(1, Math.min(auditConcurrency, chunks.length));
      const activeBatches = new Map<number, string>();

      await Promise.all(
        Array.from({ length: batchWorkers }, async () => {
          while (!params.signal?.aborted) {
            const myIdx = chunkIdx++;
            if (myIdx >= chunks.length) break;
            const batchNum = myIdx + 1;
            const batch = chunks[myIdx];
            const objIds = batch.map((m) => m.newObjectId!);

            activeBatches.set(
              batchNum,
              `batch ${batchNum}/${chunks.length} (${batch.length} objs) · fetching Sui Blob objects`,
            );
            params.onProgress?.({
              step: 'chain_audit',
              phase: 'batch_objects',
              checked: checkedBlobs,
              total: migrated.length,
              failures: chainFailures.length,
              deletedTolerated: deletedBlobsTolerated,
              batchIndex: batchNum,
              totalBatches: chunks.length,
              batchSize: batch.length,
              activeBatches: [...activeBatches.values()],
            });

            let objectsById: Map<string, any | Error>;
            try {
              objectsById = await params.chain.getObjectsBatch!(objIds, { signal: params.signal });
            } catch (error) {
              activeBatches.delete(batchNum);
              if (params.signal?.aborted) break;
              for (const m of batch) {
                checkedBlobs += 1;
                chainFailures.push({
                  owner: m.owner,
                  blobId: m.blobId,
                  objectId: m.newObjectId!,
                  error: effectiveScrub(cleanError(error)),
                });
              }
              params.onProgress?.({
                step: 'chain_audit',
                phase: 'batch_done',
                checked: checkedBlobs,
                total: migrated.length,
                failures: chainFailures.length,
                deletedTolerated: deletedBlobsTolerated,
                batchIndex: batchNum,
                totalBatches: chunks.length,
                batchSize: batch.length,
                activeBatches: [...activeBatches.values()],
              });
              continue;
            }

            const validForMetadata: MemoryRecord[] = [];
            for (const m of batch) {
              checkedBlobs += 1;
              try {
                validateRenewedBlobObject(
                  m,
                  objectsById.get(m.newObjectId!),
                  schedule.epoch,
                  walrusPackageId,
                );
                validForMetadata.push(m);
              } catch (error) {
                handleBlobError(m, error);
              }
            }

            if (validForMetadata.length === 0 || params.signal?.aborted) {
              activeBatches.delete(batchNum);
              const last = batch.at(-1);
              params.onProgress?.({
                step: 'chain_audit',
                phase: 'batch_done',
                checked: checkedBlobs,
                total: migrated.length,
                failures: chainFailures.length,
                deletedTolerated: deletedBlobsTolerated,
                batchIndex: batchNum,
                totalBatches: chunks.length,
                batchSize: batch.length,
                activeBatches: [...activeBatches.values()],
                latestOwner: last?.owner,
                latestBlobId: last?.blobId,
                latestObjectId: last?.newObjectId ?? undefined,
              });
              continue;
            }

            activeBatches.set(
              batchNum,
              `batch ${batchNum}/${chunks.length} (${validForMetadata.length} objs) · fetching dynamic-field metadata`,
            );
            params.onProgress?.({
              step: 'chain_audit',
              phase: 'batch_metadata',
              checked: checkedBlobs,
              total: migrated.length,
              failures: chainFailures.length,
              deletedTolerated: deletedBlobsTolerated,
              batchIndex: batchNum,
              totalBatches: chunks.length,
              batchSize: validForMetadata.length,
              activeBatches: [...activeBatches.values()],
            });

            let metaById: Map<string, Record<string, string> | Error>;
            try {
              metaById = await params.chain.fetchBlobMetadataBatch!(
                validForMetadata.map((m) => m.newObjectId!),
                { signal: params.signal },
              );
            } catch (error) {
              activeBatches.delete(batchNum);
              if (params.signal?.aborted) break;
              for (const m of validForMetadata) {
                chainFailures.push({
                  owner: m.owner,
                  blobId: m.blobId,
                  objectId: m.newObjectId!,
                  error: effectiveScrub(cleanError(error)),
                });
              }
              params.onProgress?.({
                step: 'chain_audit',
                phase: 'batch_done',
                checked: checkedBlobs,
                total: migrated.length,
                failures: chainFailures.length,
                deletedTolerated: deletedBlobsTolerated,
                batchIndex: batchNum,
                totalBatches: chunks.length,
                batchSize: batch.length,
                activeBatches: [...activeBatches.values()],
              });
              continue;
            }

            for (const m of validForMetadata) {
              const expectedMetadata = getExpectedMetadata(params.store, params.runId, m);
              try {
                validateRenewedBlobMetadata(metaById.get(m.newObjectId!), expectedMetadata);
              } catch (error) {
                chainFailures.push({
                  owner: m.owner,
                  blobId: m.blobId,
                  objectId: m.newObjectId!,
                  error: effectiveScrub(cleanError(error)),
                });
              }
            }
            activeBatches.delete(batchNum);
            const last = validForMetadata.at(-1) ?? batch.at(-1);
            params.onProgress?.({
              step: 'chain_audit',
              phase: 'batch_done',
              checked: checkedBlobs,
              total: migrated.length,
              failures: chainFailures.length,
              deletedTolerated: deletedBlobsTolerated,
              batchIndex: batchNum,
              totalBatches: chunks.length,
              batchSize: batch.length,
              activeBatches: [...activeBatches.values()],
              latestOwner: last?.owner,
              latestBlobId: last?.blobId,
              latestObjectId: last?.newObjectId ?? undefined,
            });
          }
        }),
      );
    } else {
      let idx = 0;
      await Promise.all(
        Array.from({ length: Math.min(auditConcurrency, migrated.length) }, async () => {
          while (!params.signal?.aborted && idx < migrated.length) {
            const m = migrated[idx++];
            if (!m.newObjectId || m.newEndEpoch === null) {
              chainFailures.push({
                owner: m.owner,
                blobId: m.blobId,
                objectId: m.newObjectId ?? '',
                error: 'Migrated record missing newObjectId or newEndEpoch',
              });
              continue;
            }
            checkedBlobs += 1;
            const expectedMetadata = getExpectedMetadata(params.store, params.runId, m);
            try {
              const obj = await params.chain.getObject(m.newObjectId, { signal: params.signal });
              validateRenewedBlobObject(m, obj, schedule.epoch, walrusPackageId);
              const liveMetadata = await params.chain.fetchBlobMetadata(m.newObjectId, {
                signal: params.signal,
              });
              validateRenewedBlobMetadata(liveMetadata, expectedMetadata);
            } catch (error) {
              handleBlobError(m, error);
            }
            if (checkedBlobs % 5 === 0 || checkedBlobs === migrated.length) {
              params.onProgress?.({
                step: 'chain_audit',
                phase: 'item_done',
                checked: checkedBlobs,
                total: migrated.length,
                failures: chainFailures.length,
                deletedTolerated: deletedBlobsTolerated,
                latestOwner: m.owner,
                latestBlobId: m.blobId,
                latestObjectId: m.newObjectId,
              });
            }
          }
        }),
      );
    }
  }
  params.onStep?.('chain_audit', 'completed', {
    checked: checkedBlobs,
    failures: chainFailures.length,
  });

  // 3. Multi-writer cost accounting across ALL configured writers (gas + SUI tips + failed tx gas + WAL).
  const costAudit = summarizeWriterCosts({
    writers: run.writers,
    onChainJournal,
    balancesBefore: params.balancesBefore,
    balancesAfter: params.balancesAfter,
  });

  const skipsByReason: Record<string, number> = {};
  for (const s of skips) {
    skipsByReason[s.reason] = (skipsByReason[s.reason] ?? 0) + 1;
  }

  if (params.signal?.aborted) {
    throw new SystemicRunError('Verification aborted by signal before writing report');
  }

  const runAccounts = run.runMode === 'account' ? params.store.listRunAccounts(params.runId) : [];
  const incompleteAccounts = runAccounts.filter((a) => a.status !== 'complete').length;
  const pipelineIncomplete = run.pipelineCompleted === false;

  const passed =
    !pipelineIncomplete &&
    incompleteAccounts === 0 &&
    pendingSeeded.length === 0 &&
    failedAfterPayment.length === 0 &&
    pendingPrepared.length === 0 &&
    dbFailures.length === 0 &&
    chainFailures.length === 0;

  if (params.recordTiming) {
    params.store.recordPhaseTiming({
      runId: params.runId,
      phase: 'verify',
      startedAt: verifyStartedAt,
      endedAt: new Date().toISOString(),
      durationMs: Date.now() - verifyStartMs,
      itemsProcessed: migrated.length,
      detail: { chainAuditConcurrency: auditConcurrency, passed },
    });
  }

  const performance = summarizePerformance(
    params.store.listPhaseTimings(params.runId),
    migrated.length,
    migrated.length > 0 ? migrated : memories,
  );

  const report: VerificationReport = {
    runId: params.runId,
    network: run.network,
    verifiedAt: new Date().toISOString(),
    passed,
    pipelineCompleted: run.pipelineCompleted,
    counts: {
      totalSeeded: memories.length,
      migrated: migrated.length,
      skipped: skipped.length,
      failedAfterPayment: failedAfterPayment.length,
      pendingSeeded: pendingSeeded.length,
      pendingPrepared: pendingPrepared.length,
      incompleteAccounts,
    },
    dbAudit: {
      checkedVectorEntries: allMigratedVectorIds.length,
      concurrentDeletesTolerated,
      failures: dbFailures,
    },
    chainAudit: {
      checkedBlobs,
      deletedBlobsTolerated,
      failures: chainFailures,
    },
    costAudit,
    performance,
    skipsByReason,
    records: memories.map((m) => ({
      owner: m.owner,
      blobId: m.blobId,
      vectorEntryIds: m.vectorEntryIds,
      oldObjectId: m.sourceObjectId,
      newObjectId: m.newObjectId,
      oldEndEpoch: m.sourceEndEpoch,
      newEndEpoch: m.newEndEpoch,
      registerDigest: m.registerDigest,
      certifyDigest: m.certifyDigest,
      registerGasMist: m.registerGasMist,
      certifyGasMist: m.certifyGasMist,
      suiTipMist: m.suiTipMist,
      walCostFrost: m.walCostFrost,
      stage: m.stage,
      skipReason: m.skipReason,
    })),
  };

  params.onStep?.('write_report', 'started');
  await mkdir(params.runDir, { recursive: true, mode: 0o700 });
  await writeFile(
    path.join(params.runDir, 'report.json'),
    jsonStableScrubbed(report, effectiveScrub, scrubCredentials) + '\n',
    { mode: 0o600 },
  );
  await writeFile(
    path.join(params.runDir, 'skips.json'),
    jsonStableScrubbed(
      { runId: params.runId, total: skips.length, skipsByReason, skips },
      effectiveScrub,
      scrubCredentials,
    ) + '\n',
    { mode: 0o600 },
  );
  params.onStep?.('write_report', 'completed', { runDir: params.runDir });

  return report;
}
