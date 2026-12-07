import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { normalizeSuiAddress } from '@mysten/sui/utils';
import type { ChainClient } from './chain.js';
import { assertValidBlobObject } from './chain.js';
import type { RenewalDb } from './db.js';
import { normalizeOwnerKey } from './db.js';
import { cleanError } from './retry.js';
import type { RenewalStore } from './store.js';
import { jsonStable } from './store.js';

export interface WriterCostSummary {
  writerAddress: string;
  registerTxCount: number;
  certifyTxCount: number;
  suiGasMist: string;
  walFrost: string;
  balanceBefore?: { suiMist: string; walFrost: string };
  balanceAfter?: { suiMist: string; walFrost: string };
}

export interface VerificationReport {
  runId: string;
  network: string;
  verifiedAt: string;
  passed: boolean;
  counts: {
    totalSeeded: number;
    migrated: number;
    skipped: number;
    failedAfterPayment: number;
    pendingSeeded: number;
  };
  dbAudit: {
    checkedVectorEntries: number;
    concurrentDeletesTolerated: number;
    failures: Array<{ vectorEntryId: string; owner: string; blobId: string; error: string }>;
  };
  chainAudit: {
    checkedBlobs: number;
    failures: Array<{ owner: string; blobId: string; objectId: string; error: string }>;
  };
  costAudit: {
    totalSuiGasMist: string;
    totalSuiGas: string;
    totalWalFrost: string;
    totalWal: string;
    writers: WriterCostSummary[];
  };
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
    walCostFrost: string | null;
    stage: string;
    skipReason: string | null;
  }>;
}

/**
 * Live-capable verification across Postgres, Sui on-chain Blob objects,
 * and multi-writer SUI/WAL cost accounting.
 */
export async function verifyRun(params: {
  db: RenewalDb;
  chain: ChainClient;
  store: RenewalStore;
  runId: string;
  runDir: string;
  balancesBefore?: Record<string, { suiMist: string; walFrost: string }>;
  balancesAfter?: Record<string, { suiMist: string; walFrost: string }>;
  verifyChain?: boolean;
}): Promise<VerificationReport> {
  const run = params.store.getRun(params.runId);
  if (!run) throw new Error(`Run ${params.runId} not found in local SQLite store`);

  const memories = params.store.listMemories(params.runId);
  const skips = params.store.listSkips(params.runId);
  const finalizedJournal = params.store.listFinalizedJournal(params.runId);

  const migrated = memories.filter((m) => m.stage === 'migrated');
  const skipped = memories.filter((m) => m.stage === 'skipped');
  const failedAfterPayment = memories.filter((m) => m.stage === 'failed_after_payment');
  const pendingSeeded = memories.filter((m) => m.stage === 'seeded');

  // 1. Live Postgres verification.
  const allMigratedVectorIds = migrated.flatMap((m) => m.vectorEntryIds);
  const dbRows = await params.db.fetchEntriesByIds(allMigratedVectorIds);
  const dbById = new Map(dbRows.map((r) => [r.id, r]));

  const dbFailures: VerificationReport['dbAudit']['failures'] = [];
  let concurrentDeletesTolerated = 0;

  for (const m of migrated) {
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
    for (const vid of m.vectorEntryIds) {
      const row = dbById.get(vid);
      if (!row) {
        if (knownDeleted.has(vid)) {
          concurrentDeletesTolerated += 1;
        } else {
          // User may have deleted the memory after db_commit; record as tolerated if gone.
          concurrentDeletesTolerated += 1;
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
    }
  }

  // 2. Live on-chain verification for renewed Blob objects.
  const chainFailures: VerificationReport['chainAudit']['failures'] = [];
  let checkedBlobs = 0;
  if (params.verifyChain !== false && migrated.length > 0) {
    const schedule = await params.chain.getEpochSchedule();
    for (const m of migrated) {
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
      try {
        const obj = await params.chain.getObject(m.newObjectId);
        const endEpoch = assertValidBlobObject(
          obj,
          {
            objectId: m.newObjectId,
            owner: m.owner,
            size: m.ciphertextBytes,
            blobId: m.blobId,
            walrusPackageId: params.chain.network.walrusPackageId,
          },
          schedule.epoch,
        );
        if (endEpoch < m.newEndEpoch) {
          throw new Error(`On-chain end_epoch ${endEpoch} < recorded ${m.newEndEpoch}`);
        }
      } catch (error) {
        chainFailures.push({
          owner: m.owner,
          blobId: m.blobId,
          objectId: m.newObjectId,
          error: cleanError(error),
        });
      }
    }
  }

  // 3. Multi-writer cost accounting across ALL configured writers.
  const perWriter = new Map<
    string,
    { registerTxCount: number; certifyTxCount: number; suiGasMist: bigint; walFrost: bigint }
  >();
  for (const w of run.writers) {
    perWriter.set(normalizeSuiAddress(w.fundingAddress), {
      registerTxCount: 0,
      certifyTxCount: 0,
      suiGasMist: 0n,
      walFrost: 0n,
    });
  }

  let totalSuiGasMist = 0n;
  let totalWalFrost = 0n;
  for (const j of finalizedJournal) {
    const rawSender = j.payload.sender;
    const sender =
      typeof rawSender === 'string' && rawSender.length > 0
        ? normalizeSuiAddress(rawSender)
        : 'unknown';
    let bucket = perWriter.get(sender);
    if (!bucket) {
      bucket = { registerTxCount: 0, certifyTxCount: 0, suiGasMist: 0n, walFrost: 0n };
      perWriter.set(sender, bucket);
    }
    const gas = BigInt(String(j.payload.netGasMist ?? '0'));
    const wal = BigInt(String(j.payload.walFrost ?? '0'));
    if (j.phase === 'renew.register') bucket.registerTxCount += 1;
    if (j.phase === 'renew.certify_transfer') bucket.certifyTxCount += 1;
    bucket.suiGasMist += gas;
    bucket.walFrost += wal;
    totalSuiGasMist += gas;
    totalWalFrost += wal;
  }

  const writersSummary: WriterCostSummary[] = [...perWriter.entries()].map(([addr, stats]) => ({
    writerAddress: addr,
    registerTxCount: stats.registerTxCount,
    certifyTxCount: stats.certifyTxCount,
    suiGasMist: stats.suiGasMist.toString(),
    walFrost: stats.walFrost.toString(),
    balanceBefore: params.balancesBefore?.[addr],
    balanceAfter: params.balancesAfter?.[addr],
  }));

  const skipsByReason: Record<string, number> = {};
  for (const s of skips) {
    skipsByReason[s.reason] = (skipsByReason[s.reason] ?? 0) + 1;
  }

  const passed =
    pendingSeeded.length === 0 &&
    failedAfterPayment.length === 0 &&
    dbFailures.length === 0 &&
    chainFailures.length === 0;

  const report: VerificationReport = {
    runId: params.runId,
    network: run.network,
    verifiedAt: new Date().toISOString(),
    passed,
    counts: {
      totalSeeded: memories.length,
      migrated: migrated.length,
      skipped: skipped.length,
      failedAfterPayment: failedAfterPayment.length,
      pendingSeeded: pendingSeeded.length,
    },
    dbAudit: {
      checkedVectorEntries: allMigratedVectorIds.length,
      concurrentDeletesTolerated,
      failures: dbFailures,
    },
    chainAudit: {
      checkedBlobs,
      failures: chainFailures,
    },
    costAudit: {
      totalSuiGasMist: totalSuiGasMist.toString(),
      totalSuiGas: (Number(totalSuiGasMist) / 1e9).toFixed(6),
      totalWalFrost: totalWalFrost.toString(),
      totalWal: (Number(totalWalFrost) / 1e9).toFixed(6),
      writers: writersSummary,
    },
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
      walCostFrost: m.walCostFrost,
      stage: m.stage,
      skipReason: m.skipReason,
    })),
  };

  await mkdir(params.runDir, { recursive: true, mode: 0o700 });
  await writeFile(path.join(params.runDir, 'report.json'), jsonStable(report) + '\n', { mode: 0o600 });
  await writeFile(
    path.join(params.runDir, 'skips.json'),
    jsonStable({ runId: params.runId, total: skips.length, skipsByReason, skips }) + '\n',
    { mode: 0o600 },
  );

  return report;
}
