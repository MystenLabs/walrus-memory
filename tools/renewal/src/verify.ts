import assert from 'node:assert/strict';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { normalizeSuiAddress } from '@mysten/sui/utils';
import type { ChainClient } from './chain.js';
import { assertValidBlobObject } from './chain.js';
import type { RenewalDb } from './db.js';
import { normalizeOwnerKey } from './db.js';
import { SystemicRunError, cleanError, isConfirmedNotFoundError } from './retry.js';
import type { MemoryRecord, RenewalStore } from './store.js';
import { jsonStable } from './store.js';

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
  counts: {
    totalSeeded: number;
    migrated: number;
    skipped: number;
    failedAfterPayment: number;
    pendingSeeded: number;
    pendingPrepared: number;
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

const CHAIN_AUDIT_CONCURRENCY = 4;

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
  balancesBefore?: Record<string, { suiMist: string; walFrost: string }>;
  balancesAfter?: Record<string, { suiMist: string; walFrost: string }>;
  signal?: AbortSignal;
}): Promise<VerificationReport> {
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
  const allMigratedVectorIds = migrated.flatMap((m) => m.vectorEntryIds);
  const dbRows = await params.db.fetchEntriesByIds(allMigratedVectorIds);
  const dbById = new Map(dbRows.map((r) => [r.id, r]));

  const missingVectorIds = allMigratedVectorIds.filter((id) => !dbById.has(id));
  const tombstoneIds =
    missingVectorIds.length > 0 ? await params.db.fetchTombstoneIds(missingVectorIds) : new Set<string>();

  const dbFailures: VerificationReport['dbAudit']['failures'] = [];
  let concurrentDeletesTolerated = 0;
  const fullyDeletedMemories = new Set<string>();

  for (const m of migrated) {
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
  }

  // 2. Live on-chain verification (Blob fields + metadata attributes, bounded concurrency).
  const chainFailures: VerificationReport['chainAudit']['failures'] = [];
  let checkedBlobs = 0;
  let deletedBlobsTolerated = 0;

  if (migrated.length > 0 && !params.signal?.aborted) {
    const schedule = await params.chain.getEpochSchedule();
    let idx = 0;

    const verifyOneBlob = async (m: MemoryRecord) => {
      if (!m.newObjectId || m.newEndEpoch === null) {
        chainFailures.push({
          owner: m.owner,
          blobId: m.blobId,
          objectId: m.newObjectId ?? '',
          error: 'Migrated record missing newObjectId or newEndEpoch',
        });
        return;
      }
      checkedBlobs += 1;
      const encodedEntries = params.store.getJournalEntries(
        params.runId,
        m.owner,
        m.blobId,
        'renew.flow',
        'encoded',
      );
      const expectedMetadata =
        (encodedEntries[0]?.payload?.metadata as Record<string, string> | undefined) ??
        m.sourceMetadata;

      try {
        const obj = await params.chain.getObject(m.newObjectId, { signal: params.signal });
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
        if (endEpoch <= m.sourceEndEpoch) {
          throw new Error(`On-chain end_epoch ${endEpoch} <= sourceEndEpoch ${m.sourceEndEpoch}`);
        }
        const liveMetadata = await params.chain.fetchBlobMetadata(m.newObjectId, {
          signal: params.signal,
        });
        assert.deepEqual(liveMetadata, expectedMetadata, 'On-chain Blob metadata does not match original');
      } catch (error) {
        if (
          isConfirmedNotFoundError(error) &&
          fullyDeletedMemories.has(`${m.owner}\0${m.blobId}`)
        ) {
          deletedBlobsTolerated += 1;
          return;
        }
        chainFailures.push({
          owner: m.owner,
          blobId: m.blobId,
          objectId: m.newObjectId,
          error: cleanError(error),
        });
      }
    };

    await Promise.all(
      Array.from({ length: Math.min(CHAIN_AUDIT_CONCURRENCY, migrated.length) }, async () => {
        while (!params.signal?.aborted && idx < migrated.length) {
          const item = migrated[idx++];
          await verifyOneBlob(item);
        }
      }),
    );
  }

  // 3. Multi-writer cost accounting across ALL configured writers (gas + SUI tips + failed tx gas + WAL).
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
  for (const w of run.writers) {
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

  for (const j of onChainJournal) {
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
  const writersSummary: WriterCostSummary[] = [...perWriter.entries()].map(([addr, stats]) => ({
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

  const skipsByReason: Record<string, number> = {};
  for (const s of skips) {
    skipsByReason[s.reason] = (skipsByReason[s.reason] ?? 0) + 1;
  }

  const passed =
    !params.signal?.aborted &&
    pendingSeeded.length === 0 &&
    failedAfterPayment.length === 0 &&
    pendingPrepared.length === 0 &&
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
      pendingPrepared: pendingPrepared.length,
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
    costAudit: {
      totalSuiGasMist: totalSuiGasMist.toString(),
      totalSuiTipMist: totalSuiTipMist.toString(),
      totalSuiMist: totalSuiMist.toString(),
      totalSui: (Number(totalSuiMist) / 1e9).toFixed(6),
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
      suiTipMist: m.suiTipMist,
      walCostFrost: m.walCostFrost,
      stage: m.stage,
      skipReason: m.skipReason,
    })),
  };

  if (params.signal?.aborted) {
    throw new SystemicRunError('Verification aborted by signal before writing report');
  }

  await mkdir(params.runDir, { recursive: true, mode: 0o700 });
  await writeFile(path.join(params.runDir, 'report.json'), jsonStable(report) + '\n', { mode: 0o600 });
  await writeFile(
    path.join(params.runDir, 'skips.json'),
    jsonStable({ runId: params.runId, total: skips.length, skipsByReason, skips }) + '\n',
    { mode: 0o600 },
  );

  return report;
}
