import { createHash } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { readFile } from 'node:fs/promises';
import { normalizeSuiAddress } from '@mysten/sui/utils';
import type { ChainClient, SidecarLease } from './chain.js';
import type { RenewalDb, VectorCandidateRow } from './db.js';
import { normalizeOwnerKey, ownerBlobKey } from './db.js';
import { MAX_WALRUS_EPOCHS } from './network.js';
import { fetchBlobWithRetry, type RetryOptions } from './retry.js';
import type { RenewalStore } from './store.js';
import type { WriterSpec } from './writers.js';

export type SkipReason =
  | 'opted_out'
  | 'delete_blobs_tracking'
  | 'no_account'
  | 'missing_object'
  | 'expired'
  | 'already_renewed'
  | 'at_max_horizon'
  | 'lease_desync'
  | 'unavailable';

export interface EligibleBlobCandidate {
  owner: string;
  blobId: string;
  accountId: string;
  namespace: string;
  vectorEntryIds: string[];
  sourceObjectId: string;
  sourceEndEpoch: number;
  requestedEpochs: number;
  estimatedBytes: number;
}

export interface CohortSkipItem {
  vectorEntryId: string;
  owner: string;
  blobId: string;
  reason: SkipReason;
  detail: Record<string, unknown>;
}

export interface CohortScanResult {
  eligible: EligibleBlobCandidate[];
  skips: CohortSkipItem[];
  scannedRows: number;
  currentEpoch: number;
}

export interface PlanSummary {
  network: string;
  currentEpoch: number;
  epochDurationMs: number;
  renewalEpochs: number;
  maxEndEpoch: number | null;
  targetCount: number;
  scannedRows: number;
  eligibleUniqueBlobs: number;
  eligibleVectorEntries: number;
  totalCiphertextBytes: number;
  avgCiphertextBytes: number;
  skipsTotal: number;
  skipsByReason: Record<string, number>;
  writerCount: number;
  workers: number;
  chainConcurrency: number;
  estimatedWalFrost: string;
  estimatedWal: string;
  estimatedSuiMist: string;
  estimatedSui: string;
  estimatedMinutes: number;
  note: string;
}

const DEFAULT_SUI_MIST_PER_RENEW = 25_000_000n;
const FALLBACK_BYTES_IF_UNINDEXED = 4096;

/**
 * Load opted-out Sui owner addresses from either a JSON array (`["0x..."]` or
 * `[{"owner":"0x..."}]`) or a newline-delimited text file (`#` comments ignored).
 */
export async function loadOptOutOwners(filePath?: string): Promise<Set<string>> {
  if (!filePath) return new Set();
  const raw = (await readFile(filePath, 'utf8')).trim();
  if (!raw) return new Set();

  const out = new Set<string>();
  const addAddress = (value: unknown, idx: number) => {
    if (typeof value !== 'string' || !/^0x[0-9a-fA-F]{1,64}$/.test(value.trim())) {
      throw new Error(`Invalid Sui address in opt-out file ${filePath} at entry ${idx}: ${String(value)}`);
    }
    out.add(normalizeSuiAddress(value.trim()));
  };

  if (raw.startsWith('[')) {
    const parsed = JSON.parse(raw) as unknown[];
    if (!Array.isArray(parsed)) {
      throw new Error(`Opt-out file ${filePath} JSON must be an array`);
    }
    parsed.forEach((entry, idx) => {
      if (typeof entry === 'string') addAddress(entry, idx);
      else if (entry && typeof entry === 'object' && 'owner' in entry) {
        addAddress((entry as { owner: unknown }).owner, idx);
      } else {
        throw new Error(`Unsupported opt-out entry at index ${idx} in ${filePath}`);
      }
    });
    return out;
  }

  raw.split(/\r?\n/).forEach((line, idx) => {
    const trimmed = line.replace(/#.*$/, '').trim();
    if (!trimmed) return;
    addAddress(trimmed, idx + 1);
  });
  return out;
}

export function computeRequestedEpochs(
  renewalEpochs: number,
  sourceEndEpoch: number,
  currentEpoch: number,
): number {
  return Math.max(renewalEpochs, sourceEndEpoch + 1 - currentEpoch);
}

/**
 * Shared read-only cohort scanner used by BOTH `plan` and `prepare`.
 * Uses keyset pagination (`v.id > afterId`), deduplicates by `(owner, blob_id)`,
 * probes `delete_blobs_tracking`, applies opt-out filtering, queries the sidecar
 * with max(storageEndEpoch) reduction, and enforces `--max-end-epoch` + cross-run dedup.
 */
export async function scanEligibleCohort(params: {
  db: RenewalDb;
  chain: ChainClient;
  store?: RenewalStore;
  runId?: string;
  sidecarBaseUrl: string;
  sidecarAuthToken?: string;
  limit: number;
  renewalEpochs: number;
  maxEndEpoch: number | null;
  optOutOwners: ReadonlySet<string>;
  existingCount?: number;
  pageSize?: number;
}): Promise<CohortScanResult> {
  const deleteSet = await params.db.loadDeleteTrackingSet();
  const systemState = await params.chain.getSystemState();
  let currentEpoch = systemState.epoch;

  const pageSize = params.pageSize ?? Math.max(100, Math.min(500, params.limit * 2));
  const alreadyInRun = params.existingCount ?? 0;
  const remainingNeeded = Math.max(0, params.limit - alreadyInRun);

  const eligibleByKey = new Map<string, EligibleBlobCandidate>();
  const skips: CohortSkipItem[] = [];
  let scannedRows = 0;
  let afterId: string | null = null;

  while (eligibleByKey.size < remainingNeeded) {
    const batch = await params.db.fetchCandidateBatch({
      afterId,
      limit: pageSize,
      maxEndEpoch: params.maxEndEpoch,
    });
    if (batch.length === 0) break;
    afterId = batch[batch.length - 1].id;
    scannedRows += batch.length;

    const toQueryByOwner = new Map<string, Set<string>>();
    const preFiltered: VectorCandidateRow[] = [];

    for (const row of batch) {
      const normOwner = normalizeOwnerKey(row.owner);
      const obKey = ownerBlobKey(normOwner, row.blob_id);

      // If resuming this run and vector_entry_id is already recorded, skip silently.
      if (params.store && params.runId && params.store.hasVectorEntryInRun(params.runId, row.id)) {
        continue;
      }

      // If this (owner, blob_id) is already accepted in this scan, attach vectorEntryId to it.
      const existingCandidate = eligibleByKey.get(obKey);
      if (existingCandidate) {
        if (!existingCandidate.vectorEntryIds.includes(row.id)) {
          existingCandidate.vectorEntryIds.push(row.id);
        }
        continue;
      }

      if (params.optOutOwners.has(normOwner)) {
        skips.push({
          vectorEntryId: row.id,
          owner: normOwner,
          blobId: row.blob_id,
          reason: 'opted_out',
          detail: {},
        });
        continue;
      }

      if (deleteSet.has(obKey)) {
        skips.push({
          vectorEntryId: row.id,
          owner: normOwner,
          blobId: row.blob_id,
          reason: 'delete_blobs_tracking',
          detail: {},
        });
        continue;
      }

      if (!row.account_id) {
        skips.push({
          vectorEntryId: row.id,
          owner: normOwner,
          blobId: row.blob_id,
          reason: 'no_account',
          detail: {},
        });
        continue;
      }

      // Cross-run dedup: if a previous completed run in local SQLite already renewed
      // this (owner, blob_id) past maxEndEpoch (or at least currentEpoch + renewalEpochs).
      if (params.store) {
        const priorEnd = params.store.priorRenewedEndEpoch(
          params.chain.network.network,
          normOwner,
          row.blob_id,
        );
        const alreadyCovered =
          priorEnd !== null &&
          ((params.maxEndEpoch !== null && priorEnd > params.maxEndEpoch) ||
            priorEnd >= currentEpoch + params.renewalEpochs);
        if (alreadyCovered) {
          skips.push({
            vectorEntryId: row.id,
            owner: normOwner,
            blobId: row.blob_id,
            reason: 'already_renewed',
            detail: { priorEndEpoch: priorEnd },
          });
          continue;
        }
      }

      preFiltered.push(row);
      const ownerSet = toQueryByOwner.get(normOwner) ?? new Set<string>();
      ownerSet.add(row.blob_id);
      toQueryByOwner.set(normOwner, ownerSet);
    }

    const leaseByOwnerBlob = new Map<string, SidecarLease>();
    for (const [owner, blobIds] of toQueryByOwner) {
      const response = await params.chain.querySidecarLeases({
        sidecarBaseUrl: params.sidecarBaseUrl,
        sidecarAuthToken: params.sidecarAuthToken,
        owner,
        blobIds: [...blobIds],
      });
      if (response.currentEpoch !== null) {
        currentEpoch = Math.max(currentEpoch, response.currentEpoch);
      }
      for (const [blobId, lease] of response.leasesByBlobId) {
        leaseByOwnerBlob.set(ownerBlobKey(owner, blobId), lease);
      }
    }

    for (const row of preFiltered) {
      const normOwner = normalizeOwnerKey(row.owner);
      const obKey = ownerBlobKey(normOwner, row.blob_id);

      const alreadyAccepted = eligibleByKey.get(obKey);
      if (alreadyAccepted) {
        if (!alreadyAccepted.vectorEntryIds.includes(row.id)) {
          alreadyAccepted.vectorEntryIds.push(row.id);
        }
        continue;
      }

      if (eligibleByKey.size >= remainingNeeded) break;

      const lease = leaseByOwnerBlob.get(obKey);
      if (!lease || !lease.objectId) {
        skips.push({
          vectorEntryId: row.id,
          owner: normOwner,
          blobId: row.blob_id,
          reason: 'missing_object',
          detail: {},
        });
        continue;
      }

      const chainEnd = lease.storageEndEpoch;
      if (currentEpoch >= chainEnd) {
        skips.push({
          vectorEntryId: row.id,
          owner: normOwner,
          blobId: row.blob_id,
          reason: 'expired',
          detail: { currentEpoch, chainEndEpoch: chainEnd },
        });
        continue;
      }

      if (params.maxEndEpoch !== null && chainEnd > params.maxEndEpoch) {
        skips.push({
          vectorEntryId: row.id,
          owner: normOwner,
          blobId: row.blob_id,
          reason: 'already_renewed',
          detail: { chainEndEpoch: chainEnd, maxEndEpoch: params.maxEndEpoch },
        });
        continue;
      }

      if (row.end_epoch !== null && Number(row.end_epoch) !== chainEnd) {
        skips.push({
          vectorEntryId: row.id,
          owner: normOwner,
          blobId: row.blob_id,
          reason: 'lease_desync',
          detail: { vectorEndEpoch: row.end_epoch, chainEndEpoch: chainEnd },
        });
        continue;
      }

      const requestedEpochs = computeRequestedEpochs(params.renewalEpochs, chainEnd, currentEpoch);
      if (requestedEpochs > MAX_WALRUS_EPOCHS) {
        skips.push({
          vectorEntryId: row.id,
          owner: normOwner,
          blobId: row.blob_id,
          reason: 'at_max_horizon',
          detail: { currentEpoch, chainEndEpoch: chainEnd, requestedEpochs },
        });
        continue;
      }

      eligibleByKey.set(obKey, {
        owner: normOwner,
        blobId: row.blob_id,
        accountId: row.account_id!,
        namespace: row.namespace,
        vectorEntryIds: [row.id],
        sourceObjectId: lease.objectId,
        sourceEndEpoch: chainEnd,
        requestedEpochs,
        estimatedBytes: row.blob_size_bytes > 0 ? row.blob_size_bytes : FALLBACK_BYTES_IF_UNINDEXED,
      });
    }

    if (batch.length < pageSize) break;
  }

  return {
    eligible: [...eligibleByKey.values()],
    skips,
    scannedRows,
    currentEpoch,
  };
}

/**
 * Read-only live plan: reads the actual cohort, prices every eligible unique blob
 * against current Walrus system state (`walrus.storageCost`), and estimates ETA
 * from the resolved writer set.
 */
export async function buildLivePlan(params: {
  db: RenewalDb;
  chain: ChainClient;
  store?: RenewalStore;
  sidecarBaseUrl: string;
  sidecarAuthToken?: string;
  limit: number;
  renewalEpochs: number;
  maxEndEpoch: number | null;
  optOutOwners: ReadonlySet<string>;
  writers: WriterSpec[];
  workers: number;
  chainConcurrency: number;
}): Promise<PlanSummary> {
  const [schedule, scan] = await Promise.all([
    params.chain.getEpochSchedule(),
    scanEligibleCohort({
      db: params.db,
      chain: params.chain,
      store: params.store,
      sidecarBaseUrl: params.sidecarBaseUrl,
      sidecarAuthToken: params.sidecarAuthToken,
      limit: params.limit,
      renewalEpochs: params.renewalEpochs,
      maxEndEpoch: params.maxEndEpoch,
      optOutOwners: params.optOutOwners,
    }),
  ]);

  const priceCache = new Map<string, bigint>();
  let totalWalFrost = 0n;
  let totalBytes = 0;
  let eligibleVectorEntries = 0;

  for (const item of scan.eligible) {
    totalBytes += item.estimatedBytes;
    eligibleVectorEntries += item.vectorEntryIds.length;
    const key = `${item.estimatedBytes}:${item.requestedEpochs}`;
    let cost = priceCache.get(key);
    if (cost === undefined) {
      const quote = await params.chain.estimateStorageCost(item.estimatedBytes, item.requestedEpochs);
      cost = quote.totalCost;
      priceCache.set(key, cost);
    }
    totalWalFrost += cost;
  }

  const skipsByReason: Record<string, number> = {};
  for (const s of scan.skips) {
    skipsByReason[s.reason] = (skipsByReason[s.reason] ?? 0) + 1;
  }

  const eligibleUniqueBlobs = scan.eligible.length;
  const avgBytes = eligibleUniqueBlobs > 0 ? Math.round(totalBytes / eligibleUniqueBlobs) : 0;
  const totalSuiMist = DEFAULT_SUI_MIST_PER_RENEW * BigInt(eligibleUniqueBlobs);

  // Conservative throughput heuristic bounded by both chainConcurrency and writer count.
  const effectiveParallelism = Math.max(1, Math.min(params.chainConcurrency, params.writers.length * 2));
  const itemsPerMinute = effectiveParallelism * 12;
  const estimatedMinutes =
    eligibleUniqueBlobs > 0 ? Math.round((eligibleUniqueBlobs / itemsPerMinute) * 10) / 10 : 0;

  return {
    network: params.chain.network.network,
    currentEpoch: schedule.epoch,
    epochDurationMs: schedule.durationMs,
    renewalEpochs: params.renewalEpochs,
    maxEndEpoch: params.maxEndEpoch,
    targetCount: params.limit,
    scannedRows: scan.scannedRows,
    eligibleUniqueBlobs,
    eligibleVectorEntries,
    totalCiphertextBytes: totalBytes,
    avgCiphertextBytes: avgBytes,
    skipsTotal: scan.skips.length,
    skipsByReason,
    writerCount: params.writers.length,
    workers: params.workers,
    chainConcurrency: params.chainConcurrency,
    estimatedWalFrost: totalWalFrost.toString(),
    estimatedWal: (Number(totalWalFrost) / 1e9).toFixed(6),
    estimatedSuiMist: totalSuiMist.toString(),
    estimatedSui: (Number(totalSuiMist) / 1e9).toFixed(6),
    estimatedMinutes,
    note: 'Read-only plan from live cohort and current Walrus storage pricing; exact SUI gas is measured post-run.',
  };
}

/**
 * Resume-safe cohort preparation: seeds up to `limit` unique `(owner, blob_id)`
 * items into local SQLite and downloads ciphertext with retry/backoff.
 */
export async function prepareLiveCohort(params: {
  db: RenewalDb;
  chain: ChainClient;
  store: RenewalStore;
  runId: string;
  runDir: string;
  sidecarBaseUrl: string;
  sidecarAuthToken?: string;
  limit: number;
  renewalEpochs: number;
  maxEndEpoch: number | null;
  optOutOwners: ReadonlySet<string>;
  writers: WriterSpec[];
  retryOptions?: RetryOptions;
  onMetric?: (event: string, data: Record<string, unknown>) => void;
}): Promise<{
  totalSeeded: number;
  newlySeeded: number;
  skipped: number;
  scannedRows: number;
  currentEpoch: number;
}> {
  const cipherDir = path.join(params.runDir, 'ciphertext');
  await mkdir(cipherDir, { recursive: true, mode: 0o700 });

  const existingCount = params.store.countRunMemories(params.runId);
  let nextSeq = params.store.maxRunSeq(params.runId) + 1;

  if (existingCount >= params.limit) {
    const sys = await params.chain.getSystemState();
    params.onMetric?.('prepare_resumed_complete', {
      runId: params.runId,
      existingCount,
      limit: params.limit,
    });
    return {
      totalSeeded: existingCount,
      newlySeeded: 0,
      skipped: params.store.listSkips(params.runId).length,
      scannedRows: 0,
      currentEpoch: sys.epoch,
    };
  }

  const scan = await scanEligibleCohort({
    db: params.db,
    chain: params.chain,
    store: params.store,
    runId: params.runId,
    sidecarBaseUrl: params.sidecarBaseUrl,
    sidecarAuthToken: params.sidecarAuthToken,
    limit: params.limit,
    renewalEpochs: params.renewalEpochs,
    maxEndEpoch: params.maxEndEpoch,
    optOutOwners: params.optOutOwners,
    existingCount,
  });

  for (const skip of scan.skips) {
    params.store.recordSkip({
      runId: params.runId,
      vectorEntryId: skip.vectorEntryId,
      owner: skip.owner,
      blobId: skip.blobId,
      reason: skip.reason,
      detail: skip.detail,
    });
  }

  const aggregator = params.chain.network.walrusAggregatorUrl;
  let newlySeeded = 0;

  for (const candidate of scan.eligible) {
    const fetched = await fetchBlobWithRetry(
      `${aggregator}/v1/blobs/${candidate.blobId}`,
      params.retryOptions,
    );
    if (fetched.status === 'not_found') {
      for (const vid of candidate.vectorEntryIds) {
        params.store.recordSkip({
          runId: params.runId,
          vectorEntryId: vid,
          owner: candidate.owner,
          blobId: candidate.blobId,
          reason: 'unavailable',
          detail: { httpStatus: fetched.httpStatus },
        });
      }
      continue;
    }

    const bytes = fetched.bytes;
    const sha256 = createHash('sha256').update(bytes).digest('hex');
    const sourceMetadata = await params.chain.fetchBlobMetadata(candidate.sourceObjectId);
    const seq = nextSeq;
    const writer = params.writers[seq % params.writers.length];

    const inserted = params.store.seedMemory({
      runId: params.runId,
      seq,
      owner: candidate.owner,
      blobId: candidate.blobId,
      vectorEntryIds: candidate.vectorEntryIds,
      accountId: candidate.accountId,
      namespace: candidate.namespace,
      sourceObjectId: candidate.sourceObjectId,
      sourceEndEpoch: candidate.sourceEndEpoch,
      ciphertextSha256: sha256,
      ciphertextBytes: bytes.length,
      sourceMetadata,
      writerAddress: writer.fundingAddress,
    });

    if (inserted) {
      await writeFile(path.join(cipherDir, `${seq}.bin`), bytes, { mode: 0o600 });
      nextSeq += 1;
      newlySeeded += 1;
    }
  }

  const totalSeeded = params.store.countRunMemories(params.runId);
  const totalSkips = params.store.listSkips(params.runId).length;
  params.onMetric?.('prepare_complete', {
    runId: params.runId,
    totalSeeded,
    newlySeeded,
    skipped: totalSkips,
    scannedRows: scan.scannedRows,
    currentEpoch: scan.currentEpoch,
  });

  return {
    totalSeeded,
    newlySeeded,
    skipped: totalSkips,
    scannedRows: scan.scannedRows,
    currentEpoch: scan.currentEpoch,
  };
}
