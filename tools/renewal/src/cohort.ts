import { createHash, randomUUID } from 'node:crypto';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';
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
  | 'missing_object'
  | 'expired'
  | 'already_renewed'
  | 'at_max_horizon'
  | 'unavailable';

export interface EligibleBlobCandidate {
  owner: string;
  blobId: string;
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

export type LeaseSource = 'grpc' | 'sidecar';

export interface CohortScanResult {
  eligible: EligibleBlobCandidate[];
  skips: CohortSkipItem[];
  scannedRows: number;
  uniqueOwnersScanned: number;
  currentEpoch: number;
}

export interface PlanSummary {
  network: string;
  currentEpoch: number;
  epochDurationMs: number;
  renewalEpochs: number;
  maxEndEpoch: number | null;
  targetCount: number;
  targetOwnersCount: number;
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

async function parseOwnerAddressFile(filePath: string, label: string): Promise<Set<string>> {
  const raw = (await readFile(filePath, 'utf8')).trim();
  if (!raw) return new Set();

  const out = new Set<string>();
  const addAddress = (value: unknown, idx: number) => {
    if (typeof value !== 'string' || !/^0x[0-9a-fA-F]{1,64}$/.test(value.trim())) {
      throw new Error(`Invalid Sui address in ${label} ${filePath} at entry ${idx}: ${String(value)}`);
    }
    out.add(normalizeSuiAddress(value.trim()));
  };

  if (raw.startsWith('[')) {
    const parsed = JSON.parse(raw) as unknown[];
    if (!Array.isArray(parsed)) {
      throw new Error(`${label} ${filePath} JSON must be an array`);
    }
    parsed.forEach((entry, idx) => {
      if (typeof entry === 'string') addAddress(entry, idx);
      else if (entry && typeof entry === 'object' && 'owner' in entry) {
        addAddress((entry as { owner: unknown }).owner, idx);
      } else {
        throw new Error(`Unsupported entry at index ${idx} in ${label} ${filePath}`);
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

/**
 * Load opted-out Sui owner addresses from either a JSON array (`["0x..."]` or
 * `[{"owner":"0x..."}]`) or a newline-delimited text file (`#` comments ignored).
 */
export async function loadOptOutOwners(filePath?: string): Promise<Set<string>> {
  if (!filePath) return new Set();
  return parseOwnerAddressFile(filePath, 'opt-out file');
}

/**
 * Load optional target owner filter from repeatable `--owner` flags and/or
 * `--owners-file` (same JSON/text format as `--opt-out-file`), returned sorted
 * and canonically normalized.
 */
export async function loadTargetOwners(
  cliOwners: string[] = [],
  ownersFile?: string,
): Promise<string[]> {
  const out = new Set<string>();
  if (ownersFile !== undefined) {
    const trimmedPath = ownersFile.trim();
    if (!trimmedPath) {
      throw new Error('Owners file path must be non-empty; refusing to fall back to unscoped renewal');
    }
    const fromFile = await parseOwnerAddressFile(trimmedPath, 'owners file');
    if (fromFile.size === 0) {
      throw new Error(
        `Owners file ${trimmedPath} contains no valid Sui addresses; refusing to fall back to unscoped renewal`,
      );
    }
    for (const addr of fromFile) out.add(addr);
  }
  cliOwners.forEach((raw, idx) => {
    const trimmed = raw.trim();
    if (!/^0x[0-9a-fA-F]{1,64}$/.test(trimmed)) {
      throw new Error(`Invalid Sui address in --owner[${idx}]: ${JSON.stringify(raw)}`);
    }
    out.add(normalizeSuiAddress(trimmed));
  });
  if ((ownersFile !== undefined || cliOwners.length > 0) && out.size === 0) {
    throw new Error(
      'Target owner filter resolved to zero valid Sui addresses; refusing to fall back to unscoped renewal',
    );
  }
  return [...out].sort();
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
 * bounds `delete_blobs_tracking` queries to the current batch, applies opt-out filtering,
 * queries the sidecar with max(storageEndEpoch) reduction, trusts authoritative on-chain
 * `chainEnd`, and enforces `--max-end-epoch` + cross-run dedup.
 */
export async function scanEligibleCohort(params: {
  db: RenewalDb;
  chain: ChainClient;
  store?: RenewalStore;
  runId?: string;
  sidecarBaseUrl: string;
  sidecarAuthToken?: string;
  leaseSource?: LeaseSource;
  trustedUploaders?: ReadonlySet<string>;
  limit: number;
  renewalEpochs: number;
  maxEndEpoch: number | null;
  targetOwners?: string[];
  optOutOwners: ReadonlySet<string>;
  existingCount?: number;
  pageSize?: number;
  signal?: AbortSignal;
  onMetric?: (event: string, data: Record<string, unknown>) => void;
}): Promise<CohortScanResult> {
  const systemState = await params.chain.getSystemState();
  let currentEpoch = systemState.epoch;
  const targetOwnerSet =
    params.targetOwners && params.targetOwners.length > 0
      ? new Set(params.targetOwners.map((o) => normalizeOwnerKey(o)))
      : null;

  const useGrpcLeases =
    params.leaseSource === 'grpc' && typeof params.chain.listOwnerLeases === 'function';
  const scanConcurrency = 4;
  const pageSize = params.pageSize ?? Math.max(200, Math.min(2_000, params.limit * 2));
  const alreadyInRun = params.existingCount ?? 0;
  const remainingNeeded = Math.max(0, params.limit - alreadyInRun);

  const eligibleByKey = new Map<string, EligibleBlobCandidate>();
  const skips: CohortSkipItem[] = [];
  // Per-owner lease cache prevents quadratic re-scans when an owner's rows span many DB pages.
  const ownerFullLeases = new Map<string, Map<string, SidecarLease>>();
  const sidecarLeaseCache = new Map<string, SidecarLease | null>();
  const scannedOwners = new Set<string>();
  let scannedRows = 0;
  let afterId: string | null = null;

  while (eligibleByKey.size < remainingNeeded && !params.signal?.aborted) {
    const batch = await params.db.fetchCandidateBatch({
      afterId,
      limit: pageSize,
      maxEndEpoch: params.maxEndEpoch,
      owners: params.targetOwners && params.targetOwners.length > 0 ? params.targetOwners : undefined,
    });
    if (batch.length === 0) break;
    afterId = batch[batch.length - 1].id;
    scannedRows += batch.length;

    const deleteSet = await params.db.fetchDeleteTrackedKeys(
      batch.map((r) => ({ owner: r.owner, blobId: r.blob_id })),
    );

    const toQueryByOwner = new Map<string, Set<string>>();
    const preFiltered: VectorCandidateRow[] = [];

    for (const row of batch) {
      const normOwner = normalizeOwnerKey(row.owner);
      if (targetOwnerSet && !targetOwnerSet.has(normOwner)) {
        continue;
      }
      const obKey = ownerBlobKey(normOwner, row.blob_id);

      // Skip vector_entry_ids already seeded/skipped OR (owner, blob_id) already tracked in this run.
      if (
        params.store &&
        params.runId &&
        (params.store.hasVectorEntryInRun(params.runId, row.id) ||
          params.store.hasMemoryInRun(params.runId, normOwner, row.blob_id))
      ) {
        continue;
      }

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
      if (useGrpcLeases) {
        if (!ownerFullLeases.has(normOwner)) {
          const ownerSet = toQueryByOwner.get(normOwner) ?? new Set<string>();
          ownerSet.add(row.blob_id);
          toQueryByOwner.set(normOwner, ownerSet);
        }
      } else if (!sidecarLeaseCache.has(obKey)) {
        const ownerSet = toQueryByOwner.get(normOwner) ?? new Set<string>();
        ownerSet.add(row.blob_id);
        toQueryByOwner.set(normOwner, ownerSet);
      }
    }

    const ownerTasks = [...toQueryByOwner.entries()];
    if (ownerTasks.length > 0 && !params.signal?.aborted) {
      const scanAbort = new AbortController();
      const onOuterAbort = () => {
        if (!scanAbort.signal.aborted) scanAbort.abort(params.signal?.reason);
      };
      params.signal?.addEventListener('abort', onOuterAbort, { once: true });

      let ownerIdx = 0;
      let firstScanError: unknown = null;
      try {
        await Promise.all(
          Array.from({ length: Math.min(scanConcurrency, ownerTasks.length) }, async () => {
            while (!scanAbort.signal.aborted && !firstScanError) {
              const idx = ownerIdx++;
              if (idx >= ownerTasks.length) break;
              const [owner, blobIds] = ownerTasks[idx];
              scannedOwners.add(owner);
              try {
                if (useGrpcLeases) {
                  const response = await params.chain.listOwnerLeases!({
                    owner,
                    trustedUploaders: params.trustedUploaders,
                    signal: scanAbort.signal,
                  });
                  if (response.currentEpoch !== null) {
                    currentEpoch = Math.max(currentEpoch, response.currentEpoch);
                  }
                  ownerFullLeases.set(owner, response.leasesByBlobId);
                } else {
                  const requested = [...blobIds];
                  const response = await params.chain.querySidecarLeases({
                    sidecarBaseUrl: params.sidecarBaseUrl,
                    sidecarAuthToken: params.sidecarAuthToken,
                    owner,
                    blobIds: requested,
                    signal: scanAbort.signal,
                  });
                  if (response.currentEpoch !== null) {
                    currentEpoch = Math.max(currentEpoch, response.currentEpoch);
                  }
                  for (const bid of requested) {
                    const lease = response.leasesByBlobId.get(bid) ?? null;
                    sidecarLeaseCache.set(ownerBlobKey(owner, bid), lease);
                  }
                }
              } catch (error) {
                if (!firstScanError) {
                  firstScanError = error;
                  if (!scanAbort.signal.aborted) scanAbort.abort(error);
                }
                break;
              }
            }
          }),
        );
      } finally {
        params.signal?.removeEventListener('abort', onOuterAbort);
      }
      if (firstScanError) throw firstScanError;
    }

    if (params.signal?.aborted) break;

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

      const lease = useGrpcLeases
        ? ownerFullLeases.get(normOwner)?.get(row.blob_id)
        : (sidecarLeaseCache.get(obKey) ?? undefined);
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

      // Authoritative on-chain storage end epoch (DB end_epoch may lag behind chain).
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

  params.onMetric?.('scan_complete', {
    leaseSource: useGrpcLeases ? 'grpc' : 'sidecar',
    scannedRows,
    uniqueOwnersScanned: scannedOwners.size,
    eligible: eligibleByKey.size,
    skips: skips.length,
    currentEpoch,
  });

  return {
    eligible: [...eligibleByKey.values()],
    skips,
    scannedRows,
    uniqueOwnersScanned: scannedOwners.size,
    currentEpoch,
  };
}

/**
 * Read-only live plan: reads the actual cohort, prices every eligible unique blob
 * against current Walrus system state (`walrus.storageCost`), and estimates ETA
 * from the resolved writer set. Never mutates Postgres or SQLite.
 */
export async function buildLivePlan(params: {
  db: RenewalDb;
  chain: ChainClient;
  store?: RenewalStore;
  sidecarBaseUrl: string;
  sidecarAuthToken?: string;
  leaseSource?: LeaseSource;
  trustedUploaders?: ReadonlySet<string>;
  limit: number;
  renewalEpochs: number;
  maxEndEpoch: number | null;
  targetOwners?: string[];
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
      leaseSource: params.leaseSource,
      trustedUploaders: params.trustedUploaders,
      limit: params.limit,
      renewalEpochs: params.renewalEpochs,
      maxEndEpoch: params.maxEndEpoch,
      targetOwners: params.targetOwners,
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
    targetOwnersCount: params.targetOwners?.length ?? 0,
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

async function atomicWriteFile(filePath: string, bytes: Uint8Array): Promise<void> {
  const tmpPath = `${filePath}.${randomUUID()}.tmp`;
  await writeFile(tmpPath, bytes, { mode: 0o600 });
  await rename(tmpPath, filePath);
}

/**
 * Resume-safe cohort preparation: seeds up to `limit` unique `(owner, blob_id)`
 * items into local SQLite and atomically writes ciphertext with retry/backoff.
 */
export async function prepareLiveCohort(params: {
  db: RenewalDb;
  chain: ChainClient;
  store: RenewalStore;
  runId: string;
  runDir: string;
  sidecarBaseUrl: string;
  sidecarAuthToken?: string;
  leaseSource?: LeaseSource;
  trustedUploaders?: ReadonlySet<string>;
  limit: number;
  renewalEpochs: number;
  maxEndEpoch: number | null;
  targetOwners?: string[];
  optOutOwners: ReadonlySet<string>;
  writers: WriterSpec[];
  prepareConcurrency?: number;
  retryOptions?: RetryOptions;
  signal?: AbortSignal;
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

  let scan: CohortScanResult;
  try {
    scan = await scanEligibleCohort({
      db: params.db,
      chain: params.chain,
      store: params.store,
      runId: params.runId,
      sidecarBaseUrl: params.sidecarBaseUrl,
      sidecarAuthToken: params.sidecarAuthToken,
      leaseSource: params.leaseSource,
      trustedUploaders: params.trustedUploaders,
      limit: params.limit,
      renewalEpochs: params.renewalEpochs,
      maxEndEpoch: params.maxEndEpoch,
      targetOwners: params.targetOwners,
      optOutOwners: params.optOutOwners,
      existingCount,
      signal: params.signal,
      onMetric: params.onMetric,
    });
  } catch (error) {
    if (params.signal?.aborted) {
      const totalSeeded = params.store.countRunMemories(params.runId);
      const totalSkips = params.store.listSkips(params.runId).length;
      params.onMetric?.('prepare_interrupted', {
        runId: params.runId,
        totalSeeded,
        newlySeeded: 0,
        skipped: totalSkips,
      });
      return {
        totalSeeded,
        newlySeeded: 0,
        skipped: totalSkips,
        scannedRows: 0,
        currentEpoch: 0,
      };
    }
    throw error;
  }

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
  const concurrency = Math.max(1, Math.min(64, params.prepareConcurrency ?? 8));
  const startedAtMs = Date.now();
  const progressEvery = scan.eligible.length >= 1_000 ? 500 : 100;

  const prepAbort = new AbortController();
  const onOuterAbort = () => {
    if (!prepAbort.signal.aborted) {
      prepAbort.abort(params.signal?.reason);
    }
  };
  if (params.signal?.aborted) {
    onOuterAbort();
  } else {
    params.signal?.addEventListener('abort', onOuterAbort, { once: true });
  }

  let cursor = 0;
  let newlySeeded = 0;
  let unavailableNow = 0;
  let firstError: unknown = null;

  try {
    await Promise.all(
      Array.from({ length: Math.min(concurrency, Math.max(1, scan.eligible.length)) }, async () => {
        while (!prepAbort.signal.aborted && !firstError) {
          const idx = cursor++;
          if (idx >= scan.eligible.length) break;
          const candidate = scan.eligible[idx];
          try {
            const fetched = await fetchBlobWithRetry(`${aggregator}/v1/blobs/${candidate.blobId}`, {
              ...params.retryOptions,
              signal: prepAbort.signal,
            });
            if (prepAbort.signal.aborted || firstError) break;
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
              unavailableNow += 1;
              continue;
            }

            const bytes = fetched.bytes;
            const sha256 = createHash('sha256').update(bytes).digest('hex');
            const sourceMetadata = await params.chain.fetchBlobMetadata(candidate.sourceObjectId, {
              signal: prepAbort.signal,
            });
            if (prepAbort.signal.aborted || firstError) break;

            const seq = nextSeq++;
            const writer = params.writers[seq % params.writers.length];

            // Write ciphertext atomically BEFORE recording the seeded row in SQLite.
            await atomicWriteFile(path.join(cipherDir, `${seq}.bin`), bytes);

            const inserted = params.store.seedMemory({
              runId: params.runId,
              seq,
              owner: candidate.owner,
              blobId: candidate.blobId,
              vectorEntryIds: candidate.vectorEntryIds,
              namespace: candidate.namespace,
              sourceObjectId: candidate.sourceObjectId,
              sourceEndEpoch: candidate.sourceEndEpoch,
              ciphertextSha256: sha256,
              ciphertextBytes: bytes.length,
              sourceMetadata,
              writerAddress: writer.fundingAddress,
            });

            if (inserted) {
              newlySeeded += 1;
              if (newlySeeded % progressEvery === 0) {
                const elapsedMs = Math.max(1, Date.now() - startedAtMs);
                params.onMetric?.('prepare_progress', {
                  runId: params.runId,
                  newlySeeded,
                  totalSeeded: existingCount + newlySeeded,
                  unavailableNow,
                  target: scan.eligible.length + existingCount,
                  elapsedMs,
                  itemsPerMinute: Math.round((newlySeeded / (elapsedMs / 60_000)) * 10) / 10,
                });
              }
            }
          } catch (error) {
            if (params.signal?.aborted) break;
            if (!firstError) {
              firstError = error;
              if (!prepAbort.signal.aborted) {
                prepAbort.abort(error);
              }
            }
            break;
          }
        }
      }),
    );
  } finally {
    params.signal?.removeEventListener('abort', onOuterAbort);
  }

  if (firstError) {
    throw firstError;
  }

  const totalSeeded = params.store.countRunMemories(params.runId);
  const totalSkips = params.store.listSkips(params.runId).length;
  params.onMetric?.(params.signal?.aborted ? 'prepare_interrupted' : 'prepare_complete', {
    runId: params.runId,
    totalSeeded,
    newlySeeded,
    skipped: totalSkips,
    scannedRows: scan.scannedRows,
    uniqueOwnersScanned: scan.uniqueOwnersScanned,
    currentEpoch: scan.currentEpoch,
    durationMs: Date.now() - startedAtMs,
  });

  return {
    totalSeeded,
    newlySeeded,
    skipped: totalSkips,
    scannedRows: scan.scannedRows,
    currentEpoch: scan.currentEpoch,
  };
}
