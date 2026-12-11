import { createHash, randomUUID } from 'node:crypto';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { normalizeSuiAddress } from '@mysten/sui/utils';
import type { ChainClient, OwnerLease } from './chain.js';
import type { RenewalDb, VectorCandidateRow } from './db.js';
import { normalizeOwnerKey, ownerBlobKey } from './db.js';
import { MAX_WALRUS_EPOCHS } from './network.js';
import { fetchBlobWithRetry, type RetryOptions } from './retry.js';
import type { MemoryRecord, RenewalStore, RunMode } from './store.js';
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

export interface CohortScanResult {
  eligible: EligibleBlobCandidate[];
  skips: CohortSkipItem[];
  scannedRows: number;
  uniqueOwnersScanned: number;
  currentEpoch: number;
}

export interface ScanProgressUpdate {
  stage:
    | 'db_page'
    | 'owner_leases_start'
    | 'owner_leases_progress'
    | 'owner_leases_done'
    | 'page_done'
    | 'account_done'
    | 'pricing';
  page?: number;
  scannedRows: number;
  uniqueOwnersScanned: number;
  eligibleBlobs: number;
  eligibleAccounts?: number;
  targetCount?: number;
  skipsTotal: number;
  skipsByReason?: Record<string, number>;
  currentEpoch?: number;
  owner?: string;
  ownerTargetBlobs?: number;
  leasesFound?: number;
  leasePages?: number;
  leaseObjectsSeen?: number;
  provenanceChecked?: number;
  ownersInFlight?: string[];
  ownersCompletedInPage?: number;
  ownersTotalInPage?: number;
  latestBlobId?: string;
  latestNamespace?: string;
  latestEndEpoch?: number;
  pricedBlobs?: number;
  totalToPrice?: number;
  estimatedWal?: string;
}

export interface PlanSummary {
  mode: RunMode;
  network: string;
  currentEpoch: number;
  epochDurationMs: number;
  renewalEpochs: number;
  maxEndEpoch: number | null;
  targetCount: number;
  targetOwnersCount: number;
  scannedRows: number;
  eligibleAccounts: number;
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
 * queries owner leases directly over Sui gRPC + archival GraphQL provenance with
 * max(storageEndEpoch) reduction, trusts authoritative on-chain `chainEnd`, and enforces
 * `--max-end-epoch` + cross-run dedup.
 */
export async function scanEligibleCohort(params: {
  db: RenewalDb;
  chain: ChainClient;
  store?: RenewalStore;
  runId?: string;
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
  onProgress?: (update: ScanProgressUpdate) => void;
}): Promise<CohortScanResult> {
  const systemState = await params.chain.getSystemState();
  let currentEpoch = systemState.epoch;
  const targetOwnerSet =
    params.targetOwners && params.targetOwners.length > 0
      ? new Set(params.targetOwners.map((o) => normalizeOwnerKey(o)))
      : null;

  const scanConcurrency = 4;
  const pageSize = params.pageSize ?? Math.max(200, Math.min(2_000, params.limit * 2));
  const alreadyInRun = params.existingCount ?? 0;
  const remainingNeeded = Math.max(0, params.limit - alreadyInRun);
  const finiteTarget = Number.isFinite(params.limit) ? params.limit : undefined;

  const eligibleByKey = new Map<string, EligibleBlobCandidate>();
  const eligibleOwners = new Set<string>();
  const skips: CohortSkipItem[] = [];
  const skipsByReason: Record<string, number> = {};
  const recordSkip = (item: CohortSkipItem) => {
    skips.push(item);
    skipsByReason[item.reason] = (skipsByReason[item.reason] ?? 0) + 1;
  };
  // Per-owner lease cache prevents quadratic re-scans when an owner's rows span many DB pages.
  const ownerFullLeases = new Map<string, Map<string, OwnerLease>>();
  const ownerExpiredEndEpochs = new Map<string, Map<string, number>>();
  const ownerQueriedBlobIds = new Map<string, Set<string> | 'all'>();
  const scannedOwners = new Set<string>();
  let scannedRows = 0;
  let page = 0;
  let afterId: string | null = null;
  let latestMatched: { blobId: string; namespace: string; endEpoch: number } | null = null;
  const emitScanProgress = (
    stage: ScanProgressUpdate['stage'],
    extra: Partial<Omit<ScanProgressUpdate, 'stage'>> = {},
  ) => {
    params.onProgress?.({
      stage,
      page,
      scannedRows,
      uniqueOwnersScanned: scannedOwners.size,
      eligibleBlobs: eligibleByKey.size,
      eligibleAccounts: eligibleOwners.size,
      targetCount: finiteTarget,
      skipsTotal: skips.length,
      skipsByReason: { ...skipsByReason },
      currentEpoch,
      ...extra,
    });
  };

  while (eligibleByKey.size < remainingNeeded && !params.signal?.aborted) {
    const batch = await params.db.fetchCandidateBatch({
      afterId,
      limit: pageSize,
      maxEndEpoch: params.maxEndEpoch,
      owners: params.targetOwners && params.targetOwners.length > 0 ? params.targetOwners : undefined,
    });
    if (batch.length === 0) break;
    page += 1;
    afterId = batch[batch.length - 1].id;
    scannedRows += batch.length;

    const deleteSet = await params.db.fetchDeleteTrackedKeys(
      batch.map((r) => ({ owner: r.owner, blobId: r.blob_id })),
    );

    const ownersToQuery = new Set<string>();
    const batchBlobIdsByOwner = new Map<string, Set<string>>();
    const rawOwnersByNorm = new Map<string, Set<string>>();
    if (params.targetOwners) {
      for (const raw of params.targetOwners) {
        const norm = normalizeOwnerKey(raw);
        let set = rawOwnersByNorm.get(norm);
        if (!set) {
          set = new Set<string>([norm]);
          rawOwnersByNorm.set(norm, set);
        }
        set.add(raw);
      }
    }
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
        recordSkip({
          vectorEntryId: row.id,
          owner: normOwner,
          blobId: row.blob_id,
          reason: 'opted_out',
          detail: {},
        });
        continue;
      }

      if (deleteSet.has(obKey)) {
        recordSkip({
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
          recordSkip({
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
      let rawSet = rawOwnersByNorm.get(normOwner);
      if (!rawSet) {
        rawSet = new Set<string>([normOwner]);
        rawOwnersByNorm.set(normOwner, rawSet);
      }
      rawSet.add(row.owner);
      let blobSet = batchBlobIdsByOwner.get(normOwner);
      if (!blobSet) {
        blobSet = new Set<string>();
        batchBlobIdsByOwner.set(normOwner, blobSet);
      }
      blobSet.add(row.blob_id);

      const queried = ownerQueriedBlobIds.get(normOwner);
      if (!queried || (queried !== 'all' && !queried.has(row.blob_id))) {
        ownersToQuery.add(normOwner);
      }
    }

    const ownerTasks = [...ownersToQuery];
    emitScanProgress('db_page', {
      ownersCompletedInPage: 0,
      ownersTotalInPage: ownerTasks.length,
    });

    if (ownerTasks.length > 0 && !params.signal?.aborted) {
      const scanAbort = new AbortController();
      const onOuterAbort = () => {
        if (!scanAbort.signal.aborted) scanAbort.abort(params.signal?.reason);
      };
      params.signal?.addEventListener('abort', onOuterAbort, { once: true });

      let ownerIdx = 0;
      let firstScanError: unknown = null;
      const ownersInFlight = new Set<string>();
      let ownersCompletedInPage = 0;
      try {
        await Promise.all(
          Array.from({ length: Math.min(scanConcurrency, ownerTasks.length) }, async () => {
            while (!scanAbort.signal.aborted && !firstScanError) {
              const idx = ownerIdx++;
              if (idx >= ownerTasks.length) break;
              const owner = ownerTasks[idx];
              scannedOwners.add(owner);
              ownersInFlight.add(owner);
              let lastLeasePages = 0;
              let lastLeaseObjects = 0;
              let lastProvenanceChecked = 0;
              try {
                const batchBlobs = batchBlobIdsByOwner.get(owner) ?? new Set<string>();
                const prevQueried = ownerQueriedBlobIds.get(owner);
                let requestedBlobIds: string[] | undefined;
                if (prevQueried && prevQueried !== 'all') {
                  requestedBlobIds = [...batchBlobs].filter((b) => !prevQueried.has(b));
                  if (requestedBlobIds.length === 0) {
                    ownersInFlight.delete(owner);
                    ownersCompletedInPage += 1;
                    continue;
                  }
                } else if (batch.length < pageSize) {
                  requestedBlobIds = [...batchBlobs];
                } else if (typeof params.db.fetchOwnerCandidateBlobIds === 'function') {
                  const allOwnerBlobs = await params.db.fetchOwnerCandidateBlobIds({
                    owners: [...(rawOwnersByNorm.get(owner) ?? [owner])],
                    maxEndEpoch: params.maxEndEpoch,
                  });
                  const union = new Set<string>(batchBlobs);
                  for (const b of allOwnerBlobs) union.add(b);
                  requestedBlobIds = [...union];
                } else {
                  requestedBlobIds = undefined;
                }
                const ownerTargetBlobs = requestedBlobIds?.length;

                emitScanProgress('owner_leases_start', {
                  owner,
                  ownerTargetBlobs,
                  ownersInFlight: [...ownersInFlight],
                  ownersCompletedInPage,
                  ownersTotalInPage: ownerTasks.length,
                });

                const response = await params.chain.listOwnerLeases({
                  owner,
                  ...(requestedBlobIds !== undefined ? { blobIds: requestedBlobIds } : {}),
                  minStorageEndEpoch: currentEpoch + 1,
                  trustedUploaders: params.trustedUploaders,
                  signal: scanAbort.signal,
                  onProgress: (lp) => {
                    lastLeasePages = lp.pages;
                    lastLeaseObjects = lp.objectsSeen;
                    lastProvenanceChecked = lp.provenanceChecked;
                    emitScanProgress('owner_leases_progress', {
                      owner,
                      ownerTargetBlobs,
                      leasePages: lp.pages,
                      leaseObjectsSeen: lp.objectsSeen,
                      provenanceChecked: lp.provenanceChecked,
                      ownersInFlight: [...ownersInFlight],
                      ownersCompletedInPage,
                      ownersTotalInPage: ownerTasks.length,
                    });
                  },
                });
                if (response.currentEpoch !== null) {
                  currentEpoch = Math.max(currentEpoch, response.currentEpoch);
                }
                let existingLeases = ownerFullLeases.get(owner);
                if (!existingLeases) {
                  existingLeases = new Map(response.leasesByBlobId);
                  ownerFullLeases.set(owner, existingLeases);
                } else {
                  for (const [bid, lease] of response.leasesByBlobId) {
                    const prev = existingLeases.get(bid);
                    if (!prev || lease.storageEndEpoch > prev.storageEndEpoch) {
                      existingLeases.set(bid, lease);
                    }
                  }
                }
                if (response.expiredMaxEndEpochByBlobId && response.expiredMaxEndEpochByBlobId.size > 0) {
                  let existingExpired = ownerExpiredEndEpochs.get(owner);
                  if (!existingExpired) {
                    existingExpired = new Map(response.expiredMaxEndEpochByBlobId);
                    ownerExpiredEndEpochs.set(owner, existingExpired);
                  } else {
                    for (const [bid, endEp] of response.expiredMaxEndEpochByBlobId) {
                      const prev = existingExpired.get(bid);
                      if (prev === undefined || endEp > prev) {
                        existingExpired.set(bid, endEp);
                      }
                    }
                  }
                }
                if (requestedBlobIds === undefined) {
                  ownerQueriedBlobIds.set(owner, 'all');
                } else if (prevQueried && prevQueried !== 'all') {
                  for (const b of requestedBlobIds) prevQueried.add(b);
                } else {
                  ownerQueriedBlobIds.set(owner, new Set(requestedBlobIds));
                }
                ownersInFlight.delete(owner);
                ownersCompletedInPage += 1;
                emitScanProgress('owner_leases_done', {
                  owner,
                  ownerTargetBlobs,
                  leasesFound: response.leasesByBlobId.size,
                  leasePages: lastLeasePages,
                  leaseObjectsSeen: lastLeaseObjects,
                  provenanceChecked: lastProvenanceChecked,
                  ownersInFlight: [...ownersInFlight],
                  ownersCompletedInPage,
                  ownersTotalInPage: ownerTasks.length,
                });
              } catch (error) {
                ownersInFlight.delete(owner);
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

      const lease = ownerFullLeases.get(normOwner)?.get(row.blob_id);
      if (!lease || !lease.objectId) {
        const expiredEnd = ownerExpiredEndEpochs.get(normOwner)?.get(row.blob_id);
        if (expiredEnd !== undefined && currentEpoch >= expiredEnd) {
          recordSkip({
            vectorEntryId: row.id,
            owner: normOwner,
            blobId: row.blob_id,
            reason: 'expired',
            detail: { currentEpoch, chainEndEpoch: expiredEnd },
          });
          continue;
        }
        recordSkip({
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
        recordSkip({
          vectorEntryId: row.id,
          owner: normOwner,
          blobId: row.blob_id,
          reason: 'expired',
          detail: { currentEpoch, chainEndEpoch: chainEnd },
        });
        continue;
      }

      if (params.maxEndEpoch !== null && chainEnd > params.maxEndEpoch) {
        recordSkip({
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
        recordSkip({
          vectorEntryId: row.id,
          owner: normOwner,
          blobId: row.blob_id,
          reason: 'at_max_horizon',
          detail: { currentEpoch, chainEndEpoch: chainEnd, requestedEpochs },
        });
        continue;
      }

      eligibleOwners.add(normOwner);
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
      latestMatched = { blobId: row.blob_id, namespace: row.namespace, endEpoch: chainEnd };
    }

    emitScanProgress(
      'page_done',
      latestMatched
        ? {
            latestBlobId: latestMatched.blobId,
            latestNamespace: latestMatched.namespace,
            latestEndEpoch: latestMatched.endEpoch,
          }
        : {},
    );

    if (batch.length < pageSize) break;
  }

  params.onMetric?.('scan_complete', {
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
 * Enumerate distinct candidate owners from Postgres (with keyset pagination and fallback
 * for custom test stubs without `fetchCandidateOwners`), deduplicated canonically.
 */
export async function listCandidateOwners(params: {
  db: RenewalDb;
  maxEndEpoch: number | null;
  targetOwners?: string[];
  signal?: AbortSignal;
}): Promise<Array<{ owner: string; rawOwners: string[] }>> {
  const out: Array<{ owner: string; rawOwners: string[] }> = [];
  for await (const entry of iterateCandidateOwners(params)) {
    out.push(entry);
  }
  return out.sort((a, b) => (a.owner < b.owner ? -1 : a.owner > b.owner ? 1 : 0));
}

/**
 * Stream distinct candidate owners from Postgres lazily in ascending keyset pages
 * so `--mode account --count N` stops as soon as `N` eligible accounts are found
 * instead of draining all distinct owners upfront.
 *
 * `PostgresRenewalDb.fetchCandidateOwners` canonicalizes `v.owner` on the DB side so
 * non-canonical raw spellings cannot be split across page boundaries; the fallback path
 * aggregates all raw variants for custom test stubs without `fetchCandidateOwners`.
 */
export async function* iterateCandidateOwners(params: {
  db: RenewalDb;
  maxEndEpoch: number | null;
  targetOwners?: string[];
  pageSize?: number;
  signal?: AbortSignal;
}): AsyncGenerator<{ owner: string; rawOwners: string[] }> {
  if (typeof params.db.fetchCandidateOwners === 'function') {
    const pageSize = Math.max(1, params.pageSize ?? 500);
    let afterOwner: string | null = null;
    const emitted = new Set<string>();
    while (!params.signal?.aborted) {
      const batch = await params.db.fetchCandidateOwners({
        afterOwner,
        limit: pageSize,
        maxEndEpoch: params.maxEndEpoch,
        owners: params.targetOwners && params.targetOwners.length > 0 ? params.targetOwners : undefined,
      });
      if (batch.length === 0) break;
      afterOwner = batch[batch.length - 1];
      const byNorm = new Map<string, Set<string>>();
      for (const raw of batch) {
        const norm = normalizeOwnerKey(raw);
        if (emitted.has(norm)) continue;
        let variants = byNorm.get(norm);
        if (!variants) {
          variants = new Set<string>();
          byNorm.set(norm, variants);
        }
        variants.add(raw);
        variants.add(norm);
      }
      for (const [owner, variants] of byNorm) {
        if (params.signal?.aborted) return;
        emitted.add(owner);
        yield { owner, rawOwners: [...variants] };
      }
      if (batch.length < pageSize) break;
    }
    return;
  }

  const byNorm = new Map<string, Set<string>>();
  const pageSize = 1_000;
  let afterId: string | null = null;
  while (!params.signal?.aborted) {
    const batch = await params.db.fetchCandidateBatch({
      afterId,
      limit: pageSize,
      maxEndEpoch: params.maxEndEpoch,
      owners: params.targetOwners && params.targetOwners.length > 0 ? params.targetOwners : undefined,
    });
    if (batch.length === 0) break;
    afterId = batch[batch.length - 1].id;
    for (const row of batch) {
      const norm = normalizeOwnerKey(row.owner);
      let variants = byNorm.get(norm);
      if (!variants) {
        variants = new Set<string>();
        byNorm.set(norm, variants);
      }
      variants.add(row.owner);
      variants.add(norm);
    }
    if (batch.length < pageSize) break;
  }

  const sorted = [...byNorm.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  for (const [owner, variants] of sorted) {
    if (params.signal?.aborted) return;
    yield { owner, rawOwners: [...variants] };
  }
}

export async function scanEligibleAccounts(params: {
  db: RenewalDb;
  chain: ChainClient;
  store?: RenewalStore;
  runId?: string;
  trustedUploaders?: ReadonlySet<string>;
  accountLimit: number;
  renewalEpochs: number;
  maxEndEpoch: number | null;
  targetOwners?: string[];
  optOutOwners: ReadonlySet<string>;
  signal?: AbortSignal;
  onMetric?: (event: string, data: Record<string, unknown>) => void;
  onProgress?: (update: ScanProgressUpdate) => void;
}): Promise<CohortScanResult & { accountCohorts: Array<{ owner: string; rawOwners: string[]; scan: CohortScanResult }> }> {
  const eligible: EligibleBlobCandidate[] = [];
  const skips: CohortSkipItem[] = [];
  const skipsByReason: Record<string, number> = {};
  const accountCohorts: Array<{ owner: string; rawOwners: string[]; scan: CohortScanResult }> = [];
  let scannedRows = 0;
  let uniqueOwnersScanned = 0;
  if (params.signal?.aborted || params.accountLimit <= 0) {
    return {
      eligible,
      skips,
      scannedRows,
      uniqueOwnersScanned,
      currentEpoch: 0,
      accountCohorts,
    };
  }
  let currentEpoch = (await params.chain.getSystemState()).epoch;

  const mergeSkips = (extra?: Record<string, number>): Record<string, number> => {
    const merged: Record<string, number> = { ...skipsByReason };
    if (extra) {
      for (const [k, v] of Object.entries(extra)) {
        merged[k] = (merged[k] ?? 0) + v;
      }
    }
    return merged;
  };

  const accountScanConcurrency = Math.max(1, Math.min(4, params.accountLimit));
  const maxBuffered = accountScanConcurrency * 2;
  const windowAbort = new AbortController();
  const onOuterAbort = () => {
    if (!windowAbort.signal.aborted) windowAbort.abort(params.signal?.reason);
  };
  if (params.signal?.aborted) {
    onOuterAbort();
  } else {
    params.signal?.addEventListener('abort', onOuterAbort, { once: true });
  }

  type OwnerEntry = { owner: string; rawOwners: string[] };
  type TaskOutcome =
    | { ok: true; scan: CohortScanResult }
    | { ok: false; error: unknown };
  type PendingAccountTask = {
    entry: OwnerEntry;
    settled: Promise<TaskOutcome>;
    countsTowardNeeded: boolean;
  };

  const activeOwners = new Set<string>();
  const queue: PendingAccountTask[] = [];
  let runningCount = 0;
  let potentiallyEligibleCount = 0;
  let iteratorDone = false;
  let iteratorError: unknown = null;
  let refillPromise: Promise<void> | null = null;
  let refillToken: object | null = null;

  const ownerIter = iterateCandidateOwners({
    db: params.db,
    maxEndEpoch: params.maxEndEpoch,
    targetOwners: params.targetOwners,
    signal: windowAbort.signal,
  })[Symbol.asyncIterator]();

  const startOwnerTask = (entry: OwnerEntry): PendingAccountTask => {
    activeOwners.add(entry.owner);
    runningCount += 1;
    potentiallyEligibleCount += 1;
    const task: PendingAccountTask = {
      entry,
      settled: Promise.resolve({
        ok: true,
        scan: { eligible: [], skips: [], scannedRows: 0, uniqueOwnersScanned: 0, currentEpoch },
      }),
      countsTowardNeeded: true,
    };
    // Defer per-task errors until FIFO consumption so a later/speculative failure never aborts healthy earlier accounts.
    task.settled = scanEligibleCohort({
      db: params.db,
      chain: params.chain,
      store: params.store,
      runId: params.runId,
      trustedUploaders: params.trustedUploaders,
      limit: Number.POSITIVE_INFINITY,
      renewalEpochs: params.renewalEpochs,
      maxEndEpoch: params.maxEndEpoch,
      targetOwners: entry.rawOwners,
      optOutOwners: params.optOutOwners,
      existingCount: 0,
      signal: windowAbort.signal,
      onMetric: params.onMetric,
      onProgress: params.onProgress
        ? (u) => {
            params.onProgress?.({
              ...u,
              owner: u.owner ?? entry.owner,
              scannedRows: scannedRows + u.scannedRows,
              uniqueOwnersScanned: uniqueOwnersScanned + activeOwners.size,
              eligibleBlobs: eligible.length + u.eligibleBlobs,
              eligibleAccounts: accountCohorts.length,
              targetCount: params.accountLimit,
              skipsTotal: skips.length + u.skipsTotal,
              skipsByReason: mergeSkips(u.skipsByReason),
              ownersInFlight: [...activeOwners],
            });
          }
        : undefined,
    }).then(
      (scan): TaskOutcome => {
        activeOwners.delete(entry.owner);
        runningCount -= 1;
        if (scan.eligible.length === 0 && task.countsTowardNeeded) {
          task.countsTowardNeeded = false;
          potentiallyEligibleCount -= 1;
        }
        void ensureRefill();
        return { ok: true, scan };
      },
      (error): TaskOutcome => {
        activeOwners.delete(entry.owner);
        runningCount -= 1;
        return { ok: false, error };
      },
    );
    return task;
  };

  const ensureRefill = (): Promise<void> => {
    if (refillPromise) return refillPromise;
    const token = {};
    let settled = false;
    refillToken = token;
    const p = (async () => {
      try {
        while (!iteratorDone && !windowAbort.signal.aborted && !params.signal?.aborted) {
          const remainingNeeded = params.accountLimit - accountCohorts.length;
          if (remainingNeeded <= 0) break;
          if (potentiallyEligibleCount >= remainingNeeded) break;
          if (runningCount >= accountScanConcurrency) break;
          if (queue.length >= maxBuffered) break;

          const next = await ownerIter.next();
          if (next.done) {
            iteratorDone = true;
            break;
          }
          const remainingAfterAwait = params.accountLimit - accountCohorts.length;
          if (
            windowAbort.signal.aborted ||
            params.signal?.aborted ||
            remainingAfterAwait <= 0
          ) {
            break;
          }
          queue.push(startOwnerTask(next.value));
        }
      } catch (err) {
        iteratorDone = true;
        if (!params.signal?.aborted && !windowAbort.signal.aborted && !iteratorError) {
          iteratorError = err;
        }
      } finally {
        settled = true;
        if (refillToken === token) {
          refillToken = null;
          refillPromise = null;
        }
      }
    })();
    if (!settled && refillToken === token) {
      refillPromise = p;
    }
    return p;
  };

  try {
    if (!windowAbort.signal.aborted) {
      await ensureRefill();
    }
    while (accountCohorts.length < params.accountLimit && !params.signal?.aborted) {
      if (queue.length === 0) {
        if (iteratorDone) break;
        await ensureRefill();
        if (queue.length === 0) {
          if (iteratorDone || windowAbort.signal.aborted || params.signal?.aborted) break;
          await ensureRefill();
          if (queue.length === 0) break;
        }
      }
      const head = queue.shift()!;
      const outcome = await head.settled;
      if (head.countsTowardNeeded) {
        head.countsTowardNeeded = false;
        potentiallyEligibleCount -= 1;
      }
      if (params.signal?.aborted) break;
      if (!outcome.ok) {
        throw outcome.error;
      }
      const scan = outcome.scan;

      scannedRows += scan.scannedRows;
      uniqueOwnersScanned += scan.uniqueOwnersScanned;
      currentEpoch = Math.max(currentEpoch, scan.currentEpoch);
      for (const s of scan.skips) {
        skips.push(s);
        skipsByReason[s.reason] = (skipsByReason[s.reason] ?? 0) + 1;
      }
      if (scan.eligible.length > 0) {
        eligible.push(...scan.eligible);
        accountCohorts.push({ owner: head.entry.owner, rawOwners: head.entry.rawOwners, scan });
      }
      const lastBlob = scan.eligible.at(-1);
      params.onProgress?.({
        stage: 'account_done',
        owner: head.entry.owner,
        scannedRows,
        uniqueOwnersScanned,
        eligibleBlobs: eligible.length,
        eligibleAccounts: accountCohorts.length,
        targetCount: params.accountLimit,
        skipsTotal: skips.length,
        skipsByReason: { ...skipsByReason },
        currentEpoch,
        ownersInFlight: [...activeOwners],
        ...(lastBlob
          ? {
              latestBlobId: lastBlob.blobId,
              latestNamespace: lastBlob.namespace,
              latestEndEpoch: lastBlob.sourceEndEpoch,
            }
          : {}),
      });
      if (accountCohorts.length >= params.accountLimit) break;
      void ensureRefill();
    }
    if (accountCohorts.length < params.accountLimit && iteratorError && !params.signal?.aborted) {
      throw iteratorError;
    }
  } finally {
    if (!windowAbort.signal.aborted) {
      windowAbort.abort(new Error('Account scan window closed'));
    }
    params.signal?.removeEventListener('abort', onOuterAbort);
    if (refillPromise) {
      await Promise.resolve(refillPromise).catch(() => {});
    }
    await Promise.allSettled(queue.map((t) => t.settled));
    await ownerIter.return?.(undefined).catch(() => {});
  }

  return {
    eligible,
    skips,
    scannedRows,
    uniqueOwnersScanned,
    currentEpoch,
    accountCohorts,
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
  trustedUploaders?: ReadonlySet<string>;
  mode?: RunMode;
  limit: number;
  renewalEpochs: number;
  maxEndEpoch: number | null;
  targetOwners?: string[];
  optOutOwners: ReadonlySet<string>;
  writers: WriterSpec[];
  workers: number;
  chainConcurrency: number;
  signal?: AbortSignal;
  onProgress?: (update: ScanProgressUpdate) => void;
}): Promise<PlanSummary> {
  const mode: RunMode = params.mode ?? 'blob';
  const [schedule, scan] = await Promise.all([
    params.chain.getEpochSchedule(),
    mode === 'account'
      ? scanEligibleAccounts({
          db: params.db,
          chain: params.chain,
          store: params.store,
          trustedUploaders: params.trustedUploaders,
          accountLimit: params.limit,
          renewalEpochs: params.renewalEpochs,
          maxEndEpoch: params.maxEndEpoch,
          targetOwners: params.targetOwners,
          optOutOwners: params.optOutOwners,
          signal: params.signal,
          onProgress: params.onProgress,
        })
      : scanEligibleCohort({
          db: params.db,
          chain: params.chain,
          store: params.store,
          trustedUploaders: params.trustedUploaders,
          limit: params.limit,
          renewalEpochs: params.renewalEpochs,
          maxEndEpoch: params.maxEndEpoch,
          targetOwners: params.targetOwners,
          optOutOwners: params.optOutOwners,
          signal: params.signal,
          onProgress: params.onProgress,
        }),
  ]);
  params.signal?.throwIfAborted();

  const skipsByReason: Record<string, number> = {};
  for (const s of scan.skips) {
    skipsByReason[s.reason] = (skipsByReason[s.reason] ?? 0) + 1;
  }

  const eligibleAccounts =
    'accountCohorts' in scan && Array.isArray(scan.accountCohorts)
      ? scan.accountCohorts.length
      : new Set(scan.eligible.map((e) => normalizeOwnerKey(e.owner))).size;

  const priceCache = new Map<string, bigint>();
  let totalWalFrost = 0n;
  let totalBytes = 0;
  let eligibleVectorEntries = 0;

  for (let idx = 0; idx < scan.eligible.length; idx++) {
    params.signal?.throwIfAborted();
    const item = scan.eligible[idx];
    totalBytes += item.estimatedBytes;
    eligibleVectorEntries += item.vectorEntryIds.length;
    const key = `${item.estimatedBytes}:${item.requestedEpochs}`;
    let cost = priceCache.get(key);
    let quotedOnChain = false;
    if (cost === undefined) {
      const quote = await params.chain.estimateStorageCost(item.estimatedBytes, item.requestedEpochs);
      cost = quote.totalCost;
      priceCache.set(key, cost);
      quotedOnChain = true;
    }
    totalWalFrost += cost;
    if (quotedOnChain || (idx + 1) % 25 === 0 || idx === scan.eligible.length - 1) {
      params.onProgress?.({
        stage: 'pricing',
        scannedRows: scan.scannedRows,
        uniqueOwnersScanned: scan.uniqueOwnersScanned,
        eligibleBlobs: scan.eligible.length,
        eligibleAccounts,
        targetCount: params.limit,
        skipsTotal: scan.skips.length,
        skipsByReason,
        currentEpoch: schedule.epoch,
        pricedBlobs: idx + 1,
        totalToPrice: scan.eligible.length,
        estimatedWal: (Number(totalWalFrost) / 1e9).toFixed(6),
        latestBlobId: item.blobId,
        latestNamespace: item.namespace,
        latestEndEpoch: item.sourceEndEpoch,
      });
    }
  }
  const eligibleUniqueBlobs = scan.eligible.length;
  const avgBytes = eligibleUniqueBlobs > 0 ? Math.round(totalBytes / eligibleUniqueBlobs) : 0;
  const totalSuiMist = DEFAULT_SUI_MIST_PER_RENEW * BigInt(eligibleUniqueBlobs);

  const effectiveParallelism = Math.max(1, Math.min(params.chainConcurrency, params.writers.length * 2));
  const itemsPerMinute = effectiveParallelism * 12;
  const estimatedMinutes =
    eligibleUniqueBlobs > 0 ? Math.round((eligibleUniqueBlobs / itemsPerMinute) * 10) / 10 : 0;

  return {
    mode,
    network: params.chain.network.network,
    currentEpoch: schedule.epoch,
    epochDurationMs: schedule.durationMs,
    renewalEpochs: params.renewalEpochs,
    maxEndEpoch: params.maxEndEpoch,
    targetCount: params.limit,
    targetOwnersCount: params.targetOwners?.length ?? 0,
    scannedRows: scan.scannedRows,
    eligibleAccounts,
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

export function recordScanSkips(
  store: RenewalStore,
  runId: string,
  skips: readonly CohortSkipItem[],
): void {
  for (const skip of skips) {
    store.recordSkip({
      runId,
      vectorEntryId: skip.vectorEntryId,
      owner: skip.owner,
      blobId: skip.blobId,
      reason: skip.reason,
      detail: skip.detail,
    });
  }
}

export type StageCandidateResult =
  | { status: 'staged'; memory: MemoryRecord; inserted: boolean; bytes: Uint8Array }
  | { status: 'unavailable'; httpStatus: number };

/**
 * Shared per-blob staging helper used by BOTH `prepareLiveCohort` (batch prepare)
 * and the blob-by-blob / account-by-account execution pipelines: fetches ciphertext
 * with retry/backoff, records `'unavailable'` skip on verified 404/410, reads source
 * metadata, writes local scratch ciphertext atomically, and seeds SQLite.
 */
export async function stageCandidateForBlob(params: {
  chain: ChainClient;
  store: RenewalStore;
  runId: string;
  cipherDir: string;
  candidate: EligibleBlobCandidate;
  writers: WriterSpec[];
  allocateSeq: () => number;
  retryOptions?: RetryOptions;
  signal?: AbortSignal;
}): Promise<StageCandidateResult> {
  const { candidate } = params;
  params.signal?.throwIfAborted();
  const fetched = await fetchBlobWithRetry(
    `${params.chain.network.walrusAggregatorUrl}/v1/blobs/${candidate.blobId}`,
    {
      ...params.retryOptions,
      signal: params.signal,
    },
  );
  params.signal?.throwIfAborted();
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
    return { status: 'unavailable', httpStatus: fetched.httpStatus };
  }

  const bytes = fetched.bytes;
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  const sourceMetadata = await params.chain.fetchBlobMetadata(candidate.sourceObjectId, {
    signal: params.signal,
  });
  params.signal?.throwIfAborted();

  const seq = params.allocateSeq();
  const writer = params.writers[seq % params.writers.length];

  // Write ciphertext atomically BEFORE recording the seeded row in SQLite.
  await atomicWriteFile(path.join(params.cipherDir, `${seq}.bin`), bytes);
  params.signal?.throwIfAborted();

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

  const memory = params.store.getMemory(params.runId, candidate.owner, candidate.blobId);
  if (!memory) {
    throw new Error(`Seeded memory ${candidate.owner}/${candidate.blobId} missing from SQLite store`);
  }
  return { status: 'staged', memory, inserted, bytes };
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

  recordScanSkips(params.store, params.runId, scan.skips);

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
            const staged = await stageCandidateForBlob({
              chain: params.chain,
              store: params.store,
              runId: params.runId,
              cipherDir,
              candidate,
              writers: params.writers,
              allocateSeq: () => nextSeq++,
              retryOptions: params.retryOptions,
              signal: prepAbort.signal,
            });
            if (prepAbort.signal.aborted || firstError) break;
            if (staged.status === 'unavailable') {
              unavailableNow += 1;
              continue;
            }

            if (staged.inserted) {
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
