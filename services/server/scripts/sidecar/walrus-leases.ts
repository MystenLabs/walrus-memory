/**
 * Shared Sui/Walrus Blob object listing, archival GraphQL creation provenance,
 * and max-end-epoch storage lease reduction.
 *
 * Zero external runtime dependencies so both `services/server/scripts` (Docker
 * build context = `services/server/`) and `tools/internal-renewal` import this single
 * source of truth directly without duplicated chain/provenance logic.
 */

export type RawBlobObj = {
  objectId: string;
  owner: unknown;
  rawBlobId: string | number | null;
  rawSize: string | number | null;
  deletable: boolean | null;
  certifiedEpoch?: unknown;
  storageEndEpoch: unknown;
  previousTransaction?: string | null;
  timestampMs?: string | null;
};

export type BlobCreationInfo = {
  digest: string;
  createdAt: string | null;
};

export type BlobCreationProvenance = {
  sender: string;
  createdAt: string | null;
};

export type BlobHistoryClient = {
  getTransaction(digest: string): Promise<any>;
  getCreationTransaction(objectId: string): Promise<string | BlobCreationInfo | null>;
};

export type BlobLease = {
  blobId: string;
  objectId: string;
  storageEndEpoch: number;
};

export type OwnedBlobListClient = {
  listOwnedObjects(input: {
    owner: string;
    type: string;
    include: { json: true; previousTransaction: true };
    cursor?: string;
    limit: number;
    signal?: AbortSignal;
  }): Promise<{ objects?: any[]; hasNextPage?: boolean; cursor?: string | null }>;
};

export type GraphqlQueryClient = {
  getTransaction(input: {
    digest: string;
    include: { effects: true; transaction: true };
  }): Promise<any>;
  query<T = any>(input: {
    query: string;
    variables: Record<string, unknown>;
    signal?: AbortSignal;
  }): Promise<{ data?: T; errors?: Array<{ message?: string }> }>;
};

export const CREATION_TRANSACTION_QUERY = `
query BlobCreationTransaction($objectId: SuiAddress!) {
  object(address: $objectId) {
    previousTransaction {
      digest
      effects { timestamp }
    }
    objectVersionsBefore(first: 1) {
      nodes {
        previousTransaction {
          digest
          effects { timestamp }
        }
      }
    }
  }
}`;

/** Canonical Sui address form (lowercase, 0x-prefixed, 64 hex digits), matching @mysten/sui/utils. */
function normalizeSuiAddressHex(value: string): string {
  let addr = value.toLowerCase();
  if (addr.startsWith('0x')) {
    addr = addr.slice(2);
  }
  return `0x${addr.padStart(64, '0')}`;
}

export function normalizedSuiAddressOrNull(value: unknown): string | null {
  if (typeof value !== 'string' || value.length === 0) return null;
  return normalizeSuiAddressHex(value);
}

export function ownerMatchesRecipient(recipient: unknown, owner: string): boolean {
  const target = normalizedSuiAddressOrNull(owner);
  if (target === null) return false;
  if (typeof recipient === 'string') return normalizedSuiAddressOrNull(recipient) === target;
  if (!recipient || typeof recipient !== 'object') return false;
  const r = recipient as Record<string, unknown>;
  return [r.AddressOwner, r.ObjectOwner, r.SingleOwner, r.owner, r.address].some(
    (candidate) => normalizedSuiAddressOrNull(candidate) === target,
  );
}

const MAX_U256 = (1n << 256n) - 1n;

/** Convert an on-chain U256 decimal blob_id into Walrus base64url (32-byte little-endian). */
export function blobIdFromU256(decimalStr: string): string {
  const bigInt = BigInt(decimalStr);
  if (bigInt < 0n || bigInt > MAX_U256) {
    throw new RangeError(`U256 blob_id out of range: ${decimalStr}`);
  }
  const hex = bigInt.toString(16).padStart(64, '0');
  const bytesLE = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    bytesLE[31 - i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return Buffer.from(bytesLE).toString('base64url');
}

/**
 * blob_id from chain is a big integer (U256); convert to base64url
 * (little-endian) — the form Walrus aggregators expect.
 */
export function blobIdFromRaw(rawBlobId: string | number | null | undefined): string | null {
  if (!rawBlobId) return null;
  let blobIdStr = String(rawBlobId);
  if (/^\d+$/.test(blobIdStr) && blobIdStr.length > 20) {
    try {
      blobIdStr = blobIdFromU256(blobIdStr);
    } catch {
      // Keep as-is if conversion fails.
    }
  }
  return blobIdStr;
}

export function chainBlobIdFromRaw(rawBlobId: string | number | null | undefined): string | null {
  if (rawBlobId === null || rawBlobId === undefined || rawBlobId === '') return null;
  const value = String(rawBlobId);
  return /^\d+$/.test(value) ? blobIdFromU256(value) : blobIdFromRaw(value);
}

export function blobIdMatchesRequested(
  rawBlobId: string | number | null | undefined,
  requestedBlobIds?: ReadonlySet<string>,
): boolean {
  if (!requestedBlobIds) return true;
  const blobId = blobIdFromRaw(rawBlobId);
  return blobId !== null && requestedBlobIds.has(blobId);
}

export function strictWalrusEpoch(value: unknown, field: string): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > 0xffff_ffff) {
    throw new Error(`[query-blobs] ${field} must be a u32`);
  }
  return value;
}

export function parseIsoTimestampOrNull(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  const parsedMs = Date.parse(trimmed);
  if (!Number.isFinite(parsedMs)) return null;
  return new Date(parsedMs).toISOString();
}

function finalizedTransaction(response: any): any | null {
  if (response?.$kind === 'Transaction') return response.Transaction ?? null;
  return response?.effects && response?.transaction ? response : null;
}

function normalizeCreationInfo(raw: string | BlobCreationInfo | null): BlobCreationInfo | null {
  if (typeof raw === 'string') {
    return raw.length > 0 ? { digest: raw, createdAt: null } : null;
  }
  if (raw && typeof raw.digest === 'string' && raw.digest.length > 0) {
    return {
      digest: raw.digest,
      createdAt: parseIsoTimestampOrNull(raw.createdAt),
    };
  }
  return null;
}

/**
 * Resolve the immutable UID-creation transaction through archival GraphQL and
 * return its verified sender plus checkpoint execution timestamp (`effects.timestamp`).
 */
export async function findBlobCreationProvenance(
  blob: Pick<RawBlobObj, 'objectId' | 'previousTransaction'>,
  client: BlobHistoryClient,
): Promise<BlobCreationProvenance | null> {
  const info = normalizeCreationInfo(await client.getCreationTransaction(blob.objectId));
  if (!info) return null;
  const transaction = finalizedTransaction(await client.getTransaction(info.digest));
  const succeeded =
    transaction?.status?.success === true || transaction?.effects?.status?.success === true;
  if (!succeeded) return null;
  const created = transaction.effects?.changedObjects?.find(
    (object: any) =>
      normalizedSuiAddressOrNull(object?.objectId) === normalizedSuiAddressOrNull(blob.objectId) &&
      object?.idOperation === 'Created',
  );
  if (!created) return null;
  const sender = normalizedSuiAddressOrNull(transaction.transaction?.sender);
  if (!sender) return null;
  return { sender, createdAt: info.createdAt };
}

export async function findBlobCreationSender(
  blob: Pick<RawBlobObj, 'objectId' | 'previousTransaction'>,
  client: BlobHistoryClient,
): Promise<string | null> {
  return (await findBlobCreationProvenance(blob, client))?.sender ?? null;
}

export async function trustedBlobCandidate(
  blob: Pick<RawBlobObj, 'objectId' | 'owner' | 'previousTransaction'>,
  recipient: string,
  trustedUploaders: ReadonlySet<string>,
  client: BlobHistoryClient,
): Promise<{ trusted: boolean; reason: 'trusted' | 'owner' | 'provenance'; uploader: string | null }> {
  if (!ownerMatchesRecipient(blob.owner, recipient)) {
    return { trusted: false, reason: 'owner', uploader: null };
  }
  const uploader = await findBlobCreationSender(blob, client);
  return uploader && trustedUploaders.has(uploader)
    ? { trusted: true, reason: 'trusted', uploader }
    : { trusted: false, reason: 'provenance', uploader };
}

export function createGraphqlBlobHistoryClient(
  graphqlClient: GraphqlQueryClient,
  runRetry: <T>(label: string, fn: () => Promise<T>) => Promise<T> = (_label, fn) => fn(),
  options: {
    signal?: AbortSignal;
    txCache?: Map<string, Promise<any>>;
  } = {},
): BlobHistoryClient {
  return {
    getTransaction: async (digest) => {
      const fetchOnce = async () =>
        runRetry(`[query-blobs] archival transaction ${digest}`, () =>
          graphqlClient.getTransaction({
            digest,
            include: { effects: true, transaction: true },
          }),
        );

      if (!options.txCache) {
        return fetchOnce();
      }
      const existing = options.txCache.get(digest);
      if (existing) return existing;
      const promise = fetchOnce().catch((error) => {
        if (options.txCache?.get(digest) === promise) {
          options.txCache.delete(digest);
        }
        throw error;
      });
      options.txCache.set(digest, promise);
      return promise;
    },
    getCreationTransaction: async (objectId) => {
      const result: any = await runRetry(`[query-blobs] creation version ${objectId}`, () =>
        graphqlClient.query({
          query: CREATION_TRANSACTION_QUERY,
          variables: { objectId },
          ...(options.signal ? { signal: options.signal } : {}),
        }),
      );
      if (Array.isArray(result?.errors) && result.errors.length > 0) {
        throw new Error(
          `archival GraphQL lookup failed: ${result.errors[0]?.message ?? 'unknown error'}`,
        );
      }
      const object = result?.data?.object;
      if (!object) return null;
      const creationVersion = object.objectVersionsBefore?.nodes?.[0] ?? object;
      const digest = creationVersion?.previousTransaction?.digest;
      if (typeof digest !== 'string' || digest.length === 0) return null;
      return {
        digest,
        createdAt: parseIsoTimestampOrNull(creationVersion?.previousTransaction?.effects?.timestamp),
      };
    },
  };
}

/**
 * Bounded LRU cache of immutable Blob creation provenance keyed by objectId.
 * Null/error results are never cached so transient archive-node lag is retried.
 */
export class BlobProvenanceCache {
  private readonly entries = new Map<string, BlobCreationProvenance>();

  constructor(private readonly maxEntries = 10_000) {}

  clear(): void {
    this.entries.clear();
  }

  set(objectId: string, entry: BlobCreationProvenance): void {
    const existing = this.entries.get(objectId);
    const merged: BlobCreationProvenance = {
      sender: entry.sender,
      createdAt: entry.createdAt ?? existing?.createdAt ?? null,
    };
    this.entries.delete(objectId);
    this.entries.set(objectId, merged);
    if (this.entries.size > this.maxEntries) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey !== undefined) this.entries.delete(oldestKey);
    }
  }

  async resolve(
    blob: Pick<RawBlobObj, 'objectId' | 'previousTransaction'>,
    client: BlobHistoryClient,
  ): Promise<BlobCreationProvenance | null> {
    const cached = this.entries.get(blob.objectId);
    if (cached) {
      this.entries.delete(blob.objectId);
      this.entries.set(blob.objectId, cached);
      return cached;
    }
    const provenance = await findBlobCreationProvenance(blob, client);
    if (provenance) {
      this.set(blob.objectId, provenance);
    }
    return provenance;
  }
}

function abortErrorFromSignal(signal: AbortSignal, fallbackMessage: string): Error {
  return signal.reason instanceof Error ? signal.reason : new Error(fallbackMessage);
}

async function mapConcurrentBounded<T, R>(
  items: readonly T[],
  limit: number,
  fn: (item: T, index: number, signal?: AbortSignal) => Promise<R>,
  signal?: AbortSignal,
): Promise<R[]> {
  if (signal?.aborted) {
    throw abortErrorFromSignal(signal, 'Concurrent map aborted');
  }
  if (items.length === 0) return [];

  const innerAbort = new AbortController();
  const onOuterAbort = () => {
    if (!innerAbort.signal.aborted) {
      innerAbort.abort(signal?.reason);
    }
  };
  signal?.addEventListener('abort', onOuterAbort, { once: true });

  const results = new Array<R>(items.length);
  let next = 0;
  let firstError: unknown = null;
  let hasError = false;

  async function worker(): Promise<void> {
    while (!innerAbort.signal.aborted && !hasError) {
      const i = next++;
      if (i >= items.length) break;
      try {
        results[i] = await fn(items[i], i, innerAbort.signal);
      } catch (error: unknown) {
        if (!hasError) {
          hasError = true;
          firstError = error;
          if (!innerAbort.signal.aborted) {
            innerAbort.abort(error);
          }
        }
        break;
      }
    }
  }

  try {
    await Promise.all(
      Array.from({ length: Math.min(Math.max(1, limit), items.length) }, () => worker()),
    );
  } finally {
    signal?.removeEventListener('abort', onOuterAbort);
  }

  if (signal?.aborted) {
    throw abortErrorFromSignal(signal, 'Concurrent map aborted');
  }
  if (hasError) {
    throw firstError;
  }
  return results;
}

export async function listOwnedBlobObjects(params: {
  client: OwnedBlobListClient;
  owner: string;
  blobType: string;
  cap: number;
  pageSize?: number;
  requestedBlobIds?: ReadonlySet<string>;
  requireCertifiedDeletable?: boolean;
  runRetry?: <T>(label: string, fn: () => Promise<T>) => Promise<T>;
  signal?: AbortSignal;
}): Promise<RawBlobObj[]> {
  const runRetry = params.runRetry ?? ((_label, fn) => fn());
  const pageLimit = Math.max(1, Math.min(1_000, Math.floor(params.pageSize ?? 50)));
  const out: RawBlobObj[] = [];
  let cursor: string | null = null;

  while (out.length < params.cap) {
    if (params.signal?.aborted) {
      throw abortErrorFromSignal(params.signal, 'Owned Blob listing aborted');
    }
    const page = await runRetry('[query-blobs] listOwnedObjects', () =>
      params.client.listOwnedObjects({
        owner: params.owner,
        type: params.blobType,
        include: { json: true, previousTransaction: true },
        cursor: cursor ?? undefined,
        limit: pageLimit,
        ...(params.signal ? { signal: params.signal } : {}),
      }),
    );

    for (const obj of page?.objects ?? []) {
      if (typeof obj?.objectId !== 'string') continue;
      const json = obj.json;
      const deletable = typeof json?.deletable === 'boolean' ? json.deletable : null;
      const certifiedEpoch = json?.certified_epoch ?? json?.certifiedEpoch ?? null;
      if (params.requireCertifiedDeletable) {
        if (!json || deletable !== true || certifiedEpoch === null || certifiedEpoch === undefined) {
          continue;
        }
      }
      const rawBlobId = json?.blob_id ?? json?.blobId ?? null;
      if (params.requestedBlobIds) {
        let parsedBlobId: string | null = null;
        try {
          parsedBlobId = chainBlobIdFromRaw(rawBlobId);
        } catch {
          parsedBlobId = null;
        }
        if (!parsedBlobId || !params.requestedBlobIds.has(parsedBlobId)) {
          continue;
        }
      }
      out.push({
        objectId: obj.objectId,
        owner: obj.owner,
        rawBlobId,
        rawSize: json?.size ?? null,
        deletable,
        certifiedEpoch,
        storageEndEpoch: json?.storage?.end_epoch ?? json?.storage?.fields?.end_epoch,
        previousTransaction: obj.previousTransaction,
      });
      if (out.length >= params.cap) break;
    }

    if (!page?.hasNextPage || !page?.cursor) break;
    cursor = page.cursor;
  }

  return out;
}

export async function filterTrustedBlobList<
  T extends Pick<RawBlobObj, 'objectId' | 'owner' | 'previousTransaction'>,
>(params: {
  candidates: readonly T[];
  recipient: string;
  trustedUploaders: ReadonlySet<string>;
  creationProvenance: (
    blob: T,
    signal?: AbortSignal,
  ) => Promise<string | BlobCreationProvenance | null>;
  concurrency?: number;
  signal?: AbortSignal;
  wrapError?: (blob: T, error: unknown) => unknown;
  onExcluded?: (
    excluded: Array<{ blob: T; reason: 'owner' | 'provenance'; uploader: string | null }>,
  ) => void;
}): Promise<Array<T & { createdAt?: string | null }>> {
  const provenance = await mapConcurrentBounded(
    params.candidates,
    params.concurrency ?? 2,
    async (blob, _index, workerSignal) => {
      try {
        if (!ownerMatchesRecipient(blob.owner, params.recipient)) {
          return {
            blob,
            createdAt: null as string | null,
            result: { trusted: false as const, reason: 'owner' as const, uploader: null as string | null },
          };
        }
        const raw = await params.creationProvenance(blob, workerSignal);
        const uploader = typeof raw === 'string' ? raw : (raw?.sender ?? null);
        const createdAt = typeof raw === 'string' ? null : (raw?.createdAt ?? null);
        const result =
          uploader && params.trustedUploaders.has(uploader)
            ? { trusted: true as const, reason: 'trusted' as const, uploader }
            : { trusted: false as const, reason: 'provenance' as const, uploader };
        return { blob, createdAt, result };
      } catch (error: unknown) {
        if (params.wrapError) {
          throw params.wrapError(blob, error);
        }
        const msg = error instanceof Error ? error.message : String(error);
        throw new Error(`unable to verify creation provenance for ${blob.objectId}: ${msg}`, {
          cause: error,
        });
      }
    },
    params.signal,
  );
  const excluded = provenance.filter(({ result }) => !result.trusted);
  if (excluded.length > 0 && params.onExcluded) {
    params.onExcluded(
      excluded.map(({ blob, result }) => ({
        blob,
        reason: result.reason as 'owner' | 'provenance',
        uploader: result.uploader,
      })),
    );
  }
  return provenance
    .filter(({ result }) => result.trusted)
    .map(({ blob, createdAt }) => (createdAt !== null ? { ...blob, createdAt } : blob));
}

/**
 * Reduce duplicate lease candidates for the same blobId by taking the entry
 * with the maximum storageEndEpoch (never last-wins).
 */
export function reduceBlobLeases(
  blobs: Iterable<{ blobId: string; objectId: string; storageEndEpoch: number }>,
): Map<string, BlobLease> {
  const map = new Map<string, BlobLease>();
  for (const entry of blobs) {
    if (!entry?.blobId || !entry?.objectId) continue;
    const endEpoch = Number(entry.storageEndEpoch);
    if (!Number.isInteger(endEpoch) || endEpoch < 0) continue;
    const prev = map.get(entry.blobId);
    if (!prev || endEpoch > prev.storageEndEpoch) {
      const normalizedObjectId = /^0x[0-9a-fA-F]{1,64}$/.test(entry.objectId)
        ? normalizeSuiAddressHex(entry.objectId)
        : entry.objectId;
      map.set(entry.blobId, {
        blobId: entry.blobId,
        objectId: normalizedObjectId,
        storageEndEpoch: endEpoch,
      });
    }
  }
  return map;
}

function normalizeStorageEndEpoch(value: unknown): unknown {
  return typeof value === 'string' && /^\d+$/.test(value) ? Number(value) : value;
}

function parseLeaseFields(obj: RawBlobObj, ignoreMalformed: boolean): BlobLease | null {
  let blobId: string | null;
  try {
    blobId = chainBlobIdFromRaw(obj.rawBlobId);
  } catch (error) {
    if (ignoreMalformed) return null;
    throw error;
  }
  if (!blobId) {
    if (ignoreMalformed) return null;
    throw new Error(`[query-blobs] Blob ${obj.objectId} blob_id is missing or invalid`);
  }
  const normalizedEpoch = normalizeStorageEndEpoch(obj.storageEndEpoch);
  let storageEndEpoch: number;
  try {
    storageEndEpoch = strictWalrusEpoch(normalizedEpoch, `Blob ${obj.objectId} storage end epoch`);
  } catch (error) {
    if (ignoreMalformed) return null;
    throw error;
  }
  return {
    blobId,
    objectId: obj.objectId,
    storageEndEpoch,
  };
}

/**
 * Direct on-chain owner Blob lease lookup: lists owner `Blob` objects (optionally
 * filtered to `blobIds` and/or certified deletable Blobs), verifies archival GraphQL
 * creation provenance against `trustedUploaders`, reduces duplicate leases by max
 * `storageEndEpoch`, and reads the current Walrus epoch.
 *
 * When `minStorageEndEpoch` is set, objects with `storageEndEpoch >= minStorageEndEpoch`
 * are verified first; expired objects (`storageEndEpoch < minStorageEndEpoch`) whose
 * `blobId` already has a verified active lease skip provenance checks, while expired-only
 * candidates still undergo `trustedUploaders` provenance verification before populating
 * `expiredMaxEndEpochByBlobId`.
 */
export async function queryTrustedOwnerBlobLeases(params: {
  suiClient: OwnedBlobListClient;
  historyClient?: BlobHistoryClient;
  historyClientForSignal?: (signal?: AbortSignal) => BlobHistoryClient;
  provenanceCache: BlobProvenanceCache;
  getCurrentEpoch: () => Promise<number>;
  walrusPackageId: string;
  owner: string;
  blobIds?: readonly string[];
  trustedUploaders?: ReadonlySet<string> | null;
  requireCertifiedDeletable?: boolean;
  ignoreMalformed?: boolean;
  minStorageEndEpoch?: number;
  pageSize?: number;
  concurrency?: number;
  wrapError?: (blob: RawBlobObj, error: unknown) => unknown;
  runRetry?: <T>(label: string, fn: () => Promise<T>) => Promise<T>;
  signal?: AbortSignal;
}): Promise<{
  leasesByBlobId: Map<string, BlobLease>;
  currentEpoch: number;
  expiredMaxEndEpochByBlobId?: Map<string, number>;
}> {
  if (params.signal?.aborted) {
    throw abortErrorFromSignal(params.signal, 'Owner Blob lease lookup aborted');
  }
  const normOwner = normalizeSuiAddressHex(params.owner);
  const requested =
    params.blobIds !== undefined ? new Set(params.blobIds.filter(Boolean)) : undefined;
  if (requested && requested.size === 0) {
    const currentEpoch = strictWalrusEpoch(await params.getCurrentEpoch(), 'current Walrus epoch');
    return { leasesByBlobId: new Map(), currentEpoch };
  }

  const blobType = `${normalizeSuiAddressHex(params.walrusPackageId)}::blob::Blob`;
  const rawCandidates = await listOwnedBlobObjects({
    client: params.suiClient,
    owner: normOwner,
    blobType,
    cap: Infinity,
    pageSize: params.pageSize,
    requestedBlobIds: requested,
    requireCertifiedDeletable: params.requireCertifiedDeletable,
    runRetry: params.runRetry,
    signal: params.signal,
  });

  type ParsedCandidate = RawBlobObj & { parsedLease: BlobLease };
  const activeCandidates: ParsedCandidate[] = [];
  const expiredCandidates: ParsedCandidate[] = [];
  const ignoreMalformed = Boolean(params.ignoreMalformed);
  for (const obj of rawCandidates) {
    const parsedLease = parseLeaseFields(obj, ignoreMalformed);
    if (!parsedLease) continue;
    if (
      params.minStorageEndEpoch !== undefined &&
      parsedLease.storageEndEpoch < params.minStorageEndEpoch
    ) {
      expiredCandidates.push({ ...obj, parsedLease });
      continue;
    }
    activeCandidates.push({ ...obj, parsedLease });
  }

  const normalizedTrusted = params.trustedUploaders
    ? new Set([...params.trustedUploaders].map((addr) => normalizeSuiAddressHex(addr)))
    : null;

  const verifyCandidates = async (candidates: ParsedCandidate[]): Promise<ParsedCandidate[]> => {
    if (candidates.length === 0) return [];
    if (normalizedTrusted) {
      return filterTrustedBlobList<ParsedCandidate>({
        candidates,
        recipient: normOwner,
        trustedUploaders: normalizedTrusted,
        concurrency: params.concurrency ?? 8,
        signal: params.signal,
        wrapError: params.wrapError,
        creationProvenance: (blob, workerSignal) => {
          const client = params.historyClientForSignal
            ? params.historyClientForSignal(workerSignal)
            : params.historyClient;
          if (!client) {
            throw new Error('queryTrustedOwnerBlobLeases requires historyClient when trustedUploaders is set');
          }
          return params.provenanceCache.resolve(blob, client);
        },
      });
    }
    return candidates.filter((obj) => ownerMatchesRecipient(obj.owner, normOwner));
  };

  const verifiedActive = await verifyCandidates(activeCandidates);
  const leasesByBlobId = reduceBlobLeases(verifiedActive.map((obj) => obj.parsedLease));

  let expiredMaxEndEpochByBlobId: Map<string, number> | undefined;
  if (params.minStorageEndEpoch !== undefined && expiredCandidates.length > 0) {
    const expiredOnlyCandidates = expiredCandidates.filter(
      (obj) => !leasesByBlobId.has(obj.parsedLease.blobId),
    );
    if (expiredOnlyCandidates.length > 0) {
      const verifiedExpired = await verifyCandidates(expiredOnlyCandidates);
      if (verifiedExpired.length > 0) {
        expiredMaxEndEpochByBlobId = new Map<string, number>();
        for (const obj of verifiedExpired) {
          const prevEnd = expiredMaxEndEpochByBlobId.get(obj.parsedLease.blobId);
          if (prevEnd === undefined || obj.parsedLease.storageEndEpoch > prevEnd) {
            expiredMaxEndEpochByBlobId.set(obj.parsedLease.blobId, obj.parsedLease.storageEndEpoch);
          }
        }
      }
    }
  }

  if (params.signal?.aborted) {
    throw abortErrorFromSignal(params.signal, 'Owner Blob lease lookup aborted');
  }
  const currentEpoch = strictWalrusEpoch(await params.getCurrentEpoch(), 'current Walrus epoch');
  return {
    leasesByBlobId,
    currentEpoch,
    ...(expiredMaxEndEpochByBlobId && expiredMaxEndEpochByBlobId.size > 0
      ? { expiredMaxEndEpochByBlobId }
      : {}),
  };
}
