import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { bcs } from '@mysten/sui/bcs';
import { SuiGraphQLClient } from '@mysten/sui/graphql';
import { SuiGrpcClient } from '@mysten/sui/grpc';
import {
  SUI_ADDRESS_LENGTH,
  deriveDynamicFieldID,
  normalizeStructTag,
  normalizeSuiAddress,
} from '@mysten/sui/utils';
import { WalrusClient, blobIdFromInt } from '@mysten/walrus';
import {
  BlobProvenanceCache,
  createGraphqlBlobHistoryClient,
  queryTrustedOwnerBlobLeases,
  reduceBlobLeases,
  type BlobLease,
} from '../../../services/server/scripts/sidecar/walrus-leases.js';
import type { NetworkConfig } from './network.js';
import { SUI_COIN_TYPE, isForbiddenFetchUrl } from './network.js';
import {
  Semaphore,
  SystemicRunError,
  cleanError,
  isConfirmedNotFoundError,
  isDefaultRetryableError,
  isRateLimitError,
  isRetryableHttpStatus,
  sleepWithSignal,
  withBackoffRetry,
} from './retry.js';
import type { BalanceReader } from './writers.js';

const WALRUS_CLIENT_MAX_AGE_MS = 60_000;
const STATE_CACHE_TTL_MS = 30_000;
const BALANCE_CACHE_TTL_MS = 5_000;
const LIST_COINS_CACHE_TTL_MS = 30_000;
const DEFAULT_RPC_READ_CONCURRENCY = 8;
const RPC_READ_TIMEOUT_MS = 30_000;
const RPC_EXEC_TIMEOUT_MS = 60_000;
const RECONCILE_NOT_FOUND_CONFIRM_ATTEMPTS = 3;
const RECONCILE_NOT_FOUND_CONFIRM_DELAY_MS = 500;

function makeRpcAbortError(label: string, signal: AbortSignal): Error {
  const reason = signal.reason;
  if (reason instanceof Error) return reason;
  const err = new Error(typeof reason === 'string' && reason ? reason : `${label} aborted`);
  err.name = 'AbortError';
  return err;
}

export async function runAbortableRpc<T>(
  label: string,
  timeoutMs: number,
  outerSignal: AbortSignal | undefined,
  fn: (signal: AbortSignal) => Promise<T>,
): Promise<T> {
  if (outerSignal?.aborted) {
    throw makeRpcAbortError(label, outerSignal);
  }
  const ac = new AbortController();
  let timer: NodeJS.Timeout | undefined;
  let onOuterAbort: (() => void) | undefined;
  try {
    const promise = fn(ac.signal);
    // Prevent unhandled rejections if timeout or abort wins before the underlying RPC settles.
    promise.catch(() => {});
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          const err = new Error(`${label} timed out after ${timeoutMs}ms`);
          err.name = 'TimeoutError';
          ac.abort(err);
          reject(err);
        }, timeoutMs);
        if (outerSignal) {
          onOuterAbort = () => {
            const err = makeRpcAbortError(label, outerSignal);
            ac.abort(err);
            reject(err);
          };
          outerSignal.addEventListener('abort', onOuterAbort, { once: true });
        }
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
    if (outerSignal && onOuterAbort) outerSignal.removeEventListener('abort', onOuterAbort);
  }
}

export function withRpcTimeout<T>(
  label: string,
  promise: Promise<T>,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<T> {
  promise.catch(() => {});
  return runAbortableRpc(label, timeoutMs, signal, () => promise);
}

const WALRUS_METADATA_BCS = bcs.struct('Metadata', {
  metadata: bcs.map(bcs.string(), bcs.string()),
});

const METADATA_FIELD_NAME_GRPC = {
  type: 'vector<u8>',
  bcs: bcs
    .vector(bcs.u8())
    .serialize(Array.from(Buffer.from('metadata')))
    .toBytes(),
};

export interface EpochSchedule {
  epoch: number;
  durationMs: number;
  observedAt: Date;
}

export type OwnerLease = BlobLease;
export { reduceBlobLeases };

export interface OwnerLeaseResponse {
  leasesByBlobId: Map<string, OwnerLease>;
  currentEpoch: number | null;
  expiredMaxEndEpochByBlobId?: Map<string, number>;
}

export interface RelayerConfig {
  network: string;
  trustedBlobUploaderAddresses: string[];
  suiGrpcUrl?: string;
}

export interface StoragePriceQuote {
  storageCost: bigint;
  writeCost: bigint;
  totalCost: bigint;
}

export interface OwnerLeaseProgress {
  owner: string;
  stage: 'objects_page' | 'provenance';
  pages: number;
  objectsSeen: number;
  provenanceChecked: number;
}

export interface ChainClient extends BalanceReader {
  readonly network: NetworkConfig;
  readonly sui: SuiGrpcClient;
  getWalrusClient(): WalrusClient;
  invalidateWalrusClient(): void;
  getChainIdentifier(): Promise<string>;
  getGraphqlChainIdentifier?(signal?: AbortSignal): Promise<string>;
  getCurrentSuiEpoch(): Promise<bigint>;
  getEpochSchedule(): Promise<EpochSchedule>;
  getSystemState(): Promise<{ epoch: number; numShards: number }>;
  estimateStorageCost(sizeBytes: number, epochs: number): Promise<StoragePriceQuote>;
  getObject(objectId: string, options?: { retryNotFound?: boolean; signal?: AbortSignal }): Promise<any>;
  getObjectsBatch?(
    objectIds: string[],
    options?: { signal?: AbortSignal },
  ): Promise<Map<string, any | Error>>;
  fetchBlobMetadata(
    objectId: string,
    options?: { retryNotFound?: boolean; signal?: AbortSignal },
  ): Promise<Record<string, string>>;
  fetchBlobMetadataBatch?(
    objectIds: string[],
    options?: { signal?: AbortSignal },
  ): Promise<Map<string, Record<string, string> | Error>>;
  getWriterBalances(addresses: string[]): Promise<Record<string, { suiMist: string; walFrost: string }>>;
  getTransactionOrNull(
    digest: string,
    options?: { signal?: AbortSignal; confirmNotFoundAttempts?: number; confirmNotFoundDelayMs?: number },
  ): Promise<any | null>;
  executeTransaction(bytes: Uint8Array, signature: string, sender?: string): Promise<any>;
  waitForTransaction(digest: string): Promise<any>;
  checkRelayerConfig(relayerBaseUrl: string, writerAddresses: string[]): Promise<RelayerConfig>;
  listOwnerLeases(params: {
    owner: string;
    blobIds?: readonly string[];
    minStorageEndEpoch?: number;
    trustedUploaders?: ReadonlySet<string>;
    signal?: AbortSignal;
    onProgress?: (progress: OwnerLeaseProgress) => void;
  }): Promise<OwnerLeaseResponse>;
}

/**
 * Deterministic one-epoch `ValidDuring` expiration required by Sui for
 * address-balance gas (`gasPayment = []`) and `FundsWithdrawal` inputs.
 */
export function addressBalanceExpiration(
  epoch: bigint,
  transactionKind: Uint8Array,
  chainId: string,
  rebuild = '',
) {
  const hash = createHash('sha256').update(transactionKind);
  if (rebuild) hash.update(rebuild);
  const bounded = String(epoch);
  return {
    ValidDuring: {
      minEpoch: bounded,
      maxEpoch: bounded,
      minTimestamp: null,
      maxTimestamp: null,
      chain: chainId,
      nonce: hash.digest().readUInt32BE(0),
    },
  } as const;
}

export function extractAddressOwner(object: any): string | null {
  const raw = object?.owner?.AddressOwner ?? object?.owner?.address ?? null;
  return typeof raw === 'string' && raw.length > 0 ? normalizeSuiAddress(raw) : null;
}

export function extractBlobEndEpoch(object: any): number {
  const value = object?.json?.storage?.fields?.end_epoch ?? object?.json?.storage?.end_epoch;
  assert.ok(value !== undefined && value !== null, 'Blob storage.end_epoch missing');
  const num = Number(value);
  assert.ok(Number.isInteger(num) && num >= 0, `Invalid Blob end_epoch: ${String(value)}`);
  return num;
}

export function extractBlobId(object: any): string {
  const raw = object?.json?.blob_id ?? object?.json?.blobId;
  assert.ok(raw !== undefined && raw !== null, 'Blob blob_id missing');
  const str = String(raw);
  return /^\d+$/.test(str) ? blobIdFromInt(BigInt(str)) : str;
}

export function assertValidBlobObject(
  object: any,
  expected: {
    objectId: string;
    owner: string;
    size: number;
    blobId: string;
    walrusPackageId: string;
  },
  currentEpoch: number,
): number {
  const json = object?.json;
  assert.ok(json, `Blob ${expected.objectId} has no JSON fields`);
  const actualType = String(object.objectType ?? object.type ?? '');
  const expectedType = normalizeStructTag(`${expected.walrusPackageId}::blob::Blob`);
  assert.equal(
    normalizeStructTag(actualType),
    expectedType,
    `Object ${expected.objectId} is not ${expectedType} (got ${actualType})`,
  );
  assert.equal(extractBlobId(object), expected.blobId, `Blob ${expected.objectId} blobId mismatch`);
  assert.equal(String(json.size), String(expected.size), `Blob ${expected.objectId} size mismatch`);
  assert.equal(json.deletable, true, `Blob ${expected.objectId} must be deletable`);
  assert.ok(
    json.certified_epoch !== null && json.certified_epoch !== undefined,
    `Blob ${expected.objectId} is not certified`,
  );
  assert.equal(
    extractAddressOwner(object),
    normalizeSuiAddress(expected.owner),
    `Blob ${expected.objectId} owner mismatch`,
  );
  const endEpoch = extractBlobEndEpoch(object);
  assert.ok(
    endEpoch > currentEpoch,
    `Blob ${expected.objectId} expired at epoch ${endEpoch} (current ${currentEpoch})`,
  );
  return endEpoch;
}

export function computeExpiryDate(endEpoch: number, schedule: EpochSchedule): Date {
  return new Date(
    schedule.observedAt.getTime() + Math.max(0, endEpoch - schedule.epoch) * schedule.durationMs,
  );
}

/**
 * Fail-closed verification that the relayer's public `GET /config` reports the
 * expected network AND includes every renewal writer address in
 * `trustedBlobUploaderAddresses` so `/api/restore` and expiry sweeps trust
 * renewed Blobs. Returns the canonicalized trusted uploader address set.
 */
export function assertRelayerProvenance(
  config: RelayerConfig,
  expected: NetworkConfig,
  writerAddresses: string[],
): Set<string> {
  if (config.network !== expected.network) {
    throw new Error(
      `Relayer /config network=${JSON.stringify(config.network)} does not match --network ${expected.network}`,
    );
  }
  if (config.suiGrpcUrl !== undefined) {
    const trimmedGrpcUrl = config.suiGrpcUrl.trim();
    if (trimmedGrpcUrl.length > 0 && isForbiddenFetchUrl(trimmedGrpcUrl, expected.network)) {
      throw new Error(
        `Relayer /config suiGrpcUrl=${JSON.stringify(config.suiGrpcUrl)} conflicts with --network ${expected.network}`,
      );
    }
  }
  if (!Array.isArray(config.trustedBlobUploaderAddresses) || config.trustedBlobUploaderAddresses.length === 0) {
    throw new Error(
      `Relayer /config returned empty trustedBlobUploaderAddresses; deploy a relayer that exposes trustedBlobUploaderAddresses before running.`,
    );
  }
  const trusted = new Set<string>();
  for (const rawAddr of config.trustedBlobUploaderAddresses) {
    const trimmed = String(rawAddr ?? '').trim();
    if (!/^0x[0-9a-fA-F]{1,64}$/.test(trimmed)) {
      throw new Error(
        `Relayer /config contains invalid Sui address in trustedBlobUploaderAddresses: ${JSON.stringify(rawAddr)}`,
      );
    }
    trusted.add(normalizeSuiAddress(trimmed));
  }
  const untrusted = writerAddresses
    .map((addr) => normalizeSuiAddress(addr))
    .filter((addr) => !trusted.has(addr));
  if (untrusted.length > 0) {
    throw new Error(
      `Renewal writer address(es) not registered in relayer trustedBlobUploaderAddresses (TRUSTED_BLOB_UPLOADER_ADDRESSES): ${untrusted.join(', ')}. ` +
        `Blobs created by unregistered writers are rejected by /api/restore and ignored by the expiry sweep. ` +
        `Register these writers via TRUSTED_BLOB_UPLOADER_ADDRESSES on the relayer first (or pass --skip-provenance-check only for non-production tests).`,
    );
  }
  return trusted;
}

/**
 * Per-key generation-guarded TTL + in-flight deduplication cache.
 * Single-key and prefix invalidations only bump the affected keys so one writer's spend
 * never discards another writer's concurrent balance fill, while global invalidation bumps
 * `globalGen` across all entries.
 */
class TtlDedupCache<V> {
  private globalGen = 0;
  private readonly keyGens = new Map<string, number>();
  private readonly entries = new Map<string, { value: V; expiresAtMs: number }>();
  private readonly inFlight = new Map<string, Promise<V>>();

  getOrLoad(
    key: string,
    ttlMs: number,
    loader: () => Promise<V>,
    signal?: AbortSignal,
  ): Promise<V> {
    const useCache = !signal && ttlMs > 0;
    if (useCache) {
      const cached = this.entries.get(key);
      if (cached && Date.now() < cached.expiresAtMs) {
        return Promise.resolve(cached.value);
      }
      const existing = this.inFlight.get(key);
      if (existing) return existing;
    }

    const myGlobalGen = this.globalGen;
    const myKeyGen = this.keyGens.get(key) ?? 0;
    const req = loader()
      .then((value) => {
        if (
          useCache &&
          this.globalGen === myGlobalGen &&
          (this.keyGens.get(key) ?? 0) === myKeyGen
        ) {
          this.entries.set(key, { value, expiresAtMs: Date.now() + ttlMs });
        }
        return value;
      })
      .finally(() => {
        if (this.inFlight.get(key) === req) {
          this.inFlight.delete(key);
        }
      });

    if (useCache) {
      this.inFlight.set(key, req);
    }
    return req;
  }

  invalidate(keyOrPrefix?: string, isPrefix = false): void {
    if (!keyOrPrefix) {
      this.globalGen += 1;
      this.entries.clear();
      this.inFlight.clear();
      return;
    }
    if (!isPrefix) {
      this.keyGens.set(keyOrPrefix, (this.keyGens.get(keyOrPrefix) ?? 0) + 1);
      this.entries.delete(keyOrPrefix);
      this.inFlight.delete(keyOrPrefix);
      return;
    }
    const matched = new Set<string>();
    for (const k of this.entries.keys()) {
      if (k.startsWith(keyOrPrefix)) matched.add(k);
    }
    for (const k of this.inFlight.keys()) {
      if (k.startsWith(keyOrPrefix)) matched.add(k);
    }
    for (const k of matched) {
      this.keyGens.set(k, (this.keyGens.get(k) ?? 0) + 1);
      this.entries.delete(k);
      this.inFlight.delete(k);
    }
  }
}

export class LiveChainClient implements ChainClient {
  readonly sui: SuiGrpcClient;
  private walrusInstance: WalrusClient | null = null;
  private walrusCreatedAtMs = 0;
  private readonly suiSystemStateCache = new TtlDedupCache<any>();
  private readonly balanceCache = new TtlDedupCache<any>();
  private readonly listCoinsCache = new TtlDedupCache<any>();
  private readonly systemStateCache = new TtlDedupCache<{ epoch: number; numShards: number }>();
  private readonly epochScheduleCache = new TtlDedupCache<EpochSchedule>();
  private readonly rpcReadSem: Semaphore;
  private nativeGetObjectRef: unknown = null;
  private nativeGetDynamicFieldRef: unknown = null;
  private wrappedGetCurrentSystemStateRef: unknown = null;

  constructor(
    readonly network: NetworkConfig,
    private readonly fetchImpl: typeof fetch = globalThis.fetch,
    private readonly walrusMaxAgeMs = WALRUS_CLIENT_MAX_AGE_MS,
    private readonly rpcReadTimeoutMs = RPC_READ_TIMEOUT_MS,
    private readonly stateCacheTtlMs = STATE_CACHE_TTL_MS,
    rpcReadConcurrency = DEFAULT_RPC_READ_CONCURRENCY,
  ) {
    this.sui = new SuiGrpcClient({ network: network.network, baseUrl: network.suiGrpcUrl });
    this.rpcReadSem = new Semaphore(rpcReadConcurrency);
    this.installResilientCoreReadWrappers();
  }

  invalidateBalanceCache(owner?: string, coinType?: string): void {
    if (owner && coinType) {
      this.balanceCache.invalidate(`${normalizeSuiAddress(owner)}|${normalizeStructTag(coinType)}`);
      return;
    }
    if (owner) {
      this.balanceCache.invalidate(`${normalizeSuiAddress(owner)}|`, true);
      return;
    }
    this.balanceCache.invalidate();
  }

  /**
   * Wrap leaf read-only `sui.core` methods invoked internally by `@mysten/sui` during
   * `tx.build()` (`CoinWithBalance`, `core-resolver`) and by `LiveChainClient` reads so
   * public-fullnode `RESOURCE_EXHAUSTED` / `429` / `5xx` bursts retry with backoff instead
   * of tripping `@mysten/sui`'s unattached-promise bug in `CoinWithBalance`.
   * Mutating `executeTransaction` is intentionally NEVER wrapped here.
   */
  private installResilientCoreReadWrappers(): void {
    const core = this.sui.core as any;
    const retryOpts = { maxAttempts: 6, baseDelayMs: 500, maxDelayMs: 15_000 };
    this.nativeGetObjectRef = core.getObject;
    this.nativeGetDynamicFieldRef = (this.sui as any).getDynamicField;

    if (typeof core.getBalance === 'function') {
      const origGetBalance = core.getBalance.bind(core);
      core.getBalance = (options: { owner: string; coinType?: string; signal?: AbortSignal }) => {
        const key = `${normalizeSuiAddress(options.owner)}|${normalizeStructTag(options.coinType ?? SUI_COIN_TYPE)}`;
        const ttl = this.stateCacheTtlMs > 0 ? Math.min(this.stateCacheTtlMs, BALANCE_CACHE_TTL_MS) : 0;
        return this.balanceCache.getOrLoad(
          key,
          ttl,
          () =>
            withBackoffRetry(
              'sui.core.getBalance',
              () =>
                this.rpcReadSem.run(() =>
                  runAbortableRpc('sui.core.getBalance', this.rpcReadTimeoutMs, options.signal, (sig) =>
                    origGetBalance({ ...options, signal: sig }),
                  ),
                ),
              { ...retryOpts, signal: options.signal },
            ),
          options.signal,
        );
      };
    }

    if (typeof core.listCoins === 'function') {
      const origListCoins = core.listCoins.bind(core);
      core.listCoins = (options: {
        owner: string;
        coinType?: string;
        cursor?: string | null;
        limit?: number;
        signal?: AbortSignal;
      }) => {
        const key = `${normalizeSuiAddress(options.owner)}|${normalizeStructTag(options.coinType ?? SUI_COIN_TYPE)}|${options.cursor ?? ''}|${options.limit ?? ''}`;
        const ttl = this.stateCacheTtlMs > 0 ? Math.min(this.stateCacheTtlMs, LIST_COINS_CACHE_TTL_MS) : 0;
        return this.listCoinsCache.getOrLoad(
          key,
          ttl,
          () =>
            withBackoffRetry(
              'sui.core.listCoins',
              () =>
                this.rpcReadSem.run(() =>
                  runAbortableRpc('sui.core.listCoins', this.rpcReadTimeoutMs, options.signal, (sig) =>
                    origListCoins({ ...options, signal: sig }),
                  ),
                ),
              { ...retryOpts, signal: options.signal },
            ),
          options.signal,
        );
      };
    }

    if (typeof core.getObjects === 'function') {
      const origGetObjects = core.getObjects.bind(core);
      core.getObjects = (options: { objectIds: string[]; include?: any; signal?: AbortSignal }) =>
        withBackoffRetry(
          'sui.core.getObjects',
          () =>
            this.rpcReadSem.run(() =>
              runAbortableRpc('sui.core.getObjects', this.rpcReadTimeoutMs, options.signal, (sig) =>
                origGetObjects({ ...options, signal: sig }),
              ),
            ),
          { ...retryOpts, signal: options.signal },
        );
    }

    if (typeof core.getCurrentSystemState === 'function') {
      const origSystemState = core.getCurrentSystemState.bind(core);
      core.getCurrentSystemState = (options?: { signal?: AbortSignal }) =>
        this.suiSystemStateCache.getOrLoad(
          'current',
          this.stateCacheTtlMs,
          () =>
            withBackoffRetry(
              'sui.core.getCurrentSystemState',
              () =>
                runAbortableRpc(
                  'sui.core.getCurrentSystemState',
                  this.rpcReadTimeoutMs,
                  options?.signal,
                  (sig) => origSystemState({ ...(options ?? {}), signal: sig }),
                ),
              { ...retryOpts, signal: options?.signal },
            ),
          options?.signal,
        );
      this.wrappedGetCurrentSystemStateRef = core.getCurrentSystemState;
    }
  }

  /**
   * TTL-managed WalrusClient so cached storage/write prices, package IDs,
   * upload-relay tip config, and committee state track live drift and epoch boundaries.
   */
  getWalrusClient(): WalrusClient {
    const now = Date.now();
    if (!this.walrusInstance || now - this.walrusCreatedAtMs >= this.walrusMaxAgeMs) {
      this.walrusInstance?.reset();
      this.sui?.cache?.clear?.(['@mysten/walrus']);
      this.walrusInstance = new WalrusClient({
        network: this.network.network,
        suiClient: this.sui,
        uploadRelay: {
          host: this.network.relayUrl,
          sendTip: { max: 10_000_000 },
          timeout: 120_000,
        },
        storageNodeClientOptions: { timeout: 30_000 },
      });
      this.walrusCreatedAtMs = now;
    }
    return this.walrusInstance;
  }

  invalidateWalrusClient(): void {
    this.walrusInstance?.reset();
    this.walrusInstance = null;
    this.walrusCreatedAtMs = 0;
    this.sui?.cache?.clear?.(['@mysten/walrus']);
    this.suiSystemStateCache.invalidate();
    this.balanceCache.invalidate();
    this.listCoinsCache.invalidate();
    this.systemStateCache.invalidate();
    this.epochScheduleCache.invalidate();
  }

  async getChainIdentifier(): Promise<string> {
    const res = await withBackoffRetry('sui.getChainIdentifier', () =>
      runAbortableRpc('sui.getChainIdentifier', this.rpcReadTimeoutMs, undefined, (sig) =>
        this.sui.core.getChainIdentifier({ signal: sig }),
      ),
    );
    return String(res.chainIdentifier);
  }

  async getCurrentSuiEpoch(): Promise<bigint> {
    // When sui.core.getCurrentSystemState is our installed wrapper, invoke it directly so there
    // is a single cache entry ('current') and a single timeout/retry layer. When replaced in unit
    // tests, fall back to the same generation-guarded cache.
    const res =
      this.sui.core.getCurrentSystemState === this.wrappedGetCurrentSystemStateRef
        ? await this.sui.core.getCurrentSystemState()
        : await this.suiSystemStateCache.getOrLoad('current', this.stateCacheTtlMs, () =>
            this.sui.core.getCurrentSystemState(),
          );
    return BigInt(res.systemState.epoch);
  }

  async getEpochSchedule(): Promise<EpochSchedule> {
    return this.epochScheduleCache.getOrLoad('current', this.stateCacheTtlMs, () =>
      withBackoffRetry('walrus.epochSchedule', async () => {
        const client = this.getWalrusClient();
        const [staking, system] = await Promise.all([client.stakingState(), client.systemState()]);
        const epoch = Number(system.committee.epoch);
        const durationMs = Number(staking.epoch_duration);
        assert.ok(Number.isInteger(epoch) && Number.isSafeInteger(durationMs) && durationMs > 0);
        return { epoch, durationMs, observedAt: new Date() };
      }),
    );
  }

  async getSystemState(): Promise<{ epoch: number; numShards: number }> {
    return this.systemStateCache.getOrLoad('current', this.stateCacheTtlMs, () =>
      withBackoffRetry('walrus.systemState', async () => {
        const system = await this.getWalrusClient().systemState();
        const epoch = Number(system.committee.epoch);
        const numShards = Number(system.committee.n_shards);
        assert.ok(Number.isInteger(epoch) && Number.isInteger(numShards) && numShards > 0);
        return { epoch, numShards };
      }),
    );
  }

  async estimateStorageCost(sizeBytes: number, epochs: number): Promise<StoragePriceQuote> {
    const quote = await withBackoffRetry('walrus.storageCost', () =>
      this.getWalrusClient().storageCost(Math.max(1, sizeBytes), epochs),
    );
    return {
      storageCost: BigInt(quote.storageCost),
      writeCost: BigInt(quote.writeCost),
      totalCost: BigInt(quote.totalCost),
    };
  }

  async getAddressBalance(owner: string, coinType: string): Promise<bigint> {
    // Single retry/timeout layer owned by wrapped sui.core.getBalance.
    const res = await this.sui.core.getBalance({ owner: normalizeSuiAddress(owner), coinType });
    return BigInt(res.balance.addressBalance);
  }

  async getWriterBalances(
    addresses: string[],
  ): Promise<Record<string, { suiMist: string; walFrost: string }>> {
    // Always invalidate cached balances so balancesBefore / balancesAfter reflect live chain state.
    this.invalidateBalanceCache();
    const out: Record<string, { suiMist: string; walFrost: string }> = {};
    for (const raw of addresses) {
      const addr = normalizeSuiAddress(raw);
      const [suiBal, walBal] = await Promise.all([
        this.getAddressBalance(addr, SUI_COIN_TYPE),
        this.getAddressBalance(addr, this.network.walCoinType),
      ]);
      out[addr] = { suiMist: suiBal.toString(), walFrost: walBal.toString() };
    }
    return out;
  }

  async getObject(
    objectId: string,
    options: { retryNotFound?: boolean; signal?: AbortSignal } = {},
  ): Promise<any> {
    // Native CoreClient.getObject delegates to wrapped core.getObjects which already owns
    // leaf retries, rpcReadSem, and per-attempt abortable timeouts. Only apply outer timeout
    // when core.getObject was replaced (e.g. unit-test mocks).
    const isNative = this.sui.core.getObject === this.nativeGetObjectRef;
    const callOnce = async () => {
      const promise = this.sui.core.getObject({
        objectId,
        include: { json: true, previousTransaction: true },
        signal: options.signal,
      });
      const res = isNative
        ? await promise
        : await withRpcTimeout(
            `sui.getObject(${objectId})`,
            promise,
            this.rpcReadTimeoutMs,
            options.signal,
          );
      if (!res.object) {
        throw Object.assign(new Error(`Object ${objectId} not found`), { code: 'NOT_FOUND' });
      }
      return res.object;
    };

    return withBackoffRetry(`sui.getObject(${objectId})`, callOnce, {
      maxAttempts: 6,
      baseDelayMs: 500,
      maxDelayMs: 15_000,
      signal: options.signal,
      // Always allow per-item BatchGetObjects transient retries even on native SuiGrpcClient;
      // transport-level retry exhaustion inside core.getObjects throws TransientExhaustedError,
      // which isDefaultRetryableError rejects, so no retry amplification occurs.
      shouldRetry: (error) =>
        (Boolean(options.retryNotFound) && isConfirmedNotFoundError(error)) ||
        isDefaultRetryableError(error),
    });
  }

  async fetchBlobMetadata(
    objectId: string,
    options: { retryNotFound?: boolean; signal?: AbortSignal } = {},
  ): Promise<Record<string, string>> {
    const isNative = (this.sui as any).getDynamicField === this.nativeGetDynamicFieldRef;
    try {
      return await withBackoffRetry(
        `sui.getDynamicField(${objectId})`,
        async () => {
          const promise = (this.sui as any).getDynamicField({
            parentId: objectId,
            name: METADATA_FIELD_NAME_GRPC,
            signal: options.signal,
          });
          const dynField = isNative
            ? await promise
            : await withRpcTimeout<any>(
                `sui.getDynamicField(${objectId})`,
                promise,
                this.rpcReadTimeoutMs,
                options.signal,
              );
          const valueBcs = dynField?.dynamicField?.value?.bcs;
          if (!valueBcs) return {};
          const parsed = WALRUS_METADATA_BCS.parse(valueBcs);
          return Object.fromEntries(parsed.metadata.entries());
        },
        {
          maxAttempts: 6,
          baseDelayMs: 500,
          maxDelayMs: 15_000,
          signal: options.signal,
          shouldRetry: (error) =>
            (Boolean(options.retryNotFound) && isConfirmedNotFoundError(error)) ||
            isDefaultRetryableError(error),
        },
      );
    } catch (error) {
      if (options.signal?.aborted) throw error;
      // Only treat confirmed NOT_FOUND on an existing source object as "no metadata DF".
      // Transient RPC/timeout errors and replica-lag retries propagate instead of wiping metadata.
      if (!options.retryNotFound && isConfirmedNotFoundError(error)) {
        return {};
      }
      throw error;
    }
  }

  /**
   * Fetch objects in batches of 50 with per-item transient error retries and strict abort propagation.
   */
  private async batchGetWithItemRetries(
    objectIds: string[],
    include: Record<string, boolean>,
    label: string,
    signal?: AbortSignal,
  ): Promise<Map<string, any | Error>> {
    const out = new Map<string, any | Error>();
    const BATCH_SIZE = 50;
    const MAX_ITEM_RETRIES = 4;

    for (let i = 0; i < objectIds.length; i += BATCH_SIZE) {
      if (signal?.aborted) throw makeRpcAbortError(label, signal);
      let pendingIds = objectIds.slice(i, i + BATCH_SIZE);

      for (let attempt = 1; attempt <= MAX_ITEM_RETRIES && pendingIds.length > 0; attempt++) {
        if (signal?.aborted) throw makeRpcAbortError(label, signal);
        const res = await this.sui.core.getObjects({
          objectIds: pendingIds,
          include,
          signal,
        });
        const nextRetry: string[] = [];
        for (let j = 0; j < pendingIds.length; j++) {
          const id = pendingIds[j];
          const obj = res.objects?.[j];
          if (!obj) {
            out.set(id, Object.assign(new Error(`Object ${id} not found`), { code: 'NOT_FOUND' }));
          } else if (
            obj instanceof Error &&
            attempt < MAX_ITEM_RETRIES &&
            !isConfirmedNotFoundError(obj) &&
            isDefaultRetryableError(obj)
          ) {
            nextRetry.push(id);
          } else {
            out.set(id, obj);
          }
        }
        pendingIds = nextRetry;
        if (pendingIds.length > 0) {
          await sleepWithSignal(Math.min(5_000, 300 * 2 ** (attempt - 1)), signal);
        }
      }
    }
    return out;
  }

  /**
   * Batched object read via Sui gRPC `BatchGetObjects` (50 IDs per RPC) to cut
   * large-cohort verification traffic by 50x and stay well below fullnode rate limits.
   */
  async getObjectsBatch(
    objectIds: string[],
    options: { signal?: AbortSignal } = {},
  ): Promise<Map<string, any | Error>> {
    return this.batchGetWithItemRetries(
      objectIds,
      { json: true, previousTransaction: true },
      'sui.getObjectsBatch',
      options.signal,
    );
  }

  /**
   * Batched Blob metadata dynamic-field read: derives each deterministic DF object ID
   * locally and fetches 50 per `BatchGetObjects` RPC, parsing the Walrus Metadata BCS map.
   */
  async fetchBlobMetadataBatch(
    objectIds: string[],
    options: { signal?: AbortSignal } = {},
  ): Promise<Map<string, Record<string, string> | Error>> {
    const out = new Map<string, Record<string, string> | Error>();
    const prefixLen = SUI_ADDRESS_LENGTH + METADATA_FIELD_NAME_GRPC.bcs.length;
    const fieldToParent = new Map<string, string>();
    const fieldIds: string[] = [];

    for (const parentId of objectIds) {
      const fieldId = deriveDynamicFieldID(
        parentId,
        METADATA_FIELD_NAME_GRPC.type,
        METADATA_FIELD_NAME_GRPC.bcs,
      );
      fieldToParent.set(fieldId, parentId);
      fieldIds.push(fieldId);
    }

    const rawFields = await this.batchGetWithItemRetries(
      fieldIds,
      { content: true },
      'sui.fetchBlobMetadataBatch',
      options.signal,
    );

    for (const fieldId of fieldIds) {
      if (options.signal?.aborted) {
        throw makeRpcAbortError('sui.fetchBlobMetadataBatch', options.signal);
      }
      const parentId = fieldToParent.get(fieldId)!;
      const fieldObj = rawFields.get(fieldId) as any;
      if (!fieldObj) {
        out.set(parentId, {});
        continue;
      }
      if (fieldObj instanceof Error) {
        out.set(parentId, isConfirmedNotFoundError(fieldObj) ? {} : fieldObj);
        continue;
      }
      try {
        const content = (await fieldObj.content) as Uint8Array | undefined;
        if (!content || content.length <= prefixLen) {
          out.set(parentId, {});
          continue;
        }
        const parsed = WALRUS_METADATA_BCS.parse(content.slice(prefixLen));
        out.set(parentId, Object.fromEntries(parsed.metadata.entries()));
      } catch (error) {
        out.set(parentId, error instanceof Error ? error : new Error(cleanError(error)));
      }
    }
    return out;
  }

  /**
   * Look up a transaction with backoff retries on transient RPC errors, and
   * confirm NOT_FOUND across multiple attempts to absorb load-balanced fullnode
   * replica lag before reporting null. Any non-NOT_FOUND lookup error throws
   * SystemicRunError so reconciliation never mistakes an outage for an unsubmitted tx.
   */
  async getTransactionOrNull(
    digest: string,
    options: { signal?: AbortSignal; confirmNotFoundAttempts?: number; confirmNotFoundDelayMs?: number } = {},
  ): Promise<any | null> {
    const confirmAttempts = Math.max(1, options.confirmNotFoundAttempts ?? RECONCILE_NOT_FOUND_CONFIRM_ATTEMPTS);
    const confirmDelayMs = options.confirmNotFoundDelayMs ?? RECONCILE_NOT_FOUND_CONFIRM_DELAY_MS;
    for (let confirm = 1; confirm <= confirmAttempts; confirm++) {
      try {
        return await withBackoffRetry(
          `sui.getTransaction(${digest})`,
          () =>
            runAbortableRpc(
              `sui.getTransaction(${digest})`,
              this.rpcReadTimeoutMs,
              options.signal,
              (sig) =>
                this.sui.core.getTransaction({
                  digest,
                  include: { effects: true, transaction: true, objectTypes: true, events: true },
                  signal: sig,
                }),
            ),
          { signal: options.signal },
        );
      } catch (error) {
        if (options.signal?.aborted) throw error;
        if (isConfirmedNotFoundError(error)) {
          if (confirm < confirmAttempts) {
            await sleepWithSignal(confirmDelayMs * confirm, options.signal);
            continue;
          }
          return null;
        }
        throw new SystemicRunError(
          `Unable to verify transaction ${digest} on chain: ${cleanError(error)}`,
          { cause: error },
        );
      }
    }
    return null;
  }

  async executeTransaction(bytes: Uint8Array, signature: string, sender?: string): Promise<any> {
    // Retry ONLY explicit pre-execution rate-limit responses (RESOURCE_EXHAUSTED / HTTP 429)
    // using the exact same signed bytes (idempotent by Sui digest). Ambiguous timeouts,
    // disconnects, and 5xx errors propagate immediately so reconcilePending resolves them.
    try {
      return await withBackoffRetry(
        'sui.executeTransaction',
        () =>
          withRpcTimeout(
            'sui.executeTransaction',
            this.sui.core.executeTransaction({
              transaction: bytes,
              signatures: [signature],
              include: { effects: true, transaction: true, objectTypes: true, events: true },
            }),
            RPC_EXEC_TIMEOUT_MS,
          ),
        {
          maxAttempts: 5,
          baseDelayMs: 1_000,
          maxDelayMs: 15_000,
          shouldRetry: isRateLimitError,
        },
      );
    } finally {
      // Always invalidate cached pre-spend balances for the spent writer after execution.
      this.invalidateBalanceCache(sender);
    }
  }

  async waitForTransaction(digest: string): Promise<any> {
    return withBackoffRetry(
      `sui.waitForTransaction(${digest})`,
      () =>
        this.sui.core.waitForTransaction({
          digest,
          include: { effects: true, transaction: true, objectTypes: true, events: true },
          timeout: RPC_EXEC_TIMEOUT_MS,
        }),
      {
        maxAttempts: 5,
        baseDelayMs: 500,
        maxDelayMs: 10_000,
        shouldRetry: (error) => isDefaultRetryableError(error) || isConfirmedNotFoundError(error),
      },
    );
  }

  async checkRelayerConfig(
    relayerBaseUrl: string,
    writerAddresses: string[],
  ): Promise<RelayerConfig> {
    const baseUrl = relayerBaseUrl.replace(/\/+$/, '');
    const isRedirectError = (error: unknown, depth = 0): boolean => {
      if (!error || depth > 5 || !(error instanceof Error)) return false;
      if (/redirect/i.test(error.message)) return true;
      const cause = (error as { cause?: unknown }).cause;
      return Boolean(cause && cause !== error && isRedirectError(cause, depth + 1));
    };
    const body = await withBackoffRetry(
      'relayer.config',
      async () => {
        const response = await this.fetchImpl(`${baseUrl}/config`, {
          redirect: 'error',
          signal: AbortSignal.timeout(30_000),
        });
        if (response.redirected) {
          throw new Error('Relayer /config must not redirect');
        }
        if (isRetryableHttpStatus(response.status)) {
          throw new Error(`Relayer /config returned HTTP ${response.status}`);
        }
        if (response.status !== 200) {
          throw new Error(`Relayer /config failed with HTTP ${response.status}`);
        }
        return (await response.json()) as unknown;
      },
      {
        shouldRetry: (error) => !isRedirectError(error) && isDefaultRetryableError(error),
      },
    );
    if (body === null || typeof body !== 'object' || Array.isArray(body)) {
      throw new Error('Relayer /config must return a JSON object');
    }
    const record = body as Record<string, unknown>;
    const config: RelayerConfig = {
      network: String(record.network ?? ''),
      trustedBlobUploaderAddresses: Array.isArray(record.trustedBlobUploaderAddresses)
        ? record.trustedBlobUploaderAddresses.map((x: unknown) => String(x))
        : [],
      suiGrpcUrl:
        typeof record.suiGrpcUrl === 'string' && record.suiGrpcUrl.trim()
          ? record.suiGrpcUrl.trim()
          : undefined,
    };
    const trusted = assertRelayerProvenance(config, this.network, writerAddresses);
    return {
      ...config,
      trustedBlobUploaderAddresses: [...trusted],
    };
  }

  /**
   * Build a lightweight abortable SuiGraphQLClient bound to `this.network.suiGraphqlUrl`
   * and `this.fetchImpl`. HTTP non-2xx responses attach `.status` for retry classification,
   * and HTTP 200 GraphQL `errors[]` fail closed (retrying transient errors, throwing
   * `SystemicRunError` on permanent errors) instead of silently returning null data.
   */
  private createGraphqlClient(signal?: AbortSignal): SuiGraphQLClient {
    const fetchWithGuards: typeof fetch = async (input, init) => {
      const reqSignal = signal
        ? AbortSignal.any([AbortSignal.timeout(this.rpcReadTimeoutMs), signal])
        : AbortSignal.timeout(this.rpcReadTimeoutMs);
      const response = await this.fetchImpl(input, { ...init, signal: reqSignal });
      if (!response.ok) {
        const err = new Error(`Sui GraphQL returned HTTP ${response.status}`) as Error & {
          status?: number;
        };
        err.status = response.status;
        throw err;
      }
      return response;
    };
    const client = new SuiGraphQLClient({
      url: this.network.suiGraphqlUrl,
      network: this.network.network,
      fetch: fetchWithGuards,
    });
    const origQuery = client.query.bind(client);
    client.query = (async (options: any) => {
      const res = await origQuery({ ...options, signal: options?.signal ?? signal });
      if (Array.isArray(res?.errors) && res.errors.length > 0) {
        const msg = res.errors.map((e: any) => String(e?.message ?? 'unknown GraphQL error')).join('; ');
        if (
          /rate|limit|429|timeout|timed out|unavailable|overload|internal|busy|temporar|try again/i.test(
            msg,
          )
        ) {
          throw Object.assign(new Error(`Sui GraphQL transient error: ${msg}`), { status: 503 });
        }
        throw new SystemicRunError(`Sui GraphQL error: ${msg}`);
      }
      return res;
    }) as typeof client.query;
    return client;
  }

  async getGraphqlChainIdentifier(signal?: AbortSignal): Promise<string> {
    return withBackoffRetry(
      'sui.graphql.getChainIdentifier',
      async () => {
        const res = await this.createGraphqlClient(signal).core.getChainIdentifier();
        return String(res.chainIdentifier);
      },
      { maxAttempts: 4, baseDelayMs: 500, maxDelayMs: 10_000, signal },
    );
  }

  /**
   * Single-pass direct Sui gRPC pagination over certified, deletable Walrus `Blob` objects
   * owned by `owner`, verifying creation-sender provenance via archival GraphQL against
   * `trustedUploaders` (required on mainnet) and reducing directly by `max(storageEndEpoch)`
   * using the shared `walrus-leases` module.
   */
  async listOwnerLeases(params: {
    owner: string;
    blobIds?: readonly string[];
    minStorageEndEpoch?: number;
    trustedUploaders?: ReadonlySet<string>;
    signal?: AbortSignal;
    onProgress?: (progress: OwnerLeaseProgress) => void;
  }): Promise<OwnerLeaseResponse> {
    const normOwner = normalizeSuiAddress(params.owner);
    const trusted = params.trustedUploaders
      ? new Set([...params.trustedUploaders].map((addr) => normalizeSuiAddress(addr)))
      : null;
    if (this.network.network === 'mainnet' && (!trusted || trusted.size === 0)) {
      throw new Error('listOwnerLeases requires non-empty trustedUploaders on mainnet');
    }

    const txCache = new Map<string, Promise<any>>();
    const provenanceCache = new BlobProvenanceCache();
    let pages = 0;
    let objectsSeen = 0;
    let provenanceChecked = 0;

    return queryTrustedOwnerBlobLeases({
      suiClient: {
        listOwnedObjects: async (input) => {
          const res = await withBackoffRetry(
            `sui.listOwnedObjects(${normOwner})`,
            () =>
              this.rpcReadSem.run(() =>
                runAbortableRpc(
                  `sui.listOwnedObjects(${normOwner})`,
                  this.rpcReadTimeoutMs,
                  params.signal,
                  (sig) =>
                    this.sui.core.listOwnedObjects({
                      owner: input.owner,
                      type: input.type,
                      include: { json: true },
                      cursor: input.cursor ?? null,
                      limit: input.limit,
                      signal: sig,
                    }),
                ),
              ),
            { signal: params.signal },
          );
          pages += 1;
          objectsSeen += Array.isArray((res as { objects?: unknown[] })?.objects)
            ? (res as { objects: unknown[] }).objects.length
            : 0;
          params.onProgress?.({
            owner: normOwner,
            stage: 'objects_page',
            pages,
            objectsSeen,
            provenanceChecked,
          });
          return res;
        },
      },
      historyClientForSignal: (workerSignal) =>
        createGraphqlBlobHistoryClient(
          this.createGraphqlClient(workerSignal) as any,
          async (label, fn) => {
            const out = await withBackoffRetry(label, () => this.rpcReadSem.run(fn), {
              maxAttempts: 4,
              baseDelayMs: 500,
              maxDelayMs: 10_000,
              signal: workerSignal,
              shouldRetry: (error) =>
                isDefaultRetryableError(error) ||
                (error instanceof Error && error.message === 'Missing response data'),
            });
            provenanceChecked += 1;
            params.onProgress?.({
              owner: normOwner,
              stage: 'provenance',
              pages,
              objectsSeen,
              provenanceChecked,
            });
            return out;
          },
          { signal: workerSignal, txCache },
        ),
      provenanceCache,
      getCurrentEpoch: async () => (await this.getSystemState()).epoch,
      walrusPackageId: this.network.walrusPackageId,
      owner: normOwner,
      blobIds: params.blobIds,
      trustedUploaders: trusted,
      requireCertifiedDeletable: true,
      ignoreMalformed: true,
      minStorageEndEpoch: params.minStorageEndEpoch,
      pageSize: 1_000,
      concurrency: 8,
      wrapError: (_blob, error) => error,
      signal: params.signal,
    });
  }
}
