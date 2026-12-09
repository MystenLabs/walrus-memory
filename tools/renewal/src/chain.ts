import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { bcs } from '@mysten/sui/bcs';
import { SuiGrpcClient } from '@mysten/sui/grpc';
import {
  SUI_ADDRESS_LENGTH,
  deriveDynamicFieldID,
  normalizeStructTag,
  normalizeSuiAddress,
} from '@mysten/sui/utils';
import { WalrusClient, blobIdFromInt } from '@mysten/walrus';
import type { NetworkConfig } from './network.js';
import { SUI_COIN_TYPE } from './network.js';
import {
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
const SIDECAR_QUERY_CHUNK_SIZE = 500;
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

export async function withRpcTimeout<T>(
  label: string,
  promise: Promise<T>,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<T> {
  // Prevent unhandled rejections if timeout or abort wins before the underlying RPC settles.
  promise.catch(() => {});
  if (signal?.aborted) {
    throw makeRpcAbortError(label, signal);
  }
  let timer: NodeJS.Timeout | undefined;
  let onAbort: (() => void) | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          const err = new Error(`${label} timed out after ${timeoutMs}ms`);
          err.name = 'TimeoutError';
          reject(err);
        }, timeoutMs);
        if (signal) {
          onAbort = () => reject(makeRpcAbortError(label, signal));
          signal.addEventListener('abort', onAbort, { once: true });
        }
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
    if (signal && onAbort) signal.removeEventListener('abort', onAbort);
  }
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

export interface SidecarLease {
  blobId: string;
  objectId: string;
  storageEndEpoch: number;
}

export interface SidecarLeaseResponse {
  leasesByBlobId: Map<string, SidecarLease>;
  currentEpoch: number | null;
}

export interface SidecarReadiness {
  suiNetwork: string;
  serverKeyAddresses: string[];
  trustedBlobUploaderAddresses?: string[];
  chainIdentifier: string;
  walrusPackageId: string;
}

export interface StoragePriceQuote {
  storageCost: bigint;
  writeCost: bigint;
  totalCost: bigint;
}

export interface ChainClient extends BalanceReader {
  readonly network: NetworkConfig;
  readonly sui: SuiGrpcClient;
  getWalrusClient(): WalrusClient;
  invalidateWalrusClient(): void;
  getChainIdentifier(): Promise<string>;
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
  executeTransaction(bytes: Uint8Array, signature: string): Promise<any>;
  waitForTransaction(digest: string): Promise<any>;
  checkSidecarReadiness(sidecarBaseUrl: string, writerAddresses: string[]): Promise<SidecarReadiness>;
  listOwnerLeases?(params: { owner: string; signal?: AbortSignal }): Promise<SidecarLeaseResponse>;
  querySidecarLeases(params: {
    sidecarBaseUrl: string;
    sidecarAuthToken?: string;
    owner: string;
    blobIds: string[];
    signal?: AbortSignal;
  }): Promise<SidecarLeaseResponse>;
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
 * Reduce duplicate sidecar lease candidates for the same blobId by taking the
 * entry with the maximum storageEndEpoch (never last-wins).
 */
export function reduceSidecarLeases(
  blobs: Array<{ blobId: string; objectId: string; storageEndEpoch: number }>,
): Map<string, SidecarLease> {
  const map = new Map<string, SidecarLease>();
  for (const entry of blobs) {
    if (!entry?.blobId || !entry?.objectId) continue;
    const endEpoch = Number(entry.storageEndEpoch);
    if (!Number.isInteger(endEpoch) || endEpoch < 0) continue;
    const prev = map.get(entry.blobId);
    if (!prev || endEpoch > prev.storageEndEpoch) {
      map.set(entry.blobId, {
        blobId: entry.blobId,
        objectId: entry.objectId,
        storageEndEpoch: endEpoch,
      });
    }
  }
  return map;
}

/**
 * Fail-closed verification that sidecar /ready reports matching network, chain,
 * Walrus package, AND that every renewal writer address is present in
 * SERVER_SUI_ADDRESS_SET so /api/restore and expiry refresh sweeps trust renewed Blobs.
 */
export function assertSidecarProvenance(
  ready: SidecarReadiness,
  expected: NetworkConfig,
  writerAddresses: string[],
): void {
  if (ready.suiNetwork !== expected.network) {
    throw new Error(
      `Sidecar SUI_NETWORK=${ready.suiNetwork} does not match --network ${expected.network}`,
    );
  }
  if (!ready.chainIdentifier || ready.chainIdentifier !== expected.chainId) {
    throw new Error(
      `Sidecar chainIdentifier ${JSON.stringify(ready.chainIdentifier)} does not match ${expected.network} (${expected.chainId})`,
    );
  }
  if (
    !ready.walrusPackageId ||
    normalizeSuiAddress(ready.walrusPackageId) !== normalizeSuiAddress(expected.walrusPackageId)
  ) {
    throw new Error(
      `Sidecar WALRUS_PACKAGE_ID ${JSON.stringify(ready.walrusPackageId)} does not match ${expected.walrusPackageId}`,
    );
  }
  const trusted = new Set(
    [...ready.serverKeyAddresses, ...(ready.trustedBlobUploaderAddresses ?? [])].map((addr) =>
      normalizeSuiAddress(addr),
    ),
  );
  const untrusted = writerAddresses
    .map((addr) => normalizeSuiAddress(addr))
    .filter((addr) => !trusted.has(addr));
  if (untrusted.length > 0) {
    throw new Error(
      `Renewal writer address(es) not registered in sidecar SERVER_SUI_ADDRESS_SET / TRUSTED_BLOB_UPLOADER_ADDRESSES: ${untrusted.join(', ')}. ` +
        `Blobs created by unregistered writers are rejected by /api/restore and ignored by the expiry sweep. ` +
        `Register these writers via TRUSTED_BLOB_UPLOADER_ADDRESSES on the sidecar first (or pass --skip-provenance-check only for non-production tests).`,
    );
  }
}

class RpcReadSemaphore {
  private available: number;
  private readonly waiters: Array<() => void> = [];
  constructor(limit: number) {
    this.available = Math.max(1, limit);
  }
  async run<T>(fn: () => Promise<T>): Promise<T> {
    if (this.available > 0) this.available -= 1;
    else await new Promise<void>((resolve) => this.waiters.push(resolve));
    try {
      return await fn();
    } finally {
      const next = this.waiters.shift();
      if (next) next();
      else this.available += 1;
    }
  }
}

export class LiveChainClient implements ChainClient {
  readonly sui: SuiGrpcClient;
  private walrusInstance: WalrusClient | null = null;
  private walrusCreatedAtMs = 0;
  private suiEpochCache: { value: bigint; expiresAtMs: number } | null = null;
  private suiEpochInFlight: Promise<bigint> | null = null;
  private suiSystemStateCache: { value: any; expiresAtMs: number } | null = null;
  private suiSystemStateInFlight: Promise<any> | null = null;
  private chainIdCache: any | null = null;
  private chainIdInFlight: Promise<any> | null = null;
  private refGasPriceCache: { value: any; expiresAtMs: number } | null = null;
  private refGasPriceInFlight: Promise<any> | null = null;
  private readonly balanceCache = new Map<string, { value: any; expiresAtMs: number }>();
  private readonly balanceInFlight = new Map<string, Promise<any>>();
  private readonly listCoinsCache = new Map<string, { value: any; expiresAtMs: number }>();
  private readonly listCoinsInFlight = new Map<string, Promise<any>>();
  private readonly rpcReadSem: RpcReadSemaphore;
  private systemStateCache: { value: { epoch: number; numShards: number }; expiresAtMs: number } | null = null;
  private systemStateInFlight: Promise<{ epoch: number; numShards: number }> | null = null;
  private epochScheduleCache: { value: EpochSchedule; expiresAtMs: number } | null = null;
  private epochScheduleInFlight: Promise<EpochSchedule> | null = null;

  constructor(
    readonly network: NetworkConfig,
    private readonly fetchImpl: typeof fetch = globalThis.fetch,
    private readonly walrusMaxAgeMs = WALRUS_CLIENT_MAX_AGE_MS,
    private readonly rpcReadTimeoutMs = RPC_READ_TIMEOUT_MS,
    private readonly stateCacheTtlMs = STATE_CACHE_TTL_MS,
    rpcReadConcurrency = DEFAULT_RPC_READ_CONCURRENCY,
  ) {
    this.sui = new SuiGrpcClient({ network: network.network, baseUrl: network.suiGrpcUrl });
    this.rpcReadSem = new RpcReadSemaphore(rpcReadConcurrency);
    this.installResilientCoreReadWrappers();
  }

  invalidateBalanceCache(owner?: string, coinType?: string): void {
    if (owner && coinType) {
      this.balanceCache.delete(`${normalizeSuiAddress(owner)}|${normalizeStructTag(coinType)}`);
      return;
    }
    this.balanceCache.clear();
  }

  /**
   * Wrap read-only `sui.core` methods invoked internally by `@mysten/sui` during
   * `tx.build()` (`CoinWithBalance`, `core-resolver`) so public-fullnode
   * `RESOURCE_EXHAUSTED` / `429` / `5xx` bursts retry with backoff instead of
   * tripping `@mysten/sui`'s unattached-promise bug in `CoinWithBalance`.
   * Mutating `executeTransaction` is intentionally NEVER wrapped here.
   */
  private installResilientCoreReadWrappers(): void {
    const core = this.sui.core as any;
    const retryOpts = { maxAttempts: 6, baseDelayMs: 500, maxDelayMs: 15_000 };

    const origGetBalance = core.getBalance.bind(core);
    core.getBalance = (options: { owner: string; coinType?: string; signal?: AbortSignal }) => {
      const key = `${normalizeSuiAddress(options.owner)}|${normalizeStructTag(options.coinType ?? SUI_COIN_TYPE)}`;
      const now = Date.now();
      if (!options.signal && this.stateCacheTtlMs > 0) {
        const cached = this.balanceCache.get(key);
        if (cached && now < cached.expiresAtMs) return Promise.resolve(cached.value);
        const existing = this.balanceInFlight.get(key);
        if (existing) return existing;
      }
      const req = withBackoffRetry(
        'sui.core.getBalance',
        () =>
          this.rpcReadSem.run(() =>
            withRpcTimeout('sui.core.getBalance', origGetBalance(options), this.rpcReadTimeoutMs, options.signal),
          ),
        { ...retryOpts, signal: options.signal },
      )
        .then((res) => {
          if (this.stateCacheTtlMs > 0) {
            this.balanceCache.set(key, {
              value: res,
              expiresAtMs: Date.now() + Math.min(this.stateCacheTtlMs, BALANCE_CACHE_TTL_MS),
            });
          }
          return res;
        })
        .finally(() => {
          if (this.balanceInFlight.get(key) === req) this.balanceInFlight.delete(key);
        });
      if (!options.signal) this.balanceInFlight.set(key, req);
      return req;
    };

    const origListCoins = core.listCoins.bind(core);
    core.listCoins = (options: { owner: string; coinType?: string; cursor?: string | null; limit?: number; signal?: AbortSignal }) => {
      const key = `${normalizeSuiAddress(options.owner)}|${normalizeStructTag(options.coinType ?? SUI_COIN_TYPE)}|${options.cursor ?? ''}|${options.limit ?? ''}`;
      const now = Date.now();
      if (!options.signal && this.stateCacheTtlMs > 0) {
        const cached = this.listCoinsCache.get(key);
        if (cached && now < cached.expiresAtMs) return Promise.resolve(cached.value);
        const existing = this.listCoinsInFlight.get(key);
        if (existing) return existing;
      }
      const req = withBackoffRetry(
        'sui.core.listCoins',
        () =>
          this.rpcReadSem.run(() =>
            withRpcTimeout('sui.core.listCoins', origListCoins(options), this.rpcReadTimeoutMs, options.signal),
          ),
        { ...retryOpts, signal: options.signal },
      )
        .then((res) => {
          if (this.stateCacheTtlMs > 0) {
            this.listCoinsCache.set(key, {
              value: res,
              expiresAtMs: Date.now() + Math.min(this.stateCacheTtlMs, LIST_COINS_CACHE_TTL_MS),
            });
          }
          return res;
        })
        .finally(() => {
          if (this.listCoinsInFlight.get(key) === req) this.listCoinsInFlight.delete(key);
        });
      if (!options.signal) this.listCoinsInFlight.set(key, req);
      return req;
    };

    const origGetObjects = core.getObjects.bind(core);
    core.getObjects = (options: { objectIds: string[]; include?: any; signal?: AbortSignal }) =>
      withBackoffRetry(
        'sui.core.getObjects',
        () =>
          this.rpcReadSem.run(() =>
            withRpcTimeout('sui.core.getObjects', origGetObjects(options), this.rpcReadTimeoutMs, options.signal),
          ),
        { ...retryOpts, signal: options.signal },
      );

    // Note: simulateTransaction may invoke prepareForSerialization -> core.getObjects/getBalance,
    // so it must NOT hold rpcReadSem directly (would risk re-entrant semaphore deadlock).
    const origSimulate = core.simulateTransaction.bind(core);
    core.simulateTransaction = (options: any) =>
      withBackoffRetry(
        'sui.core.simulateTransaction',
        () => withRpcTimeout('sui.core.simulateTransaction', origSimulate(options), this.rpcReadTimeoutMs, options?.signal),
        { ...retryOpts, signal: options?.signal },
      );

    const origSystemState = core.getCurrentSystemState.bind(core);
    core.getCurrentSystemState = (options?: { signal?: AbortSignal }) => {
      const now = Date.now();
      if (this.stateCacheTtlMs > 0 && this.suiSystemStateCache && now < this.suiSystemStateCache.expiresAtMs) {
        return Promise.resolve(this.suiSystemStateCache.value);
      }
      if (this.suiSystemStateInFlight) return this.suiSystemStateInFlight;
      const req = withBackoffRetry(
        'sui.core.getCurrentSystemState',
        () => withRpcTimeout('sui.core.getCurrentSystemState', origSystemState(options), this.rpcReadTimeoutMs, options?.signal),
        { ...retryOpts, signal: options?.signal },
      )
        .then((res) => {
          if (this.stateCacheTtlMs > 0) {
            this.suiSystemStateCache = { value: res, expiresAtMs: Date.now() + this.stateCacheTtlMs };
          }
          return res;
        })
        .finally(() => {
          if (this.suiSystemStateInFlight === req) this.suiSystemStateInFlight = null;
        });
      this.suiSystemStateInFlight = req;
      return req;
    };

    const origChainId = core.getChainIdentifier.bind(core);
    core.getChainIdentifier = (options?: { signal?: AbortSignal }) => {
      if (this.chainIdCache) return Promise.resolve(this.chainIdCache);
      if (this.chainIdInFlight) return this.chainIdInFlight;
      const req = withBackoffRetry(
        'sui.core.getChainIdentifier',
        () => withRpcTimeout('sui.core.getChainIdentifier', origChainId(options), this.rpcReadTimeoutMs, options?.signal),
        { ...retryOpts, signal: options?.signal },
      )
        .then((res) => {
          this.chainIdCache = res;
          return res;
        })
        .finally(() => {
          if (this.chainIdInFlight === req) this.chainIdInFlight = null;
        });
      this.chainIdInFlight = req;
      return req;
    };

    const origRefGasPrice = core.getReferenceGasPrice.bind(core);
    core.getReferenceGasPrice = (options?: { signal?: AbortSignal }) => {
      const now = Date.now();
      if (this.stateCacheTtlMs > 0 && this.refGasPriceCache && now < this.refGasPriceCache.expiresAtMs) {
        return Promise.resolve(this.refGasPriceCache.value);
      }
      if (this.refGasPriceInFlight) return this.refGasPriceInFlight;
      const req = withBackoffRetry(
        'sui.core.getReferenceGasPrice',
        () => withRpcTimeout('sui.core.getReferenceGasPrice', origRefGasPrice(options), this.rpcReadTimeoutMs, options?.signal),
        { ...retryOpts, signal: options?.signal },
      )
        .then((res) => {
          if (this.stateCacheTtlMs > 0) {
            this.refGasPriceCache = { value: res, expiresAtMs: Date.now() + this.stateCacheTtlMs };
          }
          return res;
        })
        .finally(() => {
          if (this.refGasPriceInFlight === req) this.refGasPriceInFlight = null;
        });
      this.refGasPriceInFlight = req;
      return req;
    };
  }

  /**
   * TTL-managed WalrusClient so cached storage/write prices and committee state
   * track live mainnet drift and epoch boundaries.
   */
  getWalrusClient(): WalrusClient {
    const now = Date.now();
    if (!this.walrusInstance || now - this.walrusCreatedAtMs >= this.walrusMaxAgeMs) {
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
    this.walrusInstance = null;
    this.walrusCreatedAtMs = 0;
    this.suiEpochCache = null;
    this.suiEpochInFlight = null;
    this.suiSystemStateCache = null;
    this.suiSystemStateInFlight = null;
    this.refGasPriceCache = null;
    this.refGasPriceInFlight = null;
    this.balanceCache.clear();
    this.listCoinsCache.clear();
    this.systemStateCache = null;
    this.systemStateInFlight = null;
    this.epochScheduleCache = null;
    this.epochScheduleInFlight = null;
  }

  async getChainIdentifier(): Promise<string> {
    const res = await withBackoffRetry('sui.getChainIdentifier', () =>
      withRpcTimeout(
        'sui.getChainIdentifier',
        this.sui.core.getChainIdentifier(),
        this.rpcReadTimeoutMs,
      ),
    );
    return String(res.chainIdentifier);
  }

  async getCurrentSuiEpoch(): Promise<bigint> {
    const now = Date.now();
    if (this.stateCacheTtlMs > 0 && this.suiEpochCache && now < this.suiEpochCache.expiresAtMs) {
      return this.suiEpochCache.value;
    }
    if (this.suiEpochInFlight) return this.suiEpochInFlight;
    const req = withBackoffRetry('sui.getCurrentSystemState', () =>
      withRpcTimeout(
        'sui.getCurrentSystemState',
        this.sui.core.getCurrentSystemState(),
        this.rpcReadTimeoutMs,
      ),
    )
      .then((res) => {
        const epoch = BigInt(res.systemState.epoch);
        if (this.stateCacheTtlMs > 0) {
          this.suiEpochCache = { value: epoch, expiresAtMs: Date.now() + this.stateCacheTtlMs };
        }
        return epoch;
      })
      .finally(() => {
        if (this.suiEpochInFlight === req) this.suiEpochInFlight = null;
      });
    this.suiEpochInFlight = req;
    return req;
  }

  async getEpochSchedule(): Promise<EpochSchedule> {
    const now = Date.now();
    if (
      this.stateCacheTtlMs > 0 &&
      this.epochScheduleCache &&
      now < this.epochScheduleCache.expiresAtMs
    ) {
      return this.epochScheduleCache.value;
    }
    if (this.epochScheduleInFlight) return this.epochScheduleInFlight;
    const req = withBackoffRetry('walrus.epochSchedule', async () => {
      const client = this.getWalrusClient();
      const [staking, system] = await Promise.all([client.stakingState(), client.systemState()]);
      const epoch = Number(system.committee.epoch);
      const durationMs = Number(staking.epoch_duration);
      assert.ok(Number.isInteger(epoch) && Number.isSafeInteger(durationMs) && durationMs > 0);
      return { epoch, durationMs, observedAt: new Date() };
    })
      .then((schedule) => {
        if (this.stateCacheTtlMs > 0) {
          this.epochScheduleCache = {
            value: schedule,
            expiresAtMs: Date.now() + this.stateCacheTtlMs,
          };
        }
        return schedule;
      })
      .finally(() => {
        if (this.epochScheduleInFlight === req) this.epochScheduleInFlight = null;
      });
    this.epochScheduleInFlight = req;
    return req;
  }

  async getSystemState(): Promise<{ epoch: number; numShards: number }> {
    const now = Date.now();
    if (
      this.stateCacheTtlMs > 0 &&
      this.systemStateCache &&
      now < this.systemStateCache.expiresAtMs
    ) {
      return this.systemStateCache.value;
    }
    if (this.systemStateInFlight) return this.systemStateInFlight;
    const req = withBackoffRetry('walrus.systemState', async () => {
      const system = await this.getWalrusClient().systemState();
      const epoch = Number(system.committee.epoch);
      const numShards = Number(system.committee.n_shards);
      assert.ok(Number.isInteger(epoch) && Number.isInteger(numShards) && numShards > 0);
      return { epoch, numShards };
    })
      .then((state) => {
        if (this.stateCacheTtlMs > 0) {
          this.systemStateCache = {
            value: state,
            expiresAtMs: Date.now() + this.stateCacheTtlMs,
          };
        }
        return state;
      })
      .finally(() => {
        if (this.systemStateInFlight === req) this.systemStateInFlight = null;
      });
    this.systemStateInFlight = req;
    return req;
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
    const res = await withBackoffRetry('sui.getBalance', () =>
      withRpcTimeout(
        'sui.getBalance',
        this.sui.core.getBalance({ owner: normalizeSuiAddress(owner), coinType }),
        this.rpcReadTimeoutMs,
      ),
    );
    return BigInt(res.balance.addressBalance);
  }

  async getWriterBalances(
    addresses: string[],
  ): Promise<Record<string, { suiMist: string; walFrost: string }>> {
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
    // Note: CoreClient.getObject delegates to core.getObjects, which already gates
    // leaf gRPC requests through rpcReadSem. Never acquire rpcReadSem here (re-entrancy deadlock).
    return withBackoffRetry(
      `sui.getObject(${objectId})`,
      async () => {
        const res = await withRpcTimeout(
          `sui.getObject(${objectId})`,
          this.sui.core.getObject({
            objectId,
            include: { json: true, previousTransaction: true },
          }),
          this.rpcReadTimeoutMs,
          options.signal,
        );
        if (!res.object) {
          throw Object.assign(new Error(`Object ${objectId} not found`), { code: 'NOT_FOUND' });
        }
        return res.object;
      },
      {
        maxAttempts: 6,
        baseDelayMs: 500,
        maxDelayMs: 15_000,
        signal: options.signal,
        shouldRetry: (error) =>
          isDefaultRetryableError(error) ||
          (Boolean(options.retryNotFound) && isConfirmedNotFoundError(error)),
      },
    );
  }

  async fetchBlobMetadata(
    objectId: string,
    options: { retryNotFound?: boolean; signal?: AbortSignal } = {},
  ): Promise<Record<string, string>> {
    try {
      // Note: CoreClient.getDynamicField delegates to core.getObjects, which already gates
      // leaf gRPC requests through rpcReadSem. Never acquire rpcReadSem here (re-entrancy deadlock).
      return await withBackoffRetry(
        `sui.getDynamicField(${objectId})`,
        async () => {
          const dynField = await withRpcTimeout<any>(
            `sui.getDynamicField(${objectId})`,
            (this.sui as any).getDynamicField({
              parentId: objectId,
              name: METADATA_FIELD_NAME_GRPC,
            }),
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
            isDefaultRetryableError(error) ||
            (Boolean(options.retryNotFound) && isConfirmedNotFoundError(error)),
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
   * Batched object read via Sui gRPC `BatchGetObjects` (50 IDs per RPC) to cut
   * large-cohort verification traffic by 50x and stay well below fullnode rate limits.
   */
  async getObjectsBatch(
    objectIds: string[],
    options: { signal?: AbortSignal } = {},
  ): Promise<Map<string, any | Error>> {
    const out = new Map<string, any | Error>();
    const BATCH_SIZE = 50;
    for (let i = 0; i < objectIds.length; i += BATCH_SIZE) {
      if (options.signal?.aborted) break;
      const chunk = objectIds.slice(i, i + BATCH_SIZE);
      const res = await this.sui.core.getObjects({
        objectIds: chunk,
        include: { json: true, previousTransaction: true },
        signal: options.signal,
      });
      for (let j = 0; j < chunk.length; j++) {
        const id = chunk[j];
        const obj = res.objects?.[j];
        if (!obj) {
          out.set(id, Object.assign(new Error(`Object ${id} not found`), { code: 'NOT_FOUND' }));
        } else {
          out.set(id, obj);
        }
      }
    }
    return out;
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
    const BATCH_SIZE = 50;
    const prefixLen = SUI_ADDRESS_LENGTH + METADATA_FIELD_NAME_GRPC.bcs.length;

    for (let i = 0; i < objectIds.length; i += BATCH_SIZE) {
      if (options.signal?.aborted) break;
      const chunk = objectIds.slice(i, i + BATCH_SIZE);
      const fieldIds = chunk.map((parentId) =>
        deriveDynamicFieldID(parentId, METADATA_FIELD_NAME_GRPC.type, METADATA_FIELD_NAME_GRPC.bcs),
      );
      const res = await this.sui.core.getObjects({
        objectIds: fieldIds,
        include: { content: true },
        signal: options.signal,
      });
      for (let j = 0; j < chunk.length; j++) {
        const parentId = chunk[j];
        const fieldObj = res.objects?.[j] as any;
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
            withRpcTimeout(
              `sui.getTransaction(${digest})`,
              this.sui.core.getTransaction({
                digest,
                include: { effects: true, transaction: true, objectTypes: true, events: true },
              }),
              this.rpcReadTimeoutMs,
              options.signal,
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

  async executeTransaction(bytes: Uint8Array, signature: string): Promise<any> {
    // Retry ONLY explicit pre-execution rate-limit responses (RESOURCE_EXHAUSTED / 429)
    // using the exact same signed bytes (idempotent by Sui digest). Ambiguous timeouts,
    // disconnects, and 5xx errors propagate immediately so reconcilePending resolves them.
    return withBackoffRetry(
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

  async checkSidecarReadiness(
    sidecarBaseUrl: string,
    writerAddresses: string[],
  ): Promise<SidecarReadiness> {
    const body = await withBackoffRetry('sidecar.ready', async () => {
      const response = await this.fetchImpl(`${sidecarBaseUrl}/ready`, {
        signal: AbortSignal.timeout(30_000),
      });
      if (isRetryableHttpStatus(response.status)) {
        throw new Error(`Sidecar /ready returned HTTP ${response.status}`);
      }
      if (response.status !== 200) {
        throw new Error(`Sidecar /ready failed with HTTP ${response.status}`);
      }
      return (await response.json()) as Record<string, any>;
    });
    const ready: SidecarReadiness = {
      suiNetwork: String(body.suiNetwork ?? ''),
      serverKeyAddresses: Array.isArray(body.serverKeyAddresses)
        ? body.serverKeyAddresses.map((x: unknown) => String(x))
        : [],
      trustedBlobUploaderAddresses: Array.isArray(body.trustedBlobUploaderAddresses)
        ? body.trustedBlobUploaderAddresses.map((x: unknown) => String(x))
        : [],
      chainIdentifier: String(body.uploadExecutionIdentity?.chainIdentifier ?? ''),
      walrusPackageId: String(body.uploadExecutionIdentity?.walrusPackageId ?? ''),
    };
    assertSidecarProvenance(ready, this.network, writerAddresses);
    return ready;
  }

  /**
   * Single-pass direct Sui gRPC pagination over all certified Walrus `Blob` objects
   * owned by `owner`, reduced by `max(storageEndEpoch)` per `blobId`. Avoids
   * per-chunk sidecar re-scans and archival GraphQL bottlenecks on high-cardinality owners.
   */
  async listOwnerLeases(params: {
    owner: string;
    signal?: AbortSignal;
  }): Promise<SidecarLeaseResponse> {
    const normOwner = normalizeSuiAddress(params.owner);
    const blobType = `${this.network.walrusPackageId}::blob::Blob`;
    const candidates: Array<{ blobId: string; objectId: string; storageEndEpoch: number }> = [];
    let cursor: string | null = null;

    while (!params.signal?.aborted) {
      const page = await withBackoffRetry(
        `sui.listOwnedObjects(${normOwner})`,
        () =>
          withRpcTimeout(
            `sui.listOwnedObjects(${normOwner})`,
            this.sui.core.listOwnedObjects({
              owner: normOwner,
              type: blobType,
              include: { json: true },
              cursor,
              limit: 50,
              signal: params.signal,
            }),
            this.rpcReadTimeoutMs,
            params.signal,
          ),
        { signal: params.signal },
      );

      for (const obj of page.objects ?? []) {
        const json = obj?.json as Record<string, any> | null | undefined;
        if (!obj?.objectId || !json) continue;
        if (json.certified_epoch === null || json.certified_epoch === undefined) continue;
        try {
          const blobId = extractBlobId(obj);
          const storageEndEpoch = extractBlobEndEpoch(obj);
          candidates.push({ blobId, objectId: obj.objectId, storageEndEpoch });
        } catch {
          // Ignore malformed/non-standard Blob payloads rather than poisoning healthy objects.
        }
      }

      if (!page.hasNextPage || !page.cursor) break;
      cursor = page.cursor;
    }

    const { epoch } = await this.getSystemState();
    return {
      leasesByBlobId: reduceSidecarLeases(candidates),
      currentEpoch: epoch,
    };
  }

  async querySidecarLeases(params: {
    sidecarBaseUrl: string;
    sidecarAuthToken?: string;
    owner: string;
    blobIds: string[];
    signal?: AbortSignal;
  }): Promise<SidecarLeaseResponse> {
    const headers: Record<string, string> = { 'content-type': 'application/json' };
    if (params.sidecarAuthToken) {
      headers.authorization = `Bearer ${params.sidecarAuthToken}`;
    }

    const allBlobs: Array<{ blobId: string; objectId: string; storageEndEpoch: number }> = [];
    let currentEpoch: number | null = null;

    for (let i = 0; i < params.blobIds.length; i += SIDECAR_QUERY_CHUNK_SIZE) {
      const chunk = params.blobIds.slice(i, i + SIDECAR_QUERY_CHUNK_SIZE);
      const body = await withBackoffRetry(
        `sidecar.query-blobs(${params.owner})`,
        async () => {
          const reqSignal = params.signal
            ? AbortSignal.any([AbortSignal.timeout(120_000), params.signal])
            : AbortSignal.timeout(120_000);
          const response = await this.fetchImpl(`${params.sidecarBaseUrl}/walrus/query-blobs`, {
            method: 'POST',
            headers,
            body: JSON.stringify({
              owner: params.owner,
              blobIds: chunk,
              includeStorageLease: true,
              limit: chunk.length,
            }),
            signal: reqSignal,
          });
          if (isRetryableHttpStatus(response.status)) {
            throw new Error(`Sidecar /walrus/query-blobs returned HTTP ${response.status}`);
          }
          if (response.status !== 200) {
            throw new Error(`Sidecar /walrus/query-blobs failed with HTTP ${response.status}`);
          }
          return (await response.json()) as {
            blobs?: Array<{ blobId: string; objectId: string; storageEndEpoch: number }>;
            currentEpoch?: number;
          };
        },
        { signal: params.signal },
      );
      if (typeof body.currentEpoch === 'number') {
        currentEpoch = currentEpoch === null ? body.currentEpoch : Math.max(currentEpoch, body.currentEpoch);
      }
      if (Array.isArray(body.blobs)) {
        allBlobs.push(...body.blobs);
      }
    }

    return {
      leasesByBlobId: reduceSidecarLeases(allBlobs),
      currentEpoch,
    };
  }
}
