import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { bcs } from '@mysten/sui/bcs';
import { SuiGrpcClient } from '@mysten/sui/grpc';
import { normalizeStructTag, normalizeSuiAddress } from '@mysten/sui/utils';
import { WalrusClient, blobIdFromInt } from '@mysten/walrus';
import type { NetworkConfig } from './network.js';
import { SUI_COIN_TYPE } from './network.js';
import {
  SystemicRunError,
  cleanError,
  isConfirmedNotFoundError,
  isDefaultRetryableError,
  isRetryableHttpStatus,
  sleepWithSignal,
  withBackoffRetry,
} from './retry.js';
import type { BalanceReader } from './writers.js';

const WALRUS_CLIENT_MAX_AGE_MS = 60_000;
const SIDECAR_QUERY_CHUNK_SIZE = 100;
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
  fetchBlobMetadata(
    objectId: string,
    options?: { retryNotFound?: boolean; signal?: AbortSignal },
  ): Promise<Record<string, string>>;
  getWriterBalances(addresses: string[]): Promise<Record<string, { suiMist: string; walFrost: string }>>;
  getTransactionOrNull(
    digest: string,
    options?: { signal?: AbortSignal; confirmNotFoundAttempts?: number; confirmNotFoundDelayMs?: number },
  ): Promise<any | null>;
  executeTransaction(bytes: Uint8Array, signature: string): Promise<any>;
  waitForTransaction(digest: string): Promise<any>;
  checkSidecarReadiness(sidecarBaseUrl: string, writerAddresses: string[]): Promise<SidecarReadiness>;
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

export class LiveChainClient implements ChainClient {
  readonly sui: SuiGrpcClient;
  private walrusInstance: WalrusClient | null = null;
  private walrusCreatedAtMs = 0;

  constructor(
    readonly network: NetworkConfig,
    private readonly fetchImpl: typeof fetch = globalThis.fetch,
    private readonly walrusMaxAgeMs = WALRUS_CLIENT_MAX_AGE_MS,
    private readonly rpcReadTimeoutMs = RPC_READ_TIMEOUT_MS,
  ) {
    this.sui = new SuiGrpcClient({ network: network.network, baseUrl: network.suiGrpcUrl });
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
    const res = await withBackoffRetry('sui.getCurrentSystemState', () =>
      withRpcTimeout(
        'sui.getCurrentSystemState',
        this.sui.core.getCurrentSystemState(),
        this.rpcReadTimeoutMs,
      ),
    );
    return BigInt(res.systemState.epoch);
  }

  async getEpochSchedule(): Promise<EpochSchedule> {
    return withBackoffRetry('walrus.epochSchedule', async () => {
      const client = this.getWalrusClient();
      const [staking, system] = await Promise.all([client.stakingState(), client.systemState()]);
      const epoch = Number(system.committee.epoch);
      const durationMs = Number(staking.epoch_duration);
      assert.ok(Number.isInteger(epoch) && Number.isSafeInteger(durationMs) && durationMs > 0);
      return { epoch, durationMs, observedAt: new Date() };
    });
  }

  async getSystemState(): Promise<{ epoch: number; numShards: number }> {
    return withBackoffRetry('walrus.systemState', async () => {
      const system = await this.getWalrusClient().systemState();
      const epoch = Number(system.committee.epoch);
      const numShards = Number(system.committee.n_shards);
      assert.ok(Number.isInteger(epoch) && Number.isInteger(numShards) && numShards > 0);
      return { epoch, numShards };
    });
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
    return withRpcTimeout(
      'sui.executeTransaction',
      this.sui.core.executeTransaction({
        transaction: bytes,
        signatures: [signature],
        include: { effects: true, transaction: true, objectTypes: true, events: true },
      }),
      RPC_EXEC_TIMEOUT_MS,
    );
  }

  async waitForTransaction(digest: string): Promise<any> {
    return this.sui.core.waitForTransaction({
      digest,
      include: { effects: true, transaction: true, objectTypes: true, events: true },
      timeout: RPC_EXEC_TIMEOUT_MS,
    });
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
