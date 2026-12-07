import assert from 'node:assert/strict';
import { bcs } from '@mysten/sui/bcs';
import { SuiGrpcClient } from '@mysten/sui/grpc';
import { normalizeStructTag, normalizeSuiAddress } from '@mysten/sui/utils';
import { WalrusClient, blobIdFromInt } from '@mysten/walrus';
import type { NetworkConfig } from './network.js';
import { SUI_COIN_TYPE } from './network.js';
import { isRetryableHttpStatus, withBackoffRetry } from './retry.js';
import type { BalanceReader } from './writers.js';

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
  nonexistentBlobIds: Set<string>;
  currentEpoch: number | null;
}

export interface SidecarReadiness {
  suiNetwork: string;
  serverKeyAddresses: string[];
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
  readonly walrus: WalrusClient;
  getChainIdentifier(): Promise<string>;
  getCurrentSuiEpoch(): Promise<bigint>;
  getEpochSchedule(): Promise<EpochSchedule>;
  getSystemState(): Promise<{ epoch: number; numShards: number }>;
  estimateStorageCost(sizeBytes: number, epochs: number): Promise<StoragePriceQuote>;
  getObject(objectId: string): Promise<any>;
  fetchBlobMetadata(objectId: string): Promise<Record<string, string>>;
  getWriterBalances(addresses: string[]): Promise<Record<string, { suiMist: string; walFrost: string }>>;
  getTransaction(digest: string): Promise<any>;
  executeTransaction(bytes: Uint8Array, signature: string): Promise<any>;
  waitForTransaction(digest: string): Promise<any>;
  checkSidecarReadiness(sidecarBaseUrl: string, writerAddresses: string[]): Promise<SidecarReadiness>;
  querySidecarLeases(params: {
    sidecarBaseUrl: string;
    sidecarAuthToken?: string;
    owner: string;
    blobIds: string[];
  }): Promise<SidecarLeaseResponse>;
}

export function extractAddressOwner(object: any): string | null {
  const raw =
    object?.owner?.AddressOwner ??
    object?.owner?.address ??
    object?.owner?.owner ??
    (object?.owner?.$kind === 'AddressOwner' ? object.owner.AddressOwner : null);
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
 * Verify sidecar /ready reports matching network/chain/Walrus package AND that
 * every renewal writer address is present in SERVER_SUI_ADDRESS_SET so /api/restore
 * and expiry refresh sweeps trust renewed Blobs.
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
  if (ready.chainIdentifier && ready.chainIdentifier !== expected.chainId) {
    throw new Error(
      `Sidecar chainIdentifier ${ready.chainIdentifier} does not match ${expected.network} (${expected.chainId})`,
    );
  }
  if (
    ready.walrusPackageId &&
    normalizeSuiAddress(ready.walrusPackageId) !== normalizeSuiAddress(expected.walrusPackageId)
  ) {
    throw new Error(
      `Sidecar WALRUS_PACKAGE_ID ${ready.walrusPackageId} does not match ${expected.walrusPackageId}`,
    );
  }
  const trusted = new Set(ready.serverKeyAddresses.map((addr) => normalizeSuiAddress(addr)));
  const untrusted = writerAddresses
    .map((addr) => normalizeSuiAddress(addr))
    .filter((addr) => !trusted.has(addr));
  if (untrusted.length > 0) {
    throw new Error(
      `Renewal writer address(es) not registered in sidecar SERVER_SUI_ADDRESS_SET: ${untrusted.join(', ')}. ` +
        `Blobs created by unregistered writers are rejected by /api/restore and ignored by the expiry sweep. ` +
        `Register these writers on the sidecar first (or pass --skip-provenance-check only for non-production tests).`,
    );
  }
}

export class LiveChainClient implements ChainClient {
  readonly sui: SuiGrpcClient;
  readonly walrus: WalrusClient;

  constructor(
    readonly network: NetworkConfig,
    private readonly fetchImpl: typeof fetch = globalThis.fetch,
  ) {
    this.sui = new SuiGrpcClient({ network: network.network, baseUrl: network.suiGrpcUrl });
    this.walrus = new WalrusClient({
      network: network.network,
      suiClient: this.sui,
      uploadRelay: {
        host: network.relayUrl,
        sendTip: { max: 10_000_000 },
        timeout: 120_000,
      },
      storageNodeClientOptions: { timeout: 30_000 },
    });
  }

  private freshWalrusReader(): WalrusClient {
    return new WalrusClient({ network: this.network.network, suiClient: this.sui });
  }

  async getChainIdentifier(): Promise<string> {
    const res = await this.sui.core.getChainIdentifier();
    return String(res.chainIdentifier);
  }

  async getCurrentSuiEpoch(): Promise<bigint> {
    const res = await this.sui.core.getCurrentSystemState();
    return BigInt(res.systemState.epoch);
  }

  async getEpochSchedule(): Promise<EpochSchedule> {
    return withBackoffRetry('walrus.epochSchedule', async () => {
      const reader = this.freshWalrusReader();
      const [staking, system] = await Promise.all([reader.stakingState(), reader.systemState()]);
      const epoch = Number(system.committee.epoch);
      const durationMs = Number(staking.epoch_duration);
      assert.ok(Number.isInteger(epoch) && Number.isSafeInteger(durationMs) && durationMs > 0);
      return { epoch, durationMs, observedAt: new Date() };
    });
  }

  async getSystemState(): Promise<{ epoch: number; numShards: number }> {
    return withBackoffRetry('walrus.systemState', async () => {
      const reader = this.freshWalrusReader();
      const system = await reader.systemState();
      const epoch = Number(system.committee.epoch);
      const numShards = Number(system.committee.n_shards);
      assert.ok(Number.isInteger(epoch) && Number.isInteger(numShards) && numShards > 0);
      return { epoch, numShards };
    });
  }

  async estimateStorageCost(sizeBytes: number, epochs: number): Promise<StoragePriceQuote> {
    const quote = await withBackoffRetry('walrus.storageCost', () =>
      this.walrus.storageCost(Math.max(1, sizeBytes), epochs),
    );
    return {
      storageCost: BigInt(quote.storageCost),
      writeCost: BigInt(quote.writeCost),
      totalCost: BigInt(quote.totalCost),
    };
  }

  async getAddressBalance(owner: string, coinType: string): Promise<bigint> {
    const res = await withBackoffRetry('sui.getBalance', () =>
      this.sui.core.getBalance({ owner: normalizeSuiAddress(owner), coinType }),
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

  async getObject(objectId: string): Promise<any> {
    return withBackoffRetry(`sui.getObject(${objectId})`, async () => {
      const res = await this.sui.core.getObject({
        objectId,
        include: { json: true, previousTransaction: true },
      });
      assert.ok(res.object, `Object ${objectId} missing from gRPC response`);
      return res.object;
    });
  }

  async fetchBlobMetadata(objectId: string): Promise<Record<string, string>> {
    return withBackoffRetry(`sui.getDynamicField(${objectId})`, async () => {
      try {
        const dynField = await (this.sui as any).getDynamicField({
          parentId: objectId,
          name: METADATA_FIELD_NAME_GRPC,
        });
        const valueBcs = dynField?.dynamicField?.value?.bcs;
        if (!valueBcs) return {};
        const parsed = WALRUS_METADATA_BCS.parse(valueBcs);
        return Object.fromEntries(parsed.metadata.entries());
      } catch (error: any) {
        const msg = String(error?.message ?? error);
        if (/not found|does not exist|dynamic field/i.test(msg)) return {};
        throw error;
      }
    });
  }

  async getTransaction(digest: string): Promise<any> {
    return this.sui.core.getTransaction({
      digest,
      include: { effects: true, transaction: true, objectTypes: true, events: true },
    });
  }

  async executeTransaction(bytes: Uint8Array, signature: string): Promise<any> {
    return this.sui.core.executeTransaction({
      transaction: bytes,
      signatures: [signature],
      include: { effects: true, transaction: true, objectTypes: true, events: true },
    });
  }

  async waitForTransaction(digest: string): Promise<any> {
    return this.sui.core.waitForTransaction({
      digest,
      include: { effects: true, transaction: true, objectTypes: true, events: true },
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
  }): Promise<SidecarLeaseResponse> {
    const headers: Record<string, string> = { 'content-type': 'application/json' };
    if (params.sidecarAuthToken) {
      headers.authorization = `Bearer ${params.sidecarAuthToken}`;
    }
    const body = await withBackoffRetry(`sidecar.query-blobs(${params.owner})`, async () => {
      const response = await this.fetchImpl(`${params.sidecarBaseUrl}/walrus/query-blobs`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          owner: params.owner,
          blobIds: params.blobIds,
          includeStorageLease: true,
          limit: params.blobIds.length,
        }),
        signal: AbortSignal.timeout(120_000),
      });
      if (isRetryableHttpStatus(response.status)) {
        throw new Error(`Sidecar /walrus/query-blobs returned HTTP ${response.status}`);
      }
      if (response.status !== 200) {
        throw new Error(`Sidecar /walrus/query-blobs failed with HTTP ${response.status}`);
      }
      return (await response.json()) as {
        blobs?: Array<{ blobId: string; objectId: string; storageEndEpoch: number }>;
        nonexistentBlobIds?: string[];
        currentEpoch?: number;
      };
    });
    return {
      leasesByBlobId: reduceSidecarLeases(body.blobs ?? []),
      nonexistentBlobIds: new Set(body.nonexistentBlobIds ?? []),
      currentEpoch: typeof body.currentEpoch === 'number' ? body.currentEpoch : null,
    };
  }
}
