import { Ed25519Keypair } from '@mysten/sui/keypairs/ed25519';
import { Transaction, coinWithBalance } from '@mysten/sui/transactions';
import { normalizeStructTag, normalizeSuiAddress } from '@mysten/sui/utils';
import { blobIdToInt } from '@mysten/walrus';
import type { ChainClient } from '../src/chain.js';
import type { RenewalDb, VectorCandidateRow } from '../src/db.js';
import { ownerBlobKey } from '../src/db.js';
import type { MetadataWorkerPool } from '../src/metadata.js';
import { SUI_COIN_TYPE, resolveNetworkConfig } from '../src/network.js';

export function makeSigner(alias: string) {
  const kp = Ed25519Keypair.generate();
  const flagged = Buffer.concat([Buffer.from([0]), kp.getPublicKey().toRawBytes()]).toString('base64');
  const address = normalizeSuiAddress(kp.toSuiAddress());
  return {
    spec: { fundingAlias: alias, fundingPublicKey: flagged, fundingAddress: address },
    signer: kp,
  };
}

export function makeWriter(alias: string) {
  return makeSigner(alias).spec;
}

export function makeStubDb(
  rows: VectorCandidateRow[] = [],
  deleteTracking: Set<string> = new Set(),
  overrides: Partial<RenewalDb> = {},
): RenewalDb {
  return {
    async serverVersion() {
      return 'PostgreSQL 17.0 stub';
    },
    async fetchDeleteTrackedKeys(pairs) {
      const out = new Set<string>();
      for (const p of pairs) {
        const k = ownerBlobKey(p.owner, p.blobId);
        if (deleteTracking.has(k)) out.add(k);
      }
      return out;
    },
    async fetchCandidateBatch({ afterId, limit, maxEndEpoch, owners }) {
      const ownerSet = owners && owners.length > 0 ? new Set(owners.map((o) => normalizeSuiAddress(o))) : null;
      return rows
        .filter((r) => afterId === null || r.id > afterId)
        .filter((r) => !ownerSet || ownerSet.has(normalizeSuiAddress(r.owner)))
        .filter((r) => maxEndEpoch === null || r.end_epoch === null || r.end_epoch <= maxEndEpoch)
        .slice(0, limit);
    },
    async updateRenewedEntries() {
      return { updatedIds: [], missingIds: [], mismatchedIds: [] };
    },
    async fetchEntriesByIds() {
      return [];
    },
    async fetchTombstoneIds() {
      return new Set();
    },
    async close() {},
    ...overrides,
  };
}

export function makeStubChain(params: {
  network?: 'mainnet' | 'testnet';
  currentEpoch?: number;
  leases?: Map<string, { objectId: string; storageEndEpoch: number }>;
  overrides?: Partial<ChainClient>;
}): ChainClient {
  const net = resolveNetworkConfig(params.network ?? 'testnet');
  const currentEpoch = params.currentEpoch ?? 50;
  const leases = params.leases ?? new Map();
  return {
    network: net,
    sui: {} as any,
    getWalrusClient() {
      return {} as any;
    },
    invalidateWalrusClient() {},
    async getChainIdentifier() {
      return net.chainId;
    },
    async getCurrentSuiEpoch() {
      return BigInt(currentEpoch);
    },
    async getEpochSchedule() {
      return { epoch: currentEpoch, durationMs: 86_400_000, observedAt: new Date() };
    },
    async getSystemState() {
      return { epoch: currentEpoch, numShards: 1000 };
    },
    async estimateStorageCost(sizeBytes, epochs) {
      const storageCost = BigInt(sizeBytes) * BigInt(epochs) * 100n;
      const writeCost = 500_000n;
      return { storageCost, writeCost, totalCost: storageCost + writeCost };
    },
    async getAddressBalance() {
      return 100_000_000_000n;
    },
    async getWriterBalances() {
      return {};
    },
    async getObject() {
      return {};
    },
    async fetchBlobMetadata() {
      return { memwal_namespace: 'default' };
    },
    async getTransactionOrNull() {
      return null;
    },
    async executeTransaction() {
      return null;
    },
    async waitForTransaction() {
      return null;
    },
    async checkSidecarReadiness() {
      return {
        suiNetwork: net.network,
        serverKeyAddresses: [],
        chainIdentifier: net.chainId,
        walrusPackageId: net.walrusPackageId,
      };
    },
    async querySidecarLeases({ blobIds }) {
      const map = new Map();
      for (const bid of blobIds) {
        const lease = leases.get(bid);
        if (lease) map.set(bid, { blobId: bid, ...lease });
      }
      return { leasesByBlobId: map, currentEpoch };
    },
    ...params.overrides,
  };
}

export function makeStubMetadataPool(fillByte = 7): MetadataWorkerPool {
  return {
    async compute({ bytes, expectedBlobId }: { bytes: Uint8Array; expectedBlobId: string }) {
      return {
        blobId: expectedBlobId,
        rootHash: new Uint8Array(32).fill(fillByte),
        unencodedLength: String(bytes.length),
        encodingType: 'RS2',
      };
    },
    async close() {},
  } as unknown as MetadataWorkerPool;
}

/**
 * Real offline Sui client plugin (no Transaction.prototype.build monkey-patch).
 * Resolves CoinWithBalance intents into real FundsWithdrawal inputs (or custom behavior
 * for negative tests), resolves UnresolvedObject inputs, and fills gasPrice/gasBudget.
 */
export function makeOfflineResolveSuiClient(
  balancesBySenderCoin: Map<string, bigint> = new Map(),
  options: {
    getBalanceOverride?: (args: {
      owner: string;
      coinType: string;
    }) => Promise<bigint | { addressBalance: bigint; coinBalance: bigint }>;
    listCoinsOverride?: (args: { owner: string; coinType: string }) => Promise<Array<{ objectId: string; version: string; digest: string; balance: string }>>;
    onBuild?: (txData: any, buildOpts: any) => void;
  } = {},
) {
  return {
    core: {
      getReferenceGasPrice: async () => ({ referenceGasPrice: '1000' }),
      listCoins: async (args: { owner: string; coinType: string }) => {
        const objects = options.listCoinsOverride ? await options.listCoinsOverride(args) : [];
        return { objects, hasNextPage: false, cursor: null };
      },
      getObjects: async ({ objectIds }: { objectIds: string[] }) => ({
        objects: objectIds.map((objectId) => ({
          objectId,
          type: `0x2::coin::Coin<${SUI_COIN_TYPE}>`,
        })),
      }),
      getBalance: async ({ owner, coinType }: { owner: string; coinType: string }) => {
        const key = `${normalizeSuiAddress(owner)}|${normalizeStructTag(coinType)}`;
        const raw = options.getBalanceOverride
          ? await options.getBalanceOverride({ owner, coinType })
          : (balancesBySenderCoin.get(key) ?? 100_000_000_000n);
        const addressBalance = typeof raw === 'bigint' ? raw : raw.addressBalance;
        const coinBalance = typeof raw === 'bigint' ? 0n : raw.coinBalance;
        return {
          balance: {
            coinType,
            balance: (addressBalance + coinBalance).toString(),
            coinBalance: coinBalance.toString(),
            addressBalance: addressBalance.toString(),
          },
        };
      },
      resolveTransactionPlugin: () => {
        return async (txData: any, buildOpts: any, next: () => Promise<void>) => {
          options.onBuild?.(txData, buildOpts);

          for (const input of txData.inputs) {
            if (input.$kind === 'UnresolvedObject') {
              const id = normalizeSuiAddress(input.UnresolvedObject.objectId);
              delete input.UnresolvedObject;
              input.$kind = 'Object';
              input.Object = {
                $kind: 'ImmOrOwnedObject',
                ImmOrOwnedObject: {
                  objectId: id,
                  version: '1',
                  digest: '11111111111111111111111111111111',
                },
              };
            }
          }

          if (!buildOpts.onlyTransactionKind) {
            txData.gasData.owner ??= txData.sender;
            txData.gasData.price ??= '1000';
            txData.gasData.budget ??= '20000000';
            txData.gasData.payment ??= [];
          }
          await next();
        };
      },
    },
  };
}

/** Decode JSON payload attached to `0x2::mock_walrus::*` pure argument in offline tests. */
export function decodeMockTxMeta(bytes: Uint8Array): {
  kind: string;
  blobId: string;
  size?: number;
  epochs?: number;
  blobObjectId?: string;
  sender: string;
} {
  const data = Transaction.from(bytes).getData();
  const mockCmd = data.commands.find(
    (c: any) => c.$kind === 'MoveCall' && c.MoveCall?.module === 'mock_walrus',
  ) as any;
  if (!mockCmd) {
    throw new Error('Expected mock_walrus MoveCall in transaction');
  }
  const pureInputIdx = mockCmd.MoveCall.arguments[0].Input;
  const pureInput = data.inputs[pureInputIdx] as any;
  const rawBytes = Buffer.from(pureInput.Pure.bytes, 'base64');
  let lenBytes = 0;
  while (lenBytes < rawBytes.length && (rawBytes[lenBytes] & 0x80) !== 0) lenBytes += 1;
  const meta = JSON.parse(rawBytes.subarray(lenBytes + 1).toString('utf8'));
  return { ...meta, sender: normalizeSuiAddress(String(data.sender)) };
}

/** In-memory Walrus/Sui ChainClient supporting full register -> certify -> verify flows offline. */
export function makeFlowChain(
  owner: string,
  items: Array<{ blobId: string; sourceObj: string; size: number; namespace: string }>,
): ChainClient {
  const net = resolveNetworkConfig('testnet');
  const objects = new Map<string, any>();
  const leases = new Map<string, { objectId: string; storageEndEpoch: number }>();
  const txs = new Map<string, any>();
  let nextObj = 500;
  for (const item of items) {
    leases.set(item.blobId, { objectId: item.sourceObj, storageEndEpoch: 52 });
    objects.set(item.sourceObj, {
      objectId: item.sourceObj,
      objectType: `${net.walrusPackageId}::blob::Blob`,
      owner: { AddressOwner: owner },
      json: {
        blob_id: blobIdToInt(item.blobId).toString(),
        size: String(item.size),
        deletable: true,
        certified_epoch: 40,
        storage: { end_epoch: 52 },
      },
    });
  }
  const fakeWalrus: any = {
    sendUploadRelayTip: () => (t: Transaction) => {
      t.add(coinWithBalance({ type: SUI_COIN_TYPE, balance: 250_000n }));
    },
    registerBlob: ({ blobId, size, epochs }: any) => (t: Transaction) => {
      const wal = t.add(coinWithBalance({ type: net.walCoinType, balance: 1_000_000n }));
      return t.moveCall({
        target: '0x2::mock_walrus::register',
        arguments: [t.pure.string(JSON.stringify({ kind: 'register', blobId, size, epochs })), wal],
      });
    },
    writeBlobToUploadRelay: async ({ blobId }: any) => ({
      blobId,
      certificate: { signers: [0, 1], serializedMessage: new Uint8Array([1]), signature: new Uint8Array([2]) },
    }),
    certifyBlobTransaction: ({ blobId, blobObjectId }: any) => {
      const tx = new Transaction();
      tx.moveCall({
        target: '0x2::mock_walrus::certify',
        arguments: [tx.pure.string(JSON.stringify({ kind: 'certify', blobId, blobObjectId }))],
      });
      return tx;
    },
  };
  return makeStubChain({
    network: 'testnet',
    currentEpoch: 50,
    leases,
    overrides: {
      sui: makeOfflineResolveSuiClient(new Map()) as any,
      getWalrusClient: () => fakeWalrus,
      async getObject(objectId) {
        const obj = objects.get(objectId);
        if (!obj) throw Object.assign(new Error(`Object ${objectId} not found`), { code: 'NOT_FOUND' });
        return obj;
      },
      async fetchBlobMetadata() {
        return { memwal_owner: owner, memwal_namespace: 'bulk' };
      },
      async getTransactionOrNull(digest) {
        return txs.get(digest) ?? null;
      },
      async executeTransaction(bytes) {
        const built = Transaction.from(bytes);
        const digest = await built.getDigest();
        const meta = decodeMockTxMeta(bytes);
        let createdId: string | null = null;
        if (meta.kind === 'register') {
          createdId = normalizeSuiAddress(`0x${(nextObj++).toString(16)}`);
          objects.set(createdId, {
            objectId: createdId,
            objectType: `${net.walrusPackageId}::blob::Blob`,
            owner: { AddressOwner: meta.sender },
            json: {
              blob_id: blobIdToInt(meta.blobId).toString(),
              size: String(meta.size),
              deletable: true,
              certified_epoch: null,
              storage: { end_epoch: 50 + (meta.epochs ?? 0) },
            },
          });
        } else if (meta.kind === 'certify' && meta.blobObjectId) {
          const obj = objects.get(meta.blobObjectId);
          obj.json.certified_epoch = 50;
          obj.owner = { AddressOwner: owner };
        }
        const wrapped = {
          Transaction: {
            digest,
            status: { success: true },
            effects: {
              bcs: new Uint8Array([1]),
              status: { success: true },
              gasUsed: { computationCost: '1000000', storageCost: '2000000', storageRebate: '500000' },
              changedObjects: createdId
                ? [{ objectId: createdId, idOperation: 'Created', outputState: 'ObjectWrite' }]
                : [],
            },
            objectTypes: createdId ? { [createdId]: normalizeStructTag(`${net.walrusPackageId}::blob::Blob`) } : {},
            events: [],
          },
        };
        txs.set(digest, wrapped);
        return wrapped;
      },
      async waitForTransaction(digest) {
        return txs.get(digest);
      },
    },
  });
}
