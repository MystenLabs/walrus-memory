import { bcs } from '@mysten/sui/bcs';
import { Ed25519Keypair } from '@mysten/sui/keypairs/ed25519';
import { normalizeStructTag, normalizeSuiAddress } from '@mysten/sui/utils';
import type { ChainClient } from '../src/chain.js';
import type { RenewalDb, VectorCandidateRow } from '../src/db.js';
import { normalizeOwnerKey, ownerBlobKey } from '../src/db.js';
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
    async fetchCandidateOwners({ afterOwner, limit, maxEndEpoch, owners }) {
      const ownerSet = owners && owners.length > 0 ? new Set(owners.map((o) => normalizeOwnerKey(o))) : null;
      const normAfter = afterOwner !== null ? normalizeOwnerKey(afterOwner) : null;
      const matchingOwners = [
        ...new Set(
          rows
            .filter((r) => !ownerSet || ownerSet.has(normalizeOwnerKey(r.owner)))
            .filter((r) => maxEndEpoch === null || r.end_epoch === null || r.end_epoch <= maxEndEpoch)
            .map((r) => normalizeOwnerKey(r.owner)),
        ),
      ].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      return matchingOwners
        .filter((o) => normAfter === null || o > normAfter)
        .slice(0, limit);
    },
    async fetchCandidateBatch({ afterId, limit, maxEndEpoch, owners }) {
      const ownerSet = owners && owners.length > 0 ? new Set(owners.map((o) => normalizeOwnerKey(o))) : null;
      return rows
        .filter((r) => afterId === null || r.id > afterId)
        .filter((r) => !ownerSet || ownerSet.has(normalizeOwnerKey(r.owner)))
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
    async checkRelayerConfig() {
      return {
        network: net.network,
        trustedBlobUploaderAddresses: [],
      };
    },
    async listOwnerLeases({ blobIds }) {
      const map = new Map();
      const filter = blobIds ? new Set(blobIds) : null;
      for (const [bid, lease] of leases.entries()) {
        if (!filter || filter.has(bid)) {
          map.set(bid, { blobId: bid, ...lease });
        }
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

/**
 * Build a valid Sui GraphQL v2 `GetTransactionBlockDocument` payload with real BCS-encoded
 * `TransactionEffects` so `SuiGraphQLClient.getTransaction` parses sender + Created objects end-to-end.
 */
export function makeGraphqlTransactionPayload(params: {
  digest: string;
  sender: string;
  createdObjectId?: string;
  owner?: string;
  success?: boolean;
}) {
  const normSender = normalizeSuiAddress(params.sender);
  const normOwner = normalizeSuiAddress(params.owner ?? params.sender);
  const changedObjects: any[] = params.createdObjectId
    ? [
        [
          normalizeSuiAddress(params.createdObjectId),
          {
            inputState: { NotExist: null },
            outputState: {
              ObjectWrite: ['11111111111111111111111111111111', { AddressOwner: normOwner }],
            },
            idOperation: { Created: null },
          },
        ],
      ]
    : [];
  const effectsBcs = bcs.TransactionEffects.serialize({
    V2: {
      status: params.success === false ? { Failure: { error: { InsufficientGas: null }, command: 0 } } : { Success: null },
      executedEpoch: 50n,
      gasUsed: {
        computationCost: 1n,
        storageCost: 1n,
        storageRebate: 0n,
        nonRefundableStorageFee: 0n,
      },
      transactionDigest: '11111111111111111111111111111111',
      gasObjectIndex: null,
      eventsDigest: null,
      dependencies: [],
      lamportVersion: 1n,
      changedObjects,
      unchangedConsensusObjects: [],
      auxDataDigest: null,
    },
  }).toBase64();

  return {
    digest: params.digest,
    transactionJson: {
      sender: normSender,
      gasPayment: { owner: normSender, price: '1000', budget: '10000000', objects: [] },
      kind: { programmableTransaction: { inputs: [], commands: [] } },
    },
    signatures: [],
    effects: {
      status: params.success === false ? 'FAILURE' : 'SUCCESS',
      executionError: null,
      epoch: { epochId: 50 },
      effectsBcs,
    },
  };
}
