import { Transaction, coinWithBalance } from '@mysten/sui/transactions';
import { normalizeStructTag, normalizeSuiAddress } from '@mysten/sui/utils';
import { blobIdToInt } from '@mysten/walrus';
import type { ChainClient } from '../src/chain.js';
import { SUI_COIN_TYPE, resolveNetworkConfig } from '../src/network.js';
import { makeOfflineResolveSuiClient, makeStubChain } from './helpers.js';

function decodeMockMeta(bytes: Uint8Array) {
  const data = Transaction.from(bytes).getData();
  const cmd = data.commands.find(
    (c: any) => c.$kind === 'MoveCall' && c.MoveCall?.module === 'mock_walrus',
  ) as any;
  const raw = Buffer.from((data.inputs[cmd.MoveCall.arguments[0].Input] as any).Pure.bytes, 'base64');
  let i = 0;
  while (i < raw.length && (raw[i] & 0x80) !== 0) i += 1;
  return {
    ...JSON.parse(raw.subarray(i + 1).toString('utf8')),
    sender: normalizeSuiAddress(String(data.sender)),
  };
}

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
        const meta = decodeMockMeta(bytes);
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
              storage: { end_epoch: 50 + meta.epochs },
            },
          });
        } else if (meta.kind === 'certify') {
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
