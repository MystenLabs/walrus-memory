import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { Ed25519Keypair } from '@mysten/sui/keypairs/ed25519';
import { Transaction } from '@mysten/sui/transactions';
import { normalizeStructTag, normalizeSuiAddress } from '@mysten/sui/utils';
import { blobIdFromInt, blobIdToInt } from '@mysten/walrus';
import type { ChainClient } from '../src/chain.js';
import { parseCliArgs } from '../src/cli.js';
import type { RenewalDb, VectorVerificationRow } from '../src/db.js';
import type { MetadataWorkerPool } from '../src/metadata.js';
import { resolveNetworkConfig } from '../src/network.js';
import { migrateCohort, reconcilePending } from '../src/renew.js';
import { RenewalStore } from '../src/store.js';
import { verifyRun } from '../src/verify.js';
import { AddressBalanceLedger, writersFingerprint } from '../src/writers.js';

function makeSigner(alias: string) {
  const kp = Ed25519Keypair.generate();
  const flagged = Buffer.concat([Buffer.from([0]), kp.getPublicKey().toRawBytes()]).toString('base64');
  const address = normalizeSuiAddress(kp.toSuiAddress());
  return {
    spec: { fundingAlias: alias, fundingPublicKey: flagged, fundingAddress: address },
    signer: kp,
  };
}

describe('CLI argument defaults', () => {
  it('sets metadataThreads >= 1 by default and network-appropriate renewalEpochs', () => {
    const testnet = parseCliArgs(['run', '--network', 'testnet']);
    assert.equal(testnet.metadataThreads, 4);
    assert.equal(testnet.renewalEpochs, 5);
    assert.equal(testnet.useAdvisoryLock, true);

    const mainnet = parseCliArgs(['plan', '--network', 'mainnet', '--count', '250', '--max-end-epoch', '55']);
    assert.equal(mainnet.metadataThreads, 4);
    assert.equal(mainnet.renewalEpochs, 15);
    assert.equal(mainnet.count, 250);
    assert.equal(mainnet.maxEndEpoch, 55);
  });
});

describe('reconcilePending non-deadlocking recovery', () => {
  it('marks FailedTransaction and expired prepared rows without deadlocking future runs', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-reconcile-'));
    const store = new RenewalStore(dir);
    try {
      const w1 = makeSigner('w1');
      const w2 = makeSigner('w2');
      const net = resolveNetworkConfig('mainnet');
      store.createOrResumeRun({
        runId: 'rec-1',
        network: 'mainnet',
        renewalEpochs: 15,
        maxEndEpoch: null,
        targetCount: 2,
        writersFingerprint: writersFingerprint([w1.spec, w2.spec]),
        writers: [w1.spec, w2.spec],
      });

      // Build a real serialized tx with an expired Epoch=10 expiration.
      const tx = new Transaction();
      tx.setSender(w1.spec.fundingAddress);
      tx.setGasOwner(w1.spec.fundingAddress);
      tx.setGasPayment([]);
      tx.setGasBudget(10_000_000);
      tx.setGasPrice(1_000);
      tx.setExpiration({ Epoch: 10 });
      const txBytes = await tx.build();
      const expiredDigest = await Transaction.from(txBytes).getDigest();

      const owner = normalizeSuiAddress('0xabc');
      store.appendJournal({
        runId: 'rec-1',
        owner,
        blobId: 'blob-failed',
        phase: 'renew.register',
        state: 'prepared',
        digest: 'DigestFailed111',
        payload: { digest: 'DigestFailed111', sender: w1.spec.fundingAddress, bytes: '' },
      });
      store.appendJournal({
        runId: 'rec-1',
        owner,
        blobId: 'blob-expired',
        phase: 'renew.register',
        state: 'prepared',
        digest: expiredDigest,
        payload: {
          digest: expiredDigest,
          sender: w1.spec.fundingAddress,
          bytes: Buffer.from(txBytes).toString('base64'),
        },
      });

      const chain: ChainClient = {
        network: net,
        sui: {} as any,
        walrus: {} as any,
        async getChainIdentifier() { return net.chainId; },
        async getCurrentSuiEpoch() { return 50n; },
        async getEpochSchedule() { return { epoch: 50, durationMs: 1_209_600_000, observedAt: new Date() }; },
        async getSystemState() { return { epoch: 50, numShards: 1000 }; },
        async estimateStorageCost() { return { storageCost: 0n, writeCost: 0n, totalCost: 0n }; },
        async getAddressBalance() { return 10_000_000_000n; },
        async getWriterBalances() { return {}; },
        async getObject() { return {}; },
        async fetchBlobMetadata() { return {}; },
        async getTransaction(digest) {
          if (digest === 'DigestFailed111') return { FailedTransaction: { status: { error: 'MoveAbort' } } };
          throw new Error('Transaction not found');
        },
        async executeTransaction() { throw new Error('Should not execute expired tx'); },
        async waitForTransaction() { throw new Error('Should not wait'); },
        async checkSidecarReadiness() { return { suiNetwork: 'mainnet', serverKeyAddresses: [], chainIdentifier: net.chainId, walrusPackageId: net.walrusPackageId }; },
        async querySidecarLeases() { return { leasesByBlobId: new Map(), nonexistentBlobIds: new Set(), currentEpoch: 50 }; },
      };

      const ledger = new AddressBalanceLedger(
        new Set([w1.spec.fundingAddress, w2.spec.fundingAddress]),
        chain,
      );
      const summary = await reconcilePending({
        db: {} as RenewalDb,
        chain,
        store,
        metadataPool: {} as MetadataWorkerPool,
        signers: new Map([
          [w1.spec.fundingAddress, w1.signer],
          [w2.spec.fundingAddress, w2.signer],
        ]),
        ledger,
        runId: 'rec-1',
        runDir: path.join(dir, 'runs', 'rec-1'),
        renewalEpochs: 15,
        workers: 2,
        chainConcurrency: 2,
        execute: true,
      });

      assert.equal(summary.checked, 2);
      assert.equal(summary.failedOnChain, 1);
      assert.equal(summary.expiredUnsubmitted, 1);
      assert.equal(store.listPendingPrepared('rec-1').length, 0);
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe('migrateCohort isolation, resume, no seal_encrypt_fence, and multi-writer verifyRun', () => {
  it('isolates pre-payment and post-payment failures, resumes without double-paying, and verifies across 2 writers', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-migrate-'));
    const store = new RenewalStore(dir);
    try {
      const w1 = makeSigner('w1');
      const w2 = makeSigner('w2');
      const net = resolveNetworkConfig('mainnet');
      const runId = 'mig-1';
      const runDir = path.join(dir, 'runs', runId);
      await mkdir(path.join(runDir, 'ciphertext'), { recursive: true });

      store.createOrResumeRun({
        runId,
        network: 'mainnet',
        renewalEpochs: 15,
        maxEndEpoch: 60,
        targetCount: 4,
        writersFingerprint: writersFingerprint([w1.spec, w2.spec]),
        writers: [w1.spec, w2.spec],
      });

      const owner = normalizeSuiAddress('0xbeef');
      const blob0 = blobIdFromInt(1001n);
      const blob1 = blobIdFromInt(1002n);
      const blob2 = blobIdFromInt(1003n);
      const blob3 = blobIdFromInt(1004n);
      const items = [
        { seq: 0, blobId: blob0, vecId: 'v0', sourceObj: '0x0000000000000000000000000000000000000000000000000000000000000100', bytes: new Uint8Array([10, 11, 12]), writer: w1.spec.fundingAddress },
        { seq: 1, blobId: blob1, vecId: 'v1', sourceObj: '0x0000000000000000000000000000000000000000000000000000000000000101', bytes: new Uint8Array([20, 21, 22]), writer: w2.spec.fundingAddress },
        // seq 2: disappears before registration -> must be skipped without blocking seq 0/1/3
        { seq: 2, blobId: blob2, vecId: 'v2', sourceObj: '0x0000000000000000000000000000000000000000000000000000000000000102', bytes: new Uint8Array([30, 31, 32]), writer: w1.spec.fundingAddress },
        // seq 3: fails relay upload once AFTER registration -> must become failed_after_payment, then resume WITHOUT re-registering!
        { seq: 3, blobId: blob3, vecId: 'v3', sourceObj: '0x0000000000000000000000000000000000000000000000000000000000000103', bytes: new Uint8Array([40, 41, 42]), writer: w2.spec.fundingAddress },
      ];

      const dbState = new Map<string, VectorVerificationRow>();
      const onChainObjects = new Map<string, any>();
      const blobBytesMap = new Map<string, Uint8Array>();

      for (const item of items) {
        await writeFile(path.join(runDir, 'ciphertext', `${item.seq}.bin`), item.bytes);
        blobBytesMap.set(item.blobId, item.bytes);
        store.seedMemory({
          runId,
          seq: item.seq,
          owner,
          blobId: item.blobId,
          vectorEntryIds: [item.vecId],
          accountId: normalizeSuiAddress('0xacc'),
          namespace: 'default',
          sourceObjectId: item.sourceObj,
          sourceEndEpoch: 52,
          ciphertextSha256: createHash('sha256').update(item.bytes).digest('hex'),
          ciphertextBytes: item.bytes.length,
          sourceMetadata: { memwal_owner: owner, memwal_namespace: 'default' },
          writerAddress: item.writer,
        });
        dbState.set(item.vecId, {
          id: item.vecId,
          owner,
          namespace: 'default',
          blob_id: item.blobId,
          end_epoch: 52,
          expires_at: null,
          created_at: new Date().toISOString(),
        });
        if (item.seq !== 2) {
          onChainObjects.set(item.sourceObj, {
            objectId: item.sourceObj,
            objectType: `${net.walrusPackageId}::blob::Blob`,
            owner: { AddressOwner: owner },
            json: {
              blob_id: blobIdToInt(item.blobId).toString(),
              size: String(item.bytes.length),
              deletable: true,
              certified_epoch: 40,
              storage: { end_epoch: 52 },
            },
          });
        }
      }

      const registerCounts = new Map<string, number>();
      let seq3UploadAttempts = 0;
      let nextObjCounter = 500;
      const executedTxMap = new Map<string, any>();
      let sawSealEncryptFence = false;

      const stubDb: RenewalDb = {
        async serverVersion() { return 'PostgreSQL 17.0 stub'; },
        async loadDeleteTrackingSet() { return new Set(); },
        async fetchCandidateBatch() { return []; },
        async updateRenewedEntries({ vectorEntryIds, newEndEpoch, expiresAt }) {
          const updatedIds: string[] = [];
          const missingIds: string[] = [];
          for (const vid of vectorEntryIds) {
            // Simulate concurrent user delete on v1 after payment: must not crash!
            if (vid === 'v1') {
              dbState.delete(vid);
              missingIds.push(vid);
              continue;
            }
            const existing = dbState.get(vid);
            if (!existing) {
              missingIds.push(vid);
              continue;
            }
            existing.end_epoch = newEndEpoch;
            existing.expires_at = expiresAt.toISOString();
            updatedIds.push(vid);
          }
          return { updatedIds, missingIds, mismatchedIds: [] };
        },
        async fetchEntriesByIds(ids) {
          return ids.map((id) => dbState.get(id)).filter((r): r is VectorVerificationRow => Boolean(r));
        },
        async close() {},
      };

      const fakeWalrus: any = {
        sendUploadRelayTip: () => () => {},
        registerBlob:
          ({ blobId, size, epochs }: { blobId: string; size: number; epochs: number }) =>
          (t: Transaction) => {
            return t.moveCall({
              target: '0x2::mock::register',
              arguments: [t.pure.string(JSON.stringify({ kind: 'register', blobId, size, epochs }))],
            });
          },
        writeBlobToUploadRelay: async ({ blobId }: { blobId: string }) => {
          if (blobId === blob3) {
            seq3UploadAttempts += 1;
            if (seq3UploadAttempts === 1) {
              throw new Error('Synthetic post-payment relay failure');
            }
          }
          return {
            blobId,
            certificate: {
              signers: [0, 1],
              serializedMessage: new Uint8Array([1, 2]),
              signature: new Uint8Array([3, 4]),
            },
          };
        },
        certifyBlobTransaction: ({ blobId, blobObjectId }: { blobId: string; blobObjectId: string }) => {
          const tx = new Transaction();
          tx.moveCall({
            target: '0x2::mock::certify',
            arguments: [tx.pure.string(JSON.stringify({ kind: 'certify', blobId, blobObjectId }))],
          });
          return tx;
        },
      };

      const fakeSui: any = {
        core: {
          getReferenceGasPrice: async () => ({ referenceGasPrice: '1000' }),
          getBalance: async () => ({ balance: { addressBalance: '100000000000' } }),
          resolveTransactionPlugin: () => async (_data: any, _opts: any, next: () => Promise<void>) => next(),
        },
      };

      const origBuild = Transaction.prototype.build;
      const builtMetaByDigest = new Map<string, any>();
      Transaction.prototype.build = async function (this: Transaction, options?: any) {
        const data = this.getData();
        const mockCmd = data.commands.find(
          (c: any) => c.$kind === 'MoveCall' && c.MoveCall?.module === 'mock',
        );
        if (!mockCmd) return origBuild.call(this, options);
        if (
          data.commands.some(
            (c: any) =>
              c.$kind === 'MoveCall' && String(c.MoveCall?.function ?? '').includes('seal_encrypt_fence'),
          )
        ) {
          sawSealEncryptFence = true;
        }
        const pureInput = data.inputs.find((inp: any) => inp.$kind === 'Pure');
        const rawBytes = Buffer.from(pureInput!.Pure!.bytes, 'base64');
        // Strip ULEB128 string length prefix to read JSON payload.
        let lenBytes = 0;
        while (lenBytes < rawBytes.length && (rawBytes[lenBytes] & 0x80) !== 0) lenBytes++;
        const meta = JSON.parse(rawBytes.subarray(lenBytes + 1).toString('utf8'));
        const sender = data.sender ?? w1.spec.fundingAddress;
        const cleanTx = new Transaction();
        cleanTx.setSender(sender);
        cleanTx.setGasOwner(sender);
        cleanTx.setGasPayment([]);
        cleanTx.setGasBudget(20_000_000);
        cleanTx.setGasPrice(1_000);
        cleanTx.setExpiration({
          ValidDuring: {
            minEpoch: 50,
            maxEpoch: 55,
            minTimestamp: null,
            maxTimestamp: null,
            chain: net.chainId,
            nonce: nextObjCounter++,
          },
        });
        cleanTx.pure.string(JSON.stringify({ meta, nonce: nextObjCounter++ }));
        const bytes = await origBuild.call(cleanTx);
        const digest = await Transaction.from(bytes).getDigest();
        builtMetaByDigest.set(digest, { ...meta, sender });
        return bytes;
      };

      try {
        const stubChain: ChainClient = {
          network: net,
          sui: fakeSui,
          walrus: fakeWalrus,
          async getChainIdentifier() { return net.chainId; },
          async getCurrentSuiEpoch() { return 50n; },
          async getEpochSchedule() { return { epoch: 50, durationMs: 1_209_600_000, observedAt: new Date() }; },
          async getSystemState() { return { epoch: 50, numShards: 1000 }; },
          async estimateStorageCost() { return { storageCost: 1_000_000n, writeCost: 100_000n, totalCost: 1_100_000n }; },
          async getAddressBalance() { return 100_000_000_000n; },
          async getWriterBalances(addrs) {
            return Object.fromEntries(addrs.map((a) => [normalizeSuiAddress(a), { suiMist: '100000000000', walFrost: '100000000000' }]));
          },
          async getObject(objectId) {
            const obj = onChainObjects.get(objectId);
            if (!obj) throw new Error(`Object ${objectId} not found`);
            return obj;
          },
          async fetchBlobMetadata() {
            return { memwal_owner: owner, memwal_namespace: 'default' };
          },
          async getTransaction(digest) { return executedTxMap.get(digest) ?? null; },
          async executeTransaction(bytes) {
            const digest = await Transaction.from(bytes).getDigest();
            const meta = builtMetaByDigest.get(digest);
            let createdId: string | null = null;
            if (meta?.kind === 'register') {
              registerCounts.set(meta.blobId, (registerCounts.get(meta.blobId) ?? 0) + 1);
              createdId = normalizeSuiAddress(`0x${(nextObjCounter++).toString(16)}`);
              onChainObjects.set(createdId, {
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
            } else if (meta?.kind === 'certify') {
              const obj = onChainObjects.get(meta.blobObjectId);
              obj.json.certified_epoch = 50;
              obj.owner = { AddressOwner: owner };
            }
            const txObj = {
              digest,
              status: { success: true },
              effects: {
                status: { success: true },
                gasUsed: { computationCost: '2000000', storageCost: '3000000', storageRebate: '1000000' },
                changedObjects: createdId
                  ? [{ objectId: createdId, idOperation: 'Created', outputState: 'ObjectWrite' }]
                  : [],
              },
              objectTypes: createdId
                ? { [createdId]: normalizeStructTag(`${net.walrusPackageId}::blob::Blob`) }
                : {},
              events: [],
            };
            const wrapped = { Transaction: txObj };
            executedTxMap.set(digest, wrapped);
            return wrapped;
          },
          async waitForTransaction(digest) {
            return executedTxMap.get(digest);
          },
          async checkSidecarReadiness() {
            return { suiNetwork: 'mainnet', serverKeyAddresses: [w1.spec.fundingAddress, w2.spec.fundingAddress], chainIdentifier: net.chainId, walrusPackageId: net.walrusPackageId };
          },
          async querySidecarLeases() {
            return { leasesByBlobId: new Map(), nonexistentBlobIds: new Set(), currentEpoch: 50 };
          },
        };

        const stubPool = {
          async compute({ bytes, expectedBlobId }: { bytes: Uint8Array; expectedBlobId: string }) {
            return {
              blobId: expectedBlobId,
              rootHash: new Uint8Array(32).fill(7),
              unencodedLength: String(bytes.length),
              encodingType: 'RS2',
            };
          },
          async close() {},
        } as unknown as MetadataWorkerPool;

        const ledger = new AddressBalanceLedger(
          new Set([w1.spec.fundingAddress, w2.spec.fundingAddress]),
          stubChain,
        );
        const engineDeps = {
          db: stubDb,
          chain: stubChain,
          store,
          metadataPool: stubPool,
          signers: new Map([
            [w1.spec.fundingAddress, w1.signer],
            [w2.spec.fundingAddress, w2.signer],
          ]),
          ledger,
          runId,
          runDir,
          renewalEpochs: 15,
          workers: 2,
          chainConcurrency: 2,
          execute: true,
          retryOptions: {
            maxAttempts: 2,
            baseDelayMs: 1,
            sleep: async () => {},
            fetchImpl: async (url: string | URL | Request) => {
              const bid = String(url).split('/').pop()!;
              const b = blobBytesMap.get(bid);
              return b ? new Response(new Uint8Array(b), { status: 200 }) : new Response('404', { status: 404 });
            },
          },
        };

        // Pass 1: seq 0 & 1 migrate (even though v1 was concurrently deleted!), seq 2 skipped, seq 3 failed_after_payment.
        const pass1 = await migrateCohort(engineDeps);
        assert.equal(
          pass1.migrated,
          2,
          JSON.stringify({
            pass1,
            stages: store.listMemories(runId).map((m) => ({
              seq: m.seq,
              stage: m.stage,
              skipReason: m.skipReason,
              lastError: m.lastError,
            })),
          }),
        );
        assert.equal(pass1.skipped, 1);
        assert.equal(pass1.failedAfterPayment, 1);
        assert.equal(pass1.stoppedBySystemicError, null);
        assert.equal(sawSealEncryptFence, false, 'unchanged-ciphertext renewal must never call seal_encrypt_fence');

        // Pass 2 (resume): seq 3 completes using its already-finalized registration WITHOUT double-registering!
        const pass2 = await migrateCohort(engineDeps);
        assert.equal(pass2.migrated, 3);
        assert.equal(pass2.skipped, 1);
        assert.equal(pass2.failedAfterPayment, 0);
        assert.equal(registerCounts.get(blob3), 1, 'must never double-pay registration on resume');

        // Multi-writer live verification passes across BOTH writers and tolerates v1 concurrent delete.
        const report = await verifyRun({
          db: stubDb,
          chain: stubChain,
          store,
          runId,
          runDir,
        });
        assert.equal(report.passed, true);
        assert.equal(report.counts.migrated, 3);
        assert.equal(report.counts.skipped, 1);
        assert.equal(report.dbAudit.concurrentDeletesTolerated, 1);
        assert.equal(report.chainAudit.checkedBlobs, 3);
        assert.equal(report.costAudit.writers.length, 2);
        // 3 memories * 2 txs * 4,000,000 net gas = 24,000,000 MIST total across the 2 writers.
        assert.equal(report.costAudit.totalSuiGasMist, '24000000');
      } finally {
        Transaction.prototype.build = origBuild;
      }
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });
});
