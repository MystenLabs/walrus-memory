import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { Transaction, coinWithBalance } from '@mysten/sui/transactions';
import { normalizeStructTag, normalizeSuiAddress } from '@mysten/sui/utils';
import { blobIdFromInt, blobIdToInt } from '@mysten/walrus';
import type { ChainClient } from '../src/chain.js';
import { LiveChainClient } from '../src/chain.js';
import { parseCliArgs } from '../src/cli.js';
import type { RenewalDb, VectorVerificationRow } from '../src/db.js';
import { SUI_COIN_TYPE, resolveNetworkConfig } from '../src/network.js';
import { migrateCohort, reconcilePending } from '../src/renew.js';
import { SystemicRunError } from '../src/retry.js';
import { RenewalStore } from '../src/store.js';
import { verifyRun } from '../src/verify.js';
import { AddressBalanceLedger, writersFingerprint } from '../src/writers.js';
import {
  makeOfflineResolveSuiClient,
  makeSigner,
  makeStubChain,
  makeStubDb,
  makeStubMetadataPool,
} from './helpers.js';

function decodeTxMeta(bytes: Uint8Array): { kind: string; blobId: string; size?: number; epochs?: number; blobObjectId?: string; sender: string } {
  const data = Transaction.from(bytes).getData();
  const mockCmd = data.commands.find(
    (c: any) => c.$kind === 'MoveCall' && c.MoveCall?.module === 'mock_walrus',
  ) as any;
  assert.ok(mockCmd, 'Expected mock_walrus MoveCall in transaction');
  const pureInputIdx = mockCmd.MoveCall.arguments[0].Input;
  const pureInput = data.inputs[pureInputIdx] as any;
  const rawBytes = Buffer.from(pureInput.Pure.bytes, 'base64');
  let lenBytes = 0;
  while (lenBytes < rawBytes.length && (rawBytes[lenBytes] & 0x80) !== 0) lenBytes++;
  const meta = JSON.parse(rawBytes.subarray(lenBytes + 1).toString('utf8'));
  return { ...meta, sender: normalizeSuiAddress(String(data.sender)) };
}

describe('CLI argument validation and defaults', () => {
  it('sets metadataThreads >= 1 by default and validates flags strictly', () => {
    const testnet = parseCliArgs(['run', '--network', 'testnet']);
    assert.equal(testnet.metadataThreads, 4);
    assert.equal(testnet.renewalEpochs, 5);
    assert.equal(testnet.useAdvisoryLock, true);

    const mainnet = parseCliArgs(['plan', '--network', 'mainnet', '--count', '250', '--max-end-epoch', '55']);
    assert.equal(mainnet.metadataThreads, 4);
    assert.equal(mainnet.renewalEpochs, 15);
    assert.equal(mainnet.count, 250);
    assert.equal(mainnet.maxEndEpoch, 55);

    assert.throws(() => parseCliArgs(['run', 'mainnet']), /extra positional/);
    assert.throws(() => parseCliArgs(['plan', '--max-end-epoch', '']), /non-negative integer/);
    assert.throws(() => parseCliArgs(['run', '--max-per-minute', '']), /integer between 1/);
    assert.throws(() => parseCliArgs(['run', '--new-run', '--run-id', 'abc']), /cannot be combined/);
    assert.throws(() => parseCliArgs(['verify', '--run-id', '../escape']), /Invalid --run-id/);
  });
});

describe('reconcilePending recovery and outage safety', () => {
  it('marks FailedTransaction and confirmed-NOT_FOUND expired rows, and refuses to drop tx on RPC outage', async () => {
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

      let simulateOutage = true;
      const chain: ChainClient = {
        network: net,
        sui: {} as any,
        getWalrusClient() { return {} as any; },
        invalidateWalrusClient() {},
        async getChainIdentifier() { return net.chainId; },
        async getCurrentSuiEpoch() { return 50n; },
        async getEpochSchedule() { return { epoch: 50, durationMs: 1_209_600_000, observedAt: new Date() }; },
        async getSystemState() { return { epoch: 50, numShards: 1000 }; },
        async estimateStorageCost() { return { storageCost: 0n, writeCost: 0n, totalCost: 0n }; },
        async getAddressBalance() { return 10_000_000_000n; },
        async getWriterBalances() { return {}; },
        async getObject() { return {}; },
        async fetchBlobMetadata() { return {}; },
        async getTransactionOrNull(digest) {
          if (simulateOutage) throw new SystemicRunError('503 UNAVAILABLE');
          if (digest === 'DigestFailed111') {
            return {
              FailedTransaction: {
                status: { error: 'MoveAbort' },
                effects: { gasUsed: { computationCost: '1500000', storageCost: '0', storageRebate: '0' } },
              },
            };
          }
          return null;
        },
        async executeTransaction() { throw new Error('Should not execute expired tx'); },
        async waitForTransaction() { throw new Error('Should not wait'); },
        async checkSidecarReadiness() { return { suiNetwork: 'mainnet', serverKeyAddresses: [], chainIdentifier: net.chainId, walrusPackageId: net.walrusPackageId }; },
        async querySidecarLeases() { return { leasesByBlobId: new Map(), currentEpoch: 50 }; },
      };

      const ledger = new AddressBalanceLedger(
        new Set([w1.spec.fundingAddress, w2.spec.fundingAddress]),
        chain,
      );
      const deps = {
        db: makeStubDb(),
        chain,
        store,
        metadataPool: makeStubMetadataPool(),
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
      };

      // During RPC outage, reconcile MUST throw SystemicRunError and NOT mark expired_unsubmitted!
      await assert.rejects(() => reconcilePending(deps), SystemicRunError);
      assert.equal(store.listPendingPrepared('rec-1').length, 2);

      // Once RPC recovers with confirmed NOT_FOUND + FailedTransaction, reconcile resolves cleanly.
      simulateOutage = false;
      const summary = await reconcilePending(deps);
      assert.equal(summary.checked, 2);
      assert.equal(summary.failedOnChain, 1);
      assert.equal(summary.expiredUnsubmitted, 1);
      assert.equal(store.listPendingPrepared('rec-1').length, 0);
      const onChain = store.listOnChainJournal('rec-1');
      assert.equal(onChain.length, 1);
      assert.equal(onChain[0].payload.netGasMist, '1500000');

      // Unexpected non-null getTransactionOrNull payload MUST throw SystemicRunError, never mark expired_unsubmitted!
      store.appendJournal({
        runId: 'rec-1',
        owner,
        blobId: 'blob-weird',
        phase: 'renew.register',
        state: 'prepared',
        digest: expiredDigest,
        payload: {
          digest: expiredDigest,
          sender: w1.spec.fundingAddress,
          bytes: Buffer.from(txBytes).toString('base64'),
        },
      });
      const weirdChain: ChainClient = {
        ...chain,
        async getTransactionOrNull() {
          return { unexpectedField: true };
        },
      };
      await assert.rejects(
        () => reconcilePending({ ...deps, chain: weirdChain }),
        SystemicRunError,
      );
      assert.equal(
        store.listPendingPrepared('rec-1').length,
        1,
        'unexpected non-null response must not mark prepared tx expired_unsubmitted',
      );
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('LiveChainClient.getTransactionOrNull retries replica-lag NOT_FOUND before returning null', async () => {
    const net = resolveNetworkConfig('mainnet');
    const live = new LiveChainClient(net);
    let calls = 0;
    (live.sui as any).core = {
      getTransaction: async () => {
        calls += 1;
        if (calls < 2) {
          throw Object.assign(new Error('Transaction not found'), { code: 'NOT_FOUND' });
        }
        return { Transaction: { status: { success: true } } };
      },
    };
    const found = await live.getTransactionOrNull('DigestLag111', {
      confirmNotFoundAttempts: 3,
      confirmNotFoundDelayMs: 1,
    });
    assert.equal(calls, 2);
    assert.equal(found?.Transaction?.status?.success, true);

    calls = 0;
    (live.sui as any).core = {
      getTransaction: async () => {
        calls += 1;
        throw Object.assign(new Error('Transaction not found'), { code: 'NOT_FOUND' });
      },
    };
    const missing = await live.getTransactionOrNull('DigestMissing222', {
      confirmNotFoundAttempts: 3,
      confirmNotFoundDelayMs: 1,
    });
    assert.equal(calls, 3);
    assert.equal(missing, null);
  });
});

describe('migrateCohort and verifyRun (real Transaction.build, no monkey-patch)', () => {
  it('binds ValidDuring, tracks SUI tips + WAL, isolates failures, resumes safely, and enforces verifyRun checks', async () => {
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
        { seq: 0, blobId: blob0, vecId: 'v0', sourceObj: normalizeSuiAddress('0x100'), bytes: new Uint8Array([10, 11, 12]), writer: w1.spec.fundingAddress },
        { seq: 1, blobId: blob1, vecId: 'v1', sourceObj: normalizeSuiAddress('0x101'), bytes: new Uint8Array([20, 21, 22]), writer: w2.spec.fundingAddress },
        // seq 2: confirmed NOT_FOUND before registration -> skipped cleanly
        { seq: 2, blobId: blob2, vecId: 'v2', sourceObj: normalizeSuiAddress('0x102'), bytes: new Uint8Array([30, 31, 32]), writer: w1.spec.fundingAddress },
        // seq 3: fails relay upload once AFTER registration -> failed_after_payment, resumes without double-paying!
        { seq: 3, blobId: blob3, vecId: 'v3', sourceObj: normalizeSuiAddress('0x103'), bytes: new Uint8Array([40, 41, 42]), writer: w2.spec.fundingAddress },
      ];

      const dbState = new Map<string, VectorVerificationRow>();
      const tombstones = new Set<string>();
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
      let sawValidDuringCount = 0;

      const stubDb: RenewalDb = {
        async serverVersion() { return 'PostgreSQL 17.0 stub'; },
        async fetchDeleteTrackedKeys() { return new Set(); },
        async fetchCandidateBatch() { return []; },
        async updateRenewedEntries({ vectorEntryIds, newEndEpoch, expiresAt }) {
          const updatedIds: string[] = [];
          const missingIds: string[] = [];
          for (const vid of vectorEntryIds) {
            if (vid === 'v1') {
              dbState.delete(vid);
              tombstones.add(vid);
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
        async fetchTombstoneIds(ids) {
          return new Set(ids.filter((id) => tombstones.has(id)));
        },
        async close() {},
      };

      const fakeWalrus: any = {
        sendUploadRelayTip: () => (t: Transaction) => {
          // Real CoinWithBalance SUI tip intent (500,000 MIST) to test SUI tip accounting!
          t.add(coinWithBalance({ type: SUI_COIN_TYPE, balance: 500_000n }));
        },
        registerBlob:
          ({ blobId, size, epochs }: { blobId: string; size: number; epochs: number }) =>
          (t: Transaction) => {
            // Real CoinWithBalance WAL payment intent (1,500,000 FROST) to test WAL extraction!
            const walCoin = t.add(coinWithBalance({ type: net.walCoinType, balance: 1_500_000n }));
            return t.moveCall({
              target: '0x2::mock_walrus::register',
              arguments: [
                t.pure.string(JSON.stringify({ kind: 'register', blobId, size, epochs })),
                walCoin,
              ],
            });
          },
        writeBlobToUploadRelay: async ({ blobId }: { blobId: string }) => {
          if (blobId === blob3) {
            seq3UploadAttempts += 1;
            if (seq3UploadAttempts === 1) {
              throw new Error('Synthetic post-payment relay rejection');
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
            target: '0x2::mock_walrus::certify',
            arguments: [tx.pure.string(JSON.stringify({ kind: 'certify', blobId, blobObjectId }))],
          });
          return tx;
        },
      };

      const fakeSui = makeOfflineResolveSuiClient(new Map());

      const stubChain: ChainClient = {
        network: net,
        sui: fakeSui as any,
        getWalrusClient() { return fakeWalrus; },
        invalidateWalrusClient() {},
        async getChainIdentifier() { return net.chainId; },
        async getCurrentSuiEpoch() { return 50n; },
        async getEpochSchedule() { return { epoch: 50, durationMs: 1_209_600_000, observedAt: new Date() }; },
        async getSystemState() { return { epoch: 50, numShards: 1000 }; },
        async estimateStorageCost() { return { storageCost: 1_000_000n, writeCost: 500_000n, totalCost: 1_500_000n }; },
        async getAddressBalance() { return 100_000_000_000n; },
        async getWriterBalances(addrs) {
          return Object.fromEntries(addrs.map((a) => [normalizeSuiAddress(a), { suiMist: '100000000000', walFrost: '100000000000' }]));
        },
        async getObject(objectId) {
          const obj = onChainObjects.get(objectId);
          if (!obj) throw Object.assign(new Error(`Object ${objectId} not found`), { code: 'NOT_FOUND' });
          return obj;
        },
        async fetchBlobMetadata() {
          return { memwal_owner: owner, memwal_namespace: 'default' };
        },
        async getTransactionOrNull(digest) { return executedTxMap.get(digest) ?? null; },
        async executeTransaction(bytes) {
          const built = Transaction.from(bytes);
          const data = built.getData();
          assert.equal(data.expiration?.$kind, 'ValidDuring', 'Every address-balance tx must bind ValidDuring');
          sawValidDuringCount += 1;
          if (
            data.commands.some(
              (c: any) =>
                c.$kind === 'MoveCall' && String(c.MoveCall?.function ?? '').includes('seal_encrypt_fence'),
            )
          ) {
            sawSealEncryptFence = true;
          }
          const digest = await built.getDigest();
          const meta = decodeTxMeta(bytes);
          let createdId: string | null = null;
          if (meta.kind === 'register') {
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
                storage: { end_epoch: 50 + meta.epochs! },
              },
            });
          } else if (meta.kind === 'certify') {
            const obj = onChainObjects.get(meta.blobObjectId!);
            obj.json.certified_epoch = 50;
            obj.owner = { AddressOwner: owner };
          }
          const txObj = {
            digest,
            status: { success: true },
            effects: {
              bcs: new Uint8Array([1, 2, 3, 4]),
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
          return { leasesByBlobId: new Map(), currentEpoch: 50 };
        },
      };

      const stubPool = makeStubMetadataPool(7);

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

      // Pass 1: seq 0 & 1 migrate, seq 2 skipped (confirmed NOT_FOUND), seq 3 failed_after_payment.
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
      assert.ok(sawValidDuringCount >= 5, 'real ValidDuring expiration must be bound on every tx');

      // Pass 2 (resume): seq 3 finishes without re-registering.
      const pass2 = await migrateCohort(engineDeps);
      assert.equal(pass2.migrated, 3);
      assert.equal(pass2.skipped, 1);
      assert.equal(pass2.failedAfterPayment, 0);
      assert.equal(registerCounts.get(blob3), 1, 'must never double-pay registration on resume');

      // Multi-writer verification passes across BOTH writers, including SUI upload-relay tips + WAL!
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
      assert.equal(report.counts.pendingPrepared, 0);
      assert.equal(report.dbAudit.concurrentDeletesTolerated, 1);
      assert.equal(report.chainAudit.checkedBlobs, 3);
      assert.equal(report.costAudit.writers.length, 2);
      assert.equal(report.costAudit.totalSuiGasMist, '24000000');
      assert.equal(report.costAudit.totalSuiTipMist, '1500000');
      assert.equal(report.costAudit.totalSuiMist, '25500000');
      assert.equal(report.costAudit.totalWalFrost, '4500000');

      // Verify effects.bcs Uint8Array was stripped before persisting finalized journal rows.
      const finalizedEntries = store.listOnChainJournal(runId);
      assert.ok(finalizedEntries.length > 0);
      for (const j of finalizedEntries) {
        assert.equal((j.payload.effects as any)?.bcs, undefined, 'effects.bcs must not be persisted to SQLite');
      }

      // Negative verifyRun #1: cross-network mismatch MUST throw before touching report.json!
      const testnetChain: ChainClient = { ...stubChain, network: resolveNetworkConfig('testnet') };
      await assert.rejects(
        () => verifyRun({ db: stubDb, chain: testnetChain, store, runId, runDir }),
        /belongs to network mainnet/,
      );

      // Negative verifyRun #1b: aborted signal MUST throw before querying DB or overwriting report.json!
      const abortedVerify = new AbortController();
      abortedVerify.abort(new Error('stopped'));
      let dbQueriedAfterAbort = false;
      const guardedDb: RenewalDb = {
        ...stubDb,
        async fetchEntriesByIds() {
          dbQueriedAfterAbort = true;
          return [];
        },
      };
      await assert.rejects(
        () => verifyRun({ db: guardedDb, chain: stubChain, store, runId, runDir, signal: abortedVerify.signal }),
        SystemicRunError,
      );
      assert.equal(dbQueriedAfterAbort, false, 'aborted verifyRun must not query Postgres');

      // Negative verifyRun #2: unexplained missing DB row (no tombstone!) MUST fail dbAudit!
      dbState.delete('v0');
      const failedDbReport = await verifyRun({ db: stubDb, chain: stubChain, store, runId, runDir });
      assert.equal(failedDbReport.passed, false);
      assert.equal(failedDbReport.dbAudit.failures.length, 1);
      assert.match(failedDbReport.dbAudit.failures[0].error, /missing from Postgres/);

      // Negative verifyRun #3: open pending prepared journal entry MUST fail verifyRun!
      store.appendJournal({
        runId,
        owner,
        blobId: blob0,
        phase: 'renew.register',
        state: 'prepared',
        digest: 'OpenPreparedDigest',
        payload: { digest: 'OpenPreparedDigest', sender: w1.spec.fundingAddress, bytes: '' },
      });
      const pendingReport = await verifyRun({ db: stubDb, chain: stubChain, store, runId, runDir });
      assert.equal(pendingReport.passed, false);
      assert.equal(pendingReport.counts.pendingPrepared, 1);
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('marks ambiguous renew.register submission failed_after_payment (never skipped) and halts', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-ambiguous-'));
    const store = new RenewalStore(dir);
    try {
      const w1 = makeSigner('w1');
      const w2 = makeSigner('w2');
      const net = resolveNetworkConfig('mainnet');
      const runId = 'amb-1';
      const runDir = path.join(dir, 'runs', runId);
      await mkdir(path.join(runDir, 'ciphertext'), { recursive: true });
      store.createOrResumeRun({
        runId,
        network: 'mainnet',
        renewalEpochs: 15,
        maxEndEpoch: null,
        targetCount: 1,
        writersFingerprint: writersFingerprint([w1.spec, w2.spec]),
        writers: [w1.spec, w2.spec],
      });

      const owner = normalizeSuiAddress('0xbeef');
      const blob0 = blobIdFromInt(2001n);
      const srcObj = normalizeSuiAddress('0x200');
      const bytes = new Uint8Array([1, 2, 3, 4]);
      await writeFile(path.join(runDir, 'ciphertext', '0.bin'), bytes);
      store.seedMemory({
        runId,
        seq: 0,
        owner,
        blobId: blob0,
        vectorEntryIds: ['v0'],
        namespace: 'default',
        sourceObjectId: srcObj,
        sourceEndEpoch: 52,
        ciphertextSha256: createHash('sha256').update(bytes).digest('hex'),
        ciphertextBytes: bytes.length,
        sourceMetadata: { memwal_owner: owner },
        writerAddress: w1.spec.fundingAddress,
      });

      const fakeSui = makeOfflineResolveSuiClient(new Map());
      const fakeWalrus: any = {
        sendUploadRelayTip: () => () => {},
        registerBlob: () => (t: Transaction) =>
          t.moveCall({ target: '0x2::mock_walrus::register', arguments: [t.pure.string('{}')] }),
      };

      const chain: ChainClient = {
        network: net,
        sui: fakeSui as any,
        getWalrusClient() { return fakeWalrus; },
        invalidateWalrusClient() {},
        async getChainIdentifier() { return net.chainId; },
        async getCurrentSuiEpoch() { return 50n; },
        async getEpochSchedule() { return { epoch: 50, durationMs: 1_209_600_000, observedAt: new Date() }; },
        async getSystemState() { return { epoch: 50, numShards: 1000 }; },
        async estimateStorageCost() { return { storageCost: 0n, writeCost: 0n, totalCost: 0n }; },
        async getAddressBalance() { return 100_000_000_000n; },
        async getWriterBalances() { return {}; },
        async getObject() {
          return {
            objectId: srcObj,
            objectType: `${net.walrusPackageId}::blob::Blob`,
            owner: { AddressOwner: owner },
            json: {
              blob_id: blobIdToInt(blob0).toString(),
              size: String(bytes.length),
              deletable: true,
              certified_epoch: 40,
              storage: { end_epoch: 52 },
            },
          };
        },
        async fetchBlobMetadata() { return { memwal_owner: owner }; },
        async getTransactionOrNull() { return null; },
        async executeTransaction() {
          throw Object.assign(new Error('Request timed out after submission'), { name: 'TimeoutError' });
        },
        async waitForTransaction() { return null; },
        async checkSidecarReadiness() { return { suiNetwork: 'mainnet', serverKeyAddresses: [], chainIdentifier: net.chainId, walrusPackageId: net.walrusPackageId }; },
        async querySidecarLeases() { return { leasesByBlobId: new Map(), currentEpoch: 50 }; },
      };

      const stubPool = makeStubMetadataPool(9);

      const summary = await migrateCohort({
        db: makeStubDb(),
        chain,
        store,
        metadataPool: stubPool,
        signers: new Map([
          [w1.spec.fundingAddress, w1.signer],
          [w2.spec.fundingAddress, w2.signer],
        ]),
        ledger: new AddressBalanceLedger(new Set([w1.spec.fundingAddress, w2.spec.fundingAddress]), chain),
        runId,
        runDir,
        renewalEpochs: 15,
        workers: 1,
        chainConcurrency: 1,
        execute: true,
      });

      assert.equal(summary.skipped, 0, 'ambiguous register must NEVER be marked skipped');
      assert.equal(summary.failedAfterPayment, 1);
      assert.ok(summary.stoppedBySystemicError, 'ambiguous register must stop the run for reconciliation');
      assert.equal(store.getMemory(runId, owner, blob0)?.stage, 'failed_after_payment');
      assert.equal(store.listPendingPrepared(runId).length, 1);
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('invalidates WalrusClient and rebuilds once on pre-submission SimulationError during tx.build()', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-sim-retry-'));
    const store = new RenewalStore(dir);
    try {
      const w1 = makeSigner('w1');
      const w2 = makeSigner('w2');
      const net = resolveNetworkConfig('mainnet');
      const runId = 'sim-1';
      const runDir = path.join(dir, 'runs', runId);
      await mkdir(path.join(runDir, 'ciphertext'), { recursive: true });
      store.createOrResumeRun({
        runId,
        network: 'mainnet',
        renewalEpochs: 15,
        maxEndEpoch: null,
        targetCount: 1,
        writersFingerprint: writersFingerprint([w1.spec, w2.spec]),
        writers: [w1.spec, w2.spec],
      });

      const owner = normalizeSuiAddress('0xbeef');
      const blob0 = blobIdFromInt(3001n);
      const srcObj = normalizeSuiAddress('0x300');
      const newObj = normalizeSuiAddress('0x301');
      const bytes = new Uint8Array([7, 8, 9, 10]);
      await writeFile(path.join(runDir, 'ciphertext', '0.bin'), bytes);
      store.seedMemory({
        runId,
        seq: 0,
        owner,
        blobId: blob0,
        vectorEntryIds: ['v0'],
        namespace: 'default',
        sourceObjectId: srcObj,
        sourceEndEpoch: 52,
        ciphertextSha256: createHash('sha256').update(bytes).digest('hex'),
        ciphertextBytes: bytes.length,
        sourceMetadata: { memwal_owner: owner },
        writerAddress: w1.spec.fundingAddress,
      });

      let invalidations = 0;
      let walrusGeneration = 0;
      let buildCalls = 0;
      const executedTxMap = new Map<string, any>();
      const objects = new Map<string, any>([
        [
          srcObj,
          {
            objectId: srcObj,
            objectType: `${net.walrusPackageId}::blob::Blob`,
            owner: { AddressOwner: owner },
            json: {
              blob_id: blobIdToInt(blob0).toString(),
              size: String(bytes.length),
              deletable: true,
              certified_epoch: 40,
              storage: { end_epoch: 52 },
            },
          },
        ],
      ]);

      const fakeSui = makeOfflineResolveSuiClient(new Map(), {
        onBuild: (_txData, buildOpts) => {
          if (!buildOpts.onlyTransactionKind) {
            buildCalls += 1;
            if (buildCalls === 1) {
              // Simulate stale-price MoveAbort during tx.build() simulation!
              throw Object.assign(new Error('MoveAbort in 0x2::coin::destroy_zero'), {
                name: 'SimulationError',
              });
            }
          }
        },
      });

      const makeWalrus = (gen: number) => ({
        generation: gen,
        sendUploadRelayTip: () => () => {},
        registerBlob: () => (t: Transaction) =>
          t.moveCall({
            target: '0x2::mock_walrus::register',
            arguments: [t.pure.string(JSON.stringify({ kind: 'register', blobId: blob0, gen }))],
          }),
        writeBlobToUploadRelay: async () => ({
          blobId: blob0,
          certificate: { signers: [0], serializedMessage: new Uint8Array([1]), signature: new Uint8Array([2]) },
        }),
        certifyBlobTransaction: () => {
          const tx = new Transaction();
          tx.moveCall({
            target: '0x2::mock_walrus::certify',
            arguments: [tx.pure.string(JSON.stringify({ kind: 'certify', blobId: blob0, blobObjectId: newObj }))],
          });
          return tx;
        },
      });
      let activeWalrus = makeWalrus(walrusGeneration);

      const chain = makeStubChain({
        network: 'mainnet',
        currentEpoch: 50,
        overrides: {
          sui: fakeSui as any,
          getWalrusClient() {
            return activeWalrus as any;
          },
          invalidateWalrusClient() {
            invalidations += 1;
            walrusGeneration += 1;
            activeWalrus = makeWalrus(walrusGeneration);
          },
          async getObject(id) {
            const obj = objects.get(id);
            if (!obj) throw Object.assign(new Error('not found'), { code: 'NOT_FOUND' });
            return obj;
          },
          async fetchBlobMetadata() {
            return { memwal_owner: owner };
          },
          async executeTransaction(txBytes) {
            const digest = await Transaction.from(txBytes).getDigest();
            const meta = decodeTxMeta(txBytes);
            if (meta.kind === 'register') {
              assert.equal((meta as any).gen, 1, 'retry after SimulationError must use refreshed WalrusClient');
              objects.set(newObj, {
                objectId: newObj,
                objectType: `${net.walrusPackageId}::blob::Blob`,
                owner: { AddressOwner: w1.spec.fundingAddress },
                json: {
                  blob_id: blobIdToInt(blob0).toString(),
                  size: String(bytes.length),
                  deletable: true,
                  certified_epoch: null,
                  storage: { end_epoch: 65 },
                },
              });
            } else {
              const obj = objects.get(newObj);
              obj.json.certified_epoch = 50;
              obj.owner = { AddressOwner: owner };
            }
            const wrapped = {
              Transaction: {
                digest,
                status: { success: true },
                effects: {
                  status: { success: true },
                  gasUsed: { computationCost: '1000', storageCost: '0', storageRebate: '0' },
                  changedObjects:
                    meta.kind === 'register'
                      ? [{ objectId: newObj, idOperation: 'Created', outputState: 'ObjectWrite' }]
                      : [],
                },
                objectTypes:
                  meta.kind === 'register'
                    ? { [newObj]: normalizeStructTag(`${net.walrusPackageId}::blob::Blob`) }
                    : {},
                events: [],
              },
            };
            executedTxMap.set(digest, wrapped);
            return wrapped;
          },
          async waitForTransaction(digest) {
            return executedTxMap.get(digest);
          },
        },
      });

      const summary = await migrateCohort({
        db: makeStubDb([], new Set(), {
          async updateRenewedEntries({ vectorEntryIds }) {
            return { updatedIds: vectorEntryIds, missingIds: [], mismatchedIds: [] };
          },
        }),
        chain,
        store,
        metadataPool: makeStubMetadataPool(3),
        signers: new Map([
          [w1.spec.fundingAddress, w1.signer],
          [w2.spec.fundingAddress, w2.signer],
        ]),
        ledger: new AddressBalanceLedger(new Set([w1.spec.fundingAddress, w2.spec.fundingAddress]), chain),
        runId,
        runDir,
        renewalEpochs: 15,
        workers: 1,
        chainConcurrency: 1,
        execute: true,
        retryOptions: {
          maxAttempts: 1,
          fetchImpl: async () => new Response(new Uint8Array(bytes), { status: 200 }),
        },
      });

      assert.equal(invalidations, 1, 'SimulationError during tx.build must invalidate WalrusClient');
      assert.equal(summary.migrated, 1, 'rebuilt transaction with fresh WalrusClient must succeed');
      assert.equal(summary.stoppedBySystemicError, null);
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('validates invariants before adopting an already-certified Blob and resumes without duplicating certified checkpoint', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-adopt-'));
    const store = new RenewalStore(dir);
    try {
      const w1 = makeSigner('w1');
      const w2 = makeSigner('w2');
      const net = resolveNetworkConfig('mainnet');
      const runId = 'adopt-1';
      const runDir = path.join(dir, 'runs', runId);
      await mkdir(path.join(runDir, 'ciphertext'), { recursive: true });
      store.createOrResumeRun({
        runId,
        network: 'mainnet',
        renewalEpochs: 15,
        maxEndEpoch: null,
        targetCount: 1,
        writersFingerprint: writersFingerprint([w1.spec, w2.spec]),
        writers: [w1.spec, w2.spec],
      });

      const owner = normalizeSuiAddress('0xbeef');
      const blob0 = blobIdFromInt(4001n);
      const srcObj = normalizeSuiAddress('0x400');
      const newObj = normalizeSuiAddress('0x401');
      const bytes = new Uint8Array([1, 2, 3, 4]);
      const sha = createHash('sha256').update(bytes).digest('hex');
      await writeFile(path.join(runDir, 'ciphertext', '0.bin'), bytes);
      store.seedMemory({
        runId,
        seq: 0,
        owner,
        blobId: blob0,
        vectorEntryIds: ['v0'],
        namespace: 'default',
        sourceObjectId: srcObj,
        sourceEndEpoch: 52,
        ciphertextSha256: sha,
        ciphertextBytes: bytes.length,
        sourceMetadata: { memwal_owner: owner },
        writerAddress: w1.spec.fundingAddress,
      });

      // Seed existing lease plan, encoded, finalized register (no certify receipt yet).
      store.appendJournal({
        runId,
        owner,
        blobId: blob0,
        phase: 'renew.lease_plan',
        state: 'planned',
        payload: {
          inputObjectId: srcObj,
          inputEndEpoch: 52,
          currentEpoch: 50,
          numShards: 1000,
          requestedEpochs: 15,
          targetEndEpoch: 65,
        },
      });
      store.appendJournal({
        runId,
        owner,
        blobId: blob0,
        phase: 'renew.flow',
        state: 'encoded',
        payload: {
          blobId: blob0,
          rootHash: Buffer.alloc(32, 1).toString('base64'),
          nonce: Buffer.alloc(32, 2).toString('base64'),
          numShards: 1000,
          unencodedSize: bytes.length,
          ciphertextSha256: sha,
          metadata: { memwal_owner: owner },
        },
      });
      store.appendJournal({
        runId,
        owner,
        blobId: blob0,
        phase: 'renew.register',
        state: 'finalized',
        digest: 'RegDigest401',
        payload: {
          digest: 'RegDigest401',
          sender: w1.spec.fundingAddress,
          walFrost: '100',
          suiTipMist: '50',
          netGasMist: '200',
          effects: {
            status: { success: true },
            changedObjects: [{ objectId: newObj, idOperation: 'Created', outputState: 'ObjectWrite' }],
          },
          objectTypes: { [newObj]: normalizeStructTag(`${net.walrusPackageId}::blob::Blob`) },
        },
      });

      let badMetadata = true;
      let failDbCommitOnce = true;

      const chain = makeStubChain({
        network: 'mainnet',
        currentEpoch: 50,
        overrides: {
          async getObject() {
            return {
              objectId: newObj,
              objectType: `${net.walrusPackageId}::blob::Blob`,
              owner: { AddressOwner: owner },
              previousTransaction: 'AdoptedCertDigest401',
              json: {
                blob_id: blobIdToInt(blob0).toString(),
                size: String(bytes.length),
                deletable: true,
                certified_epoch: 50,
                storage: { end_epoch: 65 },
              },
            };
          },
          async fetchBlobMetadata() {
            return badMetadata ? { memwal_owner: '0xwrong' } : { memwal_owner: owner };
          },
        },
      });

      const db = makeStubDb([], new Set(), {
        async updateRenewedEntries({ vectorEntryIds }) {
          if (failDbCommitOnce) {
            failDbCommitOnce = false;
            throw new Error('transient post-adoption db failure');
          }
          return { updatedIds: vectorEntryIds, missingIds: [], mismatchedIds: [] };
        },
      });

      const engineDeps = {
        db,
        chain,
        store,
        metadataPool: makeStubMetadataPool(),
        signers: new Map([
          [w1.spec.fundingAddress, w1.signer],
          [w2.spec.fundingAddress, w2.signer],
        ]),
        ledger: new AddressBalanceLedger(new Set([w1.spec.fundingAddress, w2.spec.fundingAddress]), chain),
        runId,
        runDir,
        renewalEpochs: 15,
        workers: 1,
        chainConcurrency: 1,
        execute: true,
        retryOptions: {
          maxAttempts: 1,
          fetchImpl: async () => new Response(new Uint8Array(bytes), { status: 200 }),
        },
      };

      // Pass 1: metadata mismatch MUST fail BEFORE journaling 'certified'!
      const p1 = await migrateCohort(engineDeps);
      assert.equal(p1.failedAfterPayment, 1);
      assert.equal(
        store.getJournalEntries(runId, owner, blob0, 'renew.flow', 'certified').length,
        0,
        'failed invariant check must not journal certified checkpoint',
      );

      // Pass 2: metadata valid -> adopts & journals 1 certified checkpoint, then db_commit fails once.
      badMetadata = false;
      const p2 = await migrateCohort(engineDeps);
      assert.equal(p2.failedAfterPayment, 1);
      assert.equal(
        store.getJournalEntries(runId, owner, blob0, 'renew.flow', 'certified').length,
        1,
      );

      // Pass 3 (resume): already has 'certified' checkpoint (no certReceipt) -> MUST NOT duplicate 'certified' and MUST finish cleanly!
      const p3 = await migrateCohort(engineDeps);
      assert.equal(p3.migrated, 1);
      assert.equal(p3.failedAfterPayment, 0);
      assert.equal(
        store.getJournalEntries(runId, owner, blob0, 'renew.flow', 'certified').length,
        1,
        'resume after adoption must not duplicate certified checkpoint',
      );
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('prevents already-dequeued unpaid workers from broadcasting after abort/lock-loss and skips db_commit on advisory lock loss', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-abort-guard-'));
    const store = new RenewalStore(dir);
    try {
      const w1 = makeSigner('w1');
      const w2 = makeSigner('w2');
      const net = resolveNetworkConfig('mainnet');
      const runId = 'abort-1';
      const runDir = path.join(dir, 'runs', runId);
      await mkdir(path.join(runDir, 'ciphertext'), { recursive: true });
      store.createOrResumeRun({
        runId,
        network: 'mainnet',
        renewalEpochs: 15,
        maxEndEpoch: null,
        targetCount: 2,
        writersFingerprint: writersFingerprint([w1.spec, w2.spec]),
        writers: [w1.spec, w2.spec],
      });

      const owner = normalizeSuiAddress('0xbeef');
      const blobs = [
        { seq: 0, blobId: blobIdFromInt(5001n), srcObj: normalizeSuiAddress('0x501'), vec: 'v0', writer: w1.spec.fundingAddress },
        { seq: 1, blobId: blobIdFromInt(5002n), srcObj: normalizeSuiAddress('0x502'), vec: 'v1', writer: w2.spec.fundingAddress },
      ];
      const bytes = new Uint8Array([1, 2, 3, 4]);
      const sha = createHash('sha256').update(bytes).digest('hex');
      const objs = new Map<string, any>();

      for (const b of blobs) {
        await writeFile(path.join(runDir, 'ciphertext', `${b.seq}.bin`), bytes);
        store.seedMemory({
          runId,
          seq: b.seq,
          owner,
          blobId: b.blobId,
          vectorEntryIds: [b.vec],
          namespace: 'default',
          sourceObjectId: b.srcObj,
          sourceEndEpoch: 52,
          ciphertextSha256: sha,
          ciphertextBytes: bytes.length,
          sourceMetadata: { memwal_owner: owner },
          writerAddress: b.writer,
        });
        objs.set(b.srcObj, {
          objectId: b.srcObj,
          objectType: `${net.walrusPackageId}::blob::Blob`,
          owner: { AddressOwner: owner },
          json: {
            blob_id: blobIdToInt(b.blobId).toString(),
            size: String(bytes.length),
            deletable: true,
            certified_epoch: 40,
            storage: { end_epoch: 52 },
          },
        });
      }

      const ac = new AbortController();
      let lockLost = false;
      let executeCount = 0;
      let dbCommitCount = 0;

      // Both workers dequeue simultaneously; worker 1 blocks on getObject until abort fires!
      let bothDequeuedCount = 0;
      let releaseHold!: () => void;
      const holdPromise = new Promise<void>((r) => {
        releaseHold = r;
      });

      const fakeSui = makeOfflineResolveSuiClient(new Map());
      const fakeWalrus: any = {
        sendUploadRelayTip: () => () => {},
        registerBlob: () => (t: Transaction) =>
          t.moveCall({ target: '0x2::mock_walrus::register', arguments: [t.pure.string('{}')] }),
      };

      const chain = makeStubChain({
        network: 'mainnet',
        currentEpoch: 50,
        overrides: {
          sui: fakeSui as any,
          getWalrusClient: () => fakeWalrus,
          async getObject(id) {
            bothDequeuedCount += 1;
            if (bothDequeuedCount === 2) {
              // Simulate advisory lock loss while BOTH unpaid workers are already inside migrateOne!
              lockLost = true;
              ac.abort(new Error('Postgres advisory lock lost'));
              releaseHold();
            } else {
              await holdPromise;
            }
            return objs.get(id);
          },
          async fetchBlobMetadata() {
            return { memwal_owner: owner };
          },
          async executeTransaction() {
            executeCount += 1;
            throw new Error('Unpaid workers must never broadcast after abort/lock-loss');
          },
        },
      });

      const summary = await migrateCohort({
        db: makeStubDb([], new Set(), {
          async updateRenewedEntries() {
            dbCommitCount += 1;
            return { updatedIds: [], missingIds: [], mismatchedIds: [] };
          },
        }),
        chain,
        store,
        metadataPool: makeStubMetadataPool(),
        signers: new Map([
          [w1.spec.fundingAddress, w1.signer],
          [w2.spec.fundingAddress, w2.signer],
        ]),
        ledger: new AddressBalanceLedger(new Set([w1.spec.fundingAddress, w2.spec.fundingAddress]), chain),
        runId,
        runDir,
        renewalEpochs: 15,
        workers: 2,
        chainConcurrency: 2,
        maxPerMinute: 1,
        execute: true,
        signal: ac.signal,
        isAdvisoryLockLost: () => lockLost,
      });

      assert.equal(executeCount, 0, 'no unpaid worker may submit a transaction after abort/lock-loss');
      assert.equal(dbCommitCount, 0);
      assert.equal(summary.skipped, 0, 'aborted unpaid workers must remain seeded, never skipped');
      assert.equal(store.listPendingPrepared(runId).length, 0);
      assert.equal(existsSync(path.join(runDir, 'report.json')), false);
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });
});
