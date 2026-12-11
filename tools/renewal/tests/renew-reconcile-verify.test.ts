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
import {
  MAX_STANDALONE_UPLOAD_TIPS_PER_MEMORY,
  RelayCertificate,
  extractCertificateEpoch,
  isTransientUploadRelayError,
  isUploadRelayTipRejectionError,
  migrateCohort,
  reconcilePending,
  shouldInvalidateWalrusOnError,
} from '../src/renew.js';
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
        async checkRelayerConfig() { return { network: 'mainnet', trustedBlobUploaderAddresses: [] }; },
        async listOwnerLeases() { return { leasesByBlobId: new Map(), currentEpoch: 50 }; },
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
        async checkRelayerConfig() {
          return { network: 'mainnet', trustedBlobUploaderAddresses: [w1.spec.fundingAddress, w2.spec.fundingAddress] };
        },
        async listOwnerLeases() {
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
            const rawUrl = typeof url === 'string' ? url : url instanceof URL ? url.href : url.url;
            const parsed = new URL(rawUrl);
            const byObj = parsed.pathname.match(/\/v1\/blobs\/by-object-id\/([^/]+)$/);
            let bid: string;
            if (byObj) {
              assert.equal(parsed.searchParams.get('strict_consistency_check'), 'true');
              const obj = onChainObjects.get(decodeURIComponent(byObj[1]));
              if (!obj?.json?.blob_id) return new Response('404', { status: 404 });
              bid = blobIdFromInt(BigInt(obj.json.blob_id));
            } else {
              bid = decodeURIComponent(parsed.pathname.split('/').pop() ?? '');
            }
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
        async checkRelayerConfig() { return { network: 'mainnet', trustedBlobUploaderAddresses: [] }; },
        async listOwnerLeases() { return { leasesByBlobId: new Map(), currentEpoch: 50 }; },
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

function makeEpochCertificateMessage(epoch: number): Uint8Array {
  // ProtocolMessage<StorageConfirmationBody>: 3-byte Intent (1, 0, 3) + u32 LE epoch + dummy body
  const msg = new Uint8Array(7 + 32);
  msg[0] = 1;
  msg[1] = 0;
  msg[2] = 3;
  new DataView(msg.buffer).setUint32(3, epoch, true);
  return msg;
}

describe('Walrus error classification, certificate epoch parsing, and resilience flows', () => {
  it('classifies Walrus package upgrades, upload-relay tip rejections, transient errors, and certificate epochs', () => {
    // Package-upgrade MoveAborts require MoveAbort alongside ::system::inner_mut or EWrongVersion.
    assert.equal(
      shouldInvalidateWalrusOnError(
        new Error("MoveAbort in 1st command, abort code: 1, in '0x1234::system::inner_mut' (instruction 5)"),
      ),
      true,
    );
    assert.equal(
      shouldInvalidateWalrusOnError(
        new Error("MoveAbort in 1st command, 'EWrongVersion': 1, in '0x1234::system::inner_mut' (line 42)"),
      ),
      true,
    );
    assert.equal(
      shouldInvalidateWalrusOnError(new Error('MoveAbort: EWrongVersion')),
      true,
    );
    assert.equal(
      shouldInvalidateWalrusOnError(new Error('unrelated log mentioning EWrongVersion without abort')),
      false,
    );
    assert.equal(
      shouldInvalidateWalrusOnError(new Error('unrelated log mentioning ::system::inner_mut')),
      false,
    );

    // Upload-relay tip-config / mismatch errors trigger invalidation.
    assert.equal(shouldInvalidateWalrusOnError(new Error('400 Tip mismatch for blob')), true);
    assert.equal(shouldInvalidateWalrusOnError(new Error('400 Wrong tip address')), true);
    assert.equal(shouldInvalidateWalrusOnError(new Error('400 Invalid tip amount')), true);
    assert.equal(shouldInvalidateWalrusOnError(new Error('400 Tip config changed')), true);
    assert.equal(shouldInvalidateWalrusOnError(new Error('400 Insufficient tip paid')), true);
    assert.equal(shouldInvalidateWalrusOnError(new Error('Synthetic post-payment relay rejection')), false);

    // Separate permanent tip rejections from transient upload-relay retries.
    for (const msg of [
      '400 Transaction is too old (tx_freshness_threshold_secs)',
      '400 Tip transaction expired',
      '400 Stale tip transaction',
      '400 Transaction failed freshness check',
      '400 Invalid tip amount',
      '400 Insufficient tip paid',
      '400 Wrong tip address',
      '400 Tip mismatch',
    ]) {
      const err = Object.assign(new Error(msg), { status: 400 });
      assert.equal(isUploadRelayTipRejectionError(err), true, `expected tip rejection: ${msg}`);
      assert.equal(isTransientUploadRelayError(err), false, `must not retry stale tip: ${msg}`);
    }

    for (const err of [
      Object.assign(new Error('400 Transaction not found'), { status: 400 }),
      Object.assign(new Error('400 Tip transaction not yet indexed'), { status: 400 }),
      Object.assign(new Error('400 Transaction is unknown on fullnode'), { status: 400 }),
      Object.assign(new Error('408 Request Timeout while checking tip expired'), { status: 408 }),
      Object.assign(new Error('425 Too Early validating tip config'), { status: 425 }),
      Object.assign(new Error('429 Too Many Requests checking tip expired'), { status: 429 }),
      Object.assign(new Error('503 Service Unavailable'), { status: 503 }),
      Object.assign(new Error('500 Internal Server Error checking tip'), { status: 500 }),
      new Error('Request timed out.'),
    ]) {
      assert.equal(isUploadRelayTipRejectionError(err), false, `must not treat as permanent tip rejection: ${err.message}`);
      assert.equal(isTransientUploadRelayError(err), true, `expected transient retryable error: ${err.message}`);
    }

    // Structured StorageNodeAPIError.error.details must be visible to classifiers even when err.message is generic.
    const structuredStaleTipErr = Object.assign(new Error('400 Bad Request'), {
      status: 400,
      error: {
        error: {
          message: 'Bad Request',
          details: [{ reason: 'STALE_TIP', message: 'tx freshness threshold exceeded' }],
        },
      },
    });
    assert.equal(isUploadRelayTipRejectionError(structuredStaleTipErr), true);
    assert.equal(isTransientUploadRelayError(structuredStaleTipErr), false);

    const structuredTipConfigErr = Object.assign(new Error('400 Bad Request'), {
      status: 400,
      error: {
        error: {
          message: 'Bad Request',
          details: [{ reason: 'TIP_MISMATCH', message: 'wrong tip address configured' }],
        },
      },
    });
    assert.equal(shouldInvalidateWalrusOnError(structuredTipConfigErr), true);
    assert.equal(isUploadRelayTipRejectionError(structuredTipConfigErr), true);

    const structuredNotFoundErr = Object.assign(new Error('400 Bad Request'), {
      status: 400,
      error: {
        error: {
          message: 'Bad Request',
          details: [{ reason: 'TX_NOT_FOUND', message: 'Transaction not found on fullnode' }],
        },
      },
    });
    assert.equal(isUploadRelayTipRejectionError(structuredNotFoundErr), false);
    assert.equal(isTransientUploadRelayError(structuredNotFoundErr), true);

    // extractCertificateEpoch parses valid StorageConfirmation BCS and returns null for synthetic fixtures.
    const realCertB64 = RelayCertificate.serialize({
      signers: [0, 1],
      serializedMessage: makeEpochCertificateMessage(73),
      signature: new Uint8Array([9, 9]),
    }).toBase64();
    assert.equal(extractCertificateEpoch(realCertB64), 73);

    const syntheticCertB64 = RelayCertificate.serialize({
      signers: [0, 1],
      serializedMessage: new Uint8Array([1, 2]),
      signature: new Uint8Array([3, 4]),
    }).toBase64();
    assert.equal(extractCertificateEpoch(syntheticCertB64), null);

    const wrongIntentCertB64 = RelayCertificate.serialize({
      signers: [0],
      serializedMessage: new Uint8Array([2, 0, 3, 50, 0, 0, 0, 0]),
      signature: new Uint8Array([3, 4]),
    }).toBase64();
    assert.equal(extractCertificateEpoch(wrongIntentCertB64), null);
    assert.equal(extractCertificateEpoch('not-valid-base64!!!'), null);
  });

  it('Step 7 reads by-object-id with strict_consistency_check=true and retries transient 404s; passes signal & omits empty attributes', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-step7-dod-'));
    const store = new RenewalStore(dir);
    try {
      const w1 = makeSigner('w1');
      const w2 = makeSigner('w2');
      const net = resolveNetworkConfig('mainnet');
      const runId = 'step7-1';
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
      const blobEmpty = blobIdFromInt(6001n);
      const blobWithMeta = blobIdFromInt(6002n);
      const srcEmpty = normalizeSuiAddress('0x601');
      const srcWithMeta = normalizeSuiAddress('0x602');
      const bytesEmpty = new Uint8Array([1, 2, 3, 4]);
      const bytesMeta = new Uint8Array([5, 6, 7, 8]);
      await writeFile(path.join(runDir, 'ciphertext', '0.bin'), bytesEmpty);
      await writeFile(path.join(runDir, 'ciphertext', '1.bin'), bytesMeta);

      store.seedMemory({
        runId,
        seq: 0,
        owner,
        blobId: blobEmpty,
        vectorEntryIds: ['v0'],
        namespace: 'default',
        sourceObjectId: srcEmpty,
        sourceEndEpoch: 52,
        ciphertextSha256: createHash('sha256').update(bytesEmpty).digest('hex'),
        ciphertextBytes: bytesEmpty.length,
        sourceMetadata: {},
        writerAddress: w1.spec.fundingAddress,
      });
      store.seedMemory({
        runId,
        seq: 1,
        owner,
        blobId: blobWithMeta,
        vectorEntryIds: ['v1'],
        namespace: 'default',
        sourceObjectId: srcWithMeta,
        sourceEndEpoch: 52,
        ciphertextSha256: createHash('sha256').update(bytesMeta).digest('hex'),
        ciphertextBytes: bytesMeta.length,
        sourceMetadata: { memwal_owner: owner },
        writerAddress: w2.spec.fundingAddress,
      });

      const onChainObjects = new Map<string, any>([
        [
          srcEmpty,
          {
            objectId: srcEmpty,
            objectType: `${net.walrusPackageId}::blob::Blob`,
            owner: { AddressOwner: owner },
            json: {
              blob_id: blobIdToInt(blobEmpty).toString(),
              size: String(bytesEmpty.length),
              deletable: true,
              certified_epoch: 40,
              storage: { end_epoch: 52 },
            },
          },
        ],
        [
          srcWithMeta,
          {
            objectId: srcWithMeta,
            objectType: `${net.walrusPackageId}::blob::Blob`,
            owner: { AddressOwner: owner },
            json: {
              blob_id: blobIdToInt(blobWithMeta).toString(),
              size: String(bytesMeta.length),
              deletable: true,
              certified_epoch: 40,
              storage: { end_epoch: 52 },
            },
          },
        ],
      ]);
      const metaByObj = new Map<string, Record<string, string>>([
        [srcEmpty, {}],
        [srcWithMeta, { memwal_owner: owner }],
      ]);

      const registerOptionsByBlob = new Map<string, Record<string, unknown>>();
      const uploadSignals: Array<AbortSignal | undefined> = [];
      let nextObj = 0x610;
      const executedTxMap = new Map<string, any>();

      const fakeWalrus: any = {
        sendUploadRelayTip: () => () => {},
        registerBlob: (opts: any) => (t: Transaction) => {
          registerOptionsByBlob.set(opts.blobId, opts);
          return t.moveCall({
            target: '0x2::mock_walrus::register',
            arguments: [
              t.pure.string(
                JSON.stringify({
                  kind: 'register',
                  blobId: opts.blobId,
                  size: opts.size,
                  epochs: opts.epochs,
                  hasAttrs: 'attributes' in opts,
                }),
              ),
            ],
          });
        },
        writeBlobToUploadRelay: async (opts: any) => {
          uploadSignals.push(opts.signal);
          return {
            blobId: opts.blobId,
            certificate: {
              signers: [0],
              serializedMessage: makeEpochCertificateMessage(50),
              signature: new Uint8Array([1, 2]),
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
      const chain = makeStubChain({
        network: 'mainnet',
        currentEpoch: 50,
        overrides: {
          sui: fakeSui as any,
          getWalrusClient: () => fakeWalrus,
          async getObject(id) {
            const obj = onChainObjects.get(id);
            if (!obj) throw Object.assign(new Error(`Object ${id} not found`), { code: 'NOT_FOUND' });
            return obj;
          },
          async fetchBlobMetadata(id) {
            return metaByObj.get(id) ?? {};
          },
          async executeTransaction(txBytes) {
            const digest = await Transaction.from(txBytes).getDigest();
            const meta = decodeTxMeta(txBytes) as any;
            let createdId: string | null = null;
            if (meta.kind === 'register') {
              createdId = normalizeSuiAddress(`0x${(nextObj++).toString(16)}`);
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
              metaByObj.set(createdId, meta.hasAttrs ? { memwal_owner: owner } : {});
            } else {
              const obj = onChainObjects.get(meta.blobObjectId);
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
                  changedObjects: createdId
                    ? [{ objectId: createdId, idOperation: 'Created', outputState: 'ObjectWrite' }]
                    : [],
                },
                objectTypes: createdId
                  ? { [createdId]: normalizeStructTag(`${net.walrusPackageId}::blob::Blob`) }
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

      const readbackUrls: string[] = [];
      const attemptsByUrl = new Map<string, number>();
      const summary = await migrateCohort({
        db: makeStubDb([], new Set(), {
          async updateRenewedEntries({ vectorEntryIds }) {
            return { updatedIds: vectorEntryIds, missingIds: [], mismatchedIds: [] };
          },
        }),
        chain,
        store,
        metadataPool: makeStubMetadataPool(4),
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
          maxAttempts: 4,
          baseDelayMs: 1,
          sleep: async () => {},
          fetchImpl: async (input) => {
            const rawUrl = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
            readbackUrls.push(rawUrl);
            const attempt = (attemptsByUrl.get(rawUrl) ?? 0) + 1;
            attemptsByUrl.set(rawUrl, attempt);
            const parsed = new URL(rawUrl);
            const match = parsed.pathname.match(/\/v1\/blobs\/by-object-id\/([^/]+)$/);
            assert.ok(match, `Expected by-object-id readback URL, got ${rawUrl}`);
            assert.equal(parsed.searchParams.get('strict_consistency_check'), 'true');
            // Simulate 2 transient stale 404s before aggregator observes newly certified object.
            if (attempt <= 2) {
              return new Response('not found yet', { status: 404 });
            }
            const obj = onChainObjects.get(decodeURIComponent(match[1]));
            const bid = blobIdFromInt(BigInt(obj.json.blob_id));
            return new Response(new Uint8Array(bid === blobEmpty ? bytesEmpty : bytesMeta), { status: 200 });
          },
        },
      });

      assert.equal(summary.migrated, 2);
      assert.equal(summary.stoppedBySystemicError, null);
      assert.equal(readbackUrls.length, 6, 'Each of 2 blobs should retry 2 stale 404s and succeed on 3rd attempt');
      assert.equal('attributes' in (registerOptionsByBlob.get(blobEmpty) ?? {}), false, 'Empty metadata must not pass attributes');
      assert.deepEqual(registerOptionsByBlob.get(blobWithMeta)?.attributes, { memwal_owner: owner });
      assert.equal(uploadSignals.length, 2);
      for (const sig of uploadSignals) {
        assert.ok(sig instanceof AbortSignal, 'writeBlobToUploadRelay must receive AbortSignal');
      }
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('recovers from stale upload-relay tip with standalone renew.upload_tip, respects max tip cap, and preserves nonce in reconcilePending', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-stale-tip-'));
    const store = new RenewalStore(dir);
    try {
      const w1 = makeSigner('w1');
      const w2 = makeSigner('w2');
      const net = resolveNetworkConfig('mainnet');
      const owner = normalizeSuiAddress('0xbeef');
      const bytes = new Uint8Array([11, 22, 33, 44]);
      const sha = createHash('sha256').update(bytes).digest('hex');

      // --- Part 1: Stale tip recovery + transient indexing lag on fresh tip + cost accounting ---
      const runId1 = 'tip-recover-1';
      const runDir1 = path.join(dir, 'runs', runId1);
      await mkdir(path.join(runDir1, 'ciphertext'), { recursive: true });
      await writeFile(path.join(runDir1, 'ciphertext', '0.bin'), bytes);
      store.createOrResumeRun({
        runId: runId1,
        network: 'mainnet',
        renewalEpochs: 15,
        maxEndEpoch: null,
        targetCount: 1,
        writersFingerprint: writersFingerprint([w1.spec, w2.spec]),
        writers: [w1.spec, w2.spec],
      });

      const blob1 = blobIdFromInt(7001n);
      const srcObj1 = normalizeSuiAddress('0x701');
      const newObj1 = normalizeSuiAddress('0x711');
      const origNonceB64 = Buffer.alloc(32, 3).toString('base64');
      store.seedMemory({
        runId: runId1,
        seq: 0,
        owner,
        blobId: blob1,
        vectorEntryIds: ['v-tip-1'],
        namespace: 'default',
        sourceObjectId: srcObj1,
        sourceEndEpoch: 52,
        ciphertextSha256: sha,
        ciphertextBytes: bytes.length,
        sourceMetadata: { memwal_owner: owner },
        writerAddress: w1.spec.fundingAddress,
      });
      store.appendJournal({
        runId: runId1,
        owner,
        blobId: blob1,
        phase: 'renew.lease_plan',
        state: 'planned',
        payload: {
          inputObjectId: srcObj1,
          inputEndEpoch: 52,
          currentEpoch: 50,
          numShards: 1000,
          requestedEpochs: 15,
          targetEndEpoch: 65,
        },
      });
      store.appendJournal({
        runId: runId1,
        owner,
        blobId: blob1,
        phase: 'renew.flow',
        state: 'encoded',
        payload: {
          blobId: blob1,
          rootHash: Buffer.alloc(32, 5).toString('base64'),
          nonce: origNonceB64,
          numShards: 1000,
          unencodedSize: bytes.length,
          ciphertextSha256: sha,
          metadata: { memwal_owner: owner },
        },
      });
      store.appendJournal({
        runId: runId1,
        owner,
        blobId: blob1,
        phase: 'renew.register',
        state: 'finalized',
        digest: 'StaleRegDigest701',
        payload: {
          digest: 'StaleRegDigest701',
          sender: w1.spec.fundingAddress,
          walFrost: '1500000',
          suiTipMist: '500000',
          netGasMist: '2000000',
          effects: {
            status: { success: true },
            changedObjects: [{ objectId: newObj1, idOperation: 'Created', outputState: 'ObjectWrite' }],
          },
          objectTypes: { [newObj1]: normalizeStructTag(`${net.walrusPackageId}::blob::Blob`) },
        },
      });

      const objs1 = new Map<string, any>([
        [
          newObj1,
          {
            objectId: newObj1,
            objectType: `${net.walrusPackageId}::blob::Blob`,
            owner: { AddressOwner: w1.spec.fundingAddress },
            json: {
              blob_id: blobIdToInt(blob1).toString(),
              size: String(bytes.length),
              deletable: true,
              certified_epoch: null,
              storage: { end_epoch: 65 },
            },
          },
        ],
      ]);
      const dbState1 = new Map<string, VectorVerificationRow>([
        [
          'v-tip-1',
          {
            id: 'v-tip-1',
            owner,
            namespace: 'default',
            blob_id: blob1,
            end_epoch: 52,
            expires_at: null,
            created_at: new Date().toISOString(),
          },
        ],
      ]);

      let invalidations1 = 0;
      let registerCalls1 = 0;
      let standaloneTipCalls1 = 0;
      let staleDigestAttempts = 0;
      let freshDigestAttempts = 0;
      const seenUploadTipDigests: string[] = [];
      const seenUploadNonces: string[] = [];
      const executedTxMap1 = new Map<string, any>();

      const fakeWalrus1: any = {
        sendUploadRelayTip: ({ size, blobDigest, nonce }: { size: number; blobDigest: Uint8Array; nonce: Uint8Array }) => (t: Transaction) => {
          standaloneTipCalls1 += 1;
          assert.equal(size, bytes.length);
          assert.equal(Buffer.from(blobDigest).toString('hex'), sha);
          assert.equal(nonce.length, 32);
          t.add(coinWithBalance({ type: SUI_COIN_TYPE, balance: 600_000n }));
          t.moveCall({
            target: '0x2::mock_walrus::upload_tip',
            arguments: [t.pure.string(JSON.stringify({ kind: 'upload_tip', blobId: blob1, nonce: Buffer.from(nonce).toString('base64') }))],
          });
        },
        registerBlob: () => () => {
          registerCalls1 += 1;
          throw new Error('Must never re-register after finalized renew.register');
        },
        writeBlobToUploadRelay: async ({ blobId, txDigest, nonce }: { blobId: string; txDigest: string; nonce: Uint8Array }) => {
          seenUploadTipDigests.push(txDigest);
          seenUploadNonces.push(Buffer.from(nonce).toString('base64'));
          if (txDigest === 'StaleRegDigest701') {
            staleDigestAttempts += 1;
            throw Object.assign(new Error('400 Transaction is too old (tx_freshness_threshold_secs)'), { status: 400 });
          }
          freshDigestAttempts += 1;
          if (freshDigestAttempts === 1) {
            throw Object.assign(new Error('400 Transaction not found on fullnode'), { status: 400 });
          }
          return {
            blobId,
            certificate: {
              signers: [0, 1],
              serializedMessage: makeEpochCertificateMessage(50),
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

      const fakeSui1 = makeOfflineResolveSuiClient(new Map());
      const chain1 = makeStubChain({
        network: 'mainnet',
        currentEpoch: 50,
        overrides: {
          sui: fakeSui1 as any,
          getWalrusClient: () => fakeWalrus1,
          invalidateWalrusClient() {
            invalidations1 += 1;
          },
          async getObject(id) {
            const obj = objs1.get(id);
            if (!obj) throw Object.assign(new Error(`Object ${id} not found`), { code: 'NOT_FOUND' });
            return obj;
          },
          async fetchBlobMetadata() {
            return { memwal_owner: owner };
          },
          async executeTransaction(txBytes) {
            const digest = await Transaction.from(txBytes).getDigest();
            const meta = decodeTxMeta(txBytes);
            if (meta.kind === 'certify') {
              const obj = objs1.get(meta.blobObjectId!);
              obj.json.certified_epoch = 50;
              obj.owner = { AddressOwner: owner };
            }
            const wrapped = {
              Transaction: {
                digest,
                status: { success: true },
                effects: {
                  status: { success: true },
                  gasUsed: {
                    computationCost: meta.kind === 'upload_tip' ? '1000000' : '3000000',
                    storageCost: '0',
                    storageRebate: '0',
                  },
                  changedObjects: [],
                },
                objectTypes: {},
                events: [],
              },
            };
            executedTxMap1.set(digest, wrapped);
            return wrapped;
          },
          async waitForTransaction(digest) {
            return executedTxMap1.get(digest);
          },
        },
      });
      const db1 = makeStubDb([], new Set(), {
        async updateRenewedEntries({ vectorEntryIds, newEndEpoch, expiresAt }) {
          for (const vid of vectorEntryIds) {
            const row = dbState1.get(vid)!;
            row.end_epoch = newEndEpoch;
            row.expires_at = expiresAt.toISOString();
          }
          return { updatedIds: vectorEntryIds, missingIds: [], mismatchedIds: [] };
        },
        async fetchEntriesByIds(ids) {
          return ids.map((id) => dbState1.get(id)).filter((r): r is VectorVerificationRow => Boolean(r));
        },
      });

      const res1 = await migrateCohort({
        db: db1,
        chain: chain1,
        store,
        metadataPool: makeStubMetadataPool(),
        signers: new Map([
          [w1.spec.fundingAddress, w1.signer],
          [w2.spec.fundingAddress, w2.signer],
        ]),
        ledger: new AddressBalanceLedger(new Set([w1.spec.fundingAddress, w2.spec.fundingAddress]), chain1),
        runId: runId1,
        runDir: runDir1,
        renewalEpochs: 15,
        workers: 1,
        chainConcurrency: 1,
        execute: true,
        retryOptions: {
          maxAttempts: 2,
          baseDelayMs: 1,
          sleep: async () => {},
          fetchImpl: async () => new Response(new Uint8Array(bytes), { status: 200 }),
        },
      });

      assert.equal(res1.migrated, 1);
      assert.equal(registerCalls1, 0, 'must never re-register when recovering stale upload-relay tip');
      assert.equal(staleDigestAttempts, 1, 'must NOT waste retries against stale txDigest');
      assert.equal(freshDigestAttempts, 2, 'must retry transient indexing lag against fresh tip txDigest');
      assert.equal(invalidations1, 1, 'must invalidate WalrusClient before standalone tip');
      assert.equal(standaloneTipCalls1, 1);
      assert.notEqual(seenUploadTipDigests[1], 'StaleRegDigest701');
      assert.notEqual(seenUploadNonces[1], origNonceB64);

      const mem1 = store.getMemory(runId1, owner, blob1)!;
      // regGas (2M) + upload_tip gas (1M) = 3M; certGas = 3M; suiTip = 500k + 600k = 1.1M
      assert.equal(mem1.registerGasMist, '3000000');
      assert.equal(mem1.certifyGasMist, '3000000');
      assert.equal(mem1.suiTipMist, '1100000');

      const report1 = await verifyRun({ db: db1, chain: chain1, store, runId: runId1, runDir: runDir1 });
      assert.equal(report1.passed, true);
      assert.equal(report1.costAudit.totalSuiGasMist, '6000000');
      assert.equal(report1.costAudit.totalSuiTipMist, '1100000');
      assert.equal(report1.costAudit.totalSuiMist, '7100000');
      assert.equal(report1.costAudit.totalWalFrost, '1500000');

      // --- Part 2: Broken relay always rejecting tip respects MAX_STANDALONE_UPLOAD_TIPS_PER_MEMORY cap ---
      const runId2 = 'tip-cap-2';
      const runDir2 = path.join(dir, 'runs', runId2);
      await mkdir(path.join(runDir2, 'ciphertext'), { recursive: true });
      await writeFile(path.join(runDir2, 'ciphertext', '0.bin'), bytes);
      store.createOrResumeRun({
        runId: runId2,
        network: 'mainnet',
        renewalEpochs: 15,
        maxEndEpoch: null,
        targetCount: 1,
        writersFingerprint: writersFingerprint([w1.spec, w2.spec]),
        writers: [w1.spec, w2.spec],
      });
      const blob2 = blobIdFromInt(7002n);
      const srcObj2 = normalizeSuiAddress('0x702');
      const newObj2 = normalizeSuiAddress('0x712');
      store.seedMemory({
        runId: runId2,
        seq: 0,
        owner,
        blobId: blob2,
        vectorEntryIds: ['v-tip-2'],
        namespace: 'default',
        sourceObjectId: srcObj2,
        sourceEndEpoch: 52,
        ciphertextSha256: sha,
        ciphertextBytes: bytes.length,
        sourceMetadata: {},
        writerAddress: w1.spec.fundingAddress,
      });
      store.appendJournal({
        runId: runId2,
        owner,
        blobId: blob2,
        phase: 'renew.lease_plan',
        state: 'planned',
        payload: {
          inputObjectId: srcObj2,
          inputEndEpoch: 52,
          currentEpoch: 50,
          numShards: 1000,
          requestedEpochs: 15,
          targetEndEpoch: 65,
        },
      });
      store.appendJournal({
        runId: runId2,
        owner,
        blobId: blob2,
        phase: 'renew.flow',
        state: 'encoded',
        payload: {
          blobId: blob2,
          rootHash: Buffer.alloc(32, 5).toString('base64'),
          nonce: origNonceB64,
          numShards: 1000,
          unencodedSize: bytes.length,
          ciphertextSha256: sha,
          metadata: {},
        },
      });
      store.appendJournal({
        runId: runId2,
        owner,
        blobId: blob2,
        phase: 'renew.register',
        state: 'finalized',
        digest: 'StaleRegDigest702',
        payload: {
          digest: 'StaleRegDigest702',
          sender: w1.spec.fundingAddress,
          walFrost: '1500000',
          suiTipMist: '500000',
          netGasMist: '2000000',
          effects: {
            status: { success: true },
            changedObjects: [{ objectId: newObj2, idOperation: 'Created', outputState: 'ObjectWrite' }],
          },
          objectTypes: { [newObj2]: normalizeStructTag(`${net.walrusPackageId}::blob::Blob`) },
        },
      });

      let executedTips2 = 0;
      const executedTxMap2 = new Map<string, any>();
      const fakeWalrus2: any = {
        sendUploadRelayTip: ({ nonce }: { nonce: Uint8Array }) => (t: Transaction) => {
          t.add(coinWithBalance({ type: SUI_COIN_TYPE, balance: 500_000n }));
          t.moveCall({
            target: '0x2::mock_walrus::upload_tip',
            arguments: [t.pure.string(JSON.stringify({ kind: 'upload_tip', blobId: blob2, nonce: Buffer.from(nonce).toString('base64') }))],
          });
        },
        writeBlobToUploadRelay: async () => {
          throw Object.assign(new Error('400 Tip mismatch: relay broken'), { status: 400 });
        },
      };
      const chain2 = makeStubChain({
        network: 'mainnet',
        currentEpoch: 50,
        overrides: {
          sui: makeOfflineResolveSuiClient(new Map()) as any,
          getWalrusClient: () => fakeWalrus2,
          async getObject() {
            return {
              objectId: newObj2,
              objectType: `${net.walrusPackageId}::blob::Blob`,
              owner: { AddressOwner: w1.spec.fundingAddress },
              json: {
                blob_id: blobIdToInt(blob2).toString(),
                size: String(bytes.length),
                deletable: true,
                certified_epoch: null,
                storage: { end_epoch: 65 },
              },
            };
          },
          async fetchBlobMetadata() {
            return {};
          },
          async executeTransaction(txBytes) {
            executedTips2 += 1;
            const digest = await Transaction.from(txBytes).getDigest();
            const wrapped = {
              Transaction: {
                digest,
                status: { success: true },
                effects: {
                  status: { success: true },
                  gasUsed: { computationCost: '1000', storageCost: '0', storageRebate: '0' },
                  changedObjects: [],
                },
                objectTypes: {},
                events: [],
              },
            };
            executedTxMap2.set(digest, wrapped);
            return wrapped;
          },
          async waitForTransaction(digest) {
            return executedTxMap2.get(digest);
          },
        },
      });
      const deps2 = {
        db: makeStubDb(),
        chain: chain2,
        store,
        metadataPool: makeStubMetadataPool(),
        signers: new Map([
          [w1.spec.fundingAddress, w1.signer],
          [w2.spec.fundingAddress, w2.signer],
        ]),
        ledger: new AddressBalanceLedger(new Set([w1.spec.fundingAddress, w2.spec.fundingAddress]), chain2),
        runId: runId2,
        runDir: runDir2,
        renewalEpochs: 15,
        workers: 1,
        chainConcurrency: 1,
        execute: true,
        retryOptions: { baseDelayMs: 1, sleep: async () => {} },
      };

      // Run 4 resume passes against an always-rejecting relay -> total standalone tips capped at MAX (2).
      for (let pass = 0; pass < 4; pass++) {
        const res = await migrateCohort(deps2);
        assert.equal(res.failedAfterPayment, 1);
      }
      assert.equal(
        executedTips2,
        MAX_STANDALONE_UPLOAD_TIPS_PER_MEMORY,
        'Broken relay must never drain SUI beyond MAX_STANDALONE_UPLOAD_TIPS_PER_MEMORY',
      );
      assert.match(
        store.getMemory(runId2, owner, blob2)?.lastError ?? '',
        /Standalone upload-relay tip cap/,
      );

      // --- Part 3: reconcilePending preserves nonce on pending renew.upload_tip and resume uses it ---
      const runId3 = 'tip-reconcile-3';
      const runDir3 = path.join(dir, 'runs', runId3);
      await mkdir(path.join(runDir3, 'ciphertext'), { recursive: true });
      await writeFile(path.join(runDir3, 'ciphertext', '0.bin'), bytes);
      store.createOrResumeRun({
        runId: runId3,
        network: 'mainnet',
        renewalEpochs: 15,
        maxEndEpoch: null,
        targetCount: 1,
        writersFingerprint: writersFingerprint([w1.spec, w2.spec]),
        writers: [w1.spec, w2.spec],
      });
      const blob3 = blobIdFromInt(7003n);
      const srcObj3 = normalizeSuiAddress('0x703');
      const newObj3 = normalizeSuiAddress('0x713');
      const reconciledTipNonceB64 = Buffer.alloc(32, 9).toString('base64');
      store.seedMemory({
        runId: runId3,
        seq: 0,
        owner,
        blobId: blob3,
        vectorEntryIds: ['v-tip-3'],
        namespace: 'default',
        sourceObjectId: srcObj3,
        sourceEndEpoch: 52,
        ciphertextSha256: sha,
        ciphertextBytes: bytes.length,
        sourceMetadata: {},
        writerAddress: w1.spec.fundingAddress,
      });
      store.appendJournal({
        runId: runId3,
        owner,
        blobId: blob3,
        phase: 'renew.lease_plan',
        state: 'planned',
        payload: {
          inputObjectId: srcObj3,
          inputEndEpoch: 52,
          currentEpoch: 50,
          numShards: 1000,
          requestedEpochs: 15,
          targetEndEpoch: 65,
        },
      });
      store.appendJournal({
        runId: runId3,
        owner,
        blobId: blob3,
        phase: 'renew.flow',
        state: 'encoded',
        payload: {
          blobId: blob3,
          rootHash: Buffer.alloc(32, 5).toString('base64'),
          nonce: origNonceB64,
          numShards: 1000,
          unencodedSize: bytes.length,
          ciphertextSha256: sha,
          metadata: {},
        },
      });
      store.appendJournal({
        runId: runId3,
        owner,
        blobId: blob3,
        phase: 'renew.register',
        state: 'finalized',
        digest: 'StaleRegDigest703',
        payload: {
          digest: 'StaleRegDigest703',
          sender: w1.spec.fundingAddress,
          walFrost: '1500000',
          suiTipMist: '500000',
          netGasMist: '2000000',
          effects: {
            status: { success: true },
            changedObjects: [{ objectId: newObj3, idOperation: 'Created', outputState: 'ObjectWrite' }],
          },
          objectTypes: { [newObj3]: normalizeStructTag(`${net.walrusPackageId}::blob::Blob`) },
        },
      });
      store.appendJournal({
        runId: runId3,
        owner,
        blobId: blob3,
        phase: 'renew.upload_tip',
        state: 'prepared',
        digest: 'ReconciledTipDigest703',
        payload: {
          digest: 'ReconciledTipDigest703',
          sender: w1.spec.fundingAddress,
          walFrost: '0',
          suiTipMist: '550000',
          nonce: reconciledTipNonceB64,
          bytes: '',
        },
      });

      const objs3 = new Map<string, any>([
        [
          newObj3,
          {
            objectId: newObj3,
            objectType: `${net.walrusPackageId}::blob::Blob`,
            owner: { AddressOwner: w1.spec.fundingAddress },
            json: {
              blob_id: blobIdToInt(blob3).toString(),
              size: String(bytes.length),
              deletable: true,
              certified_epoch: null,
              storage: { end_epoch: 65 },
            },
          },
        ],
      ]);
      const executedTxMap3 = new Map<string, any>();
      let usedDigestOnResume = '';
      let usedNonceOnResume = '';
      let extraTipsOnResume = 0;

      const fakeWalrus3: any = {
        sendUploadRelayTip: () => () => {
          extraTipsOnResume += 1;
          throw new Error('Must reuse reconciled renew.upload_tip instead of submitting another tip');
        },
        writeBlobToUploadRelay: async ({ blobId, txDigest, nonce }: { blobId: string; txDigest: string; nonce: Uint8Array }) => {
          usedDigestOnResume = txDigest;
          usedNonceOnResume = Buffer.from(nonce).toString('base64');
          return {
            blobId,
            certificate: {
              signers: [0],
              serializedMessage: makeEpochCertificateMessage(50),
              signature: new Uint8Array([1, 2]),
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

      const chain3 = makeStubChain({
        network: 'mainnet',
        currentEpoch: 50,
        overrides: {
          sui: makeOfflineResolveSuiClient(new Map()) as any,
          getWalrusClient: () => fakeWalrus3,
          async getTransactionOrNull(digest) {
            if (digest === 'ReconciledTipDigest703') {
              return {
                Transaction: {
                  digest,
                  status: { success: true },
                  effects: {
                    status: { success: true },
                    gasUsed: { computationCost: '700000', storageCost: '0', storageRebate: '0' },
                  },
                  objectTypes: {},
                  events: [],
                },
              };
            }
            return executedTxMap3.get(digest) ?? null;
          },
          async getObject(id) {
            return objs3.get(id);
          },
          async fetchBlobMetadata() {
            return {};
          },
          async executeTransaction(txBytes) {
            const digest = await Transaction.from(txBytes).getDigest();
            const obj = objs3.get(newObj3);
            obj.json.certified_epoch = 50;
            obj.owner = { AddressOwner: owner };
            const wrapped = {
              Transaction: {
                digest,
                status: { success: true },
                effects: {
                  status: { success: true },
                  gasUsed: { computationCost: '1000', storageCost: '0', storageRebate: '0' },
                  changedObjects: [],
                },
                objectTypes: {},
                events: [],
              },
            };
            executedTxMap3.set(digest, wrapped);
            return wrapped;
          },
          async waitForTransaction(digest) {
            return executedTxMap3.get(digest);
          },
        },
      });
      const deps3 = {
        db: makeStubDb([], new Set(), {
          async updateRenewedEntries({ vectorEntryIds }) {
            return { updatedIds: vectorEntryIds, missingIds: [], mismatchedIds: [] };
          },
        }),
        chain: chain3,
        store,
        metadataPool: makeStubMetadataPool(),
        signers: new Map([
          [w1.spec.fundingAddress, w1.signer],
          [w2.spec.fundingAddress, w2.signer],
        ]),
        ledger: new AddressBalanceLedger(new Set([w1.spec.fundingAddress, w2.spec.fundingAddress]), chain3),
        runId: runId3,
        runDir: runDir3,
        renewalEpochs: 15,
        workers: 1,
        chainConcurrency: 1,
        execute: true,
        retryOptions: {
          maxAttempts: 1,
          fetchImpl: async () => new Response(new Uint8Array(bytes), { status: 200 }),
        },
      };

      const recSummary = await reconcilePending(deps3);
      assert.equal(recSummary.finalized, 1);
      const finalizedTips = store.getJournalEntries(runId3, owner, blob3, 'renew.upload_tip', 'finalized');
      assert.equal(finalizedTips.length, 1);
      assert.equal(finalizedTips[0].payload.nonce, reconciledTipNonceB64, 'reconcilePending must preserve nonce');

      const mig3 = await migrateCohort(deps3);
      assert.equal(mig3.migrated, 1);
      assert.equal(extraTipsOnResume, 0);
      assert.equal(usedDigestOnResume, 'ReconciledTipDigest703');
      assert.equal(usedNonceOnResume, reconciledTipNonceB64);
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('refreshes cross-epoch uploaded certificates on resume and on certify epoch-flip failure (with adoption and loop guard)', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-cross-epoch-'));
    const store = new RenewalStore(dir);
    try {
      const w1 = makeSigner('w1');
      const w2 = makeSigner('w2');
      const net = resolveNetworkConfig('mainnet');
      const owner = normalizeSuiAddress('0xbeef');
      const bytes = new Uint8Array([21, 22, 23, 24]);
      const sha = createHash('sha256').update(bytes).digest('hex');

      // --- Part 1: Resume with cached uploaded checkpoint from epoch 50 in epoch 51 + stale tip recovery ---
      const runId1 = 'xepoch-resume-1';
      const runDir1 = path.join(dir, 'runs', runId1);
      await mkdir(path.join(runDir1, 'ciphertext'), { recursive: true });
      await writeFile(path.join(runDir1, 'ciphertext', '0.bin'), bytes);
      store.createOrResumeRun({
        runId: runId1,
        network: 'mainnet',
        renewalEpochs: 15,
        maxEndEpoch: null,
        targetCount: 1,
        writersFingerprint: writersFingerprint([w1.spec, w2.spec]),
        writers: [w1.spec, w2.spec],
      });
      const blob1 = blobIdFromInt(8001n);
      const srcObj1 = normalizeSuiAddress('0x801');
      const newObj1 = normalizeSuiAddress('0x811');
      const origNonceB64 = Buffer.alloc(32, 4).toString('base64');
      const staleCertB64 = RelayCertificate.serialize({
        signers: [0],
        serializedMessage: makeEpochCertificateMessage(50),
        signature: new Uint8Array([1, 2]),
      }).toBase64();

      store.seedMemory({
        runId: runId1,
        seq: 0,
        owner,
        blobId: blob1,
        vectorEntryIds: ['v-xep-1'],
        namespace: 'default',
        sourceObjectId: srcObj1,
        sourceEndEpoch: 52,
        ciphertextSha256: sha,
        ciphertextBytes: bytes.length,
        sourceMetadata: {},
        writerAddress: w1.spec.fundingAddress,
      });
      store.appendJournal({
        runId: runId1,
        owner,
        blobId: blob1,
        phase: 'renew.lease_plan',
        state: 'planned',
        payload: {
          inputObjectId: srcObj1,
          inputEndEpoch: 52,
          currentEpoch: 50,
          numShards: 1000,
          requestedEpochs: 15,
          targetEndEpoch: 65,
        },
      });
      store.appendJournal({
        runId: runId1,
        owner,
        blobId: blob1,
        phase: 'renew.flow',
        state: 'encoded',
        payload: {
          blobId: blob1,
          rootHash: Buffer.alloc(32, 6).toString('base64'),
          nonce: origNonceB64,
          numShards: 1000,
          unencodedSize: bytes.length,
          ciphertextSha256: sha,
          metadata: {},
        },
      });
      store.appendJournal({
        runId: runId1,
        owner,
        blobId: blob1,
        phase: 'renew.register',
        state: 'finalized',
        digest: 'RegDigest801',
        payload: {
          digest: 'RegDigest801',
          sender: w1.spec.fundingAddress,
          walFrost: '1500000',
          suiTipMist: '500000',
          netGasMist: '2000000',
          effects: {
            status: { success: true },
            changedObjects: [{ objectId: newObj1, idOperation: 'Created', outputState: 'ObjectWrite' }],
          },
          objectTypes: { [newObj1]: normalizeStructTag(`${net.walrusPackageId}::blob::Blob`) },
        },
      });
      // Seed uploaded checkpoint from epoch 50 (WITHOUT explicit epoch field to prove BCS extraction works too!).
      store.appendJournal({
        runId: runId1,
        owner,
        blobId: blob1,
        phase: 'renew.flow',
        state: 'uploaded',
        payload: {
          blobId: blob1,
          blobObjectId: newObj1,
          txDigest: 'RegDigest801',
          certificate: staleCertB64,
          nonce: origNonceB64,
        },
      });

      const objs1 = new Map<string, any>([
        [
          newObj1,
          {
            objectId: newObj1,
            objectType: `${net.walrusPackageId}::blob::Blob`,
            owner: { AddressOwner: w1.spec.fundingAddress },
            json: {
              blob_id: blobIdToInt(blob1).toString(),
              size: String(bytes.length),
              deletable: true,
              certified_epoch: null,
              storage: { end_epoch: 65 },
            },
          },
        ],
      ]);
      const executedTxMap1 = new Map<string, any>();
      let certifiedCertEpoch1: number | null = null;
      let invalidations1 = 0;

      const fakeWalrus1: any = {
        sendUploadRelayTip: ({ nonce }: { nonce: Uint8Array }) => (t: Transaction) => {
          t.add(coinWithBalance({ type: SUI_COIN_TYPE, balance: 500_000n }));
          t.moveCall({
            target: '0x2::mock_walrus::upload_tip',
            arguments: [t.pure.string(JSON.stringify({ kind: 'upload_tip', blobId: blob1, nonce: Buffer.from(nonce).toString('base64') }))],
          });
        },
        writeBlobToUploadRelay: async ({ blobId, txDigest }: { blobId: string; txDigest: string }) => {
          if (txDigest === 'RegDigest801') {
            throw Object.assign(new Error('400 Tip transaction expired'), { status: 400 });
          }
          return {
            blobId,
            certificate: {
              signers: [0, 1],
              serializedMessage: makeEpochCertificateMessage(51),
              signature: new Uint8Array([5, 6]),
            },
          };
        },
        certifyBlobTransaction: ({ blobId, blobObjectId, certificate }: { blobId: string; blobObjectId: string; certificate: string }) => {
          certifiedCertEpoch1 = extractCertificateEpoch(certificate);
          const tx = new Transaction();
          tx.moveCall({
            target: '0x2::mock_walrus::certify',
            arguments: [tx.pure.string(JSON.stringify({ kind: 'certify', blobId, blobObjectId }))],
          });
          return tx;
        },
      };

      const chain1 = makeStubChain({
        network: 'mainnet',
        currentEpoch: 51,
        overrides: {
          sui: makeOfflineResolveSuiClient(new Map()) as any,
          getWalrusClient: () => fakeWalrus1,
          invalidateWalrusClient() {
            invalidations1 += 1;
          },
          async getObject(id) {
            return objs1.get(id);
          },
          async fetchBlobMetadata() {
            return {};
          },
          async executeTransaction(txBytes) {
            const digest = await Transaction.from(txBytes).getDigest();
            const meta = decodeTxMeta(txBytes);
            if (meta.kind === 'certify') {
              const obj = objs1.get(newObj1);
              obj.json.certified_epoch = 51;
              obj.owner = { AddressOwner: owner };
            }
            const wrapped = {
              Transaction: {
                digest,
                status: { success: true },
                effects: {
                  status: { success: true },
                  gasUsed: { computationCost: '1000', storageCost: '0', storageRebate: '0' },
                  changedObjects: [],
                },
                objectTypes: {},
                events: [],
              },
            };
            executedTxMap1.set(digest, wrapped);
            return wrapped;
          },
          async waitForTransaction(digest) {
            return executedTxMap1.get(digest);
          },
        },
      });

      const res1 = await migrateCohort({
        db: makeStubDb([], new Set(), {
          async updateRenewedEntries({ vectorEntryIds }) {
            return { updatedIds: vectorEntryIds, missingIds: [], mismatchedIds: [] };
          },
        }),
        chain: chain1,
        store,
        metadataPool: makeStubMetadataPool(),
        signers: new Map([
          [w1.spec.fundingAddress, w1.signer],
          [w2.spec.fundingAddress, w2.signer],
        ]),
        ledger: new AddressBalanceLedger(new Set([w1.spec.fundingAddress, w2.spec.fundingAddress]), chain1),
        runId: runId1,
        runDir: runDir1,
        renewalEpochs: 15,
        workers: 1,
        chainConcurrency: 1,
        execute: true,
        retryOptions: {
          maxAttempts: 1,
          fetchImpl: async () => new Response(new Uint8Array(bytes), { status: 200 }),
        },
      });

      assert.equal(res1.migrated, 1);
      assert.equal(certifiedCertEpoch1, 51, 'certify must receive refreshed epoch-51 certificate');
      assert.ok(invalidations1 >= 2, 'must invalidate WalrusClient on epoch refresh and stale tip recovery');
      const uploadedEntries1 = store.getJournalEntries(runId1, owner, blob1, 'renew.flow', 'uploaded');
      assert.equal(uploadedEntries1.length, 2, 'must append new uploaded checkpoint rather than failing uniqueness');
      assert.equal(uploadedEntries1[1].payload.epoch, 51);

      // --- Part 2: Mid-flight epoch flip causing on-chain certify failure -> refreshes once and succeeds ---
      const runId2 = 'xepoch-certfail-2';
      const runDir2 = path.join(dir, 'runs', runId2);
      await mkdir(path.join(runDir2, 'ciphertext'), { recursive: true });
      await writeFile(path.join(runDir2, 'ciphertext', '0.bin'), bytes);
      store.createOrResumeRun({
        runId: runId2,
        network: 'mainnet',
        renewalEpochs: 15,
        maxEndEpoch: null,
        targetCount: 1,
        writersFingerprint: writersFingerprint([w1.spec, w2.spec]),
        writers: [w1.spec, w2.spec],
      });
      const blob2 = blobIdFromInt(8002n);
      const srcObj2 = normalizeSuiAddress('0x802');
      const newObj2 = normalizeSuiAddress('0x812');
      store.seedMemory({
        runId: runId2,
        seq: 0,
        owner,
        blobId: blob2,
        vectorEntryIds: ['v-xep-2'],
        namespace: 'default',
        sourceObjectId: srcObj2,
        sourceEndEpoch: 52,
        ciphertextSha256: sha,
        ciphertextBytes: bytes.length,
        sourceMetadata: {},
        writerAddress: w1.spec.fundingAddress,
      });

      let liveEpoch2 = 50;
      let uploadCalls2 = 0;
      let certifyAttempts2 = 0;
      const executedTxMap2 = new Map<string, any>();
      const objs2 = new Map<string, any>([
        [
          srcObj2,
          {
            objectId: srcObj2,
            objectType: `${net.walrusPackageId}::blob::Blob`,
            owner: { AddressOwner: owner },
            json: {
              blob_id: blobIdToInt(blob2).toString(),
              size: String(bytes.length),
              deletable: true,
              certified_epoch: 40,
              storage: { end_epoch: 52 },
            },
          },
        ],
      ]);

      const fakeWalrus2: any = {
        sendUploadRelayTip: () => () => {},
        registerBlob: ({ blobId, size, epochs }: { blobId: string; size: number; epochs: number }) => (t: Transaction) =>
          t.moveCall({
            target: '0x2::mock_walrus::register',
            arguments: [t.pure.string(JSON.stringify({ kind: 'register', blobId, size, epochs }))],
          }),
        writeBlobToUploadRelay: async ({ blobId }: { blobId: string }) => {
          uploadCalls2 += 1;
          return {
            blobId,
            certificate: {
              signers: [0, 1],
              serializedMessage: makeEpochCertificateMessage(liveEpoch2),
              signature: new Uint8Array([7, 8]),
            },
          };
        },
        certifyBlobTransaction: ({ blobId, blobObjectId, certificate }: { blobId: string; blobObjectId: string; certificate: string }) => {
          const certEpoch = extractCertificateEpoch(certificate);
          const tx = new Transaction();
          tx.moveCall({
            target: '0x2::mock_walrus::certify',
            arguments: [tx.pure.string(JSON.stringify({ kind: 'certify', blobId, blobObjectId, certEpoch }))],
          });
          return tx;
        },
      };

      const chain2 = makeStubChain({
        network: 'mainnet',
        currentEpoch: 50,
        overrides: {
          sui: makeOfflineResolveSuiClient(new Map()) as any,
          getWalrusClient: () => fakeWalrus2,
          async getSystemState() {
            return { epoch: liveEpoch2, numShards: 1000 };
          },
          async getEpochSchedule() {
            return { epoch: liveEpoch2, durationMs: 1_209_600_000, observedAt: new Date() };
          },
          async getObject(id) {
            return objs2.get(id);
          },
          async fetchBlobMetadata() {
            return {};
          },
          async executeTransaction(txBytes) {
            const digest = await Transaction.from(txBytes).getDigest();
            const meta = decodeTxMeta(txBytes) as any;
            if (meta.kind === 'register') {
              objs2.set(newObj2, {
                objectId: newObj2,
                objectType: `${net.walrusPackageId}::blob::Blob`,
                owner: { AddressOwner: w1.spec.fundingAddress },
                json: {
                  blob_id: blobIdToInt(blob2).toString(),
                  size: String(bytes.length),
                  deletable: true,
                  certified_epoch: null,
                  storage: { end_epoch: 65 },
                },
              });
              const wrapped = {
                Transaction: {
                  digest,
                  status: { success: true },
                  effects: {
                    status: { success: true },
                    gasUsed: { computationCost: '1000', storageCost: '0', storageRebate: '0' },
                    changedObjects: [{ objectId: newObj2, idOperation: 'Created', outputState: 'ObjectWrite' }],
                  },
                  objectTypes: { [newObj2]: normalizeStructTag(`${net.walrusPackageId}::blob::Blob`) },
                  events: [],
                },
              };
              executedTxMap2.set(digest, wrapped);
              return wrapped;
            }
            certifyAttempts2 += 1;
            if (certifyAttempts2 === 1) {
              // Flip epoch right as 1st certify hits chain!
              liveEpoch2 = 51;
              return {
                FailedTransaction: {
                  status: { error: 'MoveAbort: EInvalidEpoch invalid certificate for epoch 51' },
                  effects: { gasUsed: { computationCost: '500', storageCost: '0', storageRebate: '0' } },
                },
              };
            }
            assert.equal(meta.certEpoch, 51, 'retried certify must carry refreshed epoch-51 certificate');
            const obj = objs2.get(newObj2);
            obj.json.certified_epoch = 51;
            obj.owner = { AddressOwner: owner };
            const wrapped = {
              Transaction: {
                digest,
                status: { success: true },
                effects: {
                  status: { success: true },
                  gasUsed: { computationCost: '1000', storageCost: '0', storageRebate: '0' },
                  changedObjects: [],
                },
                objectTypes: {},
                events: [],
              },
            };
            executedTxMap2.set(digest, wrapped);
            return wrapped;
          },
          async waitForTransaction(digest) {
            return executedTxMap2.get(digest);
          },
        },
      });

      const res2 = await migrateCohort({
        db: makeStubDb([], new Set(), {
          async updateRenewedEntries({ vectorEntryIds }) {
            return { updatedIds: vectorEntryIds, missingIds: [], mismatchedIds: [] };
          },
        }),
        chain: chain2,
        store,
        metadataPool: makeStubMetadataPool(),
        signers: new Map([
          [w1.spec.fundingAddress, w1.signer],
          [w2.spec.fundingAddress, w2.signer],
        ]),
        ledger: new AddressBalanceLedger(new Set([w1.spec.fundingAddress, w2.spec.fundingAddress]), chain2),
        runId: runId2,
        runDir: runDir2,
        renewalEpochs: 15,
        workers: 1,
        chainConcurrency: 1,
        execute: true,
        retryOptions: {
          maxAttempts: 1,
          fetchImpl: async () => new Response(new Uint8Array(bytes), { status: 200 }),
        },
      });

      assert.equal(res2.migrated, 1);
      assert.equal(uploadCalls2, 2, 'must re-upload once after certify epoch-flip failure');
      assert.equal(certifyAttempts2, 2);
      assert.equal(store.getJournalEntries(runId2, owner, blob2, 'renew.flow', 'uploaded').length, 2);
      assert.equal(store.getJournalEntries(runId2, owner, blob2, 'renew.flow', 'certified').length, 1);

      // --- Part 3: Persistent certify signature error stops after 1 refresh (no infinite loop) ---
      const runId3 = 'xepoch-loopguard-3';
      const runDir3 = path.join(dir, 'runs', runId3);
      await mkdir(path.join(runDir3, 'ciphertext'), { recursive: true });
      await writeFile(path.join(runDir3, 'ciphertext', '0.bin'), bytes);
      store.createOrResumeRun({
        runId: runId3,
        network: 'mainnet',
        renewalEpochs: 15,
        maxEndEpoch: null,
        targetCount: 1,
        writersFingerprint: writersFingerprint([w1.spec, w2.spec]),
        writers: [w1.spec, w2.spec],
      });
      const blob3 = blobIdFromInt(8003n);
      const srcObj3 = normalizeSuiAddress('0x803');
      const newObj3 = normalizeSuiAddress('0x813');
      store.seedMemory({
        runId: runId3,
        seq: 0,
        owner,
        blobId: blob3,
        vectorEntryIds: ['v-xep-3'],
        namespace: 'default',
        sourceObjectId: srcObj3,
        sourceEndEpoch: 52,
        ciphertextSha256: sha,
        ciphertextBytes: bytes.length,
        sourceMetadata: {},
        writerAddress: w1.spec.fundingAddress,
      });
      store.appendJournal({
        runId: runId3,
        owner,
        blobId: blob3,
        phase: 'renew.lease_plan',
        state: 'planned',
        payload: {
          inputObjectId: srcObj3,
          inputEndEpoch: 52,
          currentEpoch: 50,
          numShards: 1000,
          requestedEpochs: 15,
          targetEndEpoch: 65,
        },
      });
      store.appendJournal({
        runId: runId3,
        owner,
        blobId: blob3,
        phase: 'renew.flow',
        state: 'encoded',
        payload: {
          blobId: blob3,
          rootHash: Buffer.alloc(32, 6).toString('base64'),
          nonce: origNonceB64,
          numShards: 1000,
          unencodedSize: bytes.length,
          ciphertextSha256: sha,
          metadata: {},
        },
      });
      store.appendJournal({
        runId: runId3,
        owner,
        blobId: blob3,
        phase: 'renew.register',
        state: 'finalized',
        digest: 'RegDigest803',
        payload: {
          digest: 'RegDigest803',
          sender: w1.spec.fundingAddress,
          walFrost: '1500000',
          suiTipMist: '500000',
          netGasMist: '2000000',
          effects: {
            status: { success: true },
            changedObjects: [{ objectId: newObj3, idOperation: 'Created', outputState: 'ObjectWrite' }],
          },
          objectTypes: { [newObj3]: normalizeStructTag(`${net.walrusPackageId}::blob::Blob`) },
        },
      });

      let certFails3 = 0;
      let uploadCalls3 = 0;
      const chain3 = makeStubChain({
        network: 'mainnet',
        currentEpoch: 50,
        overrides: {
          sui: makeOfflineResolveSuiClient(new Map()) as any,
          getWalrusClient: () => ({
            writeBlobToUploadRelay: async ({ blobId }: { blobId: string }) => {
              uploadCalls3 += 1;
              return {
                blobId,
                certificate: {
                  signers: [0],
                  serializedMessage: makeEpochCertificateMessage(50),
                  signature: new Uint8Array([1]),
                },
              };
            },
            certifyBlobTransaction: () => {
              const tx = new Transaction();
              tx.moveCall({ target: '0x2::mock_walrus::certify', arguments: [tx.pure.string('{}')] });
              return tx;
            },
          }) as any,
          async getObject() {
            return {
              objectId: newObj3,
              objectType: `${net.walrusPackageId}::blob::Blob`,
              owner: { AddressOwner: w1.spec.fundingAddress },
              json: {
                blob_id: blobIdToInt(blob3).toString(),
                size: String(bytes.length),
                deletable: true,
                certified_epoch: null,
                storage: { end_epoch: 65 },
              },
            };
          },
          async fetchBlobMetadata() {
            return {};
          },
          async executeTransaction() {
            certFails3 += 1;
            return {
              FailedTransaction: {
                status: { error: 'MoveAbort: EInvalidSignature verify_certificate failed' },
                effects: { gasUsed: { computationCost: '500', storageCost: '0', storageRebate: '0' } },
              },
            };
          },
        },
      });

      const res3 = await migrateCohort({
        db: makeStubDb(),
        chain: chain3,
        store,
        metadataPool: makeStubMetadataPool(),
        signers: new Map([
          [w1.spec.fundingAddress, w1.signer],
          [w2.spec.fundingAddress, w2.signer],
        ]),
        ledger: new AddressBalanceLedger(new Set([w1.spec.fundingAddress, w2.spec.fundingAddress]), chain3),
        runId: runId3,
        runDir: runDir3,
        renewalEpochs: 15,
        workers: 1,
        chainConcurrency: 1,
        execute: true,
      });
      assert.equal(res3.failedAfterPayment, 1);
      assert.equal(certFails3, 2, 'must allow at most 1 certify retry after cert refresh');
      assert.equal(uploadCalls3, 2, 'must allow at most 1 upload refresh');

      // --- Part 4: Certify epoch/signature error when blob is ALREADY certified+transferred adopts without re-upload ---
      const runId4 = 'xepoch-adopt-4';
      const runDir4 = path.join(dir, 'runs', runId4);
      await mkdir(path.join(runDir4, 'ciphertext'), { recursive: true });
      await writeFile(path.join(runDir4, 'ciphertext', '0.bin'), bytes);
      store.createOrResumeRun({
        runId: runId4,
        network: 'mainnet',
        renewalEpochs: 15,
        maxEndEpoch: null,
        targetCount: 1,
        writersFingerprint: writersFingerprint([w1.spec, w2.spec]),
        writers: [w1.spec, w2.spec],
      });
      const blob4 = blobIdFromInt(8004n);
      const srcObj4 = normalizeSuiAddress('0x804');
      const newObj4 = normalizeSuiAddress('0x814');
      store.seedMemory({
        runId: runId4,
        seq: 0,
        owner,
        blobId: blob4,
        vectorEntryIds: ['v-xep-4'],
        namespace: 'default',
        sourceObjectId: srcObj4,
        sourceEndEpoch: 52,
        ciphertextSha256: sha,
        ciphertextBytes: bytes.length,
        sourceMetadata: {},
        writerAddress: w1.spec.fundingAddress,
      });
      store.appendJournal({
        runId: runId4,
        owner,
        blobId: blob4,
        phase: 'renew.lease_plan',
        state: 'planned',
        payload: {
          inputObjectId: srcObj4,
          inputEndEpoch: 52,
          currentEpoch: 50,
          numShards: 1000,
          requestedEpochs: 15,
          targetEndEpoch: 65,
        },
      });
      store.appendJournal({
        runId: runId4,
        owner,
        blobId: blob4,
        phase: 'renew.flow',
        state: 'encoded',
        payload: {
          blobId: blob4,
          rootHash: Buffer.alloc(32, 6).toString('base64'),
          nonce: origNonceB64,
          numShards: 1000,
          unencodedSize: bytes.length,
          ciphertextSha256: sha,
          metadata: {},
        },
      });
      store.appendJournal({
        runId: runId4,
        owner,
        blobId: blob4,
        phase: 'renew.register',
        state: 'finalized',
        digest: 'RegDigest804',
        payload: {
          digest: 'RegDigest804',
          sender: w1.spec.fundingAddress,
          walFrost: '1500000',
          suiTipMist: '500000',
          netGasMist: '2000000',
          effects: {
            status: { success: true },
            changedObjects: [{ objectId: newObj4, idOperation: 'Created', outputState: 'ObjectWrite' }],
          },
          objectTypes: { [newObj4]: normalizeStructTag(`${net.walrusPackageId}::blob::Blob`) },
        },
      });
      store.appendJournal({
        runId: runId4,
        owner,
        blobId: blob4,
        phase: 'renew.flow',
        state: 'uploaded',
        payload: {
          blobId: blob4,
          blobObjectId: newObj4,
          txDigest: 'RegDigest804',
          certificate: staleCertB64,
          nonce: origNonceB64,
          epoch: 50,
        },
      });

      let getObjCalls4 = 0;
      let uploadCalls4 = 0;
      const chain4 = makeStubChain({
        network: 'mainnet',
        currentEpoch: 50,
        overrides: {
          sui: makeOfflineResolveSuiClient(new Map()) as any,
          getWalrusClient: () => ({
            writeBlobToUploadRelay: async () => {
              uploadCalls4 += 1;
              throw new Error('Must adopt already-certified object instead of re-uploading');
            },
            certifyBlobTransaction: () => {
              const tx = new Transaction();
              tx.moveCall({ target: '0x2::mock_walrus::certify', arguments: [tx.pure.string('{}')] });
              return tx;
            },
          }) as any,
          async getObject() {
            getObjCalls4 += 1;
            // First call (pre-cert check): still owned by writer; second call (after certify failure) & Step 7: already certified+transferred.
            const alreadyDone = getObjCalls4 >= 2;
            return {
              objectId: newObj4,
              objectType: `${net.walrusPackageId}::blob::Blob`,
              owner: { AddressOwner: alreadyDone ? owner : w1.spec.fundingAddress },
              previousTransaction: 'AdoptedAfterCertErr804',
              json: {
                blob_id: blobIdToInt(blob4).toString(),
                size: String(bytes.length),
                deletable: true,
                certified_epoch: alreadyDone ? 50 : null,
                storage: { end_epoch: 65 },
              },
            };
          },
          async fetchBlobMetadata() {
            return {};
          },
          async executeTransaction() {
            return {
              FailedTransaction: {
                status: { error: 'MoveAbort: EInvalidEpoch stale committee' },
                effects: { gasUsed: { computationCost: '500', storageCost: '0', storageRebate: '0' } },
              },
            };
          },
        },
      });

      const res4 = await migrateCohort({
        db: makeStubDb([], new Set(), {
          async updateRenewedEntries({ vectorEntryIds }) {
            return { updatedIds: vectorEntryIds, missingIds: [], mismatchedIds: [] };
          },
        }),
        chain: chain4,
        store,
        metadataPool: makeStubMetadataPool(),
        signers: new Map([
          [w1.spec.fundingAddress, w1.signer],
          [w2.spec.fundingAddress, w2.signer],
        ]),
        ledger: new AddressBalanceLedger(new Set([w1.spec.fundingAddress, w2.spec.fundingAddress]), chain4),
        runId: runId4,
        runDir: runDir4,
        renewalEpochs: 15,
        workers: 1,
        chainConcurrency: 1,
        execute: true,
        retryOptions: {
          maxAttempts: 1,
          fetchImpl: async () => new Response(new Uint8Array(bytes), { status: 200 }),
        },
      });
      assert.equal(res4.migrated, 1);
      assert.equal(uploadCalls4, 0, 'must adopt on-chain certified blob instead of re-uploading');
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('Step 2 rejects uncertified, non-deletable, and wrong-type source objects before payment while preserving skip reasons', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-step2-guard-'));
    const store = new RenewalStore(dir);
    try {
      const w1 = makeSigner('w1');
      const w2 = makeSigner('w2');
      const net = resolveNetworkConfig('mainnet');
      const owner = normalizeSuiAddress('0xbeef');
      const bytes = new Uint8Array([31, 32, 33, 34]);
      const sha = createHash('sha256').update(bytes).digest('hex');

      const cases: Array<{
        name: string;
        sourceObj: (blobId: string, objId: string) => any;
        expectSkipReason?: string;
        expectErrorMatch?: RegExp;
      }> = [
        {
          name: 'uncertified',
          sourceObj: (blobId, objId) => ({
            objectId: objId,
            objectType: `${net.walrusPackageId}::blob::Blob`,
            owner: { AddressOwner: owner },
            json: {
              blob_id: blobIdToInt(blobId).toString(),
              size: String(bytes.length),
              deletable: true,
              certified_epoch: null,
              storage: { end_epoch: 52 },
            },
          }),
          expectErrorMatch: /is not certified/,
        },
        {
          name: 'non-deletable',
          sourceObj: (blobId, objId) => ({
            objectId: objId,
            objectType: `${net.walrusPackageId}::blob::Blob`,
            owner: { AddressOwner: owner },
            json: {
              blob_id: blobIdToInt(blobId).toString(),
              size: String(bytes.length),
              deletable: false,
              certified_epoch: 40,
              storage: { end_epoch: 52 },
            },
          }),
          expectErrorMatch: /must be deletable/,
        },
        {
          name: 'wrong-type',
          sourceObj: (blobId, objId) => ({
            objectId: objId,
            objectType: `${normalizeSuiAddress('0x9999')}::blob::Blob`,
            owner: { AddressOwner: owner },
            json: {
              blob_id: blobIdToInt(blobId).toString(),
              size: String(bytes.length),
              deletable: true,
              certified_epoch: 40,
              storage: { end_epoch: 52 },
            },
          }),
          expectErrorMatch: /is not .*::blob::Blob/,
        },
        {
          name: 'expired-skip',
          sourceObj: (blobId, objId) => ({
            objectId: objId,
            objectType: `${net.walrusPackageId}::blob::Blob`,
            owner: { AddressOwner: owner },
            json: {
              blob_id: blobIdToInt(blobId).toString(),
              size: String(bytes.length),
              deletable: true,
              certified_epoch: 40,
              storage: { end_epoch: 50 },
            },
          }),
          expectSkipReason: 'expired',
        },
        {
          name: 'owner-changed-skip',
          sourceObj: (blobId, objId) => ({
            objectId: objId,
            objectType: `${net.walrusPackageId}::blob::Blob`,
            owner: { AddressOwner: normalizeSuiAddress('0xdead') },
            json: {
              blob_id: blobIdToInt(blobId).toString(),
              size: String(bytes.length),
              deletable: true,
              certified_epoch: 40,
              storage: { end_epoch: 52 },
            },
          }),
          expectSkipReason: 'missing_object',
        },
      ];

      for (let i = 0; i < cases.length; i++) {
        const c = cases[i];
        const runId = `step2-${c.name}`;
        const runDir = path.join(dir, 'runs', runId);
        await mkdir(path.join(runDir, 'ciphertext'), { recursive: true });
        await writeFile(path.join(runDir, 'ciphertext', '0.bin'), bytes);
        store.createOrResumeRun({
          runId,
          network: 'mainnet',
          renewalEpochs: 15,
          maxEndEpoch: null,
          targetCount: 1,
          writersFingerprint: writersFingerprint([w1.spec, w2.spec]),
          writers: [w1.spec, w2.spec],
        });
        const blobId = blobIdFromInt(BigInt(9000 + i));
        const objId = normalizeSuiAddress(`0x90${i}`);
        store.seedMemory({
          runId,
          seq: 0,
          owner,
          blobId,
          vectorEntryIds: [`v-s2-${i}`],
          namespace: 'default',
          sourceObjectId: objId,
          sourceEndEpoch: 52,
          ciphertextSha256: sha,
          ciphertextBytes: bytes.length,
          sourceMetadata: {},
          writerAddress: w1.spec.fundingAddress,
        });

        let executeCalls = 0;
        const chain = makeStubChain({
          network: 'mainnet',
          currentEpoch: 50,
          overrides: {
            async getObject() {
              return c.sourceObj(blobId, objId);
            },
            async executeTransaction() {
              executeCalls += 1;
              throw new Error('Must never pay when Step 2 validation fails');
            },
          },
        });
        const res = await migrateCohort({
          db: makeStubDb(),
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
        });

        assert.equal(executeCalls, 0, `${c.name}: must fail/skip before payment`);
        assert.equal(res.migrated, 0);
        const mem = store.getMemory(runId, owner, blobId)!;
        if (c.expectSkipReason) {
          assert.equal(res.skipped, 1, `${c.name}: expected skip`);
          assert.equal(mem.stage, 'skipped');
          assert.equal(mem.skipReason, c.expectSkipReason);
        } else {
          assert.equal(res.skipped, 0, `${c.name}: invalid source must not be silently skipped`);
          assert.ok(res.stoppedBySystemicError, `${c.name}: expected stop error`);
          assert.match(res.stoppedBySystemicError!, c.expectErrorMatch!);
        }
      }
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('refuses to upload or pay standalone tip for an expired registered blob on resume, and handles numeric MoveAbort on epoch flip', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-verifier-fixes-'));
    const store = new RenewalStore(dir);
    try {
      const w1 = makeSigner('w1');
      const w2 = makeSigner('w2');
      const net = resolveNetworkConfig('mainnet');
      const owner = normalizeSuiAddress('0xbeef');
      const bytes = new Uint8Array([41, 42, 43, 44]);
      const sha = createHash('sha256').update(bytes).digest('hex');
      const origNonceB64 = Buffer.alloc(32, 8).toString('base64');

      // --- Part 1: Resume after finalized renew.register with NO uploaded checkpoint when registered Blob expired ---
      const runId1 = 'expired-reg-no-upload-1';
      const runDir1 = path.join(dir, 'runs', runId1);
      await mkdir(path.join(runDir1, 'ciphertext'), { recursive: true });
      await writeFile(path.join(runDir1, 'ciphertext', '0.bin'), bytes);
      store.createOrResumeRun({
        runId: runId1,
        network: 'mainnet',
        renewalEpochs: 15,
        maxEndEpoch: null,
        targetCount: 1,
        writersFingerprint: writersFingerprint([w1.spec, w2.spec]),
        writers: [w1.spec, w2.spec],
      });
      const blob1 = blobIdFromInt(9501n);
      const srcObj1 = normalizeSuiAddress('0x951');
      const newObj1 = normalizeSuiAddress('0x961');
      store.seedMemory({
        runId: runId1,
        seq: 0,
        owner,
        blobId: blob1,
        vectorEntryIds: ['v-exp-reg-1'],
        namespace: 'default',
        sourceObjectId: srcObj1,
        sourceEndEpoch: 52,
        ciphertextSha256: sha,
        ciphertextBytes: bytes.length,
        sourceMetadata: {},
        writerAddress: w1.spec.fundingAddress,
      });
      store.appendJournal({
        runId: runId1,
        owner,
        blobId: blob1,
        phase: 'renew.lease_plan',
        state: 'planned',
        payload: {
          inputObjectId: srcObj1,
          inputEndEpoch: 52,
          currentEpoch: 50,
          numShards: 1000,
          requestedEpochs: 15,
          targetEndEpoch: 65,
        },
      });
      store.appendJournal({
        runId: runId1,
        owner,
        blobId: blob1,
        phase: 'renew.flow',
        state: 'encoded',
        payload: {
          blobId: blob1,
          rootHash: Buffer.alloc(32, 6).toString('base64'),
          nonce: origNonceB64,
          numShards: 1000,
          unencodedSize: bytes.length,
          ciphertextSha256: sha,
          metadata: {},
        },
      });
      store.appendJournal({
        runId: runId1,
        owner,
        blobId: blob1,
        phase: 'renew.register',
        state: 'finalized',
        digest: 'ExpiredRegDigest951',
        payload: {
          digest: 'ExpiredRegDigest951',
          sender: w1.spec.fundingAddress,
          walFrost: '1500000',
          suiTipMist: '500000',
          netGasMist: '2000000',
          effects: {
            status: { success: true },
            changedObjects: [{ objectId: newObj1, idOperation: 'Created', outputState: 'ObjectWrite' }],
          },
          objectTypes: { [newObj1]: normalizeStructTag(`${net.walrusPackageId}::blob::Blob`) },
        },
      });

      let uploadCalls1 = 0;
      let executeCalls1 = 0;
      const chain1 = makeStubChain({
        network: 'mainnet',
        // Current epoch reached registered end_epoch (65) -> registered Blob is already expired!
        currentEpoch: 65,
        overrides: {
          sui: makeOfflineResolveSuiClient(new Map()) as any,
          getWalrusClient: () => ({
            sendUploadRelayTip: () => () => {
              throw new Error('Must never build standalone tip for expired registered Blob');
            },
            writeBlobToUploadRelay: async () => {
              uploadCalls1 += 1;
              throw Object.assign(new Error('400 Transaction is too old'), { status: 400 });
            },
          }) as any,
          async getObject() {
            return {
              objectId: newObj1,
              objectType: `${net.walrusPackageId}::blob::Blob`,
              owner: { AddressOwner: w1.spec.fundingAddress },
              json: {
                blob_id: blobIdToInt(blob1).toString(),
                size: String(bytes.length),
                deletable: true,
                certified_epoch: null,
                storage: { end_epoch: 65 },
              },
            };
          },
          async fetchBlobMetadata() {
            return {};
          },
          async executeTransaction() {
            executeCalls1 += 1;
            throw new Error('Must never submit standalone tip tx for expired registered Blob');
          },
        },
      });

      const res1 = await migrateCohort({
        db: makeStubDb(),
        chain: chain1,
        store,
        metadataPool: makeStubMetadataPool(),
        signers: new Map([
          [w1.spec.fundingAddress, w1.signer],
          [w2.spec.fundingAddress, w2.signer],
        ]),
        ledger: new AddressBalanceLedger(new Set([w1.spec.fundingAddress, w2.spec.fundingAddress]), chain1),
        runId: runId1,
        runDir: runDir1,
        renewalEpochs: 15,
        workers: 1,
        chainConcurrency: 1,
        execute: true,
      });
      assert.equal(res1.failedAfterPayment, 1);
      assert.equal(uploadCalls1, 0, 'must reject expired registered Blob before hitting upload relay');
      assert.equal(executeCalls1, 0, 'must never pay standalone renew.upload_tip for expired registered Blob');
      assert.match(store.getMemory(runId1, owner, blob1)?.lastError ?? '', /expired at epoch 65/);

      // --- Part 2: Plain numeric MoveAbort on certify recovers deterministically when epoch flipped, and fails fast when epoch did NOT flip ---
      for (const epochFlips of [true, false]) {
        const runId2 = `numeric-abort-flip-${epochFlips}`;
        const runDir2 = path.join(dir, 'runs', runId2);
        await mkdir(path.join(runDir2, 'ciphertext'), { recursive: true });
        await writeFile(path.join(runDir2, 'ciphertext', '0.bin'), bytes);
        store.createOrResumeRun({
          runId: runId2,
          network: 'mainnet',
          renewalEpochs: 15,
          maxEndEpoch: null,
          targetCount: 1,
          writersFingerprint: writersFingerprint([w1.spec, w2.spec]),
          writers: [w1.spec, w2.spec],
        });
        const blob2 = blobIdFromInt(epochFlips ? 9502n : 9503n);
        const srcObj2 = normalizeSuiAddress(epochFlips ? '0x952' : '0x953');
        const newObj2 = normalizeSuiAddress(epochFlips ? '0x962' : '0x963');
        store.seedMemory({
          runId: runId2,
          seq: 0,
          owner,
          blobId: blob2,
          vectorEntryIds: [`v-num-${epochFlips}`],
          namespace: 'default',
          sourceObjectId: srcObj2,
          sourceEndEpoch: 52,
          ciphertextSha256: sha,
          ciphertextBytes: bytes.length,
          sourceMetadata: {},
          writerAddress: w1.spec.fundingAddress,
        });

        let liveEpoch2 = 50;
        let uploadCalls2 = 0;
        let certCalls2 = 0;
        const objs2 = new Map<string, any>([
          [
            srcObj2,
            {
              objectId: srcObj2,
              objectType: `${net.walrusPackageId}::blob::Blob`,
              owner: { AddressOwner: owner },
              json: {
                blob_id: blobIdToInt(blob2).toString(),
                size: String(bytes.length),
                deletable: true,
                certified_epoch: 40,
                storage: { end_epoch: 52 },
              },
            },
          ],
        ]);
        const executedTxMap2 = new Map<string, any>();

        const fakeWalrus2: any = {
          sendUploadRelayTip: () => () => {},
          registerBlob: ({ blobId, size, epochs }: { blobId: string; size: number; epochs: number }) => (t: Transaction) =>
            t.moveCall({
              target: '0x2::mock_walrus::register',
              arguments: [t.pure.string(JSON.stringify({ kind: 'register', blobId, size, epochs }))],
            }),
          writeBlobToUploadRelay: async ({ blobId }: { blobId: string }) => {
            uploadCalls2 += 1;
            return {
              blobId,
              certificate: {
                signers: [0],
                serializedMessage: makeEpochCertificateMessage(liveEpoch2),
                signature: new Uint8Array([1, 2]),
              },
            };
          },
          certifyBlobTransaction: ({ blobId, blobObjectId, certificate }: { blobId: string; blobObjectId: string; certificate: string }) => {
            const tx = new Transaction();
            tx.moveCall({
              target: '0x2::mock_walrus::certify',
              arguments: [
                tx.pure.string(
                  JSON.stringify({ kind: 'certify', blobId, blobObjectId, certEpoch: extractCertificateEpoch(certificate) }),
                ),
              ],
            });
            return tx;
          },
        };

        const chain2 = makeStubChain({
          network: 'mainnet',
          currentEpoch: 50,
          overrides: {
            sui: makeOfflineResolveSuiClient(new Map()) as any,
            getWalrusClient: () => fakeWalrus2,
            async getSystemState() {
              return { epoch: liveEpoch2, numShards: 1000 };
            },
            async getEpochSchedule() {
              return { epoch: liveEpoch2, durationMs: 1_209_600_000, observedAt: new Date() };
            },
            async getObject(id) {
              return objs2.get(id);
            },
            async fetchBlobMetadata() {
              return {};
            },
            async executeTransaction(txBytes) {
              const digest = await Transaction.from(txBytes).getDigest();
              const meta = decodeTxMeta(txBytes) as any;
              if (meta.kind === 'register') {
                objs2.set(newObj2, {
                  objectId: newObj2,
                  objectType: `${net.walrusPackageId}::blob::Blob`,
                  owner: { AddressOwner: w1.spec.fundingAddress },
                  json: {
                    blob_id: blobIdToInt(blob2).toString(),
                    size: String(bytes.length),
                    deletable: true,
                    certified_epoch: null,
                    storage: { end_epoch: 65 },
                  },
                });
                const wrapped = {
                  Transaction: {
                    digest,
                    status: { success: true },
                    effects: {
                      status: { success: true },
                      gasUsed: { computationCost: '1000', storageCost: '0', storageRebate: '0' },
                      changedObjects: [{ objectId: newObj2, idOperation: 'Created', outputState: 'ObjectWrite' }],
                    },
                    objectTypes: { [newObj2]: normalizeStructTag(`${net.walrusPackageId}::blob::Blob`) },
                    events: [],
                  },
                };
                executedTxMap2.set(digest, wrapped);
                return wrapped;
              }
              certCalls2 += 1;
              if (certCalls2 === 1) {
                if (epochFlips) liveEpoch2 = 51;
                // Numeric MoveAbort without any keyword matching isCertifyCertificateStaleError!
                return {
                  FailedTransaction: {
                    status: { error: "MoveAbort in 1st command, abort code: 3, in '0x1234::system::certify_blob'" },
                    effects: { gasUsed: { computationCost: '500', storageCost: '0', storageRebate: '0' } },
                  },
                };
              }
              assert.equal(meta.certEpoch, 51);
              const obj = objs2.get(newObj2);
              obj.json.certified_epoch = 51;
              obj.owner = { AddressOwner: owner };
              const wrapped = {
                Transaction: {
                  digest,
                  status: { success: true },
                  effects: {
                    status: { success: true },
                    gasUsed: { computationCost: '1000', storageCost: '0', storageRebate: '0' },
                    changedObjects: [],
                  },
                  objectTypes: {},
                  events: [],
                },
              };
              executedTxMap2.set(digest, wrapped);
              return wrapped;
            },
            async waitForTransaction(digest) {
              return executedTxMap2.get(digest);
            },
          },
        });

        const res2 = await migrateCohort({
          db: makeStubDb([], new Set(), {
            async updateRenewedEntries({ vectorEntryIds }) {
              return { updatedIds: vectorEntryIds, missingIds: [], mismatchedIds: [] };
            },
          }),
          chain: chain2,
          store,
          metadataPool: makeStubMetadataPool(),
          signers: new Map([
            [w1.spec.fundingAddress, w1.signer],
            [w2.spec.fundingAddress, w2.signer],
          ]),
          ledger: new AddressBalanceLedger(new Set([w1.spec.fundingAddress, w2.spec.fundingAddress]), chain2),
          runId: runId2,
          runDir: runDir2,
          renewalEpochs: 15,
          workers: 1,
          chainConcurrency: 1,
          execute: true,
          retryOptions: {
            maxAttempts: 1,
            fetchImpl: async () => new Response(new Uint8Array(bytes), { status: 200 }),
          },
        });

        if (epochFlips) {
          assert.equal(res2.migrated, 1, 'numeric MoveAbort with live epoch flip must refresh cert and succeed');
          assert.equal(uploadCalls2, 2);
          assert.equal(certCalls2, 2);
        } else {
          assert.equal(res2.failedAfterPayment, 1, 'numeric MoveAbort without epoch flip must fail fast without retrying');
          assert.equal(uploadCalls2, 1);
          assert.equal(certCalls2, 1);
        }
      }
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });
});
