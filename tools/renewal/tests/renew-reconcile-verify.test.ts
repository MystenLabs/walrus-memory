import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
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
  isCertifyCertificateStaleError,
  isSystemicError,
  isTransientUploadRelayError,
  isUploadRelayTipRejectionError,
  migrateCohort,
  reconcilePending,
  shouldInvalidateWalrusOnError,
} from '../src/renew.js';
import { SystemicRunError, TransientExhaustedError, isDefaultRetryableError } from '../src/retry.js';
import { RenewalStore } from '../src/store.js';
import { scrubCredentials } from '../src/ui.js';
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

function makeEpochCertificate(epoch: number, sig: number[] = [1, 2]) {
  return {
    signers: [0, 1],
    serializedMessage: makeEpochCertificateMessage(epoch),
    signature: new Uint8Array(sig),
  };
}

function makeEpochCertificateBase64(epoch: number, sig: number[] = [1, 2]): string {
  return RelayCertificate.serialize(makeEpochCertificate(epoch, sig)).toBase64();
}

function makeBlobObject(opts: {
  objectId: string;
  walrusPackageId: string;
  owner: string;
  blobId: string;
  size: number;
  endEpoch: number;
  deletable?: boolean;
  certifiedEpoch?: number | null;
  previousTransaction?: string;
}) {
  return {
    objectId: opts.objectId,
    objectType: `${opts.walrusPackageId}::blob::Blob`,
    owner: { AddressOwner: opts.owner },
    ...(opts.previousTransaction ? { previousTransaction: opts.previousTransaction } : {}),
    json: {
      blob_id: blobIdToInt(opts.blobId).toString(),
      size: String(opts.size),
      deletable: opts.deletable ?? true,
      certified_epoch: opts.certifiedEpoch ?? null,
      storage: { end_epoch: opts.endEpoch },
    },
  };
}

function makeSuccessTxResult(
  digest: string,
  opts: { computationCost?: string; createdObjectId?: string; walrusPackageId?: string } = {},
) {
  const createdId = opts.createdObjectId;
  return {
    Transaction: {
      digest,
      status: { success: true },
      effects: {
        status: { success: true },
        gasUsed: { computationCost: opts.computationCost ?? '1000', storageCost: '0', storageRebate: '0' },
        changedObjects: createdId
          ? [{ objectId: createdId, idOperation: 'Created', outputState: 'ObjectWrite' }]
          : [],
      },
      objectTypes:
        createdId && opts.walrusPackageId
          ? { [createdId]: normalizeStructTag(`${opts.walrusPackageId}::blob::Blob`) }
          : {},
      events: [],
    },
  };
}

function makeFailedTxResult(error: string, computationCost = '500') {
  return {
    FailedTransaction: {
      status: { error },
      effects: { gasUsed: { computationCost, storageCost: '0', storageRebate: '0' } },
    },
  };
}

function makeMockCertifyTx(payload: Record<string, unknown>) {
  const tx = new Transaction();
  tx.moveCall({
    target: '0x2::mock_walrus::certify',
    arguments: [tx.pure.string(JSON.stringify({ kind: 'certify', ...payload }))],
  });
  return tx;
}

function makeMockUploadTipAction(
  blobId: string,
  balanceMist = 500_000n,
  onTip?: (opts: { size: number; blobDigest: Uint8Array; nonce: Uint8Array }) => void,
) {
  return (opts: { size: number; blobDigest: Uint8Array; nonce: Uint8Array }) => (t: Transaction) => {
    onTip?.(opts);
    t.add(coinWithBalance({ type: SUI_COIN_TYPE, balance: balanceMist }));
    t.moveCall({
      target: '0x2::mock_walrus::upload_tip',
      arguments: [
        t.pure.string(
          JSON.stringify({ kind: 'upload_tip', blobId, nonce: Buffer.from(opts.nonce).toString('base64') }),
        ),
      ],
    });
  };
}

async function seedSingleMemoryRun(
  store: RenewalStore,
  dir: string,
  opts: {
    runId: string;
    blobNum: bigint;
    srcHex: string;
    newHex?: string;
    bytes?: Uint8Array;
    owner?: string;
    sourceEndEpoch?: number;
    targetEndEpoch?: number;
    planCurrentEpoch?: number;
    sourceMetadata?: Record<string, string>;
    vectorEntryId?: string;
    nonceFill?: number;
    seedRegisteredDigest?: string;
    seedUploaded?: { certificate: string; epoch?: number; txDigest?: string; nonce?: string };
    seedPreparedUploadTip?: { digest: string; nonce: string; suiTipMist?: string };
  },
) {
  const w1 = makeSigner('w1');
  const w2 = makeSigner('w2');
  const net = resolveNetworkConfig('mainnet');
  const owner = opts.owner ?? normalizeSuiAddress('0xbeef');
  const bytes = opts.bytes ?? new Uint8Array([11, 22, 33, 44]);
  const sha = createHash('sha256').update(bytes).digest('hex');
  const blobId = blobIdFromInt(opts.blobNum);
  const srcObj = normalizeSuiAddress(opts.srcHex);
  const newObj = opts.newHex ? normalizeSuiAddress(opts.newHex) : normalizeSuiAddress(`0x1${opts.srcHex.slice(2)}`);
  const origNonceB64 = Buffer.alloc(32, opts.nonceFill ?? 3).toString('base64');
  const sourceEndEpoch = opts.sourceEndEpoch ?? 52;
  const targetEndEpoch = opts.targetEndEpoch ?? 65;
  const planCurrentEpoch = opts.planCurrentEpoch ?? 50;
  const sourceMetadata = opts.sourceMetadata ?? {};
  const vectorEntryId = opts.vectorEntryId ?? `v-${opts.runId}`;

  const runDir = path.join(dir, 'runs', opts.runId);
  await mkdir(path.join(runDir, 'ciphertext'), { recursive: true });
  await writeFile(path.join(runDir, 'ciphertext', '0.bin'), bytes);

  store.createOrResumeRun({
    runId: opts.runId,
    network: 'mainnet',
    renewalEpochs: targetEndEpoch - planCurrentEpoch,
    maxEndEpoch: null,
    targetCount: 1,
    writersFingerprint: writersFingerprint([w1.spec, w2.spec]),
    writers: [w1.spec, w2.spec],
  });
  store.seedMemory({
    runId: opts.runId,
    seq: 0,
    owner,
    blobId,
    vectorEntryIds: [vectorEntryId],
    namespace: 'default',
    sourceObjectId: srcObj,
    sourceEndEpoch,
    ciphertextSha256: sha,
    ciphertextBytes: bytes.length,
    sourceMetadata,
    writerAddress: w1.spec.fundingAddress,
  });

  if (opts.seedRegisteredDigest) {
    store.appendJournal({
      runId: opts.runId,
      owner,
      blobId,
      phase: 'renew.lease_plan',
      state: 'planned',
      payload: {
        inputObjectId: srcObj,
        inputEndEpoch: sourceEndEpoch,
        currentEpoch: planCurrentEpoch,
        numShards: 1000,
        requestedEpochs: targetEndEpoch - planCurrentEpoch,
        targetEndEpoch,
      },
    });
    store.appendJournal({
      runId: opts.runId,
      owner,
      blobId,
      phase: 'renew.flow',
      state: 'encoded',
      payload: {
        blobId,
        rootHash: Buffer.alloc(32, 5).toString('base64'),
        nonce: origNonceB64,
        numShards: 1000,
        unencodedSize: bytes.length,
        ciphertextSha256: sha,
        metadata: sourceMetadata,
      },
    });
    store.appendJournal({
      runId: opts.runId,
      owner,
      blobId,
      phase: 'renew.register',
      state: 'finalized',
      digest: opts.seedRegisteredDigest,
      payload: {
        digest: opts.seedRegisteredDigest,
        sender: w1.spec.fundingAddress,
        walFrost: '1500000',
        suiTipMist: '500000',
        netGasMist: '2000000',
        effects: {
          status: { success: true },
          changedObjects: [{ objectId: newObj, idOperation: 'Created', outputState: 'ObjectWrite' }],
        },
        objectTypes: { [newObj]: normalizeStructTag(`${net.walrusPackageId}::blob::Blob`) },
      },
    });
  }

  if (opts.seedUploaded) {
    store.appendJournal({
      runId: opts.runId,
      owner,
      blobId,
      phase: 'renew.flow',
      state: 'uploaded',
      payload: {
        blobId,
        blobObjectId: newObj,
        txDigest: opts.seedUploaded.txDigest ?? opts.seedRegisteredDigest ?? 'RegDigest',
        certificate: opts.seedUploaded.certificate,
        nonce: opts.seedUploaded.nonce ?? origNonceB64,
        ...(opts.seedUploaded.epoch !== undefined ? { epoch: opts.seedUploaded.epoch } : {}),
      },
    });
  }

  if (opts.seedPreparedUploadTip) {
    store.appendJournal({
      runId: opts.runId,
      owner,
      blobId,
      phase: 'renew.upload_tip',
      state: 'prepared',
      digest: opts.seedPreparedUploadTip.digest,
      payload: {
        digest: opts.seedPreparedUploadTip.digest,
        sender: w1.spec.fundingAddress,
        walFrost: '0',
        suiTipMist: opts.seedPreparedUploadTip.suiTipMist ?? '550000',
        nonce: opts.seedPreparedUploadTip.nonce,
        bytes: '',
      },
    });
  }

  const signers = new Map([
    [w1.spec.fundingAddress, w1.signer],
    [w2.spec.fundingAddress, w2.signer],
  ]);

  return {
    w1,
    w2,
    net,
    owner,
    bytes,
    sha,
    blobId,
    srcObj,
    newObj,
    origNonceB64,
    vectorEntryId,
    runDir,
    signers,
    makeDeps(
      chain: ChainClient,
      extra: {
        db?: RenewalDb;
        retryOptions?: Parameters<typeof migrateCohort>[0]['retryOptions'];
        signers?: Map<string, any>;
        renewalEpochs?: number;
      } = {},
    ) {
      const activeSigners = extra.signers ?? signers;
      return {
        db:
          extra.db ??
          makeStubDb([], new Set(), {
            async updateRenewedEntries({ vectorEntryIds }) {
              return { updatedIds: vectorEntryIds, missingIds: [], mismatchedIds: [] };
            },
          }),
        chain,
        store,
        metadataPool: makeStubMetadataPool(),
        signers: activeSigners,
        ledger: new AddressBalanceLedger(new Set([w1.spec.fundingAddress, w2.spec.fundingAddress]), chain),
        runId: opts.runId,
        runDir,
        renewalEpochs: extra.renewalEpochs ?? targetEndEpoch - planCurrentEpoch,
        workers: 1,
        chainConcurrency: 1,
        execute: true,
        ...(extra.retryOptions ? { retryOptions: extra.retryOptions } : {}),
      };
    },
  };
}

describe('Walrus error classification, certificate epoch parsing, and resilience flows', () => {
  it('classifies Walrus package upgrades, upload-relay tip rejections, transient errors, certify stale errors, and certificate epochs', () => {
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
    assert.equal(shouldInvalidateWalrusOnError(new Error('MoveAbort: EWrongVersion')), true);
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
      '400 Insufficient tip paid: required 500 MIST, got 100',
      '400 Wrong tip address',
      '400 Tip mismatch',
      '400 Tip config changed',
    ]) {
      const err = Object.assign(new Error(msg), { status: 400 });
      assert.equal(isUploadRelayTipRejectionError(err), true, `expected tip rejection: ${msg}`);
      assert.equal(isTransientUploadRelayError(err), false, `must not retry stale tip: ${msg}`);
    }

    // Transient network/timeout/wrapped-5xx/statusCode-5xx errors mentioning /v1/tip-config or tip amount
    // MUST retry rather than paying a standalone tip.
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
      new Error('fetch failed: https://upload-relay.mainnet.walrus.space/v1/tip-config (ECONNRESET)'),
      Object.assign(new Error('loading https://upload-relay.mainnet.walrus.space/v1/tip-config'), {
        name: 'TimeoutError',
      }),
      new Error('upload relay failed', {
        cause: Object.assign(new Error('upstream /v1/tip-config failed'), { status: 502 }),
      }),
      new Error('upload relay failed', {
        cause: Object.assign(new Error('rate limited validating tip amount'), { status: 429 }),
      }),
      Object.assign(new Error('upstream failed checking tip-config'), { statusCode: 503 }),
      Object.assign(new Error('upstream failed checking tip amount'), { statusCode: 502 }),
    ]) {
      assert.equal(
        isUploadRelayTipRejectionError(err),
        false,
        `must not treat transient error as permanent tip rejection: ${err.message}`,
      );
      assert.equal(
        isTransientUploadRelayError(err),
        true,
        `expected transient retryable error: ${err.message}`,
      );
    }

    // Plain (no .status) upload-relay rejections mentioning 500 MIST, or status 400 wrapping a plain cause
    // mentioning 500 MIST, must remain tip rejections (never misclassified as HTTP 500).
    for (const err of [
      new Error('400 Insufficient tip paid: required 500 MIST, got 100'),
      Object.assign(new Error('400 Bad Request'), {
        status: 400,
        cause: new Error('Insufficient tip paid: required 500 MIST, got 100'),
      }),
    ]) {
      assert.equal(isDefaultRetryableError(err), false, `500 MIST must not match retryable HTTP 500: ${err.message}`);
      assert.equal(isUploadRelayTipRejectionError(err), true, `expected tip rejection: ${err.message}`);
    }

    // Non-retryable parse/TLS/exhausted/auth/404/substring errors must NEVER trigger standalone tip spend.
    for (const err of [
      new Error('Unexpected token < in JSON at https://upload-relay.mainnet.walrus.space/v1/tip-config'),
      Object.assign(new Error('400 Bad Request: https://upload-relay.mainnet.walrus.space/v1/tip-config'), {
        status: 400,
      }),
      new Error('Failed to parse tip config: invalid JSON'),
      Object.assign(new Error('400 failed loading tip config'), { status: 400 }),
      Object.assign(new Error('400 Bad Request: tip-config'), { status: 400 }),
      Object.assign(new Error('401 Unauthorized: tip rejected'), { status: 401 }),
      Object.assign(new Error('403 Forbidden: invalid tip'), { status: 403 }),
      Object.assign(new Error('404 Not Found: tip missing'), { status: 404 }),
      new Error('401 Unauthorized: tip rejected'),
      new Error('403 Forbidden: invalid tip'),
      new Error('404 Not Found: tip missing'),
      Object.assign(new Error('400 multiple invalid inputs'), { status: 400 }),
      Object.assign(new Error('400 multipart body missing'), { status: 400 }),
      Object.assign(new Error('400 multipart payload mismatch rejected'), { status: 400 }),
      new TransientExhaustedError('walrus.writeBlobToUploadRelay failed after 4 attempts: tip expired timeout'),
      Object.assign(new Error('certificate has expired loading /v1/tip-config'), { code: 'CERT_HAS_EXPIRED' }),
    ]) {
      assert.equal(
        isUploadRelayTipRejectionError(err),
        false,
        `must not trigger standalone tip on non-rejection error: ${err.message}`,
      );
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

    // Certify stale-certificate classification requires Walrus/MoveAbort context and excludes systemic/TLS/signer/Sui-expiry errors.
    // MoveAborts containing 5xx-range line/instruction/abort numbers must never be treated as HTTP 5xx / systemic errors.
    for (const err of [
      new Error('MoveAbort: EInvalidEpoch invalid certificate for epoch 51'),
      new Error("On-chain renew.certify_transfer failed (d1): MoveAbort in 1st command, 'EInvalidEpoch': 500, in '0x1234::system::certify_blob' (line 534, instruction 512)"),
      Object.assign(
        new Error("SimulationError: MoveAbort in 1st command, abort code: 500, in '0x1234::messages::verify_certificate' (instruction 512)"),
        { executionError: { MoveAbort: { abortCode: '500', instruction: 512 } } },
      ),
      new Error('MoveAbort: EInvalidSignature verify_certificate failed'),
      new Error('On-chain renew.certify_transfer failed (digest1): {"error":"invalid certificate for epoch 51"}'),
      new Error('MoveAbort in 0x123::bls_aggregate::verify_certificate'),
    ]) {
      assert.equal(isDefaultRetryableError(err), false, `MoveAbort must not be retryable: ${err.message}`);
      assert.equal(isSystemicError(err), false, `MoveAbort must not be systemic: ${err.message}`);
      assert.equal(isCertifyCertificateStaleError(err), true, `expected stale cert error: ${err.message}`);
    }
    const numericMoveAbortLine534 = new Error(
      "On-chain renew.certify_transfer failed (d2): MoveAbort in 1st command, abort code: 500, in '0x1234::system::certify_blob' (line 534, instruction 512)",
    );
    assert.equal(isDefaultRetryableError(numericMoveAbortLine534), false);
    assert.equal(isSystemicError(numericMoveAbortLine534), false);
    for (const err of [
      new Error("MoveAbort in 1st command, abort code: 3, in '0x1234::system::certify_blob'"),
      numericMoveAbortLine534,
      new Error('unable to verify the first certificate'),
      new Error('unable to get local issuer certificate'),
      Object.assign(new Error('local issuer cert missing'), { code: 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY' }),
      Object.assign(new Error('certificate has expired'), { code: 'CERT_HAS_EXPIRED' }),
      new TransientExhaustedError('sui.tx.build failed: unable to verify the first certificate'),
      new Error('keytool sign failed: invalid signature'),
      new Error('Hardware signer rejected transaction signature'),
      new Error('SimulationError: TransactionExpired at Sui epoch 100'),
    ]) {
      assert.equal(
        isCertifyCertificateStaleError(err),
        false,
        `must not treat as stale Walrus certificate: ${err.message}`,
      );
    }
    assert.equal(isSystemicError(new Error('unable to verify the first certificate')), true);
    assert.equal(isSystemicError(new Error('unable to get local issuer certificate')), true);
    assert.equal(isSystemicError(Object.assign(new Error('issuer cert'), { code: 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY' })), true);
    assert.equal(isSystemicError(Object.assign(new Error('cert expired'), { code: 'CERT_HAS_EXPIRED' })), true);

    // extractCertificateEpoch parses valid StorageConfirmation BCS and returns null for synthetic fixtures.
    assert.equal(extractCertificateEpoch(makeEpochCertificateBase64(73, [9, 9])), 73);
    assert.equal(
      extractCertificateEpoch(
        RelayCertificate.serialize({
          signers: [0, 1],
          serializedMessage: new Uint8Array([1, 2]),
          signature: new Uint8Array([3, 4]),
        }).toBase64(),
      ),
      null,
    );
    assert.equal(
      extractCertificateEpoch(
        RelayCertificate.serialize({
          signers: [0],
          serializedMessage: new Uint8Array([2, 0, 3, 50, 0, 0, 0, 0]),
          signature: new Uint8Array([3, 4]),
        }).toBase64(),
      ),
      null,
    );
    assert.equal(extractCertificateEpoch('not-valid-base64!!!'), null);
  });

  it('Step 7 reads by-object-id with strict_consistency_check=true and retries transient 404s; passes signal & omits empty attributes', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-step7-readback-'));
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
          makeBlobObject({
            objectId: srcEmpty,
            walrusPackageId: net.walrusPackageId,
            owner,
            blobId: blobEmpty,
            size: bytesEmpty.length,
            endEpoch: 52,
            certifiedEpoch: 40,
          }),
        ],
        [
          srcWithMeta,
          makeBlobObject({
            objectId: srcWithMeta,
            walrusPackageId: net.walrusPackageId,
            owner,
            blobId: blobWithMeta,
            size: bytesMeta.length,
            endEpoch: 52,
            certifiedEpoch: 40,
          }),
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
          return { blobId: opts.blobId, certificate: makeEpochCertificate(50) };
        },
        certifyBlobTransaction: ({ blobId, blobObjectId }: { blobId: string; blobObjectId: string }) =>
          makeMockCertifyTx({ blobId, blobObjectId }),
      };

      const chain = makeStubChain({
        network: 'mainnet',
        currentEpoch: 50,
        overrides: {
          sui: makeOfflineResolveSuiClient(new Map()) as any,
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
            let createdId: string | undefined;
            if (meta.kind === 'register') {
              createdId = normalizeSuiAddress(`0x${(nextObj++).toString(16)}`);
              onChainObjects.set(
                createdId,
                makeBlobObject({
                  objectId: createdId,
                  walrusPackageId: net.walrusPackageId,
                  owner: meta.sender,
                  blobId: meta.blobId,
                  size: meta.size,
                  endEpoch: 50 + meta.epochs,
                }),
              );
              metaByObj.set(createdId, meta.hasAttrs ? { memwal_owner: owner } : {});
            } else {
              const obj = onChainObjects.get(meta.blobObjectId);
              obj.json.certified_epoch = 50;
              obj.owner = { AddressOwner: owner };
            }
            const wrapped = makeSuccessTxResult(digest, {
              createdObjectId: createdId,
              walrusPackageId: net.walrusPackageId,
            });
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

  it('Step 7 corrupted readback bytes (SHA-256 mismatch) and exhausted 404s mark failed_after_payment without committing Postgres or re-registering on resume', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-step7-readback-failures-'));
    const store = new RenewalStore(dir);
    try {
      for (const failureMode of ['corrupted_sha256', 'exhausted_404'] as const) {
        const sc = await seedSingleMemoryRun(store, dir, {
          runId: `step7-${failureMode}`,
          blobNum: failureMode === 'corrupted_sha256' ? 6101n : 6102n,
          srcHex: failureMode === 'corrupted_sha256' ? '0x611' : '0x612',
          newHex: failureMode === 'corrupted_sha256' ? '0x621' : '0x622',
          bytes: new Uint8Array([9, 8, 7, 6]),
        });

        const objs = new Map<string, any>([
          [
            sc.srcObj,
            makeBlobObject({
              objectId: sc.srcObj,
              walrusPackageId: sc.net.walrusPackageId,
              owner: sc.owner,
              blobId: sc.blobId,
              size: sc.bytes.length,
              endEpoch: 52,
              certifiedEpoch: 40,
            }),
          ],
        ]);
        const executedTxMap = new Map<string, any>();
        let registerCalls = 0;
        let uploadCalls = 0;
        let certifyCalls = 0;
        let dbCommits = 0;
        let serveValidBytes = false;
        let readbackAttempts = 0;

        const fakeWalrus: any = {
          sendUploadRelayTip: () => () => {},
          registerBlob: ({ blobId, size, epochs }: { blobId: string; size: number; epochs: number }) => (t: Transaction) => {
            registerCalls += 1;
            return t.moveCall({
              target: '0x2::mock_walrus::register',
              arguments: [t.pure.string(JSON.stringify({ kind: 'register', blobId, size, epochs }))],
            });
          },
          writeBlobToUploadRelay: async ({ blobId }: { blobId: string }) => {
            uploadCalls += 1;
            return { blobId, certificate: makeEpochCertificate(50) };
          },
          certifyBlobTransaction: ({ blobId, blobObjectId }: { blobId: string; blobObjectId: string }) => {
            certifyCalls += 1;
            return makeMockCertifyTx({ blobId, blobObjectId });
          },
        };

        const chain = makeStubChain({
          network: 'mainnet',
          currentEpoch: 50,
          overrides: {
            sui: makeOfflineResolveSuiClient(new Map()) as any,
            getWalrusClient: () => fakeWalrus,
            async getObject(id) {
              return objs.get(id);
            },
            async fetchBlobMetadata() {
              return {};
            },
            async executeTransaction(txBytes) {
              const digest = await Transaction.from(txBytes).getDigest();
              const meta = decodeTxMeta(txBytes);
              if (meta.kind === 'register') {
                objs.set(
                  sc.newObj,
                  makeBlobObject({
                    objectId: sc.newObj,
                    walrusPackageId: sc.net.walrusPackageId,
                    owner: sc.w1.spec.fundingAddress,
                    blobId: sc.blobId,
                    size: sc.bytes.length,
                    endEpoch: 65,
                  }),
                );
                const wrapped = makeSuccessTxResult(digest, {
                  createdObjectId: sc.newObj,
                  walrusPackageId: sc.net.walrusPackageId,
                });
                executedTxMap.set(digest, wrapped);
                return wrapped;
              }
              const obj = objs.get(sc.newObj);
              obj.json.certified_epoch = 50;
              obj.owner = { AddressOwner: sc.owner };
              const wrapped = makeSuccessTxResult(digest);
              executedTxMap.set(digest, wrapped);
              return wrapped;
            },
            async waitForTransaction(digest) {
              return executedTxMap.get(digest);
            },
          },
        });

        const deps = sc.makeDeps(chain, {
          db: makeStubDb([], new Set(), {
            async updateRenewedEntries({ vectorEntryIds }) {
              dbCommits += 1;
              return { updatedIds: vectorEntryIds, missingIds: [], mismatchedIds: [] };
            },
          }),
          retryOptions: {
            maxAttempts: 3,
            baseDelayMs: 1,
            sleep: async () => {},
            fetchImpl: async () => {
              readbackAttempts += 1;
              if (serveValidBytes) {
                return new Response(new Uint8Array(sc.bytes), { status: 200 });
              }
              if (failureMode === 'corrupted_sha256') {
                return new Response(new Uint8Array([0, 0, 0, 0]), { status: 200 });
              }
              return new Response('not found', { status: 404 });
            },
          },
        });

        const first = await migrateCohort(deps);
        assert.equal(first.failedAfterPayment, 1, `${failureMode}: must mark failed_after_payment`);
        assert.equal(first.migrated, 0);
        assert.equal(dbCommits, 0, `${failureMode}: must NOT commit Postgres when Step 7 readback fails`);
        assert.equal(registerCalls, 1);
        assert.equal(uploadCalls, 1);
        assert.equal(certifyCalls, 1);
        if (failureMode === 'corrupted_sha256') {
          assert.match(store.getMemory(`step7-${failureMode}`, sc.owner, sc.blobId)?.lastError ?? '', /SHA-256 mismatch/);
        } else {
          assert.equal(readbackAttempts, 3, 'exhausted 404 must try all maxAttempts');
          assert.match(
            store.getMemory(`step7-${failureMode}`, sc.owner, sc.blobId)?.lastError ?? '',
            /Renewed Blob must remain readable from aggregator/,
          );
        }

        // Resume once aggregator serves healthy bytes: must reuse register + upload + certify checkpoints and commit DB.
        serveValidBytes = true;
        const resumed = await migrateCohort(deps);
        assert.equal(resumed.migrated, 1, `${failureMode}: resume must complete Step 7 and migrate`);
        assert.equal(registerCalls, 1, `${failureMode}: resume must NOT re-register`);
        assert.equal(uploadCalls, 1, `${failureMode}: resume must NOT re-upload`);
        assert.equal(certifyCalls, 1, `${failureMode}: resume must NOT re-certify`);
        assert.equal(dbCommits, 1, `${failureMode}: resume must commit Postgres exactly once`);
      }
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('recovers from stale upload-relay tip with standalone renew.upload_tip and accounts for tip gas/cost', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-stale-tip-recovery-'));
    const store = new RenewalStore(dir);
    try {
      const owner = normalizeSuiAddress('0xbeef');
      const sc = await seedSingleMemoryRun(store, dir, {
        runId: 'tip-recover-1',
        blobNum: 7001n,
        srcHex: '0x701',
        newHex: '0x711',
        owner,
        sourceMetadata: { memwal_owner: owner },
        vectorEntryId: 'v-tip-1',
        seedRegisteredDigest: 'StaleRegDigest701',
      });

      const objs = new Map<string, any>([
        [
          sc.newObj,
          makeBlobObject({
            objectId: sc.newObj,
            walrusPackageId: sc.net.walrusPackageId,
            owner: sc.w1.spec.fundingAddress,
            blobId: sc.blobId,
            size: sc.bytes.length,
            endEpoch: 65,
          }),
        ],
      ]);
      const dbState = new Map<string, VectorVerificationRow>([
        [
          sc.vectorEntryId,
          {
            id: sc.vectorEntryId,
            owner,
            namespace: 'default',
            blob_id: sc.blobId,
            end_epoch: 52,
            expires_at: null,
            created_at: new Date().toISOString(),
          },
        ],
      ]);

      let invalidations = 0;
      let registerCalls = 0;
      let standaloneTipCalls = 0;
      let staleDigestAttempts = 0;
      let freshDigestAttempts = 0;
      const seenUploadTipDigests: string[] = [];
      const seenUploadNonces: string[] = [];
      const executedTxMap = new Map<string, any>();

      const fakeWalrus: any = {
        sendUploadRelayTip: makeMockUploadTipAction(sc.blobId, 600_000n, ({ size, blobDigest, nonce }) => {
          standaloneTipCalls += 1;
          assert.equal(size, sc.bytes.length);
          assert.equal(Buffer.from(blobDigest).toString('hex'), sc.sha);
          assert.equal(nonce.length, 32);
        }),
        registerBlob: () => () => {
          registerCalls += 1;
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
          return { blobId, certificate: makeEpochCertificate(50, [3, 4]) };
        },
        certifyBlobTransaction: ({ blobId, blobObjectId }: { blobId: string; blobObjectId: string }) =>
          makeMockCertifyTx({ blobId, blobObjectId }),
      };

      const chain = makeStubChain({
        network: 'mainnet',
        currentEpoch: 50,
        overrides: {
          sui: makeOfflineResolveSuiClient(new Map()) as any,
          getWalrusClient: () => fakeWalrus,
          invalidateWalrusClient() {
            invalidations += 1;
          },
          async getObject(id) {
            const obj = objs.get(id);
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
              const obj = objs.get(meta.blobObjectId!);
              obj.json.certified_epoch = 50;
              obj.owner = { AddressOwner: owner };
            }
            const wrapped = makeSuccessTxResult(digest, {
              computationCost: meta.kind === 'upload_tip' ? '1000000' : '3000000',
            });
            executedTxMap.set(digest, wrapped);
            return wrapped;
          },
          async waitForTransaction(digest) {
            return executedTxMap.get(digest);
          },
        },
      });
      const db = makeStubDb([], new Set(), {
        async updateRenewedEntries({ vectorEntryIds, newEndEpoch, expiresAt }) {
          for (const vid of vectorEntryIds) {
            const row = dbState.get(vid)!;
            row.end_epoch = newEndEpoch;
            row.expires_at = expiresAt.toISOString();
          }
          return { updatedIds: vectorEntryIds, missingIds: [], mismatchedIds: [] };
        },
        async fetchEntriesByIds(ids) {
          return ids.map((id) => dbState.get(id)).filter((r): r is VectorVerificationRow => Boolean(r));
        },
      });

      const res = await migrateCohort(
        sc.makeDeps(chain, {
          db,
          retryOptions: {
            maxAttempts: 2,
            baseDelayMs: 1,
            sleep: async () => {},
            fetchImpl: async () => new Response(new Uint8Array(sc.bytes), { status: 200 }),
          },
        }),
      );

      assert.equal(res.migrated, 1);
      assert.equal(registerCalls, 0, 'must never re-register when recovering stale upload-relay tip');
      assert.equal(staleDigestAttempts, 1, 'must NOT waste retries against stale txDigest');
      assert.equal(freshDigestAttempts, 2, 'must retry transient indexing lag against fresh tip txDigest');
      assert.equal(invalidations, 1, 'must invalidate WalrusClient before standalone tip');
      assert.equal(standaloneTipCalls, 1);
      assert.notEqual(seenUploadTipDigests[1], 'StaleRegDigest701');
      assert.notEqual(seenUploadNonces[1], sc.origNonceB64);

      const mem = store.getMemory('tip-recover-1', owner, sc.blobId)!;
      // regGas (2M) + upload_tip gas (1M) = 3M; certGas = 3M; suiTip = 500k + 600k = 1.1M
      assert.equal(mem.registerGasMist, '3000000');
      assert.equal(mem.certifyGasMist, '3000000');
      assert.equal(mem.suiTipMist, '1100000');

      const report = await verifyRun({ db, chain, store, runId: 'tip-recover-1', runDir: sc.runDir });
      assert.equal(report.passed, true);
      assert.equal(report.costAudit.totalSuiGasMist, '6000000');
      assert.equal(report.costAudit.totalSuiTipMist, '1100000');
      assert.equal(report.costAudit.totalSuiMist, '7100000');
      assert.equal(report.costAudit.totalWalFrost, '1500000');
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('respects MAX_STANDALONE_UPLOAD_TIPS_PER_MEMORY cap against an always-rejecting relay', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-stale-tip-cap-'));
    const store = new RenewalStore(dir);
    try {
      const sc = await seedSingleMemoryRun(store, dir, {
        runId: 'tip-cap-2',
        blobNum: 7002n,
        srcHex: '0x702',
        newHex: '0x712',
        seedRegisteredDigest: 'StaleRegDigest702',
      });

      let executedTips = 0;
      const executedTxMap = new Map<string, any>();
      const fakeWalrus: any = {
        sendUploadRelayTip: makeMockUploadTipAction(sc.blobId),
        writeBlobToUploadRelay: async () => {
          throw Object.assign(new Error('400 Tip mismatch: relay broken'), { status: 400 });
        },
      };
      const chain = makeStubChain({
        network: 'mainnet',
        currentEpoch: 50,
        overrides: {
          sui: makeOfflineResolveSuiClient(new Map()) as any,
          getWalrusClient: () => fakeWalrus,
          async getObject() {
            return makeBlobObject({
              objectId: sc.newObj,
              walrusPackageId: sc.net.walrusPackageId,
              owner: sc.w1.spec.fundingAddress,
              blobId: sc.blobId,
              size: sc.bytes.length,
              endEpoch: 65,
            });
          },
          async fetchBlobMetadata() {
            return {};
          },
          async executeTransaction(txBytes) {
            executedTips += 1;
            const digest = await Transaction.from(txBytes).getDigest();
            const wrapped = makeSuccessTxResult(digest);
            executedTxMap.set(digest, wrapped);
            return wrapped;
          },
          async waitForTransaction(digest) {
            return executedTxMap.get(digest);
          },
        },
      });
      const deps = sc.makeDeps(chain, {
        db: makeStubDb(),
        retryOptions: { baseDelayMs: 1, sleep: async () => {} },
      });

      for (let pass = 0; pass < 4; pass++) {
        const res = await migrateCohort(deps);
        assert.equal(res.failedAfterPayment, 1);
      }
      assert.equal(
        executedTips,
        MAX_STANDALONE_UPLOAD_TIPS_PER_MEMORY,
        'Broken relay must never drain SUI beyond MAX_STANDALONE_UPLOAD_TIPS_PER_MEMORY',
      );
      assert.match(store.getMemory('tip-cap-2', sc.owner, sc.blobId)?.lastError ?? '', /Standalone upload-relay tip cap/);
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('reconcilePending preserves nonce on pending renew.upload_tip and resume reuses it', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-upload-tip-reconcile-'));
    const store = new RenewalStore(dir);
    try {
      const reconciledTipNonceB64 = Buffer.alloc(32, 9).toString('base64');
      const sc = await seedSingleMemoryRun(store, dir, {
        runId: 'tip-reconcile-3',
        blobNum: 7003n,
        srcHex: '0x703',
        newHex: '0x713',
        seedRegisteredDigest: 'StaleRegDigest703',
        seedPreparedUploadTip: { digest: 'ReconciledTipDigest703', nonce: reconciledTipNonceB64 },
      });

      const objs = new Map<string, any>([
        [
          sc.newObj,
          makeBlobObject({
            objectId: sc.newObj,
            walrusPackageId: sc.net.walrusPackageId,
            owner: sc.w1.spec.fundingAddress,
            blobId: sc.blobId,
            size: sc.bytes.length,
            endEpoch: 65,
          }),
        ],
      ]);
      const executedTxMap = new Map<string, any>();
      let usedDigestOnResume = '';
      let usedNonceOnResume = '';
      let extraTipsOnResume = 0;

      const fakeWalrus: any = {
        sendUploadRelayTip: () => () => {
          extraTipsOnResume += 1;
          throw new Error('Must reuse reconciled renew.upload_tip instead of submitting another tip');
        },
        writeBlobToUploadRelay: async ({ blobId, txDigest, nonce }: { blobId: string; txDigest: string; nonce: Uint8Array }) => {
          usedDigestOnResume = txDigest;
          usedNonceOnResume = Buffer.from(nonce).toString('base64');
          return { blobId, certificate: makeEpochCertificate(50) };
        },
        certifyBlobTransaction: ({ blobId, blobObjectId }: { blobId: string; blobObjectId: string }) =>
          makeMockCertifyTx({ blobId, blobObjectId }),
      };

      const chain = makeStubChain({
        network: 'mainnet',
        currentEpoch: 50,
        overrides: {
          sui: makeOfflineResolveSuiClient(new Map()) as any,
          getWalrusClient: () => fakeWalrus,
          async getTransactionOrNull(digest) {
            if (digest === 'ReconciledTipDigest703') {
              return makeSuccessTxResult(digest, { computationCost: '700000' });
            }
            return executedTxMap.get(digest) ?? null;
          },
          async getObject(id) {
            return objs.get(id);
          },
          async fetchBlobMetadata() {
            return {};
          },
          async executeTransaction(txBytes) {
            const digest = await Transaction.from(txBytes).getDigest();
            const obj = objs.get(sc.newObj);
            obj.json.certified_epoch = 50;
            obj.owner = { AddressOwner: sc.owner };
            const wrapped = makeSuccessTxResult(digest);
            executedTxMap.set(digest, wrapped);
            return wrapped;
          },
          async waitForTransaction(digest) {
            return executedTxMap.get(digest);
          },
        },
      });
      const deps = sc.makeDeps(chain, {
        retryOptions: {
          maxAttempts: 1,
          fetchImpl: async () => new Response(new Uint8Array(sc.bytes), { status: 200 }),
        },
      });

      const recSummary = await reconcilePending(deps);
      assert.equal(recSummary.finalized, 1);
      const finalizedTips = store.getJournalEntries('tip-reconcile-3', sc.owner, sc.blobId, 'renew.upload_tip', 'finalized');
      assert.equal(finalizedTips.length, 1);
      assert.equal(finalizedTips[0].payload.nonce, reconciledTipNonceB64, 'reconcilePending must preserve nonce');

      const mig = await migrateCohort(deps);
      assert.equal(mig.migrated, 1);
      assert.equal(extraTipsOnResume, 0);
      assert.equal(usedDigestOnResume, 'ReconciledTipDigest703');
      assert.equal(usedNonceOnResume, reconciledTipNonceB64);
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('retries transient /v1/tip-config network, timeout, and wrapped-5xx errors without paying standalone upload tips', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-tip-config-transient-'));
    const store = new RenewalStore(dir);
    try {
      // Case 1: Transient errors without top-level numeric .status retry via backoff and succeed with 0 standalone tips.
      const sc1 = await seedSingleMemoryRun(store, dir, {
        runId: 'tip-transient-recover',
        blobNum: 7101n,
        srcHex: '0x741',
        newHex: '0x751',
        seedRegisteredDigest: 'RegDigest741',
      });
      const objs1 = new Map<string, any>([
        [
          sc1.newObj,
          makeBlobObject({
            objectId: sc1.newObj,
            walrusPackageId: sc1.net.walrusPackageId,
            owner: sc1.w1.spec.fundingAddress,
            blobId: sc1.blobId,
            size: sc1.bytes.length,
            endEpoch: 65,
          }),
        ],
      ]);
      const executedTxMap1 = new Map<string, any>();
      let uploadAttempts1 = 0;
      let standaloneTipCalls1 = 0;

      const transientSeq: Error[] = [
        new Error('fetch failed: https://upload-relay.mainnet.walrus.space/v1/tip-config (ECONNRESET)'),
        Object.assign(new Error('loading https://upload-relay.mainnet.walrus.space/v1/tip-config'), {
          name: 'TimeoutError',
        }),
        new Error('upload failed', {
          cause: Object.assign(new Error('502 loading /v1/tip-config'), { status: 502 }),
        }),
      ];

      const chain1 = makeStubChain({
        network: 'mainnet',
        currentEpoch: 50,
        overrides: {
          sui: makeOfflineResolveSuiClient(new Map()) as any,
          getWalrusClient: () =>
            ({
              sendUploadRelayTip: () => () => {
                standaloneTipCalls1 += 1;
                throw new Error('Must NOT submit standalone tip for transient /v1/tip-config errors');
              },
              writeBlobToUploadRelay: async ({ blobId }: { blobId: string }) => {
                const idx = uploadAttempts1++;
                if (idx < transientSeq.length) {
                  throw transientSeq[idx];
                }
                return { blobId, certificate: makeEpochCertificate(50) };
              },
              certifyBlobTransaction: ({ blobId, blobObjectId }: { blobId: string; blobObjectId: string }) =>
                makeMockCertifyTx({ blobId, blobObjectId }),
            }) as any,
          async getObject(id) {
            return objs1.get(id);
          },
          async fetchBlobMetadata() {
            return {};
          },
          async executeTransaction(txBytes) {
            const digest = await Transaction.from(txBytes).getDigest();
            const obj = objs1.get(sc1.newObj);
            obj.json.certified_epoch = 50;
            obj.owner = { AddressOwner: sc1.owner };
            const wrapped = makeSuccessTxResult(digest);
            executedTxMap1.set(digest, wrapped);
            return wrapped;
          },
          async waitForTransaction(digest) {
            return executedTxMap1.get(digest);
          },
        },
      });

      const res1 = await migrateCohort(
        sc1.makeDeps(chain1, {
          retryOptions: {
            maxAttempts: 4,
            baseDelayMs: 1,
            sleep: async () => {},
            fetchImpl: async () => new Response(new Uint8Array(sc1.bytes), { status: 200 }),
          },
        }),
      );
      assert.equal(res1.migrated, 1);
      assert.equal(uploadAttempts1, 4, 'must retry all 3 transient /v1/tip-config errors and succeed on 4th');
      assert.equal(standaloneTipCalls1, 0, 'must never submit standalone tip on transient /v1/tip-config errors');

      // Case 2: Exhausting retries on a .statusCode 503 mentioning tip amount throws TransientExhaustedError and pays 0 standalone tips.
      const sc2 = await seedSingleMemoryRun(store, dir, {
        runId: 'tip-transient-exhaust',
        blobNum: 7102n,
        srcHex: '0x742',
        newHex: '0x752',
        seedRegisteredDigest: 'RegDigest742',
      });
      let uploadAttempts2 = 0;
      let standaloneTipCalls2 = 0;
      const chain2 = makeStubChain({
        network: 'mainnet',
        currentEpoch: 50,
        overrides: {
          sui: makeOfflineResolveSuiClient(new Map()) as any,
          getWalrusClient: () =>
            ({
              sendUploadRelayTip: () => () => {
                standaloneTipCalls2 += 1;
                throw new Error('Must NOT submit standalone tip after TransientExhaustedError');
              },
              writeBlobToUploadRelay: async () => {
                uploadAttempts2 += 1;
                throw Object.assign(new Error('upstream error checking tip amount'), { statusCode: 503 });
              },
            }) as any,
          async getObject() {
            return makeBlobObject({
              objectId: sc2.newObj,
              walrusPackageId: sc2.net.walrusPackageId,
              owner: sc2.w1.spec.fundingAddress,
              blobId: sc2.blobId,
              size: sc2.bytes.length,
              endEpoch: 65,
            });
          },
          async fetchBlobMetadata() {
            return {};
          },
        },
      });

      const res2 = await migrateCohort(
        sc2.makeDeps(chain2, {
          db: makeStubDb(),
          retryOptions: { baseDelayMs: 1, sleep: async () => {} },
        }),
      );
      assert.equal(res2.failedAfterPayment, 1);
      assert.ok(res2.stoppedBySystemicError, 'exhausted transient relay outage must halt run cleanly');
      assert.equal(uploadAttempts2, 4, 'default 4 backoff attempts must run before halting');
      assert.equal(standaloneTipCalls2, 0, 'must NEVER pay standalone tip after TransientExhaustedError');
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('refreshes cross-epoch uploaded certificates on resume with stale tip recovery', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-cross-epoch-resume-'));
    const store = new RenewalStore(dir);
    try {
      const staleCertB64 = makeEpochCertificateBase64(50);
      // Seed uploaded checkpoint from epoch 50 WITHOUT explicit epoch field to prove BCS extraction works.
      const sc = await seedSingleMemoryRun(store, dir, {
        runId: 'xepoch-resume-1',
        blobNum: 8001n,
        srcHex: '0x801',
        newHex: '0x811',
        bytes: new Uint8Array([21, 22, 23, 24]),
        nonceFill: 4,
        seedRegisteredDigest: 'RegDigest801',
        seedUploaded: { certificate: staleCertB64 },
      });

      const objs = new Map<string, any>([
        [
          sc.newObj,
          makeBlobObject({
            objectId: sc.newObj,
            walrusPackageId: sc.net.walrusPackageId,
            owner: sc.w1.spec.fundingAddress,
            blobId: sc.blobId,
            size: sc.bytes.length,
            endEpoch: 65,
          }),
        ],
      ]);
      const executedTxMap = new Map<string, any>();
      let certifiedCertEpoch: number | null = null;
      let invalidations = 0;

      const fakeWalrus: any = {
        sendUploadRelayTip: makeMockUploadTipAction(sc.blobId),
        writeBlobToUploadRelay: async ({ blobId, txDigest }: { blobId: string; txDigest: string }) => {
          if (txDigest === 'RegDigest801') {
            throw Object.assign(new Error('400 Tip transaction expired'), { status: 400 });
          }
          return { blobId, certificate: makeEpochCertificate(51, [5, 6]) };
        },
        certifyBlobTransaction: ({ blobId, blobObjectId, certificate }: { blobId: string; blobObjectId: string; certificate: string }) => {
          certifiedCertEpoch = extractCertificateEpoch(certificate);
          return makeMockCertifyTx({ blobId, blobObjectId });
        },
      };

      const chain = makeStubChain({
        network: 'mainnet',
        currentEpoch: 51,
        overrides: {
          sui: makeOfflineResolveSuiClient(new Map()) as any,
          getWalrusClient: () => fakeWalrus,
          invalidateWalrusClient() {
            invalidations += 1;
          },
          async getObject(id) {
            return objs.get(id);
          },
          async fetchBlobMetadata() {
            return {};
          },
          async executeTransaction(txBytes) {
            const digest = await Transaction.from(txBytes).getDigest();
            const meta = decodeTxMeta(txBytes);
            if (meta.kind === 'certify') {
              const obj = objs.get(sc.newObj);
              obj.json.certified_epoch = 51;
              obj.owner = { AddressOwner: sc.owner };
            }
            const wrapped = makeSuccessTxResult(digest);
            executedTxMap.set(digest, wrapped);
            return wrapped;
          },
          async waitForTransaction(digest) {
            return executedTxMap.get(digest);
          },
        },
      });

      const res = await migrateCohort(
        sc.makeDeps(chain, {
          retryOptions: {
            maxAttempts: 1,
            fetchImpl: async () => new Response(new Uint8Array(sc.bytes), { status: 200 }),
          },
        }),
      );

      assert.equal(res.migrated, 1);
      assert.equal(certifiedCertEpoch, 51, 'certify must receive refreshed epoch-51 certificate');
      assert.ok(invalidations >= 2, 'must invalidate WalrusClient on epoch refresh and stale tip recovery');
      const uploadedEntries = store.getJournalEntries('xepoch-resume-1', sc.owner, sc.blobId, 'renew.flow', 'uploaded');
      assert.equal(uploadedEntries.length, 2, 'must append new uploaded checkpoint rather than failing uniqueness');
      assert.equal(uploadedEntries[1].payload.epoch, 51);
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('refreshes certificate once on mid-flight certify epoch-flip MoveAbort', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-cross-epoch-certfail-'));
    const store = new RenewalStore(dir);
    try {
      const sc = await seedSingleMemoryRun(store, dir, {
        runId: 'xepoch-certfail-2',
        blobNum: 8002n,
        srcHex: '0x802',
        newHex: '0x812',
        bytes: new Uint8Array([21, 22, 23, 24]),
      });

      let liveEpoch = 50;
      let uploadCalls = 0;
      let certifyAttempts = 0;
      const executedTxMap = new Map<string, any>();
      const objs = new Map<string, any>([
        [
          sc.srcObj,
          makeBlobObject({
            objectId: sc.srcObj,
            walrusPackageId: sc.net.walrusPackageId,
            owner: sc.owner,
            blobId: sc.blobId,
            size: sc.bytes.length,
            endEpoch: 52,
            certifiedEpoch: 40,
          }),
        ],
      ]);

      const fakeWalrus: any = {
        sendUploadRelayTip: () => () => {},
        registerBlob: ({ blobId, size, epochs }: { blobId: string; size: number; epochs: number }) => (t: Transaction) =>
          t.moveCall({
            target: '0x2::mock_walrus::register',
            arguments: [t.pure.string(JSON.stringify({ kind: 'register', blobId, size, epochs }))],
          }),
        writeBlobToUploadRelay: async ({ blobId }: { blobId: string }) => {
          uploadCalls += 1;
          return { blobId, certificate: makeEpochCertificate(liveEpoch, [7, 8]) };
        },
        certifyBlobTransaction: ({ blobId, blobObjectId, certificate }: { blobId: string; blobObjectId: string; certificate: string }) =>
          makeMockCertifyTx({ blobId, blobObjectId, certEpoch: extractCertificateEpoch(certificate) }),
      };

      const chain = makeStubChain({
        network: 'mainnet',
        currentEpoch: 50,
        overrides: {
          sui: makeOfflineResolveSuiClient(new Map()) as any,
          getWalrusClient: () => fakeWalrus,
          async getSystemState() {
            return { epoch: liveEpoch, numShards: 1000 };
          },
          async getEpochSchedule() {
            return { epoch: liveEpoch, durationMs: 1_209_600_000, observedAt: new Date() };
          },
          async getObject(id) {
            return objs.get(id);
          },
          async fetchBlobMetadata() {
            return {};
          },
          async executeTransaction(txBytes) {
            const digest = await Transaction.from(txBytes).getDigest();
            const meta = decodeTxMeta(txBytes) as any;
            if (meta.kind === 'register') {
              objs.set(
                sc.newObj,
                makeBlobObject({
                  objectId: sc.newObj,
                  walrusPackageId: sc.net.walrusPackageId,
                  owner: sc.w1.spec.fundingAddress,
                  blobId: sc.blobId,
                  size: sc.bytes.length,
                  endEpoch: 65,
                }),
              );
              const wrapped = makeSuccessTxResult(digest, {
                createdObjectId: sc.newObj,
                walrusPackageId: sc.net.walrusPackageId,
              });
              executedTxMap.set(digest, wrapped);
              return wrapped;
            }
            certifyAttempts += 1;
            if (certifyAttempts === 1) {
              liveEpoch = 51;
              return makeFailedTxResult(
                "MoveAbort in 1st command, 'EInvalidEpoch': 500, in '0x1234::system::certify_blob' (line 534, instruction 512)",
              );
            }
            assert.equal(meta.certEpoch, 51, 'retried certify must carry refreshed epoch-51 certificate');
            const obj = objs.get(sc.newObj);
            obj.json.certified_epoch = 51;
            obj.owner = { AddressOwner: sc.owner };
            const wrapped = makeSuccessTxResult(digest);
            executedTxMap.set(digest, wrapped);
            return wrapped;
          },
          async waitForTransaction(digest) {
            return executedTxMap.get(digest);
          },
        },
      });

      const res = await migrateCohort(
        sc.makeDeps(chain, {
          retryOptions: {
            maxAttempts: 1,
            fetchImpl: async () => new Response(new Uint8Array(sc.bytes), { status: 200 }),
          },
        }),
      );

      assert.equal(res.migrated, 1);
      assert.equal(uploadCalls, 2, 'must re-upload once after certify epoch-flip failure');
      assert.equal(certifyAttempts, 2);
      assert.equal(store.getJournalEntries('xepoch-certfail-2', sc.owner, sc.blobId, 'renew.flow', 'uploaded').length, 2);
      assert.equal(store.getJournalEntries('xepoch-certfail-2', sc.owner, sc.blobId, 'renew.flow', 'certified').length, 1);
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('stops after 1 certificate refresh on persistent certify signature MoveAbort', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-cross-epoch-loopguard-'));
    const store = new RenewalStore(dir);
    try {
      const sc = await seedSingleMemoryRun(store, dir, {
        runId: 'xepoch-loopguard-3',
        blobNum: 8003n,
        srcHex: '0x803',
        newHex: '0x813',
        bytes: new Uint8Array([21, 22, 23, 24]),
        seedRegisteredDigest: 'RegDigest803',
      });

      let certFails = 0;
      let uploadCalls = 0;
      const chain = makeStubChain({
        network: 'mainnet',
        currentEpoch: 50,
        overrides: {
          sui: makeOfflineResolveSuiClient(new Map()) as any,
          getWalrusClient: () =>
            ({
              writeBlobToUploadRelay: async ({ blobId }: { blobId: string }) => {
                uploadCalls += 1;
                return { blobId, certificate: makeEpochCertificate(50, [1]) };
              },
              certifyBlobTransaction: () => makeMockCertifyTx({}),
            }) as any,
          async getObject() {
            return makeBlobObject({
              objectId: sc.newObj,
              walrusPackageId: sc.net.walrusPackageId,
              owner: sc.w1.spec.fundingAddress,
              blobId: sc.blobId,
              size: sc.bytes.length,
              endEpoch: 65,
            });
          },
          async fetchBlobMetadata() {
            return {};
          },
          async executeTransaction() {
            certFails += 1;
            return makeFailedTxResult('MoveAbort: EInvalidSignature verify_certificate failed');
          },
        },
      });

      const res = await migrateCohort(sc.makeDeps(chain, { db: makeStubDb() }));
      assert.equal(res.failedAfterPayment, 1);
      assert.equal(certFails, 2, 'must allow at most 1 certify retry after cert refresh');
      assert.equal(uploadCalls, 2, 'must allow at most 1 upload refresh');
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('adopts already-certified on-chain blob on certify error without re-uploading', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-cross-epoch-adopt-'));
    const store = new RenewalStore(dir);
    try {
      const sc = await seedSingleMemoryRun(store, dir, {
        runId: 'xepoch-adopt-4',
        blobNum: 8004n,
        srcHex: '0x804',
        newHex: '0x814',
        bytes: new Uint8Array([21, 22, 23, 24]),
        seedRegisteredDigest: 'RegDigest804',
        seedUploaded: { certificate: makeEpochCertificateBase64(50), epoch: 50 },
      });

      let getObjCalls = 0;
      let uploadCalls = 0;
      const chain = makeStubChain({
        network: 'mainnet',
        currentEpoch: 50,
        overrides: {
          sui: makeOfflineResolveSuiClient(new Map()) as any,
          getWalrusClient: () =>
            ({
              writeBlobToUploadRelay: async () => {
                uploadCalls += 1;
                throw new Error('Must adopt already-certified object instead of re-uploading');
              },
              certifyBlobTransaction: () => makeMockCertifyTx({}),
            }) as any,
          async getObject() {
            getObjCalls += 1;
            // First call (pre-cert check): still owned by writer; second call (after certify failure) & Step 7: already certified+transferred.
            const alreadyDone = getObjCalls >= 2;
            return makeBlobObject({
              objectId: sc.newObj,
              walrusPackageId: sc.net.walrusPackageId,
              owner: alreadyDone ? sc.owner : sc.w1.spec.fundingAddress,
              blobId: sc.blobId,
              size: sc.bytes.length,
              endEpoch: 65,
              certifiedEpoch: alreadyDone ? 50 : null,
              previousTransaction: 'AdoptedAfterCertErr804',
            });
          },
          async fetchBlobMetadata() {
            return {};
          },
          async executeTransaction() {
            return makeFailedTxResult('MoveAbort: EInvalidEpoch stale committee');
          },
        },
      });

      const res = await migrateCohort(
        sc.makeDeps(chain, {
          retryOptions: {
            maxAttempts: 1,
            fetchImpl: async () => new Response(new Uint8Array(sc.bytes), { status: 200 }),
          },
        }),
      );
      assert.equal(res.migrated, 1);
      assert.equal(uploadCalls, 0, 'must adopt on-chain certified blob instead of re-uploading');
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('invalidates LiveChainClient 30s systemStateCache before comparing certificate epoch across an epoch flip', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-livechain-epoch-cache-'));
    const store = new RenewalStore(dir);
    try {
      // Scenario A: Step 2 populates LiveChainClient's real 30s systemStateCache with epoch 50.
      // Walrus advances to epoch 51 before Step 5 upload; relay returns valid epoch-51 cert.
      // Step 6 MUST invalidate systemStateCache first, re-read fresh epoch 51, and certify directly
      // without spurious re-upload or standalone tip.
      const sc1 = await seedSingleMemoryRun(store, dir, {
        runId: 'live-cache-flip-1',
        blobNum: 8501n,
        srcHex: '0x851',
        newHex: '0x861',
      });
      let liveEpoch1 = 50;
      let systemStateCalls1 = 0;
      let systemStateCallsAtCertify1 = 0;
      let invalidations1 = 0;
      let uploadCalls1 = 0;
      let certifyCalls1 = 0;
      let standaloneTips1 = 0;
      const executedTxMap1 = new Map<string, any>();
      const objs1 = new Map<string, any>([
        [
          sc1.srcObj,
          makeBlobObject({
            objectId: sc1.srcObj,
            walrusPackageId: sc1.net.walrusPackageId,
            owner: sc1.owner,
            blobId: sc1.blobId,
            size: sc1.bytes.length,
            endEpoch: 52,
            certifiedEpoch: 40,
          }),
        ],
      ]);

      const fakeWalrus1: any = {
        reset() {},
        async systemState() {
          systemStateCalls1 += 1;
          return { committee: { epoch: liveEpoch1, n_shards: 1000 } };
        },
        async stakingState() {
          return { epoch_duration: 1_209_600_000 };
        },
        sendUploadRelayTip: () => () => {
          // Only count standalone upload_tip calls (register uses sendUploadRelayTip too, tracked below).
        },
        registerBlob: ({ blobId, size, epochs }: { blobId: string; size: number; epochs: number }) => (t: Transaction) =>
          t.moveCall({
            target: '0x2::mock_walrus::register',
            arguments: [t.pure.string(JSON.stringify({ kind: 'register', blobId, size, epochs }))],
          }),
        writeBlobToUploadRelay: async ({ blobId }: { blobId: string }) => {
          uploadCalls1 += 1;
          return { blobId, certificate: makeEpochCertificate(liveEpoch1) };
        },
        certifyBlobTransaction: ({ blobId, blobObjectId, certificate }: { blobId: string; blobObjectId: string; certificate: string }) =>
          makeMockCertifyTx({ blobId, blobObjectId, certEpoch: extractCertificateEpoch(certificate) }),
      };

      const liveClient1 = new LiveChainClient(sc1.net, globalThis.fetch, 60_000, 10_000, 30_000);
      const origInvalidate1 = liveClient1.invalidateWalrusClient.bind(liveClient1);
      Object.assign(liveClient1, {
        sui: makeOfflineResolveSuiClient(new Map()),
        getWalrusClient: () => fakeWalrus1,
        invalidateWalrusClient: () => {
          invalidations1 += 1;
          origInvalidate1();
        },
        getCurrentSuiEpoch: async () => 100n,
        getAddressBalance: async () => 10_000_000_000n,
        getObject: async (id: string) => objs1.get(id),
        fetchBlobMetadata: async () => ({}),
        executeTransaction: async (txBytes: Uint8Array) => {
          const digest = await Transaction.from(txBytes).getDigest();
          const meta = decodeTxMeta(txBytes) as any;
          if (meta.kind === 'upload_tip') standaloneTips1 += 1;
          if (meta.kind === 'register') {
            objs1.set(
              sc1.newObj,
              makeBlobObject({
                objectId: sc1.newObj,
                walrusPackageId: sc1.net.walrusPackageId,
                owner: sc1.w1.spec.fundingAddress,
                blobId: sc1.blobId,
                size: sc1.bytes.length,
                endEpoch: 65,
              }),
            );
            // Advance Walrus epoch AFTER Step 2 cached epoch 50 and BEFORE Step 5 upload!
            liveEpoch1 = 51;
            const wrapped = makeSuccessTxResult(digest, {
              createdObjectId: sc1.newObj,
              walrusPackageId: sc1.net.walrusPackageId,
            });
            executedTxMap1.set(digest, wrapped);
            return wrapped;
          }
          certifyCalls1 += 1;
          systemStateCallsAtCertify1 = systemStateCalls1;
          assert.equal(meta.certEpoch, 51, 'first certify must use valid epoch-51 certificate');
          const obj = objs1.get(sc1.newObj);
          obj.json.certified_epoch = 51;
          obj.owner = { AddressOwner: sc1.owner };
          const wrapped = makeSuccessTxResult(digest);
          executedTxMap1.set(digest, wrapped);
          return wrapped;
        },
        waitForTransaction: async (digest: string) => executedTxMap1.get(digest),
      });

      const res1 = await migrateCohort(
        sc1.makeDeps(liveClient1, {
          retryOptions: {
            maxAttempts: 1,
            fetchImpl: async () => new Response(new Uint8Array(sc1.bytes), { status: 200 }),
          },
        }),
      );
      assert.equal(res1.migrated, 1);
      assert.equal(invalidations1, 1, 'must invalidate cached systemState when certEpoch (51) !== cachedEpoch (50)');
      assert.equal(
        systemStateCallsAtCertify1,
        2,
        'Step 2 caches epoch 50; Step 6 re-reads fresh epoch 51 after invalidation before certifying',
      );
      assert.equal(uploadCalls1, 1, 'must NOT re-upload valid epoch-51 certificate');
      assert.equal(certifyCalls1, 1);
      assert.equal(standaloneTips1, 0);

      // Scenario B: Resume with LiveChainClient's 30s systemStateCache populated at epoch 50,
      // while on-chain epoch already flipped to 51 and cached uploaded checkpoint is already epoch 51
      // (cachedEpoch > stale liveEpoch). Must invalidate first, see fresh epoch 51 === 51, and reuse without re-upload.
      const sc2 = await seedSingleMemoryRun(store, dir, {
        runId: 'live-cache-resume-2',
        blobNum: 8502n,
        srcHex: '0x852',
        newHex: '0x862',
        seedRegisteredDigest: 'RegDigest852',
        seedUploaded: { certificate: makeEpochCertificateBase64(51), epoch: 51 },
      });
      let liveEpoch2 = 50;
      let uploadCalls2 = 0;
      let invalidations2 = 0;
      const executedTxMap2 = new Map<string, any>();
      const objs2 = new Map<string, any>([
        [
          sc2.newObj,
          makeBlobObject({
            objectId: sc2.newObj,
            walrusPackageId: sc2.net.walrusPackageId,
            owner: sc2.w1.spec.fundingAddress,
            blobId: sc2.blobId,
            size: sc2.bytes.length,
            endEpoch: 65,
          }),
        ],
      ]);

      const fakeWalrus2: any = {
        reset() {},
        async systemState() {
          return { committee: { epoch: liveEpoch2, n_shards: 1000 } };
        },
        async stakingState() {
          return { epoch_duration: 1_209_600_000 };
        },
        writeBlobToUploadRelay: async () => {
          uploadCalls2 += 1;
          throw new Error('Must NOT re-upload valid epoch-51 checkpoint when systemStateCache was stale');
        },
        certifyBlobTransaction: ({ blobId, blobObjectId, certificate }: { blobId: string; blobObjectId: string; certificate: string }) =>
          makeMockCertifyTx({ blobId, blobObjectId, certEpoch: extractCertificateEpoch(certificate) }),
      };

      const liveClient2 = new LiveChainClient(sc2.net, globalThis.fetch, 60_000, 10_000, 30_000);
      const origInvalidate2 = liveClient2.invalidateWalrusClient.bind(liveClient2);
      Object.assign(liveClient2, {
        sui: makeOfflineResolveSuiClient(new Map()),
        getWalrusClient: () => fakeWalrus2,
        invalidateWalrusClient: () => {
          invalidations2 += 1;
          origInvalidate2();
        },
        getCurrentSuiEpoch: async () => 100n,
        getAddressBalance: async () => 10_000_000_000n,
        getObject: async (id: string) => objs2.get(id),
        fetchBlobMetadata: async () => ({}),
        executeTransaction: async (txBytes: Uint8Array) => {
          const digest = await Transaction.from(txBytes).getDigest();
          const obj = objs2.get(sc2.newObj);
          obj.json.certified_epoch = 51;
          obj.owner = { AddressOwner: sc2.owner };
          const wrapped = makeSuccessTxResult(digest);
          executedTxMap2.set(digest, wrapped);
          return wrapped;
        },
        waitForTransaction: async (digest: string) => executedTxMap2.get(digest),
      });

      // Prime LiveChainClient's 30s systemStateCache with stale epoch 50, then advance chain to epoch 51.
      assert.equal((await liveClient2.getSystemState()).epoch, 50);
      liveEpoch2 = 51;

      const res2 = await migrateCohort(
        sc2.makeDeps(liveClient2, {
          retryOptions: {
            maxAttempts: 1,
            fetchImpl: async () => new Response(new Uint8Array(sc2.bytes), { status: 200 }),
          },
        }),
      );
      assert.equal(res2.migrated, 1);
      assert.equal(invalidations2, 1, 'resume must invalidate stale systemStateCache before comparing cert epoch');
      assert.equal(uploadCalls2, 0, 'resume must reuse valid epoch-51 certificate without re-uploading');

      // Scenario C: Stale 30s systemStateCache holds epoch 50 while live epoch reached registered end_epoch (65).
      // Checking expiry against freshEpoch AFTER invalidateWalrusClient() must reject before upload or certify.
      const sc3 = await seedSingleMemoryRun(store, dir, {
        runId: 'live-cache-expired-3',
        blobNum: 8503n,
        srcHex: '0x853',
        newHex: '0x863',
        seedRegisteredDigest: 'RegDigest853',
        seedUploaded: { certificate: makeEpochCertificateBase64(65), epoch: 65 },
      });
      let liveEpoch3 = 50;
      let uploadCalls3 = 0;
      let executeCalls3 = 0;
      let invalidations3 = 0;
      const fakeWalrus3: any = {
        reset() {},
        async systemState() {
          return { committee: { epoch: liveEpoch3, n_shards: 1000 } };
        },
        writeBlobToUploadRelay: async () => {
          uploadCalls3 += 1;
          throw new Error('Must NOT upload when registered blob expired at freshEpoch');
        },
        certifyBlobTransaction: () => makeMockCertifyTx({}),
      };
      const liveClient3 = new LiveChainClient(sc3.net, globalThis.fetch, 60_000, 10_000, 30_000);
      const origInvalidate3 = liveClient3.invalidateWalrusClient.bind(liveClient3);
      Object.assign(liveClient3, {
        sui: makeOfflineResolveSuiClient(new Map()),
        getWalrusClient: () => fakeWalrus3,
        invalidateWalrusClient: () => {
          invalidations3 += 1;
          origInvalidate3();
        },
        getCurrentSuiEpoch: async () => 100n,
        getAddressBalance: async () => 10_000_000_000n,
        getObject: async () =>
          makeBlobObject({
            objectId: sc3.newObj,
            walrusPackageId: sc3.net.walrusPackageId,
            owner: sc3.w1.spec.fundingAddress,
            blobId: sc3.blobId,
            size: sc3.bytes.length,
            endEpoch: 65,
          }),
        fetchBlobMetadata: async () => ({}),
        executeTransaction: async () => {
          executeCalls3 += 1;
          throw new Error('Must NOT certify when registered blob expired at freshEpoch');
        },
      });
      assert.equal((await liveClient3.getSystemState()).epoch, 50);
      liveEpoch3 = 65;

      const res3 = await migrateCohort(sc3.makeDeps(liveClient3, { db: makeStubDb() }));
      assert.equal(res3.failedAfterPayment, 1);
      assert.equal(invalidations3, 1, 'must invalidate stale systemStateCache before expiry check');
      assert.equal(uploadCalls3, 0);
      assert.equal(executeCalls3, 0);
      assert.match(store.getMemory('live-cache-expired-3', sc3.owner, sc3.blobId)?.lastError ?? '', /expired at epoch 65/);
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('does not trigger certificate refresh or standalone tip on TLS, keytool/signer, or Sui TransactionExpired errors during certify', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-certify-non-cert-errors-'));
    const store = new RenewalStore(dir);
    try {
      const scenarios: Array<{
        name: string;
        failAt: 'build' | 'sign';
        makeError: () => Error;
        expectSystemicStop: boolean;
      }> = [
        {
          name: 'tls-exhausted',
          failAt: 'build',
          makeError: () =>
            new TransientExhaustedError('sui.tx.build(renew.certify_transfer) failed: unable to verify the first certificate'),
          expectSystemicStop: true,
        },
        {
          name: 'tls-cert-expired',
          failAt: 'build',
          makeError: () => Object.assign(new Error('certificate has expired'), { code: 'CERT_HAS_EXPIRED' }),
          expectSystemicStop: true,
        },
        {
          name: 'keytool-signature',
          failAt: 'sign',
          makeError: () => new Error('keytool sign failed: invalid signature'),
          expectSystemicStop: true,
        },
        {
          name: 'sui-tx-expired',
          failAt: 'build',
          makeError: () => new Error('SimulationError: TransactionExpired at Sui epoch 100'),
          expectSystemicStop: false,
        },
      ];

      for (let i = 0; i < scenarios.length; i++) {
        const s = scenarios[i];
        const sc = await seedSingleMemoryRun(store, dir, {
          runId: `cert-err-${s.name}`,
          blobNum: BigInt(8800 + i),
          srcHex: `0x88${i}`,
          newHex: `0x89${i}`,
          seedRegisteredDigest: `RegDigest88${i}`,
          seedUploaded: { certificate: makeEpochCertificateBase64(50), epoch: 50 },
        });

        let uploadCalls = 0;
        let standaloneTipCalls = 0;
        const suiClient = makeOfflineResolveSuiClient(new Map(), {
          onBuild() {
            if (s.failAt === 'build') {
              throw s.makeError();
            }
          },
        });
        const signers = new Map(sc.signers);
        if (s.failAt === 'sign') {
          const origSigner = sc.w1.signer;
          signers.set(sc.w1.spec.fundingAddress, {
            toSuiAddress: () => origSigner.toSuiAddress(),
            signTransaction: async () => {
              throw s.makeError();
            },
          } as any);
        }

        const chain = makeStubChain({
          network: 'mainnet',
          currentEpoch: 50,
          overrides: {
            sui: suiClient as any,
            getWalrusClient: () =>
              ({
                sendUploadRelayTip: () => () => {
                  standaloneTipCalls += 1;
                  throw new Error(`${s.name}: must never pay standalone tip`);
                },
                writeBlobToUploadRelay: async () => {
                  uploadCalls += 1;
                  throw new Error(`${s.name}: must never re-upload on non-Walrus certify error`);
                },
                certifyBlobTransaction: () => makeMockCertifyTx({}),
              }) as any,
            async getObject() {
              return makeBlobObject({
                objectId: sc.newObj,
                walrusPackageId: sc.net.walrusPackageId,
                owner: sc.w1.spec.fundingAddress,
                blobId: sc.blobId,
                size: sc.bytes.length,
                endEpoch: 65,
              });
            },
            async fetchBlobMetadata() {
              return {};
            },
          },
        });

        const res = await migrateCohort(sc.makeDeps(chain, { db: makeStubDb(), signers }));
        assert.equal(res.migrated, 0, `${s.name}: must not migrate`);
        assert.equal(res.failedAfterPayment, 1, `${s.name}: must mark failed_after_payment`);
        assert.equal(uploadCalls, 0, `${s.name}: must NOT trigger redundant uploadBlobToRelay`);
        assert.equal(standaloneTipCalls, 0, `${s.name}: must NOT trigger standalone SUI tip`);
        if (s.expectSystemicStop) {
          assert.ok(res.stoppedBySystemicError, `${s.name}: must halt run cleanly via systemic stop`);
        }
      }
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('Step 2 rejects uncertified, non-deletable, and wrong-type source objects before payment while preserving skip reasons', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-step2-guard-'));
    const store = new RenewalStore(dir);
    try {
      const net = resolveNetworkConfig('mainnet');
      const owner = normalizeSuiAddress('0xbeef');
      const bytes = new Uint8Array([31, 32, 33, 34]);

      const cases: Array<{
        name: string;
        sourceObj: (blobId: string, objId: string) => any;
        expectSkipReason?: string;
        expectErrorMatch?: RegExp;
      }> = [
        {
          name: 'uncertified',
          sourceObj: (blobId, objId) =>
            makeBlobObject({
              objectId: objId,
              walrusPackageId: net.walrusPackageId,
              owner,
              blobId,
              size: bytes.length,
              endEpoch: 52,
              certifiedEpoch: null,
            }),
          expectErrorMatch: /is not certified/,
        },
        {
          name: 'non-deletable',
          sourceObj: (blobId, objId) =>
            makeBlobObject({
              objectId: objId,
              walrusPackageId: net.walrusPackageId,
              owner,
              blobId,
              size: bytes.length,
              endEpoch: 52,
              deletable: false,
              certifiedEpoch: 40,
            }),
          expectErrorMatch: /must be deletable/,
        },
        {
          name: 'wrong-type',
          sourceObj: (blobId, objId) =>
            makeBlobObject({
              objectId: objId,
              walrusPackageId: normalizeSuiAddress('0x9999'),
              owner,
              blobId,
              size: bytes.length,
              endEpoch: 52,
              certifiedEpoch: 40,
            }),
          expectErrorMatch: /is not .*::blob::Blob/,
        },
        {
          name: 'expired-skip',
          sourceObj: (blobId, objId) =>
            makeBlobObject({
              objectId: objId,
              walrusPackageId: net.walrusPackageId,
              owner,
              blobId,
              size: bytes.length,
              endEpoch: 50,
              certifiedEpoch: 40,
            }),
          expectSkipReason: 'expired',
        },
        {
          name: 'owner-changed-skip',
          sourceObj: (blobId, objId) =>
            makeBlobObject({
              objectId: objId,
              walrusPackageId: net.walrusPackageId,
              owner: normalizeSuiAddress('0xdead'),
              blobId,
              size: bytes.length,
              endEpoch: 52,
              certifiedEpoch: 40,
            }),
          expectSkipReason: 'missing_object',
        },
      ];

      for (let i = 0; i < cases.length; i++) {
        const c = cases[i];
        const sc = await seedSingleMemoryRun(store, dir, {
          runId: `step2-${c.name}`,
          blobNum: BigInt(9000 + i),
          srcHex: `0x90${i}`,
          bytes,
          owner,
        });

        let executeCalls = 0;
        const chain = makeStubChain({
          network: 'mainnet',
          currentEpoch: 50,
          overrides: {
            async getObject() {
              return c.sourceObj(sc.blobId, sc.srcObj);
            },
            async executeTransaction() {
              executeCalls += 1;
              throw new Error('Must never pay when Step 2 validation fails');
            },
          },
        });
        const res = await migrateCohort(sc.makeDeps(chain, { db: makeStubDb() }));

        assert.equal(executeCalls, 0, `${c.name}: must fail/skip before payment`);
        assert.equal(res.migrated, 0);
        const mem = store.getMemory(`step2-${c.name}`, owner, sc.blobId)!;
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

  it('refuses to upload or pay standalone tip for an expired registered blob on resume', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-expired-registered-'));
    const store = new RenewalStore(dir);
    try {
      const sc = await seedSingleMemoryRun(store, dir, {
        runId: 'expired-reg-no-upload-1',
        blobNum: 9501n,
        srcHex: '0x951',
        newHex: '0x961',
        bytes: new Uint8Array([41, 42, 43, 44]),
        nonceFill: 8,
        seedRegisteredDigest: 'ExpiredRegDigest951',
      });

      let uploadCalls = 0;
      let executeCalls = 0;
      const chain = makeStubChain({
        network: 'mainnet',
        // Current epoch reached registered end_epoch (65) -> registered Blob is already expired!
        currentEpoch: 65,
        overrides: {
          sui: makeOfflineResolveSuiClient(new Map()) as any,
          getWalrusClient: () =>
            ({
              sendUploadRelayTip: () => () => {
                throw new Error('Must never build standalone tip for expired registered Blob');
              },
              writeBlobToUploadRelay: async () => {
                uploadCalls += 1;
                throw Object.assign(new Error('400 Transaction is too old'), { status: 400 });
              },
            }) as any,
          async getObject() {
            return makeBlobObject({
              objectId: sc.newObj,
              walrusPackageId: sc.net.walrusPackageId,
              owner: sc.w1.spec.fundingAddress,
              blobId: sc.blobId,
              size: sc.bytes.length,
              endEpoch: 65,
            });
          },
          async fetchBlobMetadata() {
            return {};
          },
          async executeTransaction() {
            executeCalls += 1;
            throw new Error('Must never submit standalone tip tx for expired registered Blob');
          },
        },
      });

      const res = await migrateCohort(sc.makeDeps(chain, { db: makeStubDb() }));
      assert.equal(res.failedAfterPayment, 1);
      assert.equal(uploadCalls, 0, 'must reject expired registered Blob before hitting upload relay');
      assert.equal(executeCalls, 0, 'must never pay standalone renew.upload_tip for expired registered Blob');
      assert.match(store.getMemory('expired-reg-no-upload-1', sc.owner, sc.blobId)?.lastError ?? '', /expired at epoch 65/);
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('handles numeric MoveAbort on certify: refreshes when epoch flipped and fails fast when epoch did not flip', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-numeric-moveabort-'));
    const store = new RenewalStore(dir);
    try {
      for (const epochFlips of [true, false]) {
        const sc = await seedSingleMemoryRun(store, dir, {
          runId: `numeric-abort-flip-${epochFlips}`,
          blobNum: epochFlips ? 9502n : 9503n,
          srcHex: epochFlips ? '0x952' : '0x953',
          newHex: epochFlips ? '0x962' : '0x963',
          bytes: new Uint8Array([41, 42, 43, 44]),
        });

        let liveEpoch = 50;
        let uploadCalls = 0;
        let certCalls = 0;
        const objs = new Map<string, any>([
          [
            sc.srcObj,
            makeBlobObject({
              objectId: sc.srcObj,
              walrusPackageId: sc.net.walrusPackageId,
              owner: sc.owner,
              blobId: sc.blobId,
              size: sc.bytes.length,
              endEpoch: 52,
              certifiedEpoch: 40,
            }),
          ],
        ]);
        const executedTxMap = new Map<string, any>();

        const fakeWalrus: any = {
          sendUploadRelayTip: () => () => {},
          registerBlob: ({ blobId, size, epochs }: { blobId: string; size: number; epochs: number }) => (t: Transaction) =>
            t.moveCall({
              target: '0x2::mock_walrus::register',
              arguments: [t.pure.string(JSON.stringify({ kind: 'register', blobId, size, epochs }))],
            }),
          writeBlobToUploadRelay: async ({ blobId }: { blobId: string }) => {
            uploadCalls += 1;
            return { blobId, certificate: makeEpochCertificate(liveEpoch) };
          },
          certifyBlobTransaction: ({ blobId, blobObjectId, certificate }: { blobId: string; blobObjectId: string; certificate: string }) =>
            makeMockCertifyTx({ blobId, blobObjectId, certEpoch: extractCertificateEpoch(certificate) }),
        };

        const chain = makeStubChain({
          network: 'mainnet',
          currentEpoch: 50,
          overrides: {
            sui: makeOfflineResolveSuiClient(new Map()) as any,
            getWalrusClient: () => fakeWalrus,
            async getSystemState() {
              return { epoch: liveEpoch, numShards: 1000 };
            },
            async getEpochSchedule() {
              return { epoch: liveEpoch, durationMs: 1_209_600_000, observedAt: new Date() };
            },
            async getObject(id) {
              return objs.get(id);
            },
            async fetchBlobMetadata() {
              return {};
            },
            async executeTransaction(txBytes) {
              const digest = await Transaction.from(txBytes).getDigest();
              const meta = decodeTxMeta(txBytes) as any;
              if (meta.kind === 'register') {
                objs.set(
                  sc.newObj,
                  makeBlobObject({
                    objectId: sc.newObj,
                    walrusPackageId: sc.net.walrusPackageId,
                    owner: sc.w1.spec.fundingAddress,
                    blobId: sc.blobId,
                    size: sc.bytes.length,
                    endEpoch: 65,
                  }),
                );
                const wrapped = makeSuccessTxResult(digest, {
                  createdObjectId: sc.newObj,
                  walrusPackageId: sc.net.walrusPackageId,
                });
                executedTxMap.set(digest, wrapped);
                return wrapped;
              }
              certCalls += 1;
              if (certCalls === 1) {
                if (epochFlips) liveEpoch = 51;
                // Numeric MoveAbort without any keyword matching isCertifyCertificateStaleError.
                return makeFailedTxResult("MoveAbort in 1st command, abort code: 3, in '0x1234::system::certify_blob'");
              }
              assert.equal(meta.certEpoch, 51);
              const obj = objs.get(sc.newObj);
              obj.json.certified_epoch = 51;
              obj.owner = { AddressOwner: sc.owner };
              const wrapped = makeSuccessTxResult(digest);
              executedTxMap.set(digest, wrapped);
              return wrapped;
            },
            async waitForTransaction(digest) {
              return executedTxMap.get(digest);
            },
          },
        });

        const res = await migrateCohort(
          sc.makeDeps(chain, {
            retryOptions: {
              maxAttempts: 1,
              fetchImpl: async () => new Response(new Uint8Array(sc.bytes), { status: 200 }),
            },
          }),
        );

        if (epochFlips) {
          assert.equal(res.migrated, 1, 'numeric MoveAbort with live epoch flip must refresh cert and succeed');
          assert.equal(uploadCalls, 2);
          assert.equal(certCalls, 2);
        } else {
          assert.equal(res.failedAfterPayment, 1, 'numeric MoveAbort without epoch flip must fail fast without retrying');
          assert.equal(uploadCalls, 1);
          assert.equal(certCalls, 1);
        }
      }
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('reconcilePending refuses replaying unexpired register/upload_tip txs for opted-out owners while allowing expired cleanup and paid certify replay', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-reconcile-optout-'));
    const store = new RenewalStore(dir);
    try {
      const w1 = makeSigner('w1');
      const w2 = makeSigner('w2');
      const optedOutOwner = normalizeSuiAddress('0x0901');

      const buildPrepared = async (expirationEpoch: number) => {
        const tx = new Transaction();
        tx.setSender(w1.spec.fundingAddress);
        tx.setGasOwner(w1.spec.fundingAddress);
        tx.setGasPayment([]);
        tx.setGasBudget(10_000_000);
        tx.setGasPrice(1_000);
        tx.setExpiration({ Epoch: expirationEpoch });
        const bytes = await tx.build();
        const digest = await Transaction.from(bytes).getDigest();
        return { bytesB64: Buffer.from(bytes).toString('base64'), digest };
      };

      const makeChain = (onExecute: (digest: string) => void) => {
        const executed = new Map<string, any>();
        return makeStubChain({
          network: 'mainnet',
          currentEpoch: 50,
          overrides: {
            async getTransactionOrNull(digest) {
              return executed.get(digest) ?? null;
            },
            async executeTransaction(txBytes) {
              const digest = await Transaction.from(txBytes).getDigest();
              onExecute(digest);
              const wrapped = makeSuccessTxResult(digest);
              executed.set(digest, wrapped);
              return wrapped;
            },
            async waitForTransaction(digest) {
              return executed.get(digest);
            },
          },
        });
      };

      const makeDeps = (runId: string, chain: ChainClient) => ({
        db: makeStubDb(),
        chain,
        store,
        metadataPool: makeStubMetadataPool(),
        signers: new Map([
          [w1.spec.fundingAddress, w1.signer],
          [w2.spec.fundingAddress, w2.signer],
        ]),
        ledger: new AddressBalanceLedger(
          new Set([w1.spec.fundingAddress, w2.spec.fundingAddress]),
          chain,
        ),
        runId,
        runDir: path.join(dir, 'runs', runId),
        renewalEpochs: 15,
        workers: 1,
        chainConcurrency: 1,
        execute: true,
      });

      // Case 1 & 2: Unexpired NOT_FOUND renew.register and renew.upload_tip for an opted-out owner must NOT replay.
      for (const phase of ['renew.register', 'renew.upload_tip'] as const) {
        const runId = `rec-optout-${phase.replace('.', '-')}`;
        store.createOrResumeRun({
          runId,
          network: 'mainnet',
          renewalEpochs: 15,
          maxEndEpoch: null,
          targetCount: 1,
          writersFingerprint: writersFingerprint([w1.spec, w2.spec]),
          writers: [w1.spec, w2.spec],
        });
        const prep = await buildPrepared(55);
        store.appendJournal({
          runId,
          owner: optedOutOwner,
          blobId: `blob-${phase}`,
          phase,
          state: 'prepared',
          digest: prep.digest,
          payload: { digest: prep.digest, sender: w1.spec.fundingAddress, bytes: prep.bytesB64 },
        });
        let replayCount = 0;
        const deps = makeDeps(runId, makeChain(() => { replayCount += 1; }));
        await assert.rejects(
          () => reconcilePending(deps, { optOutOwners: new Set([optedOutOwner]) }),
          (err: unknown) =>
            err instanceof SystemicRunError &&
            err.message.includes(`Refusing to replay unsubmitted unexpired ${phase}`),
        );
        assert.equal(replayCount, 0, `must not replay ${phase} for opted-out owner`);
        assert.equal(store.listPendingPrepared(runId).length, 1, 'pending entry remains untouched until expiry');
      }

      // Case 3: Expired NOT_FOUND renew.register on a failed_after_payment row for an opted-out owner
      // resolves as expired_unsubmitted, and subsequent migrateCohort skips cleanly as opted_out
      // with zero fetch/RPC/register calls even if the source object is missing or numShards changed.
      const expiredRunId = 'rec-optout-expired';
      store.createOrResumeRun({
        runId: expiredRunId,
        network: 'mainnet',
        renewalEpochs: 15,
        maxEndEpoch: null,
        targetCount: 1,
        writersFingerprint: writersFingerprint([w1.spec, w2.spec]),
        writers: [w1.spec, w2.spec],
      });
      store.seedMemory({
        runId: expiredRunId,
        seq: 0,
        owner: optedOutOwner,
        blobId: 'blob-expired-optout',
        vectorEntryIds: ['v-expired-optout'],
        namespace: 'default',
        sourceObjectId: normalizeSuiAddress('0x909'),
        sourceEndEpoch: 52,
        ciphertextSha256: 'abc',
        ciphertextBytes: 16,
        sourceMetadata: {},
        writerAddress: w1.spec.fundingAddress,
      });
      store.markMemoryFailedAfterPayment(
        expiredRunId,
        optedOutOwner,
        'blob-expired-optout',
        'interrupted during prepared register',
      );
      const expiredPrep = await buildPrepared(10);
      store.appendJournal({
        runId: expiredRunId,
        owner: optedOutOwner,
        blobId: 'blob-expired-optout',
        phase: 'renew.register',
        state: 'prepared',
        digest: expiredPrep.digest,
        payload: { digest: expiredPrep.digest, sender: w1.spec.fundingAddress, bytes: expiredPrep.bytesB64 },
      });
      let expiredReplayCount = 0;
      let expiredChainReadCalls = 0;
      const expiredChain = makeStubChain({
        network: 'mainnet',
        currentEpoch: 50,
        overrides: {
          async getTransactionOrNull() {
            return null;
          },
          async getSystemState() {
            expiredChainReadCalls += 1;
            return { epoch: 50, numShards: 2000 };
          },
          async getObject() {
            expiredChainReadCalls += 1;
            throw new Error('must not inspect source object for opted-out unpaid row');
          },
          async executeTransaction() {
            expiredReplayCount += 1;
            throw new Error('must not execute tx for expired opted-out row');
          },
        },
      });
      const expiredDeps = makeDeps(expiredRunId, expiredChain);
      const expiredRes = await reconcilePending(expiredDeps, { optOutOwners: new Set([optedOutOwner]) });
      assert.equal(expiredReplayCount, 0);
      assert.equal(expiredRes.expiredUnsubmitted, 1);
      assert.equal(store.listPendingPrepared(expiredRunId).length, 0);

      const expiredMig = await migrateCohort(expiredDeps, { optOutOwners: new Set([optedOutOwner]) });
      assert.equal(expiredMig.migrated, 0);
      assert.equal(expiredMig.skipped, 1);
      assert.equal(expiredMig.failedAfterPayment, 0);
      assert.equal(expiredMig.stoppedBySystemicError, null);
      assert.equal(expiredChainReadCalls, 0, 'unpaid opted-out failed_after_payment row must skip before fetch/RPC');
      assert.equal(expiredReplayCount, 0);
      const expiredMem = store.listMemories(expiredRunId)[0];
      assert.equal(expiredMem.stage, 'skipped');
      assert.equal(expiredMem.skipReason, 'opted_out');

      // Case 4: Unexpired NOT_FOUND renew.certify_transfer for already-paid blob still replays so paid work isn't stranded.
      const certRunId = 'rec-optout-certify';
      store.createOrResumeRun({
        runId: certRunId,
        network: 'mainnet',
        renewalEpochs: 15,
        maxEndEpoch: null,
        targetCount: 1,
        writersFingerprint: writersFingerprint([w1.spec, w2.spec]),
        writers: [w1.spec, w2.spec],
      });
      const certPrep = await buildPrepared(55);
      store.appendJournal({
        runId: certRunId,
        owner: optedOutOwner,
        blobId: 'blob-cert-optout',
        phase: 'renew.certify_transfer',
        state: 'prepared',
        digest: certPrep.digest,
        payload: { digest: certPrep.digest, sender: w1.spec.fundingAddress, bytes: certPrep.bytesB64 },
      });
      let certReplayCount = 0;
      const certRes = await reconcilePending(
        makeDeps(certRunId, makeChain(() => { certReplayCount += 1; })),
        { optOutOwners: new Set([optedOutOwner]) },
      );
      assert.equal(certReplayCount, 1);
      assert.equal(certRes.replayed, 1);
      assert.equal(store.listPendingPrepared(certRunId).length, 0);
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('refuses standalone upload-relay tip spend on resume for opted-out owners without stranding state', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-optout-no-standalone-tip-'));
    const store = new RenewalStore(dir);
    try {
      const sc = await seedSingleMemoryRun(store, dir, {
        runId: 'optout-no-tip',
        blobNum: 7801n,
        srcHex: '0x781',
        newHex: '0x791',
        seedRegisteredDigest: 'RegDigest781',
      });

      const objs = new Map<string, any>([
        [
          sc.newObj,
          makeBlobObject({
            objectId: sc.newObj,
            walrusPackageId: sc.net.walrusPackageId,
            owner: sc.w1.spec.fundingAddress,
            blobId: sc.blobId,
            size: sc.bytes.length,
            endEpoch: 65,
          }),
        ],
      ]);

      let standaloneTipBuilt = 0;
      let executeCalls = 0;
      const fakeWalrus: any = {
        sendUploadRelayTip: () => () => {
          standaloneTipBuilt += 1;
          throw new Error('Must not build standalone upload tip for opted-out owner');
        },
        writeBlobToUploadRelay: async () => {
          const err: any = new Error('Upload relay rejected tip: HTTP 400 invalid tip');
          err.status = 400;
          throw err;
        },
      };

      const chain = makeStubChain({
        network: 'mainnet',
        currentEpoch: 50,
        overrides: {
          sui: makeOfflineResolveSuiClient(new Map()) as any,
          getWalrusClient: () => fakeWalrus,
          async getObject(id) {
            return objs.get(id);
          },
          async fetchBlobMetadata() {
            return {};
          },
          async executeTransaction() {
            executeCalls += 1;
            throw new Error('Must not execute any transaction for opted-out standalone tip');
          },
        },
      });

      const res = await migrateCohort(
        sc.makeDeps(chain, {
          retryOptions: {
            maxAttempts: 1,
            fetchImpl: async () => new Response(new Uint8Array(sc.bytes), { status: 200 }),
          },
        }),
        { optOutOwners: new Set([sc.owner]) },
      );

      assert.equal(standaloneTipBuilt, 0, 'must not build standalone upload-relay tip PTB for opted-out owner');
      assert.equal(executeCalls, 0, 'must not submit any on-chain tx for opted-out owner');
      assert.equal(res.migrated, 0);
      assert.equal(res.skipped, 0, 'already-paid registered blob must not be silently marked skipped');
      assert.equal(res.failedAfterPayment, 1);
      const mem = store.listMemories('optout-no-tip')[0];
      assert.equal(mem.stage, 'failed_after_payment');
      assert.match(mem.lastError ?? '', /Refusing standalone upload-relay tip spend for opted-out owner/);
      assert.equal(
        store.getJournalEntries('optout-no-tip', sc.owner, sc.blobId, 'renew.upload_tip').length,
        0,
      );
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('scrubs credentials and custom secrets from persisted SQLite errors, report.json, and skips.json', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-scrub-persisted-'));
    const store = new RenewalStore(dir);
    try {
      const w1 = makeSigner('w1');
      const w2 = makeSigner('w2');
      const owner = normalizeSuiAddress('0x0a11');
      const runId = 'scrub-audit-1';
      const runDir = path.join(dir, 'runs', runId);
      const dbPass = 'UltraSecretDbPass99!';
      const rawUrl = `postgresql://admin:${dbPass}@db.example.com:5432/memwal?password=${dbPass}`;
      const rawBearer = 'Bearer tok_live_SuperSecretToken123456';
      const rawPrivKey = 'suiprivkey1qpzry9x8gf2tvdw0s3jn54khce6mua7l';
      const customScrub = (text: string) => scrubCredentials(text, [dbPass]);

      store.createOrResumeRun({
        runId,
        network: 'mainnet',
        renewalEpochs: 15,
        maxEndEpoch: null,
        targetCount: 2,
        writersFingerprint: writersFingerprint([w1.spec, w2.spec]),
        writers: [w1.spec, w2.spec],
      });

      // 1. SQLite runs.last_error, memories.last_error, phase_timings.detail_json, and skips.detail_json scrub credentials by default.
      store.markRunStatus(runId, 'failed', `connect failed ${rawUrl} ${rawBearer} ${rawPrivKey}`);
      const storedRun = store.getRun(runId)!;
      assert.ok(storedRun.lastError);
      assert.equal(storedRun.lastError.includes(dbPass), false);
      assert.equal(storedRun.lastError.includes(rawBearer), false);
      assert.equal(storedRun.lastError.includes(rawPrivKey), false);

      store.recordPhaseTiming({
        runId,
        phase: 'migrate',
        startedAt: new Date().toISOString(),
        endedAt: new Date().toISOString(),
        durationMs: 10,
        itemsProcessed: 0,
        detail: { stoppedBySystemicError: `failed on ${rawUrl} ${rawBearer} ${rawPrivKey}` },
      });
      const storedTiming = store.listPhaseTimings(runId)[0];
      assert.equal(JSON.stringify(storedTiming.detail).includes(dbPass), false);
      assert.equal(JSON.stringify(storedTiming.detail).includes(rawBearer), false);
      assert.equal(JSON.stringify(storedTiming.detail).includes(rawPrivKey), false);

      store.seedMemory({
        runId,
        seq: 0,
        owner,
        blobId: 'blob-scrub-1',
        vectorEntryIds: ['v-scrub-1'],
        namespace: 'default',
        sourceObjectId: normalizeSuiAddress('0x101'),
        sourceEndEpoch: 52,
        ciphertextSha256: 'abc',
        ciphertextBytes: 16,
        sourceMetadata: {},
        writerAddress: w1.spec.fundingAddress,
      });
      store.recordMemoryError(runId, owner, 'blob-scrub-1', `error ${rawUrl} ${rawBearer}`);
      const recErr = store.listMemories(runId)[0].lastError ?? '';
      assert.equal(recErr.includes(dbPass), false);
      assert.equal(recErr.includes(rawBearer), false);

      store.markMemoryFailedAfterPayment(runId, owner, 'blob-scrub-1', `post-pay ${rawPrivKey}`);
      const memErr = store.listMemories(runId)[0].lastError ?? '';
      assert.equal(memErr.includes(rawPrivKey), false);

      store.seedMemory({
        runId,
        seq: 1,
        owner,
        blobId: 'blob-scrub-skip',
        vectorEntryIds: ['v-scrub-skip'],
        namespace: 'default',
        sourceObjectId: normalizeSuiAddress('0x102'),
        sourceEndEpoch: 52,
        ciphertextSha256: 'def',
        ciphertextBytes: 16,
        sourceMetadata: {},
        writerAddress: w1.spec.fundingAddress,
      });
      store.markMemorySkipped(
        runId,
        owner,
        'blob-scrub-skip',
        'source_error',
        `skip error ${rawUrl} ${rawBearer}`,
        ['v-scrub-skip'],
        { detailError: `${rawUrl} ${rawPrivKey}` },
      );
      const skippedMem = store.listMemories(runId).find((m) => m.blobId === 'blob-scrub-skip')!;
      assert.equal((skippedMem.lastError ?? '').includes(dbPass), false);
      assert.equal((skippedMem.lastError ?? '').includes(rawBearer), false);

      // Verify aborted_before_submit journal payload scrubs signing errors containing credentials/secrets.
      const abortSc = await seedSingleMemoryRun(store, dir, {
        runId: 'scrub-abort-journal',
        blobNum: 7899n,
        srcHex: '0x798',
        newHex: '0x799',
      });
      const failingSigners = new Map(abortSc.makeDeps(makeStubChain({ network: 'mainnet' })).signers);
      failingSigners.set(abortSc.w1.spec.fundingAddress, {
        toSuiAddress: () => abortSc.w1.spec.fundingAddress,
        signTransaction: async () => {
          throw new Error(`signer failed with ${rawUrl} raw=${dbPass} ${rawPrivKey}`);
        },
      } as any);
      const abortObjs = new Map<string, any>([
        [
          abortSc.srcObj,
          makeBlobObject({
            objectId: abortSc.srcObj,
            walrusPackageId: abortSc.net.walrusPackageId,
            owner: abortSc.owner,
            blobId: abortSc.blobId,
            size: abortSc.bytes.length,
            endEpoch: 52,
            certifiedEpoch: 40,
          }),
        ],
      ]);
      const abortChain = makeStubChain({
        network: 'mainnet',
        currentEpoch: 50,
        overrides: {
          sui: makeOfflineResolveSuiClient(new Map()) as any,
          getWalrusClient: () =>
            ({
              sendUploadRelayTip: () => () => {},
              registerBlob: () => (t: Transaction) =>
                t.moveCall({ target: '0x2::mock_walrus::register', arguments: [t.pure.string('{}')] }),
            }) as any,
          async getObject(id) {
            return abortObjs.get(id);
          },
          async fetchBlobMetadata() {
            return {};
          },
        },
      });
      const abortRes = await migrateCohort({
        ...abortSc.makeDeps(abortChain, {
          signers: failingSigners,
          retryOptions: {
            maxAttempts: 1,
            fetchImpl: async () => new Response(new Uint8Array(abortSc.bytes), { status: 200 }),
          },
        }),
        scrub: customScrub,
      });
      assert.ok(abortRes.stoppedBySystemicError);
      assert.match(abortRes.stoppedBySystemicError, /signer failed/);
      assert.equal(abortRes.stoppedBySystemicError.includes(dbPass), false);
      assert.equal(abortRes.stoppedBySystemicError.includes(rawPrivKey), false);
      const abortedJournal = store.getJournalEntries(
        'scrub-abort-journal',
        abortSc.owner,
        abortSc.blobId,
        'renew.register',
        'aborted_before_submit',
      );
      assert.equal(abortedJournal.length, 1);
      const abortedPayloadText = JSON.stringify(abortedJournal[0].payload);
      assert.equal(abortedPayloadText.includes(dbPass), false);
      assert.equal(abortedPayloadText.includes(rawPrivKey), false);
      assert.ok(abortedPayloadText.includes('[REDACTED]'));

      // Mark one migrated memory whose chain audit throws an error containing both a credential URL and raw password.
      store.markMemoryMigrated({
        runId,
        owner,
        blobId: 'blob-scrub-1',
        newObjectId: normalizeSuiAddress('0x201'),
        newEndEpoch: 67,
        registerDigest: 'RegScrub1',
        certifyDigest: 'CertScrub1',
        registerGasMist: '100',
        certifyGasMist: '100',
        suiTipMist: '0',
        walCostFrost: '1000',
      });

      // Record a skip whose detail contains a raw secret token (without URL syntax) to verify customScrub on skips.json.
      store.recordSkip({
        runId,
        vectorEntryId: 'v-skip-1',
        owner,
        blobId: 'blob-skip-1',
        reason: 'aggregator_error',
        detail: { message: `failed with token ${dbPass} and ${rawUrl}` },
      });
      const storedSkip = store.listSkips(runId)[0];
      assert.equal(JSON.stringify(storedSkip.detail).includes(rawUrl), false);

      const db = makeStubDb([], new Set(), {
        async fetchEntriesByIds() {
          return [
            {
              id: 'v-scrub-1',
              owner,
              blob_id: 'blob-scrub-1',
              namespace: 'default',
              end_epoch: 67,
              expires_at: new Date().toISOString(),
              expiry_synced_at: new Date().toISOString(),
              created_at: new Date().toISOString(),
            },
          ];
        },
      });
      const chain = makeStubChain({
        network: 'mainnet',
        currentEpoch: 50,
        overrides: {
          async getObject() {
            throw new Error(`RPC failed for ${rawUrl} password=${dbPass} ${rawBearer} ${rawPrivKey}`);
          },
        },
      });

      const report = await verifyRun({
        db,
        chain,
        store,
        runId,
        runDir,
        scrub: customScrub,
      });

      assert.equal(report.passed, false);
      assert.equal(report.chainAudit.failures.length, 1);
      const reportRaw = await readFile(path.join(runDir, 'report.json'), 'utf8');
      const skipsRaw = await readFile(path.join(runDir, 'skips.json'), 'utf8');
      for (const secret of [dbPass, rawUrl, rawBearer, rawPrivKey]) {
        assert.equal(report.chainAudit.failures[0].error.includes(secret), false, `in-memory report leaked ${secret}`);
        assert.equal(reportRaw.includes(secret), false, `report.json leaked ${secret}`);
        assert.equal(skipsRaw.includes(secret), false, `skips.json leaked ${secret}`);
      }
      assert.ok(reportRaw.includes('[REDACTED]'));
      assert.ok(skipsRaw.includes('[REDACTED]'));
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });
});
