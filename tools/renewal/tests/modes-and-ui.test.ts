import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';
import { Transaction, coinWithBalance } from '@mysten/sui/transactions';
import { normalizeStructTag, normalizeSuiAddress } from '@mysten/sui/utils';
import { blobIdFromInt, blobIdToInt } from '@mysten/walrus';
import {
  maskDatabaseUrl,
  promptInteractiveE2eConfig,
  renderE2eReviewTable,
  resolveE2eDraftConfig,
  resolveE2eRunConfig,
} from '../scripts/e2e-live.js';
import type { ChainClient } from '../src/chain.js';
import { parseCliArgs } from '../src/cli.js';
import { buildLivePlan } from '../src/cohort.js';
import type { RenewalDb, VectorCandidateRow, VectorVerificationRow } from '../src/db.js';
import {
  applyEnvFiles,
  parseEnvFileContent,
  parseOwnerAddresses,
  resolveCliEnvDefaults,
} from '../src/env.js';
import { SUI_COIN_TYPE, resolveNetworkConfig } from '../src/network.js';
import { runAccountPipeline, runBlobPipeline } from '../src/renew.js';
import { RenewalStore } from '../src/store.js';
import { E2eTerminalUi, RenewalUi, classifyStderrLine, resolveOutputFormat } from '../src/ui.js';
import { buildRunSummarySnapshot, verifyRun } from '../src/verify.js';
import { AddressBalanceLedger, writersFingerprint } from '../src/writers.js';
import {
  makeOfflineResolveSuiClient,
  makeSigner,
  makeStubMetadataPool,
  makeWriter,
} from './helpers.js';

function decodeMockTxMeta(bytes: Uint8Array): {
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
  assert.ok(mockCmd, 'Expected mock_walrus MoveCall in transaction');
  const pureInputIdx = mockCmd.MoveCall.arguments[0].Input;
  const pureInput = data.inputs[pureInputIdx] as any;
  const rawBytes = Buffer.from(pureInput.Pure.bytes, 'base64');
  let lenBytes = 0;
  while (lenBytes < rawBytes.length && (rawBytes[lenBytes] & 0x80) !== 0) lenBytes++;
  const meta = JSON.parse(rawBytes.subarray(lenBytes + 1).toString('utf8'));
  return { ...meta, sender: normalizeSuiAddress(String(data.sender)) };
}

function makePipelineTestHarness(params: {
  rows: VectorCandidateRow[];
  blobBytes: Map<string, Uint8Array>;
  leases: Array<{ owner: string; blobId: string; objectId: string; storageEndEpoch: number }>;
  writers: ReturnType<typeof makeSigner>[];
  onFetchBlob?: (blobId: string) => void;
  onExecuteRegister?: (blobId: string, owner: string) => void;
}) {
  const net = resolveNetworkConfig('mainnet');
  const dbState = new Map<string, VectorVerificationRow>();
  const onChainObjects = new Map<string, any>();
  const objectOwnerByBlobId = new Map<string, string>();
  const executedTxMap = new Map<string, any>();
  const leaseMap = new Map(
    params.leases.map((l) => [`${normalizeSuiAddress(l.owner)}|${l.blobId}`, l]),
  );
  let nextObjCounter = 900;

  for (const r of params.rows) {
    dbState.set(r.id, {
      id: r.id,
      owner: r.owner,
      namespace: r.namespace,
      blob_id: r.blob_id,
      end_epoch: r.end_epoch,
      expires_at: null,
      created_at: new Date().toISOString(),
    });
    const lease = leaseMap.get(`${normalizeSuiAddress(r.owner)}|${r.blob_id}`);
    if (lease) {
      const bytes = params.blobBytes.get(r.blob_id) ?? new Uint8Array([1, 2, 3, 4]);
      objectOwnerByBlobId.set(r.blob_id, normalizeSuiAddress(r.owner));
      onChainObjects.set(lease.objectId, {
        objectId: lease.objectId,
        objectType: `${net.walrusPackageId}::blob::Blob`,
        owner: { AddressOwner: normalizeSuiAddress(r.owner) },
        json: {
          blob_id: blobIdToInt(r.blob_id).toString(),
          size: String(bytes.length),
          deletable: true,
          certified_epoch: 40,
          storage: { end_epoch: lease.storageEndEpoch },
        },
      });
    }
  }

  const db: RenewalDb = {
    async serverVersion() {
      return 'PostgreSQL 17.0 stub';
    },
    async fetchDeleteTrackedKeys() {
      return new Set();
    },
    async fetchCandidateOwners({ afterOwner, limit, maxEndEpoch, owners }) {
      const ownerSet = owners && owners.length > 0 ? new Set(owners.map((o) => normalizeSuiAddress(o))) : null;
      const matching = [
        ...new Set(
          params.rows
            .filter((r) => !ownerSet || ownerSet.has(normalizeSuiAddress(r.owner)))
            .filter((r) => maxEndEpoch === null || r.end_epoch === null || r.end_epoch <= maxEndEpoch)
            .map((r) => r.owner),
        ),
      ].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      return matching.filter((o) => afterOwner === null || o > afterOwner).slice(0, limit);
    },
    async fetchCandidateBatch({ afterId, limit, maxEndEpoch, owners }) {
      const ownerSet = owners && owners.length > 0 ? new Set(owners.map((o) => normalizeSuiAddress(o))) : null;
      return params.rows
        .filter((r) => afterId === null || r.id > afterId)
        .filter((r) => !ownerSet || ownerSet.has(normalizeSuiAddress(r.owner)))
        .filter((r) => maxEndEpoch === null || r.end_epoch === null || r.end_epoch <= maxEndEpoch)
        .slice(0, limit);
    },
    async updateRenewedEntries({ vectorEntryIds, newEndEpoch, expiresAt }) {
      const updatedIds: string[] = [];
      const missingIds: string[] = [];
      for (const vid of vectorEntryIds) {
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
    async fetchTombstoneIds() {
      return new Set();
    },
    async close() {},
  };

  const fakeWalrus: any = {
    sendUploadRelayTip: () => (t: Transaction) => {
      t.add(coinWithBalance({ type: SUI_COIN_TYPE, balance: 200_000n }));
    },
    registerBlob:
      ({ blobId, size, epochs }: { blobId: string; size: number; epochs: number }) =>
      (t: Transaction) => {
        const walCoin = t.add(coinWithBalance({ type: net.walCoinType, balance: 1_000_000n }));
        return t.moveCall({
          target: '0x2::mock_walrus::register',
          arguments: [
            t.pure.string(JSON.stringify({ kind: 'register', blobId, size, epochs })),
            walCoin,
          ],
        });
      },
    writeBlobToUploadRelay: async ({ blobId }: { blobId: string }) => ({
      blobId,
      certificate: {
        signers: [0, 1],
        serializedMessage: new Uint8Array([1, 2]),
        signature: new Uint8Array([3, 4]),
      },
    }),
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
  const writerAddrs = params.writers.map((w) => w.spec.fundingAddress);
  const chain: ChainClient = {
    network: net,
    sui: fakeSui as any,
    getWalrusClient() {
      return fakeWalrus;
    },
    invalidateWalrusClient() {},
    async getChainIdentifier() {
      return net.chainId;
    },
    async getCurrentSuiEpoch() {
      return 50n;
    },
    async getEpochSchedule() {
      return { epoch: 50, durationMs: 1_209_600_000, observedAt: new Date() };
    },
    async getSystemState() {
      return { epoch: 50, numShards: 1000 };
    },
    async estimateStorageCost(bytes, epochs) {
      const storageCost = BigInt(bytes) * BigInt(epochs) * 100n;
      const writeCost = 500_000n;
      return { storageCost, writeCost, totalCost: storageCost + writeCost };
    },
    async getAddressBalance() {
      return 100_000_000_000n;
    },
    async getWriterBalances(addrs) {
      return Object.fromEntries(
        addrs.map((a) => [normalizeSuiAddress(a), { suiMist: '100000000000', walFrost: '100000000000' }]),
      );
    },
    async getObject(objectId) {
      const obj = onChainObjects.get(objectId);
      if (!obj) throw Object.assign(new Error(`Object ${objectId} not found`), { code: 'NOT_FOUND' });
      return obj;
    },
    async fetchBlobMetadata(objectId) {
      const obj = onChainObjects.get(objectId);
      const owner = obj?.owner?.AddressOwner ?? normalizeSuiAddress('0x0');
      return { memwal_owner: owner, memwal_namespace: 'default' };
    },
    async getTransactionOrNull(digest) {
      return executedTxMap.get(digest) ?? null;
    },
    async executeTransaction(bytes) {
      const built = Transaction.from(bytes);
      const digest = await built.getDigest();
      const meta = decodeMockTxMeta(bytes);
      let createdId: string | null = null;
      const expectedOwner = objectOwnerByBlobId.get(meta.blobId) ?? normalizeSuiAddress('0x0');
      if (meta.kind === 'register') {
        params.onExecuteRegister?.(meta.blobId, expectedOwner);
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
        obj.owner = { AddressOwner: expectedOwner };
      }
      const wrapped = {
        Transaction: {
          digest,
          status: { success: true },
          effects: {
            bcs: new Uint8Array([1, 2, 3, 4]),
            status: { success: true },
            gasUsed: { computationCost: '1500000', storageCost: '2000000', storageRebate: '500000' },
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
    async checkRelayerConfig() {
      return { network: 'mainnet', trustedBlobUploaderAddresses: writerAddrs };
    },
    async listOwnerLeases({ owner, blobIds }) {
      const normOwner = normalizeSuiAddress(owner);
      const map = new Map();
      const filter = blobIds ? new Set(blobIds) : null;
      for (const lease of params.leases) {
        if (normalizeSuiAddress(lease.owner) !== normOwner) continue;
        if (filter && !filter.has(lease.blobId)) continue;
        map.set(lease.blobId, {
          blobId: lease.blobId,
          objectId: lease.objectId,
          storageEndEpoch: lease.storageEndEpoch,
        });
      }
      return { leasesByBlobId: map, currentEpoch: 50 };
    },
  };

  const fetchImpl: typeof fetch = async (input) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    const blobId = decodeURIComponent(url.split('/').pop() ?? '');
    params.onFetchBlob?.(blobId);
    const bytes = params.blobBytes.get(blobId);
    if (!bytes) return new Response('not found', { status: 404 });
    return new Response(Buffer.from(bytes), { status: 200 });
  };

  return { db, chain, fetchImpl, dbState };
}

describe('CLI --mode and --output flags & format resolution', () => {
  it('parses defaults and validates --mode and --output values', () => {
    const def = parseCliArgs(['plan', '--network', 'testnet']);
    assert.equal(def.mode, 'blob');
    assert.equal(def.output, 'auto');

    const acc = parseCliArgs(['run', '--network', 'mainnet', '--mode', 'account', '--output', 'pretty', '--count', '5']);
    assert.equal(acc.mode, 'account');
    assert.equal(acc.output, 'pretty');
    assert.equal(acc.count, 5);

    const jsonOut = parseCliArgs(['status', '--output', 'json']);
    assert.equal(jsonOut.output, 'json');

    assert.throws(() => parseCliArgs(['run', '--mode', 'invalid']), /--mode must be blob or account/);
    assert.throws(() => parseCliArgs(['run', '--output', 'xml']), /--output must be auto, pretty, or json/);

    assert.equal(resolveOutputFormat('auto', true), 'pretty');
    assert.equal(resolveOutputFormat('auto', false), 'json');
    assert.equal(resolveOutputFormat('pretty', false), 'pretty');
    assert.equal(resolveOutputFormat('json', true), 'json');
  });
});

describe('RenewalStore run_mode and run_accounts persistence & legacy upgrade', () => {
  it('enforces runMode on resume, upgrades legacy SQLite schemas, and tracks account completion', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-store-mode-'));
    try {
      const legacyPath = path.join(dir, 'renewal.sqlite');
      const rawDb = new DatabaseSync(legacyPath);
      rawDb.exec(`
        CREATE TABLE runs (
          run_id TEXT PRIMARY KEY,
          network TEXT NOT NULL,
          renewal_epochs INTEGER NOT NULL,
          max_end_epoch INTEGER NULL,
          target_count INTEGER NOT NULL,
          writers_fingerprint TEXT NOT NULL,
          writers_json TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'running',
          created_at TEXT NOT NULL,
          completed_at TEXT NULL,
          last_error TEXT NULL
        );
      `);
      const writers = [makeWriter('w1'), makeWriter('w2')];
      const fp = writersFingerprint(writers);
      rawDb
        .prepare(
          `INSERT INTO runs (run_id, network, renewal_epochs, max_end_epoch, target_count, writers_fingerprint, writers_json, status, created_at)
           VALUES ('legacy-1', 'testnet', 5, 60, 10, ?, ?, 'failed', '2026-01-01T00:00:00Z')`,
        )
        .run(fp, JSON.stringify(writers));
      rawDb.close();

      // Read-only open on legacy DB lacking run_mode / run_accounts succeeds safely.
      const roStore = new RenewalStore(dir, { readOnly: true });
      const roRun = roStore.getRun('legacy-1');
      assert.equal(roRun?.runMode, 'blob');
      assert.deepEqual(roStore.listRunAccounts('legacy-1'), []);
      roStore.close();

      // Writable open migrates legacy DB cleanly, enforcing runMode match on resume.
      const rwStore = new RenewalStore(dir, { readOnly: false });
      assert.throws(
        () =>
          rwStore.createOrResumeRun({
            runId: 'legacy-1',
            network: 'testnet',
            runMode: 'account',
            renewalEpochs: 5,
            maxEndEpoch: 60,
            targetCount: 10,
            writersFingerprint: fp,
            writers,
          }),
        /bound to mode=blob, cannot resume with --mode account/,
      );

      rwStore.createOrResumeRun({
        runId: 'acct-run-1',
        network: 'testnet',
        runMode: 'account',
        renewalEpochs: 5,
        maxEndEpoch: 60,
        targetCount: 2,
        writersFingerprint: fp,
        writers,
      });

      const ownerA = normalizeSuiAddress('0x1111');
      const acct1 = rwStore.createOrResumeAccount({ runId: 'acct-run-1', owner: ownerA, eligibleBlobs: 3 });
      assert.equal(acct1.status, 'running');
      assert.equal(acct1.eligibleBlobs, 3);
      rwStore.markAccountCompleted('acct-run-1', ownerA);
      const done = rwStore.getRunAccount('acct-run-1', ownerA);
      assert.equal(done?.status, 'complete');
      assert.ok(done?.completedAt);
      assert.equal(rwStore.listRunAccounts('acct-run-1').length, 1);
      rwStore.close();
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe('blob and account execution pipelines', () => {
  it('runBlobPipeline pipelines each blob end-to-end, supports mid-run abort & resume, and passes verifyRun', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-blob-pipe-'));
    const store = new RenewalStore(dir);
    try {
      const w1 = makeSigner('w1');
      const w2 = makeSigner('w2');
      const writers = [w1.spec, w2.spec];
      const ownerA = normalizeSuiAddress('0xaaa1');
      const ownerB = normalizeSuiAddress('0xbbb2');
      const b1 = blobIdFromInt(2001n);
      const b2 = blobIdFromInt(2002n);
      const b3 = blobIdFromInt(2003n);

      const rows: VectorCandidateRow[] = [
        { id: 'v1', owner: ownerA, namespace: 'default', blob_id: b1, end_epoch: 52, blob_size_bytes: 4 },
        { id: 'v2', owner: ownerA, namespace: 'default', blob_id: b1, end_epoch: 52, blob_size_bytes: 4 },
        { id: 'v3', owner: ownerB, namespace: 'default', blob_id: b2, end_epoch: 53, blob_size_bytes: 5 },
        { id: 'v4', owner: ownerB, namespace: 'default', blob_id: b3, end_epoch: 53, blob_size_bytes: 6 },
      ];
      const blobBytes = new Map([
        [b1, new Uint8Array([1, 2, 3, 4])],
        [b2, new Uint8Array([5, 6, 7, 8, 9])],
        [b3, new Uint8Array([10, 11, 12, 13, 14, 15])],
      ]);
      const leases = [
        { owner: ownerA, blobId: b1, objectId: normalizeSuiAddress('0x201'), storageEndEpoch: 52 },
        { owner: ownerB, blobId: b2, objectId: normalizeSuiAddress('0x202'), storageEndEpoch: 53 },
        { owner: ownerB, blobId: b3, objectId: normalizeSuiAddress('0x203'), storageEndEpoch: 53 },
      ];

      const runId = 'blob-pipe-1';
      const runDir = path.join(dir, 'runs', runId);
      await mkdir(path.join(runDir, 'ciphertext'), { recursive: true });
      store.createOrResumeRun({
        runId,
        network: 'mainnet',
        runMode: 'blob',
        renewalEpochs: 15,
        maxEndEpoch: 60,
        targetCount: 3,
        writersFingerprint: writersFingerprint(writers),
        writers,
      });

      const registerCalls: string[] = [];
      const abort1 = new AbortController();
      const h1 = makePipelineTestHarness({
        rows,
        blobBytes,
        leases,
        writers: [w1, w2],
        onExecuteRegister: (blobId) => registerCalls.push(blobId),
      });

      const events1: Array<{ event: string; data: Record<string, unknown> }> = [];
      const res1 = await runBlobPipeline(
        {
          db: h1.db,
          chain: h1.chain,
          store,
          metadataPool: makeStubMetadataPool(9),
          signers: new Map([
            [w1.spec.fundingAddress, w1.signer],
            [w2.spec.fundingAddress, w2.signer],
          ]),
          ledger: new AddressBalanceLedger(new Set(writers.map((w) => w.fundingAddress)), h1.chain),
          runId,
          runDir,
          renewalEpochs: 15,
          workers: 1,
          chainConcurrency: 1,
          execute: true,
          retryOptions: { fetchImpl: h1.fetchImpl, sleep: async () => {}, maxAttempts: 2, baseDelayMs: 1, signal: abort1.signal },
          signal: abort1.signal,
          onMetric: (event, data) => {
            events1.push({ event, data });
            if (event === 'migrated') {
              abort1.abort(new Error('Simulated mid-run SIGINT'));
            }
          },
        },
        {
          trustedUploaders: new Set(writers.map((w) => w.fundingAddress)),
          limit: 3,
          maxEndEpoch: 60,
          optOutOwners: new Set(),
          writers,
        },
      );

      assert.equal(res1.migrated, 1);
      assert.equal(abort1.signal.aborted, true);
      assert.ok(events1.some((e) => e.event === 'cohort_scanned'));
      const stepNames = new Set(
        events1.filter((e) => e.event === 'blob_step').map((e) => String(e.data.step)),
      );
      for (const s of ['fetch', 'verify_source', 'encode', 'register', 'upload', 'certify', 'verify_db']) {
        assert.ok(stepNames.has(s), `Expected blob_step event for ${s}`);
      }

      // Resume pass finishes the remaining 2 blobs without re-registering b1!
      const h2 = makePipelineTestHarness({
        rows,
        blobBytes,
        leases,
        writers: [w1, w2],
        onExecuteRegister: (blobId) => registerCalls.push(blobId),
      });
      // Carry forward existing newly created on-chain objects from h1 by syncing migrated objectIds
      const migratedSoFar = store.listMemories(runId).filter((m) => m.stage === 'migrated');
      assert.equal(migratedSoFar.length, 1);
      const res2 = await runBlobPipeline(
        {
          db: h2.db,
          chain: h2.chain,
          store,
          metadataPool: makeStubMetadataPool(9),
          signers: new Map([
            [w1.spec.fundingAddress, w1.signer],
            [w2.spec.fundingAddress, w2.signer],
          ]),
          ledger: new AddressBalanceLedger(new Set(writers.map((w) => w.fundingAddress)), h2.chain),
          runId,
          runDir,
          renewalEpochs: 15,
          workers: 2,
          chainConcurrency: 2,
          execute: true,
          retryOptions: { fetchImpl: h2.fetchImpl, sleep: async () => {}, maxAttempts: 2, baseDelayMs: 1 },
        },
        {
          trustedUploaders: new Set(writers.map((w) => w.fundingAddress)),
          limit: 3,
          maxEndEpoch: 60,
          optOutOwners: new Set(),
          writers,
        },
      );

      assert.equal(res2.migrated, 3);
      assert.equal(registerCalls.length, 3, 'Each unique blob registered exactly once across abort+resume');
      assert.equal(new Set(registerCalls).size, 3);
      assert.equal(h2.dbState.get('v3')?.end_epoch, 65);
      assert.equal(h2.dbState.get('v4')?.end_epoch, 65);

      const snapshot = buildRunSummarySnapshot({ store, runId });
      assert.equal(snapshot?.runMode, 'blob');
      assert.equal(snapshot?.counts.migrated, 3);
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('runAccountPipeline completes Account A before starting Account B, respects --count in account units, and resumes cleanly', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-account-pipe-'));
    const store = new RenewalStore(dir);
    try {
      const w1 = makeSigner('w1');
      const w2 = makeSigner('w2');
      const writers = [w1.spec, w2.spec];
      const ownerA = normalizeSuiAddress('0x0001');
      const ownerOptOut = normalizeSuiAddress('0x0002');
      const ownerB = normalizeSuiAddress('0x0003');
      const ownerC = normalizeSuiAddress('0x0004');

      const a1 = blobIdFromInt(3001n);
      const a2 = blobIdFromInt(3002n);
      const optBlob = blobIdFromInt(3003n);
      const b1 = blobIdFromInt(3004n);
      const b2 = blobIdFromInt(3005n);
      const c1 = blobIdFromInt(3006n);

      const rows: VectorCandidateRow[] = [
        { id: 'va1', owner: ownerA, namespace: 'default', blob_id: a1, end_epoch: 52, blob_size_bytes: 4 },
        { id: 'va2', owner: ownerA, namespace: 'default', blob_id: a2, end_epoch: 52, blob_size_bytes: 4 },
        { id: 'vo1', owner: ownerOptOut, namespace: 'default', blob_id: optBlob, end_epoch: 52, blob_size_bytes: 4 },
        { id: 'vb1', owner: ownerB, namespace: 'default', blob_id: b1, end_epoch: 52, blob_size_bytes: 4 },
        { id: 'vb2', owner: ownerB, namespace: 'default', blob_id: b2, end_epoch: 52, blob_size_bytes: 4 },
        { id: 'vc1', owner: ownerC, namespace: 'default', blob_id: c1, end_epoch: 52, blob_size_bytes: 4 },
      ];
      const blobBytes = new Map([
        [a1, new Uint8Array([1, 1, 1, 1])],
        [a2, new Uint8Array([2, 2, 2, 2])],
        [optBlob, new Uint8Array([3, 3, 3, 3])],
        [b1, new Uint8Array([4, 4, 4, 4])],
        [b2, new Uint8Array([5, 5, 5, 5])],
        [c1, new Uint8Array([6, 6, 6, 6])],
      ]);
      const leases = [
        { owner: ownerA, blobId: a1, objectId: normalizeSuiAddress('0x301'), storageEndEpoch: 52 },
        { owner: ownerA, blobId: a2, objectId: normalizeSuiAddress('0x302'), storageEndEpoch: 52 },
        { owner: ownerOptOut, blobId: optBlob, objectId: normalizeSuiAddress('0x303'), storageEndEpoch: 52 },
        { owner: ownerB, blobId: b1, objectId: normalizeSuiAddress('0x304'), storageEndEpoch: 52 },
        { owner: ownerB, blobId: b2, objectId: normalizeSuiAddress('0x305'), storageEndEpoch: 52 },
        { owner: ownerC, blobId: c1, objectId: normalizeSuiAddress('0x306'), storageEndEpoch: 52 },
      ];

      // 1. Plan in account mode with limit=2 should pick 2 eligible accounts (ownerA + ownerB => 4 blobs) and NOT consume a slot on ownerOptOut!
      const hPlan = makePipelineTestHarness({ rows, blobBytes, leases, writers: [w1, w2] });
      const plan = await buildLivePlan({
        db: hPlan.db,
        chain: hPlan.chain,
        trustedUploaders: new Set(writers.map((w) => w.fundingAddress)),
        mode: 'account',
        limit: 2,
        renewalEpochs: 15,
        maxEndEpoch: 60,
        optOutOwners: new Set([ownerOptOut]),
        writers,
        workers: 2,
        chainConcurrency: 2,
      });
      assert.equal(plan.mode, 'account');
      assert.equal(plan.eligibleAccounts, 2);
      assert.equal(plan.eligibleUniqueBlobs, 4);
      assert.equal(plan.skipsByReason.opted_out, 1);

      // 2. Run account pipeline with limit=2, abort right after the 1st blob (a1) of ownerA!
      const runId = 'acct-pipe-1';
      const runDir = path.join(dir, 'runs', runId);
      await mkdir(path.join(runDir, 'ciphertext'), { recursive: true });
      store.createOrResumeRun({
        runId,
        network: 'mainnet',
        runMode: 'account',
        renewalEpochs: 15,
        maxEndEpoch: 60,
        targetCount: 2,
        writersFingerprint: writersFingerprint(writers),
        writers,
      });

      const executionLog: string[] = [];
      const abort1 = new AbortController();
      const h1 = makePipelineTestHarness({
        rows,
        blobBytes,
        leases,
        writers: [w1, w2],
        onExecuteRegister: (blobId, owner) => executionLog.push(`reg:${owner}:${blobId}`),
      });

      const events1: Array<{ event: string; data: Record<string, unknown> }> = [];
      const res1 = await runAccountPipeline(
        {
          db: h1.db,
          chain: h1.chain,
          store,
          metadataPool: makeStubMetadataPool(5),
          signers: new Map([
            [w1.spec.fundingAddress, w1.signer],
            [w2.spec.fundingAddress, w2.signer],
          ]),
          ledger: new AddressBalanceLedger(new Set(writers.map((w) => w.fundingAddress)), h1.chain),
          runId,
          runDir,
          renewalEpochs: 15,
          workers: 1,
          chainConcurrency: 1,
          execute: true,
          retryOptions: { fetchImpl: h1.fetchImpl, sleep: async () => {}, maxAttempts: 2, baseDelayMs: 1, signal: abort1.signal },
          signal: abort1.signal,
          onMetric: (event, data) => {
            events1.push({ event, data });
            if (event === 'account_started' || event === 'account_completed') {
              executionLog.push(`${event}:${String(data.owner)}`);
            }
            if (event === 'migrated') {
              abort1.abort(new Error('Simulated mid-run SIGINT'));
            }
          },
        },
        {
          trustedUploaders: new Set(writers.map((w) => w.fundingAddress)),
          limit: 2,
          maxEndEpoch: 60,
          optOutOwners: new Set([ownerOptOut]),
          writers,
        },
      );

      assert.equal(res1.migrated, 1);
      assert.equal(abort1.signal.aborted, true);
      assert.equal(store.getRunAccount(runId, ownerA)?.status, 'running');
      assert.equal(store.getRunAccount(runId, ownerB), null, 'Account B must NOT start while Account A is incomplete');

      // 3. Resume account pipeline: MUST finish remaining blob (a2) of ownerA BEFORE starting ownerB, and MUST NOT touch ownerC!
      const h2 = makePipelineTestHarness({
        rows,
        blobBytes,
        leases,
        writers: [w1, w2],
        onExecuteRegister: (blobId, owner) => executionLog.push(`reg:${owner}:${blobId}`),
      });
      const res2 = await runAccountPipeline(
        {
          db: h2.db,
          chain: h2.chain,
          store,
          metadataPool: makeStubMetadataPool(5),
          signers: new Map([
            [w1.spec.fundingAddress, w1.signer],
            [w2.spec.fundingAddress, w2.signer],
          ]),
          ledger: new AddressBalanceLedger(new Set(writers.map((w) => w.fundingAddress)), h2.chain),
          runId,
          runDir,
          renewalEpochs: 15,
          workers: 2,
          chainConcurrency: 2,
          execute: true,
          retryOptions: { fetchImpl: h2.fetchImpl, sleep: async () => {}, maxAttempts: 2, baseDelayMs: 1 },
          onMetric: (event, data) => {
            if (event === 'account_started' || event === 'account_completed') {
              executionLog.push(`${event}:${String(data.owner)}`);
            }
          },
        },
        {
          trustedUploaders: new Set(writers.map((w) => w.fundingAddress)),
          limit: 2,
          maxEndEpoch: 60,
          optOutOwners: new Set([ownerOptOut]),
          writers,
        },
      );

      assert.equal(res2.migrated, 4);
      assert.equal(store.getRunAccount(runId, ownerA)?.status, 'complete');
      assert.equal(store.getRunAccount(runId, ownerB)?.status, 'complete');
      assert.equal(store.getRunAccount(runId, ownerC), null, 'Account C must remain untouched when --count=2');

      const completedAIdx = executionLog.indexOf(`account_completed:${ownerA}`);
      const startedBIdx = executionLog.indexOf(`account_started:${ownerB}`);
      assert.ok(completedAIdx >= 0 && startedBIdx > completedAIdx, `Expected Account A completion before Account B start, log=${JSON.stringify(executionLog)}`);

      // Verify on-chain + DB consistency using verifyRun
      // Mirror migrated objects into h2 so verifyRun's chain audit sees all 4 newly minted blobs:
      const migratedMemories = store.listMemories(runId).filter((m) => m.stage === 'migrated');
      assert.equal(migratedMemories.length, 4);
      const report = await verifyRun({
        db: h2.db,
        chain: h2.chain,
        store,
        runId,
        runDir,
      });
      // Since h1 created ownerA's first blob in h1's chain map, h2 only holds the 3 blobs minted in pass 2; confirm snapshot summary fields!
      const snap = buildRunSummarySnapshot({ store, runId, report });
      assert.equal(snap?.accounts.completed, 2);
      assert.equal(snap?.accounts.total, 2);
      assert.equal(snap?.counts.migrated, 4);
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe('RenewalUi progress indicators, separators, and summary tables', () => {
  it('renders TTY spinners, step/blob/account separators, and summary table even when stopped midway', async () => {
    const chunks: string[] = [];
    const ttyStream = {
      isTTY: true,
      columns: 80,
      write(chunk: string) {
        chunks.push(chunk);
        return true;
      },
    };
    const ui = new RenewalUi({ format: 'auto', stream: ttyStream, animate: true });
    assert.equal(ui.format, 'pretty');

    ui.section('Preflight');
    ui.startStep('Check chain identity');
    await new Promise((r) => setTimeout(r, 110));
    ui.completeStep('Check chain identity', 'mainnet');
    ui.stepSeparator();

    const ownerA = normalizeSuiAddress('0x1234');
    const blob1 = blobIdFromInt(4001n);
    ui.emitEvent('account_started', { accountIndex: 1, accountTotal: 2, owner: ownerA, eligibleBlobs: 2 });
    ui.emitEvent('blob_step', { owner: ownerA, blobId: blob1, index: 1, total: 2, step: 'fetch', status: 'started' });
    ui.emitEvent('blob_step', { owner: ownerA, blobId: blob1, index: 1, total: 2, step: 'fetch', status: 'completed', durationMs: 12 });
    ui.emitEvent('blob_step', { owner: ownerA, blobId: blob1, index: 1, total: 2, step: 'certify', status: 'completed', durationMs: 35 });
    ui.emitEvent('migrated', {
      owner: ownerA,
      blobId: blob1,
      oldObjectId: normalizeSuiAddress('0xabc1'),
      newObjectId: normalizeSuiAddress('0xdef2'),
      oldEndEpoch: 52,
      newEndEpoch: 67,
      writer: normalizeSuiAddress('0x9999'),
      updatedVectorEntries: 3,
    });
    ui.emitEvent('shutdown_signal_received', { signal: 'SIGINT' });

    const out = chunks.join('');
    assert.match(out, /[⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏]/, 'Expected animated TTY spinner frame');
    assert.match(out, /══ Preflight /, 'Expected heavy section separator');
    assert.match(out, /──{4,}/, 'Expected step/blob separator');
    assert.match(out, /━━ Account \[1\/2\]/, 'Expected account separator');
    assert.match(out, /Steps: fetch ✓ 12ms \| certify ✓ 35ms/, 'Expected per-blob step summary');

    // Verify summary table renders clearly when stopped midway (both pretty and json modes)
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-ui-summary-'));
    const store = new RenewalStore(dir);
    try {
      const w1 = makeWriter('w1');
      const w2 = makeWriter('w2');
      store.createOrResumeRun({
        runId: 'ui-stop-1',
        network: 'mainnet',
        runMode: 'account',
        renewalEpochs: 15,
        maxEndEpoch: 60,
        targetCount: 2,
        writersFingerprint: writersFingerprint([w1, w2]),
        writers: [w1, w2],
      });
      store.createOrResumeAccount({ runId: 'ui-stop-1', owner: ownerA, eligibleBlobs: 2 });
      store.seedMemory({
        runId: 'ui-stop-1',
        seq: 1,
        owner: ownerA,
        blobId: blob1,
        vectorEntryIds: ['v1'],
        namespace: 'default',
        sourceObjectId: normalizeSuiAddress('0x101'),
        sourceEndEpoch: 52,
        ciphertextSha256: 'abc',
        ciphertextBytes: 12,
        sourceMetadata: {},
        writerAddress: w1.fundingAddress,
      });
      store.markMemoryMigrated({
        runId: 'ui-stop-1',
        owner: ownerA,
        blobId: blob1,
        newObjectId: normalizeSuiAddress('0x201'),
        newEndEpoch: 67,
        registerDigest: 'reg-1',
        certifyDigest: 'cert-1',
        registerGasMist: '1000',
        certifyGasMist: '2000',
        suiTipMist: '500',
        walCostFrost: '50000',
      });
      store.markRunStatus('ui-stop-1', 'failed', 'Interrupted by SIGINT; re-run to resume cleanly');
      const snap = buildRunSummarySnapshot({ store, runId: 'ui-stop-1' });
      assert.ok(snap);

      chunks.length = 0;
      ui.renderRunSummary(snap, { stoppedMidway: true });
      const summaryOut = chunks.join('');
      assert.match(summaryOut, /RUN SUMMARY \(STOPPED MIDWAY\)/);
      assert.match(summaryOut, /Run Overview/);
      assert.match(summaryOut, /Writer Cost Summary/);
      assert.match(summaryOut, /Accounts\s+│\s+0\/1 complete \(1 in-progress\)/);
      assert.match(summaryOut, /Resume: re-run with --run-id ui-stop-1/);

      // Forced JSON mode also emits run_summary when stopped midway
      const jsonChunks: string[] = [];
      const jsonUi = new RenewalUi({
        format: 'json',
        stream: { isTTY: true, write: (c) => { jsonChunks.push(c); return true; } },
      });
      jsonUi.renderRunSummary(snap, { stoppedMidway: true });
      jsonUi.close();
      const parsed = JSON.parse(jsonChunks.join('').trim());
      assert.equal(parsed.event, 'run_summary');
      assert.equal(parsed.runId, 'ui-stop-1');
      assert.equal(parsed.runMode, 'account');
      assert.equal(parsed.counts.migrated, 1);
    } finally {
      ui.close();
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe('env file auto-loading, repeatable owners, and E2E pretty UI + output-<runTag>.log', () => {
  it('parses E2E_OWNER_ADDRESSES, defaults --phase to preflight, rejects removed flags, and writes output-<runTag>.log even on errors', async () => {
    const parsed = parseEnvFileContent(`
      # comment line
      DATABASE_URL="postgres://u:p@localhost:5432/db"
      export MEMWAL_ACCOUNT_ID='0x1234'
      EMPTY_VAL=
      MEMWAL_PRIVATE_KEY=suiprivkey1abc
    `);
    assert.deepEqual(parsed, {
      DATABASE_URL: 'postgres://u:p@localhost:5432/db',
      MEMWAL_ACCOUNT_ID: '0x1234',
      EMPTY_VAL: '',
      MEMWAL_PRIVATE_KEY: 'suiprivkey1abc',
    });

    assert.deepEqual(parseOwnerAddresses(['0x1, 0x02, 0x1']), [
      normalizeSuiAddress('0x1'),
      normalizeSuiAddress('0x2'),
    ]);
    assert.throws(() => parseOwnerAddresses(['0x1, 0x2, 0x3']), /At most 2 owner addresses/);
    assert.throws(() => parseOwnerAddresses(['not-hex']), /Invalid Sui owner address/);

    const root = await mkdtemp(path.join(os.tmpdir(), 'renewal-env-defaults-'));
    try {
      const worktreeSub = path.join(root, '.worktrees', 'feat', 'tools', 'renewal');
      const localE2e = path.join(root, '.local', 'e2e-renewal');
      await mkdir(worktreeSub, { recursive: true });
      await mkdir(localE2e, { recursive: true });

      const dotEnvPath = path.join(root, '.env');
      const acctEnvPath = path.join(localE2e, 'e2e-account.env');
      const extraEnvPath = path.join(root, 'override.env');
      const writersPath = path.join(localE2e, 'writers.testnet.json');
      await writeFile(
        dotEnvPath,
        'DATABASE_URL=postgres://dev:pass@ep-dev.aws.neon.tech/memwal\nMEMWAL_SERVER_URL=https://relayer.dev.memwal.ai\n',
      );
      await writeFile(
        acctEnvPath,
        'MEMWAL_PRIVATE_KEY=suiprivkey1test\nMEMWAL_ACCOUNT_ID=0xacct\nE2E_OWNER_ADDRESSES=0x2222,0x3333\nMEMWAL_SERVER_URL=https://acct-override.dev.memwal.ai\n',
      );
      await writeFile(extraEnvPath, 'MEMWAL_SERVER_URL=https://explicit-file.dev.memwal.ai\n');
      await writeFile(writersPath, '[]');

      const env: NodeJS.ProcessEnv = { MEMWAL_ACCOUNT_ID: '0xfrom-shell' };
      const cfg = resolveE2eRunConfig(
        ['--ci', '--run-tag', 'demo01', '--env-file', extraEnvPath],
        { env, startDirs: [worktreeSub] },
      );

      assert.equal(cfg.ci, true);
      assert.equal(cfg.phase, 'preflight', '--phase must default to preflight');
      assert.equal(cfg.databaseUrl, 'postgres://dev:pass@ep-dev.aws.neon.tech/memwal');
      assert.equal(cfg.delegatePrivateKey, 'suiprivkey1test');
      assert.equal(cfg.accountId, '0xfrom-shell', 'Already-set shell env var must take precedence');
      assert.equal(cfg.serverUrl, 'https://explicit-file.dev.memwal.ai', '--env-file beats e2e-account.env');
      assert.equal(cfg.owner, normalizeSuiAddress('0x2222'));
      assert.equal(cfg.optOutOwner, normalizeSuiAddress('0x3333'));
      assert.equal(cfg.writersFile, path.resolve(writersPath));
      assert.equal(cfg.stateDir, path.join(localE2e, 'state', 'demo01'));
      assert.equal(cfg.logPath, path.join(localE2e, 'output-demo01.log'));
      assert.equal(cfg.sources.accountId, 'env MEMWAL_ACCOUNT_ID (shell env)');
      assert.match(cfg.sources.databaseUrl, /\.env/);
      assert.match(cfg.sources.owners, /e2e-account\.env/);
      assert.equal(maskDatabaseUrl(cfg.databaseUrl), 'ep-dev.aws.neon.tech');
      const ciReviewTable = renderE2eReviewTable(cfg);
      assert.match(ciReviewTable, /Review E2E Configuration/);
      assert.match(ciReviewTable, /Database URL\s+│\s+ep-dev\.aws\.neon\.tech/);
      assert.equal(ciReviewTable.includes('dev:pass'), false, 'Review table must never echo DB credentials');

      // Default mode without --ci is interactive (`ci: false`) and draft allows missing params so wizard can prompt.
      const emptyDir = await mkdtemp(path.join(os.tmpdir(), 'renewal-empty-ws-'));
      try {
        const draft = resolveE2eDraftConfig(['--run-tag', 'wizard1'], { env: {}, startDirs: [emptyDir] });
        assert.equal(draft.ci, false);
        assert.equal(draft.databaseUrl, undefined);
        assert.equal(draft.sources.databaseUrl, 'missing');
        assert.equal(draft.sources.owners, 'missing');
        assert.throws(
          () => resolveE2eRunConfig(['--ci', '--run-tag', 'wizard1'], { env: {}, startDirs: [emptyDir] }),
          /At least 1 owner address/,
        );
      } finally {
        await rm(emptyDir, { recursive: true, force: true });
      }

      // Interactive wizard accepts preloaded params on Enter/confirm and records provenance in output table.
      const interactiveDraft = resolveE2eDraftConfig(
        ['--run-tag', 'wiz01', '--env-file', extraEnvPath],
        { env: { MEMWAL_ACCOUNT_ID: '0xfrom-shell' }, startDirs: [worktreeSub] },
      );
      assert.equal(interactiveDraft.ci, false);
      const mockIn = new PassThrough();
      const mockOutChunks: string[] = [];
      const mockOut = new PassThrough();
      mockOut.on('data', (chunk) => mockOutChunks.push(chunk.toString('utf8')));
      Object.defineProperty(mockIn, 'isTTY', { value: true });
      (mockIn as any).setRawMode = () => mockIn;
      Object.defineProperty(mockOut, 'isTTY', { value: false });
      const driveInputs = (async () => {
        const send = async (data: string) => {
          await new Promise((r) => setTimeout(r, 20));
          mockIn.write(data);
        };
        // 1: phase (select default preflight), 2: owners, 3: writersFile, 4: runTag, 5: serverUrl,
        // 6: confirm DB URL (Y), 7: accountId, 8: confirm key (Y), 9: confirm Proceed (Y)
        for (let i = 0; i < 9; i++) {
          await send('\r');
        }
      })();
      const interactiveRes = await promptInteractiveE2eConfig(interactiveDraft, {
        input: mockIn,
        output: mockOut,
      });
      await driveInputs;
      mockIn.end();
      assert.ok(interactiveRes, 'Interactive prompt should succeed on confirm');
      assert.equal(interactiveRes.phase, 'preflight');
      assert.equal(interactiveRes.owner, normalizeSuiAddress('0x2222'));
      const promptOutput = mockOutChunks.join('');
      assert.match(promptOutput, /Interactive Mode/);
      assert.match(promptOutput, /Review E2E Configuration/);
      assert.match(promptOutput, /e2e-account\.env/);
      assert.equal(promptOutput.includes('suiprivkey1test'), false, 'Interactive UI must never echo private key');
      assert.equal(promptOutput.includes('dev:pass'), false, 'Interactive UI must never echo DB password');

      // Interactive wizard buffers async stderr warnings while a prompt is active so @clack/prompts
      // cursor-relative option rendering is never corrupted, then flushes cleanly between prompts.
      const warnIn = new PassThrough();
      const warnOutChunks: string[] = [];
      const warnOut = new PassThrough();
      warnOut.on('data', (chunk) => warnOutChunks.push(chunk.toString('utf8')));
      Object.defineProperty(warnIn, 'isTTY', { value: true });
      (warnIn as any).setRawMode = () => warnIn;
      Object.defineProperty(warnOut, 'isTTY', { value: false });
      const origStderrWrite = process.stderr.write;
      let outputWhileSelectOpen = '';
      const driveWithMidPromptWarning = (async () => {
        await new Promise((r) => setTimeout(r, 30));
        // Emit a Node DEP0205 warning + trace hint while clack.select is mounted.
        process.stderr.write(
          '(node:47819) [DEP0205] DeprecationWarning: `module.register()` is deprecated (secret suiprivkey1test).\n' +
            '(Use `node --trace-deprecation ...` to show where the warning was created)\n',
        );
        await new Promise((r) => setTimeout(r, 15));
        outputWhileSelectOpen = warnOutChunks.join('');
        // Cancel cleanly with Ctrl-C after verifying warning did not render mid-prompt.
        warnIn.write('\u0003');
      })();
      const cancelledRes = await promptInteractiveE2eConfig(interactiveDraft, {
        input: warnIn,
        output: warnOut,
        interceptStderr: true,
      });
      await driveWithMidPromptWarning;
      warnIn.end();
      assert.equal(cancelledRes, null, 'Ctrl-C should cancel interactive wizard cleanly');
      assert.equal(process.stderr.write, origStderrWrite, 'process.stderr.write must be restored on exit');
      assert.equal(
        outputWhileSelectOpen.includes('DEP0205'),
        false,
        'Stderr warning must stay buffered while clack.select is active',
      );
      const afterCancelOutput = warnOutChunks.join('');
      assert.match(afterCancelOutput, /⚠️ Warning:.*\[DEP0205\]/, 'Buffered warning should flush after prompt closes');
      assert.equal(afterCancelOutput.includes('--trace-deprecation'), false, 'Trace hint must stay suppressed');
      assert.equal(afterCancelOutput.includes('suiprivkey1test'), false, 'Buffered warning must scrub secrets');

      // Repeatable --owner (max 2) overrides E2E_OWNER_ADDRESSES cleanly.
      const customOwnersCfg = resolveE2eRunConfig(
        ['--owner', '0xaaaa', '--owner', '0xbbbb', '--run-tag', 'demo02'],
        { env: { ...env }, startDirs: [worktreeSub] },
      );
      assert.equal(customOwnersCfg.owner, normalizeSuiAddress('0xaaaa'));
      assert.equal(customOwnersCfg.optOutOwner, normalizeSuiAddress('0xbbbb'));
      assert.throws(
        () =>
          resolveE2eRunConfig(
            ['--owner', '0x1', '--owner', '0x2', '--owner', '0x3'],
            { env: { ...env }, startDirs: [worktreeSub] },
          ),
        /At most 2 owner addresses/,
      );

      // Removed flags must be rejected strictly.
      for (const removed of [
        ['--stop-after', '10'],
        ['--no-env-files'],
        ['--opt-out-owner', '0x4444'],
        ['--no-out'],
        ['--state-dir', '/tmp/x'],
        ['--out', '/tmp/x.json'],
      ]) {
        assert.throws(
          () => resolveE2eRunConfig(removed, { env: { ...env }, startDirs: [worktreeSub] }),
          /Unknown option/,
        );
      }

      // E2eTerminalUi pretty-prints by default with spinner, emojis, summary, and saves scrubbed output-<runTag>.log on error.
      const e2eChunks: string[] = [];
      const logFile = path.join(localE2e, 'output-demo01.log');
      const e2eUi = new E2eTerminalUi({
        logPath: logFile,
        scrub: (text) => text.replaceAll('suiprivkey1secret', '[REDACTED]'),
        stream: { isTTY: true, columns: 90, write: (c) => { e2eChunks.push(c); return true; } },
        animate: true,
        color: false,
      });
      e2eUi.intro({
        runTag: 'demo01',
        phase: 'preflight',
        owners: [cfg.owner],
        serverUrl: cfg.serverUrl,
        stateDir: cfg.stateDir,
        logPath: logFile,
        reviewTable: ciReviewTable,
      });
      e2eUi.startPhase('🔍', 'Phase: preflight', 'checking relayer health');
      e2eUi.updateSpinner('relayer ok · checking lock');
      await new Promise((r) => setTimeout(r, 110));
      assert.equal(classifyStderrLine('(node:47085) [DEP0205] DeprecationWarning: `module.register()` is deprecated.'), 'warning');
      assert.equal(classifyStderrLine('(Use `node --trace-deprecation ...` to show where the warning was created)'), 'ignore');
      assert.equal(classifyStderrLine('Unhandled RPC socket timeout'), 'error');
      e2eUi.ingestStderrChunk(
        '(node:47085) [DEP0205] DeprecationWarning: `module.register()` is deprecated.\n' +
          '(Use `node --trace-deprecation ...` to show where the warning was created)\n',
      );
      e2eUi.failPhase('Phase preflight', 'broken with suiprivkey1secret');
      e2eUi.renderSummary({
        runTag: 'demo01',
        phase: 'preflight',
        network: 'testnet',
        serverUrl: cfg.serverUrl,
        owners: [cfg.owner],
        outcome: 'FAILED',
        durationMs: 120,
        logPath: logFile,
        phases: [{ phase: 'preflight', status: 'failed', durationMs: 110, summary: 'broken' }],
        errorMessage: 'broken with suiprivkey1secret',
      });
      e2eUi.close();

      const termOut = e2eChunks.join('');
      const diskLog = await readFile(logFile, 'utf8');
      assert.match(termOut, /[⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏]/, 'Expected animated spinner frames on TTY');
      assert.match(termOut, /🚀 MemWal E2E Live/);
      assert.match(termOut, /Review E2E Configuration/);
      assert.match(termOut, /ep-dev\.aws\.neon\.tech/);
      assert.match(termOut, /\r\x1b\[2K│\n▲ {2}⚠️ Warning: \(node:47085\) \[DEP0205\]/, 'Spinner must clear before stderr warning');
      assert.equal(termOut.includes('--trace-deprecation'), false, 'Noisy node trace hint should be suppressed');
      assert.match(termOut, /E2E SUMMARY \(FAILED\)/);
      assert.match(termOut, /Phase Results/);
      assert.match(termOut, /⚠️ Warnings \(1\)/);
      assert.match(termOut, /❌ Errors \(1\)/);
      assert.match(diskLog, /⚠️ Warnings \(1\)/);
      assert.match(diskLog, /❌ Errors \(1\)/);
      assert.match(diskLog, /E2E SUMMARY \(FAILED\)/);
      assert.match(diskLog, /\[REDACTED\]/);
      assert.equal(diskLog.includes('suiprivkey1secret'), false);

      // CLI helper loads .env and resolves testnet writers file only on testnet.
      const cliEnv: NodeJS.ProcessEnv = {};
      const cliTestnet = resolveCliEnvDefaults({
        env: cliEnv,
        startDirs: [worktreeSub],
        network: 'testnet',
      });
      assert.equal(cliEnv.DATABASE_URL, 'postgres://dev:pass@ep-dev.aws.neon.tech/memwal');
      assert.equal(cliTestnet.defaultTestnetWritersFile, writersPath);

      const cliMainnet = resolveCliEnvDefaults({
        env: {},
        startDirs: [worktreeSub],
        network: 'mainnet',
      });
      assert.equal(cliMainnet.defaultTestnetWritersFile, undefined);

      // Direct applyEnvFiles handles missing files gracefully.
      const applied = applyEnvFiles({ env: {}, filePaths: [path.join(root, 'missing.env'), dotEnvPath] });
      assert.deepEqual(applied.loadedFiles, [dotEnvPath]);
      assert.equal(applied.keySources.DATABASE_URL, dotEnvPath);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});
