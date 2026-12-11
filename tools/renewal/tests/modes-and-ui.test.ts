import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify, stripVTControlCharacters } from 'node:util';
import { Transaction, coinWithBalance } from '@mysten/sui/transactions';
import { normalizeStructTag, normalizeSuiAddress } from '@mysten/sui/utils';
import { blobIdFromInt, blobIdToInt } from '@mysten/walrus';
import type { ChainClient } from '../src/chain.js';
import { parseCliArgs } from '../src/cli.js';
import { buildLivePlan, iterateCandidateOwners } from '../src/cohort.js';
import { PostgresRenewalDb, normalizeOwnerKey, type RenewalDb, type VectorCandidateRow, type VectorVerificationRow } from '../src/db.js';
import {
  applyEnvFiles,
  findWorkspaceAnchors,
  parseEnvFileContent,
  resolveCliEnvDefaults,
  resolveDefaultStateDir,
  resolveLocalRenewalDir,
} from '../src/env.js';
import { SUI_COIN_TYPE, resolveNetworkConfig } from '../src/network.js';
import { runAccountPipeline, runBlobPipeline } from '../src/renew.js';
import { fetchBlobWithRetry } from '../src/retry.js';
import { RenewalStore, resolveStateDir } from '../src/store.js';
import { extractDatabasePasswordTokens, scrubSecrets } from '../scripts/e2e/runner.js';
import {
  RenewalUi,
  attachStderrInterceptor,
  displayWidth,
  extractDatabaseSecretTokens,
  formatDurationMs,
  formatFrostOrMist,
  hasIncompleteRunWork,
  jsonStableScrubbed,
  renderTable,
  resolveOutputFormat,
  scrubCredentials,
} from '../src/ui.js';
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
  onListOwnerLeases?: (owner: string) => Promise<void> | void;
  onFetchCandidateBatch?: (ownerFilter?: string[]) => void;
  onFetchCandidateOwnersPage?: (afterOwner: string | null) => void;
  tamperCertifyBlobId?: string;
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
      params.onFetchCandidateOwnersPage?.(afterOwner);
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
      params.onFetchCandidateBatch?.(owners);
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
        if (params.tamperCertifyBlobId && meta.blobId === params.tamperCertifyBlobId) {
          // Force a post-payment verify_db assertion failure without triggering systemic stop.
          obj.json.storage.end_epoch = 51;
        }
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
      await params.onListOwnerLeases?.(owner);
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
    const rawUrl = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    const parsed = new URL(rawUrl);
    const byObjMatch = parsed.pathname.match(/\/v1\/blobs\/by-object-id\/([^/]+)$/);
    let blobId: string;
    if (byObjMatch) {
      assert.equal(
        parsed.searchParams.get('strict_consistency_check'),
        'true',
        'Post-certify readback must pass strict_consistency_check=true',
      );
      const objId = decodeURIComponent(byObjMatch[1]);
      const obj = onChainObjects.get(objId);
      if (!obj?.json?.blob_id) return new Response('not found', { status: 404 });
      blobId = blobIdFromInt(BigInt(obj.json.blob_id));
    } else {
      blobId = decodeURIComponent(parsed.pathname.split('/').pop() ?? '');
    }
    params.onFetchBlob?.(blobId);
    const bytes = params.blobBytes.get(blobId);
    if (!bytes) return new Response('not found', { status: 404 });
    return new Response(Buffer.from(bytes), { status: 200 });
  };

  return { db, chain, fetchImpl, dbState };
}

describe('CLI --mode flag & automatic TTY/pipe output format resolution', () => {
  it('parses defaults, validates --mode, rejects unknown --output, and auto-detects TTY vs pipe', () => {
    const def = parseCliArgs(['plan', '--network', 'testnet']);
    assert.equal(def.mode, 'blob');

    const acc = parseCliArgs(['run', '--network', 'mainnet', '--mode', 'account', '--count', '5']);
    assert.equal(acc.mode, 'account');
    assert.equal(acc.count, 5);

    assert.throws(() => parseCliArgs(['run', '--mode', 'invalid']), /--mode must be blob or account/);
    assert.throws(() => parseCliArgs(['plan', '--output', 'json']), /Unknown option '--output'/);
    assert.throws(() => parseCliArgs(['run', '--output', 'pretty']), /Unknown option '--output'/);
    assert.throws(() => parseCliArgs(['status', '--output', 'json']), /Unknown option '--output'/);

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
      // Share a single harness across abort + resume so verifyRun audits every minted object and DB row.
      const h = makePipelineTestHarness({
        rows,
        blobBytes,
        leases,
        writers: [w1, w2],
        onExecuteRegister: (blobId) => registerCalls.push(blobId),
      });

      const events1: Array<{ event: string; data: Record<string, unknown> }> = [];
      const res1 = await runBlobPipeline(
        {
          db: h.db,
          chain: h.chain,
          store,
          metadataPool: makeStubMetadataPool(9),
          signers: new Map([
            [w1.spec.fundingAddress, w1.signer],
            [w2.spec.fundingAddress, w2.signer],
          ]),
          ledger: new AddressBalanceLedger(new Set(writers.map((w) => w.fundingAddress)), h.chain),
          runId,
          runDir,
          renewalEpochs: 15,
          workers: 1,
          chainConcurrency: 1,
          execute: true,
          retryOptions: { fetchImpl: h.fetchImpl, sleep: async () => {}, maxAttempts: 2, baseDelayMs: 1, signal: abort1.signal },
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
      assert.equal(store.getRun(runId)?.pipelineCompleted, false);
      assert.ok(events1.some((e) => e.event === 'cohort_scanned'));
      const stepNames = new Set(
        events1.filter((e) => e.event === 'blob_step').map((e) => String(e.data.step)),
      );
      for (const s of ['fetch', 'verify_source', 'encode', 'register', 'upload', 'certify', 'verify_db']) {
        assert.ok(stepNames.has(s), `Expected blob_step event for ${s}`);
      }
      // Verify fetch is emitted ONCE per candidate (not duplicated with 0ms) and verify_db completes BEFORE migrated!
      const fetchStarts = events1.filter((e) => e.event === 'blob_step' && e.data.step === 'fetch' && e.data.status === 'started');
      assert.equal(fetchStarts.length, 1, 'Candidate must emit fetch step only once');
      const verifyDbDoneIdx = events1.findIndex(
        (e) => e.event === 'blob_step' && e.data.step === 'verify_db' && e.data.status === 'completed',
      );
      const migratedIdx = events1.findIndex((e) => e.event === 'migrated');
      assert.ok(verifyDbDoneIdx >= 0 && migratedIdx > verifyDbDoneIdx, 'migrated must fire after verify_db completed');

      // Incomplete pipelined run MUST NOT pass verifyRun even when pendingSeeded === 0!
      const incompleteReport = await verifyRun({
        db: h.db,
        chain: h.chain,
        store,
        runId,
        runDir,
      });
      assert.equal(incompleteReport.passed, false, 'Interrupted pipelined run must fail verifyRun');
      assert.equal(incompleteReport.pipelineCompleted, false);

      // Resume pass finishes the remaining 2 blobs without re-registering b1!
      const migratedSoFar = store.listMemories(runId).filter((m) => m.stage === 'migrated');
      assert.equal(migratedSoFar.length, 1);
      const uiChunks: string[] = [];
      const wiredUi = new RenewalUi({
        format: 'pretty',
        stream: { isTTY: true, columns: 80, write: (c) => { uiChunks.push(c); return true; } },
        animate: true,
        color: false,
      });
      let res2: Awaited<ReturnType<typeof runBlobPipeline>>;
      try {
        res2 = await runBlobPipeline(
          {
            db: h.db,
            chain: h.chain,
            store,
            metadataPool: makeStubMetadataPool(9),
            signers: new Map([
              [w1.spec.fundingAddress, w1.signer],
              [w2.spec.fundingAddress, w2.signer],
            ]),
            ledger: new AddressBalanceLedger(new Set(writers.map((w) => w.fundingAddress)), h.chain),
            runId,
            runDir,
            renewalEpochs: 15,
            workers: 2,
            chainConcurrency: 2,
            execute: true,
            retryOptions: { fetchImpl: h.fetchImpl, sleep: async () => {}, maxAttempts: 2, baseDelayMs: 1 },
            onMetric: (event, data) => wiredUi.emitEvent(event, data),
          },
          {
            trustedUploaders: new Set(writers.map((w) => w.fundingAddress)),
            limit: 3,
            maxEndEpoch: 60,
            optOutOwners: new Set(),
            writers,
          },
        );
        wiredUi.section('Verify Run');
      } finally {
        wiredUi.close();
      }

      assert.equal(res2.migrated, 3);
      assert.equal(store.getRun(runId)?.pipelineCompleted, true);
      assert.equal(registerCalls.length, 3, 'Each unique blob registered exactly once across abort+resume');
      assert.equal(new Set(registerCalls).size, 3);
      assert.equal(h.dbState.get('v1')?.end_epoch, 65);
      assert.equal(h.dbState.get('v2')?.end_epoch, 65);
      assert.equal(h.dbState.get('v3')?.end_epoch, 65);
      assert.equal(h.dbState.get('v4')?.end_epoch, 65);

      const wiredOut = stripVTControlCharacters(uiChunks.join(''));
      assert.match(wiredOut, /🩹 \[OK\] Cohort scan .*already processed: 1 migrated \(3 total\)/, 'Blob resume must acknowledge already-migrated blobs with patch emoji');
      assert.match(wiredOut, /Blob \[2\/3\]/, 'Blob resume must continue cumulative numbering after already-migrated blobs');
      assert.match(wiredOut, /Blob \[3\/3\]/);
      assert.match(wiredOut, /verify\+db ✓/, 'RenewalUi must render completed verify+db duration');
      assert.equal(wiredOut.includes('verify+db ..'), false, 'RenewalUi must not print incomplete verify+db ..');

      const report = await verifyRun({
        db: h.db,
        chain: h.chain,
        store,
        runId,
        runDir,
      });
      assert.equal(report.passed, true, 'Completed blob pipeline run must pass verifyRun on shared state');
      assert.equal(report.pipelineCompleted, true);
      assert.equal(report.counts.migrated, 3);

      const snapshot = buildRunSummarySnapshot({ store, runId, report });
      assert.equal(snapshot?.runMode, 'blob');
      assert.equal(snapshot?.counts.migrated, 3);
      assert.equal(snapshot?.accounts, undefined, 'Blob mode must not emit account completion counts');
      assert.equal(snapshot?.ownersTouched, 2);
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
      // Share one harness across pass 1 (abort) + pass 2 (resume) so verifyRun checks all 4 minted blobs.
      const h = makePipelineTestHarness({
        rows,
        blobBytes,
        leases,
        writers: [w1, w2],
        onExecuteRegister: (blobId, owner) => executionLog.push(`reg:${owner}:${blobId}`),
      });

      const events1: Array<{ event: string; data: Record<string, unknown> }> = [];
      const res1 = await runAccountPipeline(
        {
          db: h.db,
          chain: h.chain,
          store,
          metadataPool: makeStubMetadataPool(5),
          signers: new Map([
            [w1.spec.fundingAddress, w1.signer],
            [w2.spec.fundingAddress, w2.signer],
          ]),
          ledger: new AddressBalanceLedger(new Set(writers.map((w) => w.fundingAddress)), h.chain),
          runId,
          runDir,
          renewalEpochs: 15,
          workers: 1,
          chainConcurrency: 1,
          execute: true,
          retryOptions: { fetchImpl: h.fetchImpl, sleep: async () => {}, maxAttempts: 2, baseDelayMs: 1, signal: abort1.signal },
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

      // Incomplete account run MUST fail verifyRun even though pendingSeeded === 0!
      const midReport = await verifyRun({
        db: h.db,
        chain: h.chain,
        store,
        runId,
        runDir,
      });
      assert.equal(midReport.passed, false, 'Interrupted account run with running run_accounts must fail verifyRun');
      assert.equal(midReport.counts.incompleteAccounts, 1);
      assert.equal(midReport.pipelineCompleted, false);

      // 3. Resume account pipeline: MUST acknowledge already-migrated blob a1, finish a2 BEFORE starting ownerB, and MUST NOT touch ownerC!
      const resumeUiChunks: string[] = [];
      const resumeUi = new RenewalUi({
        format: 'pretty',
        stream: { isTTY: true, columns: 100, write: (c) => { resumeUiChunks.push(c); return true; } },
        animate: false,
        color: false,
      });
      const resumeEvents: Array<{ event: string; data: Record<string, unknown> }> = [];
      let res2: Awaited<ReturnType<typeof runAccountPipeline>>;
      try {
        resumeUi.emitEvent('run_resumed', {
          runId,
          runMode: 'account',
          alreadyMigrated: 1,
          alreadySkipped: 0,
          pendingCheckpoints: 0,
          completedAccounts: 0,
          inProgressAccounts: 1,
        });
        res2 = await runAccountPipeline(
          {
            db: h.db,
            chain: h.chain,
            store,
            metadataPool: makeStubMetadataPool(5),
            signers: new Map([
              [w1.spec.fundingAddress, w1.signer],
              [w2.spec.fundingAddress, w2.signer],
            ]),
            ledger: new AddressBalanceLedger(new Set(writers.map((w) => w.fundingAddress)), h.chain),
            runId,
            runDir,
            renewalEpochs: 15,
            workers: 2,
            chainConcurrency: 2,
            execute: true,
            retryOptions: { fetchImpl: h.fetchImpl, sleep: async () => {}, maxAttempts: 2, baseDelayMs: 1 },
            onMetric: (event, data) => {
              resumeEvents.push({ event, data });
              resumeUi.emitEvent(event, data);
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
      } finally {
        resumeUi.close();
      }

      assert.equal(res2.migrated, 4);
      const acctAResumeStart = resumeEvents.find((e) => e.event === 'account_started' && e.data.owner === ownerA);
      assert.equal(acctAResumeStart?.data.alreadyMigrated, 1, 'Resumed account_started must report alreadyMigrated=1');
      assert.equal(acctAResumeStart?.data.eligibleBlobs, 2, 'Resumed account_started must report cumulative total blobs=2');
      assert.equal(acctAResumeStart?.data.remainingBlobs, 1);
      const acctAResumeDone = resumeEvents.find((e) => e.event === 'account_completed' && e.data.owner === ownerA);
      assert.equal(acctAResumeDone?.data.totalMigrated, 2);
      const resumeUiText = stripVTControlCharacters(resumeUiChunks.join(''));
      assert.match(resumeUiText, /🩹 \[RESUME\] Prior progress acknowledged: 1 blob\(s\) already migrated/);
      assert.match(resumeUiText, /2 blobs · 1 done, 1 remaining/);
      assert.match(resumeUiText, /🩹 \[RESUME\] Account .*: 1 already migrated · 1 remaining to renew \(2 total\)/);
      assert.match(resumeUiText, /Blob \[2\/2\]/, 'Resumed account blob must continue cumulative index 2/2');
      assert.match(resumeUiText, /migrated=1 \(2\/2 total\)/);
      assert.equal(store.getRun(runId)?.pipelineCompleted, true);
      assert.equal(store.getRunAccount(runId, ownerA)?.status, 'complete');
      assert.equal(store.getRunAccount(runId, ownerB)?.status, 'complete');
      assert.equal(store.getRunAccount(runId, ownerC), null, 'Account C must remain untouched when --count=2');

      const completedAIdx = executionLog.indexOf(`account_completed:${ownerA}`);
      const startedBIdx = executionLog.indexOf(`account_started:${ownerB}`);
      assert.ok(completedAIdx >= 0 && startedBIdx > completedAIdx, `Expected Account A completion before Account B start, log=${JSON.stringify(executionLog)}`);

      // Verify full on-chain + DB consistency across ALL 4 migrated blobs on shared state.
      const migratedMemories = store.listMemories(runId).filter((m) => m.stage === 'migrated');
      assert.equal(migratedMemories.length, 4);
      const report = await verifyRun({
        db: h.db,
        chain: h.chain,
        store,
        runId,
        runDir,
      });
      assert.equal(report.passed, true, 'Completed account pipeline run must pass verifyRun on shared state');
      assert.equal(report.counts.incompleteAccounts, 0);
      assert.equal(report.pipelineCompleted, true);
      const snap = buildRunSummarySnapshot({ store, runId, report });
      assert.equal(snap?.accounts?.completed, 2);
      assert.equal(snap?.accounts?.total, 2);
      assert.equal(snap?.counts.migrated, 4);
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('handles mid-scan abort without phantom run_accounts or unhandled AbortError, and halts account pipeline on failed_after_payment', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-acct-guards-'));
    const openCaseStore = async (name: string) => {
      const caseDir = path.join(dir, name);
      await mkdir(caseDir, { recursive: true });
      return { caseDir, store: new RenewalStore(caseDir) };
    };
    const stores: RenewalStore[] = [];
    try {
      const w1 = makeSigner('w1');
      const w2 = makeSigner('w2');
      const writers = [w1.spec, w2.spec];
      const ownerA = normalizeSuiAddress('0x0011');
      const ownerB = normalizeSuiAddress('0x0022');
      const a1 = blobIdFromInt(5001n);
      const b1 = blobIdFromInt(5002n);

      const rows: VectorCandidateRow[] = [
        { id: 'ga1', owner: ownerA, namespace: 'default', blob_id: a1, end_epoch: 52, blob_size_bytes: 4 },
        { id: 'gb1', owner: ownerB, namespace: 'default', blob_id: b1, end_epoch: 52, blob_size_bytes: 4 },
      ];
      const blobBytes = new Map([
        [a1, new Uint8Array([1, 2, 3, 4])],
        [b1, new Uint8Array([5, 6, 7, 8])],
      ]);
      const leases = [
        { owner: ownerA, blobId: a1, objectId: normalizeSuiAddress('0x501'), storageEndEpoch: 52 },
        { owner: ownerB, blobId: b1, objectId: normalizeSuiAddress('0x502'), storageEndEpoch: 52 },
      ];

      // Case 1: Mid-scan abort between DB batch and listOwnerLeases on ownerB after ownerA migrates.
      const c1 = await openCaseStore('case1');
      stores.push(c1.store);
      const runId1 = 'acct-midscan-abort-1';
      const runDir1 = path.join(c1.caseDir, 'runs', runId1);
      await mkdir(path.join(runDir1, 'ciphertext'), { recursive: true });
      c1.store.createOrResumeRun({
        runId: runId1,
        network: 'mainnet',
        runMode: 'account',
        renewalEpochs: 15,
        maxEndEpoch: 60,
        targetCount: 2,
        writersFingerprint: writersFingerprint(writers),
        writers,
      });

      const ac1 = new AbortController();
      const events1: string[] = [];
      const h1 = makePipelineTestHarness({
        rows,
        blobBytes,
        leases,
        writers: [w1, w2],
        onFetchCandidateBatch: (owners) => {
          if (owners?.some((o) => normalizeSuiAddress(o) === ownerB)) {
            ac1.abort(new Error('SIGINT mid-scan'));
          }
        },
      });
      const res1 = await runAccountPipeline(
        {
          db: h1.db,
          chain: h1.chain,
          store: c1.store,
          metadataPool: makeStubMetadataPool(5),
          signers: new Map([
            [w1.spec.fundingAddress, w1.signer],
            [w2.spec.fundingAddress, w2.signer],
          ]),
          ledger: new AddressBalanceLedger(new Set(writers.map((w) => w.fundingAddress)), h1.chain),
          runId: runId1,
          runDir: runDir1,
          renewalEpochs: 15,
          workers: 1,
          chainConcurrency: 1,
          execute: true,
          retryOptions: { fetchImpl: h1.fetchImpl, sleep: async () => {}, maxAttempts: 2, baseDelayMs: 1, signal: ac1.signal },
          signal: ac1.signal,
          onMetric: (ev, data) => {
            if (ev === 'account_started' || ev === 'account_completed') {
              events1.push(`${ev}:${String(data.owner)}`);
            }
          },
        },
        {
          trustedUploaders: new Set(writers.map((w) => w.fundingAddress)),
          limit: 2,
          maxEndEpoch: 60,
          optOutOwners: new Set(),
          writers,
        },
      );
      assert.equal(res1.migrated, 1, 'Migrated count from ownerA must be preserved');
      assert.equal(c1.store.getRunAccount(runId1, ownerA)?.status, 'complete');
      assert.equal(c1.store.getRunAccount(runId1, ownerB), null, 'Mid-scan abort must NOT persist phantom run_accounts row for ownerB');
      assert.equal(events1.some((e) => e.includes(ownerB)), false, 'ownerB must not emit account_started/completed on mid-scan abort');
      assert.equal(c1.store.getRun(runId1)?.pipelineCompleted, false);

      // Case 2: AbortError thrown inside listOwnerLeases on ownerB must be caught gracefully without crashing.
      const c2 = await openCaseStore('case2');
      stores.push(c2.store);
      const runId2 = 'acct-midscan-rpc-abort-2';
      const runDir2 = path.join(c2.caseDir, 'runs', runId2);
      await mkdir(path.join(runDir2, 'ciphertext'), { recursive: true });
      c2.store.createOrResumeRun({
        runId: runId2,
        network: 'mainnet',
        runMode: 'account',
        renewalEpochs: 15,
        maxEndEpoch: 60,
        targetCount: 2,
        writersFingerprint: writersFingerprint(writers),
        writers,
      });
      const ac2 = new AbortController();
      const h2 = makePipelineTestHarness({
        rows,
        blobBytes,
        leases,
        writers: [w1, w2],
        onListOwnerLeases: async (owner) => {
          if (normalizeSuiAddress(owner) === ownerB) {
            ac2.abort(new Error('SIGINT during RPC'));
            throw new DOMException('Aborted', 'AbortError');
          }
        },
      });
      const res2 = await runAccountPipeline(
        {
          db: h2.db,
          chain: h2.chain,
          store: c2.store,
          metadataPool: makeStubMetadataPool(5),
          signers: new Map([
            [w1.spec.fundingAddress, w1.signer],
            [w2.spec.fundingAddress, w2.signer],
          ]),
          ledger: new AddressBalanceLedger(new Set(writers.map((w) => w.fundingAddress)), h2.chain),
          runId: runId2,
          runDir: runDir2,
          renewalEpochs: 15,
          workers: 1,
          chainConcurrency: 1,
          execute: true,
          retryOptions: { fetchImpl: h2.fetchImpl, sleep: async () => {}, maxAttempts: 2, baseDelayMs: 1, signal: ac2.signal },
          signal: ac2.signal,
        },
        {
          trustedUploaders: new Set(writers.map((w) => w.fundingAddress)),
          limit: 2,
          maxEndEpoch: 60,
          optOutOwners: new Set(),
          writers,
        },
      );
      assert.equal(res2.migrated, 1, 'AbortError during ownerB RPC must not discard ownerA migrated count');
      assert.equal(c2.store.getRunAccount(runId2, ownerB), null);
      assert.equal(c2.store.getRun(runId2)?.pipelineCompleted, false);

      // Case 3: failed_after_payment in ownerA (non-systemic verify_db failure) MUST halt before starting ownerB!
      const c3 = await openCaseStore('case3');
      stores.push(c3.store);
      const runId3 = 'acct-failed-after-pay-3';
      const runDir3 = path.join(c3.caseDir, 'runs', runId3);
      await mkdir(path.join(runDir3, 'ciphertext'), { recursive: true });
      c3.store.createOrResumeRun({
        runId: runId3,
        network: 'mainnet',
        runMode: 'account',
        renewalEpochs: 15,
        maxEndEpoch: 60,
        targetCount: 2,
        writersFingerprint: writersFingerprint(writers),
        writers,
      });
      const h3 = makePipelineTestHarness({
        rows,
        blobBytes,
        leases,
        writers: [w1, w2],
        tamperCertifyBlobId: a1,
      });
      const res3 = await runAccountPipeline(
        {
          db: h3.db,
          chain: h3.chain,
          store: c3.store,
          metadataPool: makeStubMetadataPool(5),
          signers: new Map([
            [w1.spec.fundingAddress, w1.signer],
            [w2.spec.fundingAddress, w2.signer],
          ]),
          ledger: new AddressBalanceLedger(new Set(writers.map((w) => w.fundingAddress)), h3.chain),
          runId: runId3,
          runDir: runDir3,
          renewalEpochs: 15,
          workers: 1,
          chainConcurrency: 1,
          execute: true,
          retryOptions: { fetchImpl: h3.fetchImpl, sleep: async () => {}, maxAttempts: 2, baseDelayMs: 1 },
        },
        {
          trustedUploaders: new Set(writers.map((w) => w.fundingAddress)),
          limit: 2,
          maxEndEpoch: 60,
          optOutOwners: new Set(),
          writers,
        },
      );
      assert.equal(res3.failedAfterPayment, 1);
      assert.equal(c3.store.getRunAccount(runId3, ownerA)?.status, 'running');
      assert.equal(c3.store.getRunAccount(runId3, ownerB), null, 'Must halt before starting ownerB after failed_after_payment in ownerA');
      assert.equal(c3.store.getRun(runId3)?.pipelineCompleted, false);
      const failedVerify = await verifyRun({ db: h3.db, chain: h3.chain, store: c3.store, runId: runId3, runDir: runDir3 });
      assert.equal(failedVerify.passed, false);

      // Case 4: Systemic error during blob #2 staging leaves pendingSeeded === 0 yet MUST fail verifyRun.
      const c4 = await openCaseStore('case4');
      stores.push(c4.store);
      const runId4 = 'blob-stage-err-4';
      const runDir4 = path.join(c4.caseDir, 'runs', runId4);
      await mkdir(path.join(runDir4, 'ciphertext'), { recursive: true });
      c4.store.createOrResumeRun({
        runId: runId4,
        network: 'mainnet',
        runMode: 'blob',
        renewalEpochs: 15,
        maxEndEpoch: 60,
        targetCount: 2,
        writersFingerprint: writersFingerprint(writers),
        writers,
      });
      const h4 = makePipelineTestHarness({
        rows,
        blobBytes,
        leases,
        writers: [w1, w2],
        onFetchBlob: (blobId) => {
          if (blobId === b1) throw new Error('Simulated 500 aggregator outage during stageCandidateForBlob');
        },
      });
      const res4 = await runBlobPipeline(
        {
          db: h4.db,
          chain: h4.chain,
          store: c4.store,
          metadataPool: makeStubMetadataPool(5),
          signers: new Map([
            [w1.spec.fundingAddress, w1.signer],
            [w2.spec.fundingAddress, w2.signer],
          ]),
          ledger: new AddressBalanceLedger(new Set(writers.map((w) => w.fundingAddress)), h4.chain),
          runId: runId4,
          runDir: runDir4,
          renewalEpochs: 15,
          workers: 1,
          chainConcurrency: 1,
          execute: true,
          retryOptions: { fetchImpl: h4.fetchImpl, sleep: async () => {}, maxAttempts: 1, baseDelayMs: 1 },
        },
        {
          trustedUploaders: new Set(writers.map((w) => w.fundingAddress)),
          limit: 2,
          maxEndEpoch: 60,
          optOutOwners: new Set(),
          writers,
        },
      );
      assert.equal(res4.migrated, 1);
      assert.equal(res4.newlyStaged, 1, 'newlyStaged must reflect actual staged rows when stopping early');
      assert.ok(res4.stoppedBySystemicError, 'Stage error must trigger systemic stop');
      const v4 = await verifyRun({ db: h4.db, chain: h4.chain, store: c4.store, runId: runId4, runDir: runDir4 });
      assert.equal(v4.counts.pendingSeeded, 0);
      assert.equal(v4.pipelineCompleted, false);
      assert.equal(v4.passed, false, 'Blob pipeline stopped during staging must fail verifyRun even when pendingSeeded === 0');

      // Case 5: iterateCandidateOwners streams pages lazily and stops without draining remaining DB pages.
      let ownerPagesFetched = 0;
      const h5 = makePipelineTestHarness({
        rows,
        blobBytes,
        leases,
        writers: [w1, w2],
        onFetchCandidateOwnersPage: () => {
          ownerPagesFetched += 1;
        },
      });
      const collected: string[] = [];
      for await (const entry of iterateCandidateOwners({ db: h5.db, maxEndEpoch: 60, pageSize: 1 })) {
        collected.push(entry.owner);
        if (collected.length >= 1) break;
      }
      assert.deepEqual(collected, [ownerA]);
      assert.equal(ownerPagesFetched, 1, 'Lazy owner generator must stop after first page once limit is satisfied');
    } finally {
      for (const s of stores) s.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('matches non-canonical raw Postgres v.owner across page boundaries and on account resume, avoids quadratic SQLite scans, reports HTTP retries and migrate_progress', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-noncanon-'));
    const store = new RenewalStore(dir);
    try {
      // Strict exact-equality Postgres simulator for PostgresRenewalDb.
      const rawShortOwner = '0xabc';
      const rawUpperOwner = normalizeSuiAddress('0xabc').toUpperCase().replace(/^0X/, '0x');
      const normAbc = normalizeSuiAddress('0xabc');
      const otherOwner = normalizeSuiAddress('0x0001');
      const blobShort = blobIdFromInt(7001n);
      const blobUpper = blobIdFromInt(7002n);
      const blobOther = blobIdFromInt(7003n);
      const pgRows: VectorCandidateRow[] = [
        { id: 'v1', owner: rawShortOwner, namespace: 'ns', blob_id: blobShort, end_epoch: 52, blob_size_bytes: 120 },
        { id: 'v2', owner: rawUpperOwner, namespace: 'ns', blob_id: blobUpper, end_epoch: 52, blob_size_bytes: 120 },
        { id: 'v3', owner: otherOwner, namespace: 'ns', blob_id: blobOther, end_epoch: 52, blob_size_bytes: 120 },
      ];

      const canonicalSqlOwner = (raw: string) =>
        /^0x[0-9a-fA-F]{1,64}$/.test(raw) ? normalizeOwnerKey(raw) : raw;

      const deleteTrackingRows: Array<{ owner: string; blob_id: string; state: string }> = [
        { owner: normAbc, blob_id: blobIdFromInt(7099n), state: 'deleting' },
      ];
      let sawSargableDeleteQuery = false;

      const fakeSqlFactory = (() => {
        const sqlFn: any = async (strings: TemplateStringsArray, ...values: any[]) => {
          const text = strings.join('?');
          if (text.includes("WHERE owner !~ '^0x[0-9a-f]{64}$'")) {
            const nonCanon = [...new Set(pgRows.map((r) => r.owner).filter((o) => !/^0x[0-9a-f]{64}$/.test(o)))];
            return nonCanon.map((owner) => ({ owner }));
          }
          if (text.includes('FROM delete_blobs_tracking')) {
            assert.ok(
              text.includes('WHERE owner = ANY(') && !text.includes('CASE'),
              'fetchDeleteTrackedKeys must keep delete_blobs_tracking.owner sargable (no CASE wrapper)',
            );
            sawSargableDeleteQuery = true;
            const ownersFilter: string[] = values[0];
            const blobIdsFilter: string[] = values[1];
            const statesFilter: string[] = values[2];
            return deleteTrackingRows.filter(
              (r) =>
                ownersFilter.includes(r.owner) &&
                blobIdsFilter.includes(r.blob_id) &&
                statesFilter.includes(r.state),
            );
          }
          if (text.includes('SELECT canonical_owner')) {
            const hasOwnerFilter = text.includes('AND v.owner = ANY(');
            const ownerFilter: string[] | null = hasOwnerFilter ? values[0] : null;
            const maxEndEpoch: number | null = hasOwnerFilter ? values[1] : values[0];
            const afterOwner: string | null = hasOwnerFilter ? values[3] : values[2];
            const limit: number = hasOwnerFilter ? values[5] : values[4];
            const filtered = pgRows
              .filter((r) => !ownerFilter || ownerFilter.includes(r.owner))
              .filter((r) => maxEndEpoch === null || r.end_epoch === null || r.end_epoch <= maxEndEpoch);
            const canonicals = [...new Set(filtered.map((r) => canonicalSqlOwner(r.owner)))].sort();
            return canonicals
              .filter((c) => afterOwner === null || c > afterOwner)
              .slice(0, limit)
              .map((canonical_owner) => ({ canonical_owner }));
          }
          if (text.includes('SELECT DISTINCT v.blob_id')) {
            const ownerFilter: string[] = values[0];
            const maxEndEpoch: number | null = values[1];
            const blobs = [
              ...new Set(
                pgRows
                  .filter((r) => ownerFilter.includes(r.owner))
                  .filter((r) => maxEndEpoch === null || r.end_epoch === null || r.end_epoch <= maxEndEpoch)
                  .map((r) => r.blob_id),
              ),
            ];
            return blobs.map((blob_id) => ({ blob_id }));
          }
          if (text.includes('SELECT v.id,')) {
            const hasOwnerFilter = text.includes('AND v.owner = ANY(');
            const ownerFilter: string[] | null = hasOwnerFilter ? values[0] : null;
            const afterId: string | null = hasOwnerFilter ? values[1] : values[0];
            const maxEndEpoch: number | null = hasOwnerFilter ? values[3] : values[2];
            const limit: number = hasOwnerFilter ? values[5] : values[4];
            return pgRows
              .filter((r) => !ownerFilter || ownerFilter.includes(r.owner))
              .filter((r) => afterId === null || r.id > afterId)
              .filter((r) => maxEndEpoch === null || r.end_epoch === null || r.end_epoch <= maxEndEpoch)
              .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
              .slice(0, limit);
          }
          if (text.includes('to_regclass')) {
            return [{ exists: true }];
          }
          throw new Error(`Unexpected fake SQL query: ${text}`);
        };
        sqlFn.end = async () => {};
        return sqlFn;
      }) as any;

      const pgDb = new PostgresRenewalDb('postgres://localhost/test', 2, fakeSqlFactory);

      // 0. fetchDeleteTrackedKeys keeps delete_blobs_tracking.owner sargable while matching non-canonical input spellings.
      const trackedSet = await pgDb.fetchDeleteTrackedKeys([
        { owner: rawShortOwner, blobId: blobIdFromInt(7099n) },
      ]);
      assert.equal(sawSargableDeleteQuery, true);
      assert.equal(trackedSet.has(`${normAbc}\0${blobIdFromInt(7099n)}`), true);

      // 0b. Canonical-only DBs stay on the indexed SELECT DISTINCT v.owner keyset fast path (no CASE subquery).
      const canonOwnerA = normalizeSuiAddress('0x0010');
      const canonOwnerB = normalizeSuiAddress('0x0020');
      let fastPathOwnerQueries = 0;
      const canonSqlFactory = (() => {
        const sqlFn: any = async (strings: TemplateStringsArray, ...values: any[]) => {
          const text = strings.join('?');
          if (text.includes("WHERE owner !~ '^0x[0-9a-f]{64}$'")) {
            return [];
          }
          if (text.includes('SELECT DISTINCT v.owner')) {
            assert.equal(text.includes('CASE'), false, 'Canonical DB must not wrap v.owner in CASE subquery');
            fastPathOwnerQueries += 1;
            const afterOwner: string | null = values[0];
            const limit: number = values[4];
            return [canonOwnerA, canonOwnerB]
              .filter((o) => afterOwner === null || o > afterOwner)
              .slice(0, limit)
              .map((owner) => ({ owner }));
          }
          throw new Error(`Unexpected canonical SQL query: ${text}`);
        };
        sqlFn.end = async () => {};
        return sqlFn;
      }) as any;
      const canonDb = new PostgresRenewalDb('postgres://localhost/canon', 2, canonSqlFactory);
      const canonPage1 = await canonDb.fetchCandidateOwners({ afterOwner: null, limit: 1, maxEndEpoch: 60 });
      const canonPage2 = await canonDb.fetchCandidateOwners({ afterOwner: canonPage1[0], limit: 1, maxEndEpoch: 60 });
      assert.deepEqual(canonPage1, [canonOwnerA]);
      assert.deepEqual(canonPage2, [canonOwnerB]);
      assert.equal(fastPathOwnerQueries, 2);
      await canonDb.close();

      // 1. Cross-page fetchCandidateOwners returns canonical distinct owners with zero dropped spellings.
      const streamedOwners: string[] = [];
      for await (const entry of iterateCandidateOwners({ db: pgDb, maxEndEpoch: 60, pageSize: 1 })) {
        streamedOwners.push(entry.owner);
      }
      assert.deepEqual(streamedOwners, [otherOwner, normAbc]);

      // 2. Querying by canonical owner alone expands to BOTH raw non-canonical spellings in Postgres.
      const batchForAbc = await pgDb.fetchCandidateBatch({
        afterId: null,
        limit: 10,
        maxEndEpoch: 60,
        owners: [normAbc],
      });
      assert.deepEqual(
        batchForAbc.map((r) => r.id),
        ['v1', 'v2'],
        'Canonical owner filter must match both short-hex and uppercase raw Postgres rows',
      );
      const blobIdsForAbc = await pgDb.fetchOwnerCandidateBlobIds({
        owners: [normAbc],
        maxEndEpoch: 60,
      });
      assert.deepEqual(blobIdsForAbc.sort(), [blobShort, blobUpper].sort());

      // 3. Resuming an incomplete account in runAccountPipeline finds unstaged non-canonical raw Postgres rows.
      const w1 = makeSigner('w-nc1');
      const w2 = makeSigner('w-nc2');
      const writers = [w1.spec, w2.spec];
      const runId = 'resume-noncanon-acct';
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
      // Seed only v1 as already migrated and mark normAbc account as running (interrupted mid-account before v2 was staged).
      store.createOrResumeAccount({ runId, owner: normAbc, eligibleBlobs: 2 });
      store.seedMemory({
        runId,
        seq: 1,
        owner: normAbc,
        blobId: blobShort,
        vectorEntryIds: ['v1'],
        namespace: 'ns',
        sourceObjectId: normalizeSuiAddress('0xaa01'),
        sourceEndEpoch: 52,
        ciphertextSha256: 'deadbeef',
        ciphertextBytes: 120,
        sourceMetadata: { memwal_namespace: 'ns' },
        writerAddress: w1.spec.fundingAddress,
      });
      store.markMemoryMigrated({
        runId,
        owner: normAbc,
        blobId: blobShort,
        newObjectId: normalizeSuiAddress('0xbb01'),
        newEndEpoch: 65,
        registerDigest: 'reg-1',
        certifyDigest: 'cert-1',
        registerGasMist: '1',
        certifyGasMist: '1',
        suiTipMist: '0',
        walCostFrost: '1',
      });

      const blobBytes = new Map<string, Uint8Array>([
        [blobShort, new Uint8Array([1, 2, 3])],
        [blobUpper, new Uint8Array([4, 5, 6])],
        [blobOther, new Uint8Array([7, 8, 9])],
      ]);
      const leases = [
        { owner: normAbc, blobId: blobShort, objectId: normalizeSuiAddress('0xaa01'), storageEndEpoch: 52 },
        { owner: normAbc, blobId: blobUpper, objectId: normalizeSuiAddress('0xaa02'), storageEndEpoch: 52 },
        { owner: otherOwner, blobId: blobOther, objectId: normalizeSuiAddress('0xaa03'), storageEndEpoch: 52 },
      ];
      const harness = makePipelineTestHarness({
        rows: pgRows,
        blobBytes,
        leases,
        writers: [w1, w2],
      });
      // Combine real PostgresRenewalDb (for candidate/owner reads) with harness DB (for updateRenewedEntries/verify).
      const combinedDb: RenewalDb = {
        ...harness.db,
        fetchCandidateBatch: (p) => pgDb.fetchCandidateBatch(p),
        fetchCandidateOwners: (p) => pgDb.fetchCandidateOwners(p),
        fetchOwnerCandidateBlobIds: (p) => pgDb.fetchOwnerCandidateBlobIds(p),
        fetchDeleteTrackedKeys: (p) => pgDb.fetchDeleteTrackedKeys(p),
      };

      // Spy on store.listMemories vs listMemoriesForOwner to verify O(1) owner-scoped lookups.
      let listMemoriesCalls = 0;
      let listMemoriesForOwnerCalls = 0;
      const origListMemories = store.listMemories.bind(store);
      const origListMemoriesForOwner = store.listMemoriesForOwner.bind(store);
      store.listMemories = (...args) => {
        listMemoriesCalls += 1;
        return origListMemories(...args);
      };
      store.listMemoriesForOwner = (...args) => {
        listMemoriesForOwnerCalls += 1;
        return origListMemoriesForOwner(...args);
      };

      const resumeRes = await runAccountPipeline(
        {
          db: combinedDb,
          chain: harness.chain,
          store,
          metadataPool: makeStubMetadataPool(7),
          signers: new Map([
            [w1.spec.fundingAddress, w1.signer],
            [w2.spec.fundingAddress, w2.signer],
          ]),
          ledger: new AddressBalanceLedger(new Set(writers.map((w) => w.fundingAddress)), harness.chain),
          runId,
          runDir,
          renewalEpochs: 15,
          workers: 2,
          chainConcurrency: 2,
          execute: true,
          retryOptions: { fetchImpl: harness.fetchImpl, sleep: async () => {}, maxAttempts: 2, baseDelayMs: 1 },
        },
        {
          trustedUploaders: new Set(writers.map((w) => w.fundingAddress)),
          limit: 2,
          maxEndEpoch: 60,
          optOutOwners: new Set(),
          writers,
        },
      );
      store.listMemories = origListMemories;
      store.listMemoriesForOwner = origListMemoriesForOwner;

      assert.equal(resumeRes.migrated, 3, 'Resume must migrate unstaged non-canonical blobUpper + otherOwner blob');
      assert.equal(store.getMemory(runId, normAbc, blobUpper)?.stage, 'migrated');
      assert.equal(store.getRunAccount(runId, normAbc)?.status, 'complete');
      assert.equal(store.getRunAccount(runId, otherOwner)?.status, 'complete');
      // Only 2 full listMemories calls (start + end of runAccountPipeline); 1 owner-scoped lookup for resumed normAbc, 0 for brand-new otherOwner.
      assert.equal(listMemoriesCalls, 2);
      assert.equal(listMemoriesForOwnerCalls, 1);

      // 4. fetchBlobWithRetry emits options.onRetry on retryable HTTP statuses (e.g. 503).
      let httpAttempts = 0;
      const retryEvents: Array<{ attempt: number; error: string }> = [];
      const fetched = await fetchBlobWithRetry('https://agg.example/v1/blobs/test', {
        maxAttempts: 3,
        baseDelayMs: 1,
        sleep: async () => {},
        onRetry: (info) => retryEvents.push({ attempt: info.attempt, error: info.error }),
        fetchImpl: (async () => {
          httpAttempts += 1;
          if (httpAttempts === 1) return new Response('busy', { status: 503 });
          return new Response(new Uint8Array([9, 8, 7]), { status: 200 });
        }) as typeof fetch,
      });
      assert.equal(fetched.status, 'ok');
      assert.deepEqual(retryEvents, [{ attempt: 1, error: 'HTTP 503' }]);

      // 5. runAccountPipeline emits migrate_progress on large single-owner accounts (>= 25 blobs).
      const bigOwner = normalizeSuiAddress('0x7777');
      const bigRows: VectorCandidateRow[] = [];
      const bigBytes = new Map<string, Uint8Array>();
      const bigLeases: Array<{ owner: string; blobId: string; objectId: string; storageEndEpoch: number }> = [];
      for (let i = 0; i < 26; i++) {
        const bid = blobIdFromInt(8000n + BigInt(i));
        bigRows.push({
          id: `big-${String(i).padStart(2, '0')}`,
          owner: bigOwner,
          namespace: 'ns',
          blob_id: bid,
          end_epoch: 52,
          blob_size_bytes: 16,
        });
        bigBytes.set(bid, new Uint8Array([i + 1, 2, 3, 4]));
        bigLeases.push({
          owner: bigOwner,
          blobId: bid,
          objectId: normalizeSuiAddress(`0x99${String(i).padStart(2, '0')}`),
          storageEndEpoch: 52,
        });
      }
      const bigHarness = makePipelineTestHarness({
        rows: bigRows,
        blobBytes: bigBytes,
        leases: bigLeases,
        writers: [w1, w2],
      });
      const bigRunId = 'big-acct-progress';
      const bigRunDir = path.join(dir, 'runs', bigRunId);
      await mkdir(path.join(bigRunDir, 'ciphertext'), { recursive: true });
      store.createOrResumeRun({
        runId: bigRunId,
        network: 'mainnet',
        runMode: 'account',
        renewalEpochs: 15,
        maxEndEpoch: 60,
        targetCount: 1,
        writersFingerprint: writersFingerprint(writers),
        writers,
      });
      const progressEvents: Array<Record<string, unknown>> = [];
      const bigRes = await runAccountPipeline(
        {
          db: bigHarness.db,
          chain: bigHarness.chain,
          store,
          metadataPool: makeStubMetadataPool(3),
          signers: new Map([
            [w1.spec.fundingAddress, w1.signer],
            [w2.spec.fundingAddress, w2.signer],
          ]),
          ledger: new AddressBalanceLedger(new Set(writers.map((w) => w.fundingAddress)), bigHarness.chain),
          runId: bigRunId,
          runDir: bigRunDir,
          renewalEpochs: 15,
          workers: 4,
          chainConcurrency: 4,
          execute: true,
          retryOptions: { fetchImpl: bigHarness.fetchImpl, sleep: async () => {}, maxAttempts: 2, baseDelayMs: 1 },
          onMetric: (event, data) => {
            if (event === 'migrate_progress') progressEvents.push(data);
          },
        },
        {
          trustedUploaders: new Set(writers.map((w) => w.fundingAddress)),
          limit: 1,
          maxEndEpoch: 60,
          optOutOwners: new Set(),
          writers,
        },
      );
      assert.equal(bigRes.migrated, 26);
      assert.ok(progressEvents.length >= 1, 'runAccountPipeline must emit migrate_progress heartbeats on large accounts');
      assert.equal(progressEvents[0].owner, bigOwner);
      assert.equal(progressEvents[0].migrated, 25);

      await pgDb.close();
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
    let dir: string | undefined;
    let store: RenewalStore | undefined;
    try {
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
      dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-ui-summary-'));
      store = new RenewalStore(dir);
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

      chunks.length = 0;
      const stoppedResumeCmd =
        'npm --prefix tools/renewal run renewal -- run --network mainnet --mode account --count 2 --renewal-epochs 15 --run-id ui-stop-1 --execute';
      ui.renderRunSummary(snap, { stoppedMidway: true, resumeCommand: stoppedResumeCmd });
      const summaryWithCmdOut = stripVTControlCharacters(chunks.join(''));
      const summaryWithCmdLines = summaryWithCmdOut.split('\n');
      assert.ok(
        summaryWithCmdLines.includes(stoppedResumeCmd),
        'Stopped run summary must print resumeCommand on its own borderless line outside clack.note',
      );
      assert.equal(
        summaryWithCmdLines.some((l) => l.includes(stoppedResumeCmd) && /[│┌┐└┘├┤╮╯]/.test(l)),
        false,
        'Stopped run summary resumeCommand line must not have border characters',
      );

      // Forced JSON mode also emits run_summary when stopped midway
      const jsonChunks: string[] = [];
      const jsonUi = new RenewalUi({
        format: 'json',
        stream: { isTTY: true, write: (c) => { jsonChunks.push(c); return true; } },
      });
      try {
        jsonUi.renderRunSummary(snap, { stoppedMidway: true });
      } finally {
        jsonUi.close();
      }
      const parsed = JSON.parse(jsonChunks.join('').trim());
      assert.equal(parsed.event, 'run_summary');
      assert.equal(parsed.runId, 'ui-stop-1');
      assert.equal(parsed.runMode, 'account');
      assert.equal(parsed.counts.migrated, 1);

      // Blob-mode complete summary shows Owners Touched (never 0/N complete), live running shows RUNNING,
      // and complete run with failed audit shows FAILED without suggesting invalid resume.
      store.createOrResumeRun({
        runId: 'ui-blob-done',
        network: 'mainnet',
        runMode: 'blob',
        renewalEpochs: 15,
        maxEndEpoch: 60,
        targetCount: 1,
        writersFingerprint: writersFingerprint([w1, w2]),
        writers: [w1, w2],
      });
      store.seedMemory({
        runId: 'ui-blob-done',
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
      const liveBlobSnap = buildRunSummarySnapshot({ store, runId: 'ui-blob-done' })!;
      const liveChunks: string[] = [];
      const liveUi = new RenewalUi({
        format: 'pretty',
        stream: { isTTY: true, columns: 80, write: (c) => { liveChunks.push(c); return true; } },
        animate: false,
        color: false,
      });
      try {
        liveUi.renderRunSummary(liveBlobSnap, { stoppedMidway: false });
      } finally {
        liveUi.close();
      }
      const liveOut = liveChunks.join('');
      assert.match(liveOut, /RUN SUMMARY \(RUNNING\)/);
      assert.equal(liveOut.includes('STOPPED MIDWAY'), false);
      assert.match(liveOut, /Owners Touched\s+│\s+1/);
      assert.equal(liveOut.includes('in-progress'), false);

      store.markMemoryMigrated({
        runId: 'ui-blob-done',
        owner: ownerA,
        blobId: blob1,
        newObjectId: normalizeSuiAddress('0x202'),
        newEndEpoch: 67,
        registerDigest: 'reg-2',
        certifyDigest: 'cert-2',
        registerGasMist: '1000',
        certifyGasMist: '2000',
        suiTipMist: '500',
        walCostFrost: '50000',
      });
      store.markPipelineCompleted('ui-blob-done', true);
      store.markRunStatus('ui-blob-done', 'failed', 'Verification incomplete (dbFailures=1)');
      const failedAuditSnap = buildRunSummarySnapshot({ store, runId: 'ui-blob-done' })!;
      failedAuditSnap.audit = {
        passed: false,
        dbChecked: 1,
        dbFailures: 1,
        chainChecked: 1,
        chainFailures: 0,
        deletedTolerated: 0,
      };
      assert.equal(hasIncompleteRunWork(failedAuditSnap), false);

      const auditChunks: string[] = [];
      const auditUi = new RenewalUi({
        format: 'pretty',
        stream: { isTTY: true, columns: 80, write: (c) => { auditChunks.push(c); return true; } },
        animate: false,
        color: false,
      });
      try {
        // Even if caller passes stoppedMidway=true, pure post-run audit failure must render FAILED without resume hint.
        auditUi.renderRunSummary(failedAuditSnap, { stoppedMidway: true });
      } finally {
        auditUi.close();
      }
      const auditOut = auditChunks.join('');
      assert.match(auditOut, /RUN SUMMARY \(FAILED\)/);
      assert.equal(auditOut.includes('STOPPED MIDWAY'), false);
      assert.equal(auditOut.includes('Resume: re-run'), false, 'Must not suggest resuming a pure post-run audit failure');

      // Interrupted pipelined run (pipelineCompleted=false, 0 pending, 0 DB/chain failures) still renders STOPPED MIDWAY.
      const interruptedSnap = {
        ...failedAuditSnap,
        pipelineCompleted: false,
        audit: {
          passed: false,
          dbChecked: 1,
          dbFailures: 0,
          chainChecked: 1,
          chainFailures: 0,
          deletedTolerated: 0,
        },
      };
      assert.equal(hasIncompleteRunWork(interruptedSnap), true);
      const interruptedChunks: string[] = [];
      const interruptedUi = new RenewalUi({
        format: 'pretty',
        stream: { isTTY: true, columns: 80, write: (c) => { interruptedChunks.push(c); return true; } },
        animate: false,
        color: false,
      });
      try {
        interruptedUi.renderRunSummary(interruptedSnap, { stoppedMidway: true });
      } finally {
        interruptedUi.close();
      }
      assert.match(interruptedChunks.join(''), /RUN SUMMARY \(STOPPED MIDWAY\)/);

      // Narrow TTY spinner clamping, TERM=dumb animation guard, and unconditional failStep cleanup.
      const narrowChunks: string[] = [];
      const narrowStream = {
        isTTY: true,
        columns: 32,
        write(c: string) {
          narrowChunks.push(c);
          return true;
        },
      };
      const narrowUi = new RenewalUi({ format: 'pretty', stream: narrowStream, animate: true, color: true });
      try {
        narrowUi.startStep('A very long step label that would otherwise wrap on narrow terminals');
        narrowUi.emitEvent('blob_step', { owner: ownerA, blobId: blob1, index: 1, total: 10, step: 'encode', status: 'started' });
        await new Promise((r) => setTimeout(r, 110));
        for (const chunk of narrowChunks) {
          if (chunk.includes('\r\x1b[2K') || chunk.includes('\r\x1b[J')) {
            const visible = stripVTControlCharacters(chunk);
            for (const line of visible.split('\n')) {
              const w = displayWidth(line);
              assert.ok(w <= 31, `Spinner line exceeded cols-1 (31): width=${w} "${line}"`);
            }
          }
        }
        narrowChunks.length = 0;
        narrowUi.failStep('Run aborted', 'unexpected failure');
        await new Promise((r) => setTimeout(r, 110));
        const failOut = stripVTControlCharacters(narrowChunks.join(''));
        assert.match(failOut, /❌ \[ERR\] Run aborted \(\d+(?:\.\d+)?(?:ms|s)\): unexpected failure/);
        assert.equal(failOut.includes('#1/10'), false, 'failStep must unconditionally clear activeBlobs and stop repainting spinner');
      } finally {
        narrowUi.close();
      }

      const prevTerm = process.env.TERM;
      try {
        process.env.TERM = 'dumb';
        const dumbChunks: string[] = [];
        const dumbUi = new RenewalUi({
          format: 'pretty',
          stream: { isTTY: true, columns: 80, write: (c) => { dumbChunks.push(c); return true; } },
        });
        try {
          dumbUi.startStep('Dumb term step');
          await new Promise((r) => setTimeout(r, 110));
          dumbUi.completeStep('Dumb term step');
        } finally {
          dumbUi.close();
        }
        assert.equal(dumbChunks.some((c) => c.includes('\r\x1b[2K')), false, 'TERM=dumb must disable spinner animation');
      } finally {
        if (prevTerm === undefined) delete process.env.TERM;
        else process.env.TERM = prevTerm;
      }
    } finally {
      ui.close();
      store?.close();
      if (dir) await rm(dir, { recursive: true, force: true });
    }
  });

  it('restores process.stderr.write safely on throw/overlap and skips non-TTY stderr hijacking', () => {
    const origWrite = process.stderr.write;
    const seen: Array<{ kind: string; line: string }> = [];
    let shouldThrow = false;
    const detach1 = attachStderrInterceptor((kind, line) => {
      if (shouldThrow) throw new Error('Simulated EPIPE on stdout');
      seen.push({ kind, line });
    });
    try {
      process.stderr.write('(node:1) DeprecationWarning: old api\n');
      process.stderr.write('partial line without newline');
      assert.deepEqual(seen, [{ kind: 'warning', line: '(node:1) DeprecationWarning: old api' }]);

      // Even if onLine throws during detach flush, process.stderr.write MUST be restored in finally.
      shouldThrow = true;
      assert.throws(() => detach1(), /Simulated EPIPE on stdout/);
      assert.equal(process.stderr.write, origWrite, 'stderr.write must be restored even when flush throws');
      // Idempotent second detach call must be a no-op.
      assert.doesNotThrow(() => detach1());
    } finally {
      if (process.stderr.write !== origWrite) process.stderr.write = origWrite;
    }

    // Overlapping interceptors: detaching outer first must not clobber inner's active hook.
    const seenInner: string[] = [];
    const detachOuter = attachStderrInterceptor(() => {});
    const detachInner = attachStderrInterceptor((_k, line) => seenInner.push(line));
    try {
      const innerWrapped = process.stderr.write;
      detachOuter();
      assert.equal(process.stderr.write, innerWrapped, 'Detaching stale outer interceptor must not overwrite newer hook');
      process.stderr.write('inner error line\n');
      assert.deepEqual(seenInner, ['inner error line']);
      detachInner();
      assert.notEqual(process.stderr.write, innerWrapped);
    } finally {
      detachInner();
      detachOuter();
      process.stderr.write = origWrite;
    }

    // Non-TTY stderr (e.g., redirected 2>err.log) must NOT be hijacked by RenewalUi.
    const origIsTTYDesc = Object.getOwnPropertyDescriptor(process.stderr, 'isTTY');
    Object.defineProperty(process.stderr, 'isTTY', { configurable: true, value: false });
    const ui = new RenewalUi({ format: 'pretty' });
    try {
      assert.equal(
        process.stderr.write,
        origWrite,
        'RenewalUi must not hijack process.stderr.write when stderr is non-TTY',
      );
    } finally {
      ui.close();
      if (origIsTTYDesc) Object.defineProperty(process.stderr, 'isTTY', origIsTTYDesc);
      else delete (process.stderr as { isTTY?: boolean }).isTTY;
    }
  });

  it('clears orphaned scan spinner on stepSeparator/section, guards JSONL from animate:true, and scrubs all stdout paths', async () => {
    // 1. Orphaned scan spinner cleared by stepSeparator() and section()
    const scanChunks: string[] = [];
    const scanUi = new RenewalUi({
      format: 'pretty',
      stream: { isTTY: true, columns: 80, write: (c) => { scanChunks.push(c); return true; } },
      animate: true,
      color: false,
    });
    try {
      scanUi.emitEvent('scan_progress', {
        mode: 'account',
        stage: 'db_page',
        page: 1,
        scannedRows: 10,
        uniqueOwnersScanned: 2,
        eligibleBlobs: 0,
        eligibleAccounts: 0,
        skipsTotal: 0,
      });
      assert.equal(scanUi.activeStepLabel, 'Scan eligible cohort');
      scanChunks.length = 0;
      scanUi.stepSeparator();
      assert.equal(scanUi.activeStepLabel, null, 'stepSeparator must clear orphaned activeStep');
      await new Promise((r) => setTimeout(r, 120));
      const afterSep = stripVTControlCharacters(scanChunks.join(''));
      assert.equal(afterSep.includes('Scan eligible cohort'), false, 'Zombie scan spinner must not repaint after stepSeparator');
    } finally {
      scanUi.close();
    }

    // 2. JSONL mode ignores animate:true and never emits ANSI escape sequences
    const jsonChunks: string[] = [];
    const jsonUi = new RenewalUi({
      format: 'json',
      animate: true,
      scrub: (t) => scrubCredentials(t, extractDatabaseSecretTokens('postgres://admin:S3cr3tPass!@db.internal:5432/memwal')),
      stream: { isTTY: true, columns: 80, write: (c) => { jsonChunks.push(c); return true; } },
    });
    try {
      jsonUi.startStep('Check DB', 'postgres://admin:S3cr3tPass!@db.internal:5432/memwal');
      jsonUi.updateStep('still running');
      jsonUi.emitEvent('blob_step', {
        owner: normalizeSuiAddress('0x1'),
        blobId: blobIdFromInt(1n),
        index: 1,
        total: 1,
        step: 'fetch',
        status: 'started',
        detail: 'Bearer tok_verysecret_1234567890',
      });
      await new Promise((r) => setTimeout(r, 120));
      jsonUi.completeStep('Check DB');
      jsonUi.emitEvent('systemic_stop', {
        error: 'failed against postgres://admin:S3cr3tPass!@db.internal:5432/memwal with Bearer tok_verysecret_1234567890 and suiprivkey1qqqqqq123456',
      });
    } finally {
      jsonUi.close();
    }
    const rawJsonOut = jsonChunks.join('');
    assert.equal(rawJsonOut.includes('\x1b['), false, 'JSONL mode must never emit ANSI spinner sequences even when animate:true');
    assert.equal(rawJsonOut.includes('S3cr3tPass!'), false, 'JSONL output must scrub DB credentials');
    assert.equal(rawJsonOut.includes('tok_verysecret_1234567890'), false, 'JSONL output must scrub Bearer tokens');
    assert.equal(rawJsonOut.includes('suiprivkey1'), false, 'JSONL output must scrub Sui private keys');
    const parsedLine = JSON.parse(rawJsonOut.trim());
    assert.equal(parsedLine.event, 'systemic_stop');
    assert.match(parsedLine.error, /postgres:\/\/\[REDACTED\]@db\.internal:5432\/memwal/);

    // 3. Pretty mode scrubs every stdout path (steps, blob_step, skips, errors, animated activeBlobs)
    const secretDbUrl = 'postgres://svc:TopSecretPw99@pg.internal:5432/memwal';
    const prettyChunks: string[] = [];
    const prettyUi = new RenewalUi({
      format: 'pretty',
      animate: false,
      color: false,
      scrub: (t) => scrubCredentials(t, extractDatabaseSecretTokens(secretDbUrl)),
      stream: { isTTY: true, columns: 48, write: (c) => { prettyChunks.push(c); return true; } },
    });
    try {
      prettyUi.startStep('Connect', secretDbUrl);
      prettyUi.completeStep('Connect', `ok ${secretDbUrl}`);
      prettyUi.emitEvent('blob_step', {
        owner: normalizeSuiAddress('0x2'),
        blobId: blobIdFromInt(2n),
        index: 1,
        total: 1,
        step: 'fetch',
        status: 'started',
        detail: `auth Bearer abcdef1234567890 via ${secretDbUrl}`,
      });
      prettyUi.emitEvent('memory_skipped', {
        owner: normalizeSuiAddress('0x2'),
        blobId: blobIdFromInt(2n),
        reason: 'err',
        error: `bad url ${secretDbUrl} and TopSecretPw99`,
      });
      prettyUi.emitEvent('systemic_stop', {
        owner: normalizeSuiAddress('0x2'),
        blobId: blobIdFromInt(2n),
        error: `fatal ${secretDbUrl}`,
      });
      prettyUi.failStep('Preflight', `failed ${secretDbUrl}`);
    } finally {
      prettyUi.close();
    }
    const prettyOut = stripVTControlCharacters(prettyChunks.join(''));
    assert.equal(prettyOut.includes('TopSecretPw99'), false, 'Pretty output must scrub DB password on all stdout paths');
    assert.equal(prettyOut.includes('abcdef1234567890'), false, 'Pretty output must scrub Bearer tokens on all stdout paths');
    assert.match(prettyOut, /postgres:\/\/\[REDACTED\]@pg\.internal:5432\/memwal/);

    // 4. Animated activeBlobs spinner detail lines scrub secrets BEFORE clipping (both narrow & wide)
    const animStream = {
      isTTY: true,
      columns: 80,
      chunks: [] as string[],
      write(c: string) {
        this.chunks.push(c);
        return true;
      },
    };
    const animUi = new RenewalUi({
      format: 'pretty',
      animate: true,
      color: false,
      scrub: (t) => scrubCredentials(t, extractDatabaseSecretTokens(secretDbUrl)),
      stream: animStream,
    });
    try {
      animUi.emitEvent('blob_step', {
        owner: normalizeSuiAddress('0x3'),
        blobId: blobIdFromInt(3n),
        index: 1,
        total: 1,
        step: 'upload',
        status: 'started',
        detail: `relay ${secretDbUrl}`,
      });
      const narrowAnimOut = stripVTControlCharacters(animStream.chunks.join(''));
      assert.equal(narrowAnimOut.includes('TopSecretPw99'), false, 'Clipped animated spinner must never leak password');
      assert.equal(narrowAnimOut.includes('svc:'), false, 'Clipped animated spinner must redact credentials before clipping');

      animStream.columns = 140;
      animStream.chunks.length = 0;
      animUi.emitEvent('blob_step', {
        owner: normalizeSuiAddress('0x3'),
        blobId: blobIdFromInt(3n),
        index: 1,
        total: 1,
        step: 'upload',
        status: 'progress',
        detail: `relay ${secretDbUrl}`,
      });
    } finally {
      animUi.close();
    }
    const wideAnimOut = stripVTControlCharacters(animStream.chunks.join(''));
    assert.equal(wideAnimOut.includes('TopSecretPw99'), false, 'Animated activeBlobs spinner must scrub credentials');
    assert.match(wideAnimOut, /postgres:\/\/\[REDACTED\]@pg\.internal/);

    // 5. Common/dev Postgres passwords must NOT corrupt JSONL fields, URLs, paths, addresses, or resume commands
    for (const devUrl of [
      'postgres://memwal:memwal@localhost:15432/memwal',
      'postgres://user:test@localhost:5432/db',
      'postgres://admin:postgres@localhost:5432/app',
      'postgres://admin:0000@localhost:5432/app',
      'postgres://admin:00000000@localhost:5432/app',
      'postgres://admin:12345678@localhost:5432/app',
      'postgres://admin:password@localhost:5432/app',
      'postgres://myuser999:myuser999@localhost:5432/app',
      'postgres://admin:mydbname99@localhost:5432/mydbname99',
    ]) {
      assert.deepEqual(
        extractDatabaseSecretTokens(devUrl),
        [],
        `Common/low-entropy password in ${devUrl} must not produce literal replacement tokens`,
      );
      const devScrub = (t: string) => scrubCredentials(t, extractDatabaseSecretTokens(devUrl));
      // Structural URL credentials are still redacted unconditionally.
      assert.match(devScrub(`connect failed: ${devUrl}`), /postgres:\/\/\[REDACTED\]@localhost:/);
      // Structured JSONL fields, URLs, paths, addresses, and formatted costs remain intact.
      const serialized = jsonStableScrubbed(
        {
          at: '2026-12-11T00:00:00Z',
          event: 'run_stopped',
          runId: 'renew-testnet-2026-memwal',
          network: 'testnet',
          owner: '0x0000000000000000000000000000000000000000000000000000000000001234',
          relayerUrl: 'https://relayer.dev.memwal.ai',
          reportPath: '/tmp/.memwal-renewal/runs/renew-testnet-2026-memwal/report.json',
          totalSui: '0.000000',
          reason: `postgres failed against ${devUrl}`,
        },
        devScrub,
      );
      const obj = JSON.parse(serialized);
      assert.equal(obj.network, 'testnet');
      assert.equal(obj.runId, 'renew-testnet-2026-memwal');
      assert.equal(obj.relayerUrl, 'https://relayer.dev.memwal.ai');
      assert.equal(obj.reportPath, '/tmp/.memwal-renewal/runs/renew-testnet-2026-memwal/report.json');
      assert.equal(obj.owner, '0x0000000000000000000000000000000000000000000000000000000000001234');
      assert.equal(obj.totalSui, '0.000000');
      assert.match(obj.reason, /postgres:\/\/\[REDACTED\]@localhost:/);
    }

    // 6. Postgres URLs with unencoded '@' in password and `?password=` query params are fully redacted
    const atUrl = 'postgres://admin:foo@BarSecret99!@db.internal:5432/memwal';
    const atRedacted = scrubCredentials(`conn error: ${atUrl}`);
    assert.equal(atRedacted, 'conn error: postgres://[REDACTED]@db.internal:5432/memwal');
    assert.equal(atRedacted.includes('BarSecret99!'), false);
    const atTokens = extractDatabaseSecretTokens(atUrl);
    assert.ok(atTokens.includes('foo@BarSecret99!'), 'extractDatabaseSecretTokens must decode unencoded @ password');
    assert.equal(scrubCredentials('bare leak foo@BarSecret99!', atTokens), 'bare leak [REDACTED]');

    const queryPwUrl = 'postgres://db.internal:5432/memwal?user=admin&password=BarSecret99!&sslmode=require';
    const queryRedacted = scrubCredentials(`query conn: ${queryPwUrl}`);
    assert.equal(
      queryRedacted,
      'query conn: postgres://db.internal:5432/memwal?user=admin&password=[REDACTED]&sslmode=require',
    );
    assert.equal(queryRedacted.includes('BarSecret99!'), false);
    const queryTokens = extractDatabaseSecretTokens(queryPwUrl);
    assert.ok(queryTokens.includes('BarSecret99!'), 'extractDatabaseSecretTokens must extract ?password= value');
    assert.equal(scrubCredentials('bare query leak BarSecret99!', queryTokens), 'bare query leak [REDACTED]');

    // Structured non-secret JSON keys remain intact even if a high-entropy password substring matches a path/runId.
    const structuredSafe = JSON.parse(
      jsonStableScrubbed(
        {
          runId: 'run-BarSecret99!-1',
          reportPath: '/tmp/BarSecret99!/report.json',
          error: 'auth failed for BarSecret99!',
        },
        (t) => scrubCredentials(t, queryTokens),
      ),
    );
    assert.equal(structuredSafe.runId, 'run-BarSecret99!-1');
    assert.equal(structuredSafe.reportPath, '/tmp/BarSecret99!/report.json');
    assert.equal(structuredSafe.error, 'auth failed for [REDACTED]');
  });

  it('clamps renderTable to narrow & dynamic terminal widths, sanitizes CRLF/tabs, handles columns=0, and formats durations/BigInt cleanly', () => {
    // 1. renderTable sanitizes \r\n, \r, and \t and stays within maxWidth
    const table = renderTable(
      'Title\r\nLine2',
      ['Col A', 'Col B'],
      [['a\r\nb\tc', 'value\rwith\tcr\tand\tlong-unbroken-segment-0123456789abcdef0123456789']],
      44,
    );
    assert.equal(table.includes('\r'), false, 'renderTable must strip CR');
    assert.equal(table.includes('\t'), false, 'renderTable must expand tabs');
    const borderedLines = table.split('\n').filter((l) => l.startsWith('┌') || l.startsWith('│') || l.startsWith('├') || l.startsWith('└'));
    const expectedBorderWidth = displayWidth(borderedLines[0]);
    assert.ok(expectedBorderWidth <= 44, `Table width ${expectedBorderWidth} exceeded maxWidth=44`);
    for (const line of borderedLines) {
      assert.equal(displayWidth(line), expectedBorderWidth, `Misaligned table row: "${line}"`);
    }

    // 2. RenewalUi clamps renderPlanSummary tables to dynamic stream.columns and handles columns=0
    const dynamicStream = {
      isTTY: true,
      columns: 0 as number,
      chunks: [] as string[],
      write(chunk: string) {
        this.chunks.push(chunk);
        return true;
      },
    };
    const dynUi = new RenewalUi({ format: 'pretty', stream: dynamicStream, animate: true, color: false });
    try {
      // columns === 0 must fall back to 78 (not collapse spinnerMaxColumns to 1)
      dynUi.startStep('Zero-column PTY step');
      const zeroOut = stripVTControlCharacters(dynamicStream.chunks.join(''));
      assert.match(zeroOut, /Zero-column PTY step/, 'columns=0 must not collapse spinner width to 1');

      // Resize stream to 50 cols (simulating SIGWINCH) and render plan summary tables
      dynamicStream.columns = 50;
      dynamicStream.chunks.length = 0;
      dynUi.renderPlanSummary({
        network: 'mainnet',
        mode: 'blob',
        currentEpoch: 50,
        epochDurationMs: 1_209_600_000,
        renewalEpochs: 15,
        maxEndEpoch: 60,
        targetCount: 100,
        targetOwnersCount: 0,
        scannedRows: 500,
        eligibleAccounts: 12,
        eligibleUniqueBlobs: 100,
        eligibleVectorEntries: 250,
        totalCiphertextBytes: 1_048_576,
        avgCiphertextBytes: 10_485,
        estimatedWalFrost: '123456789000',
        estimatedWal: '123.456789',
        estimatedSuiMist: '5000000000',
        estimatedSui: '5.000000',
        writerCount: 4,
        workers: 8,
        chainConcurrency: 4,
        estimatedMinutes: 3.5,
        skipsTotal: 2,
        skipsByReason: { already_long_enough_for_this_target_epoch: 2 },
        note: 'test',
      });
      const planOut = stripVTControlCharacters(dynamicStream.chunks.join(''));
      for (const line of planOut.split('\n')) {
        if (line.includes('┌') || line.includes('├') || line.includes('└') || /│\s+│/.test(line)) {
          assert.ok(
            displayWidth(line) <= 50,
            `Table line overflowed 50-col terminal: width=${displayWidth(line)} "${line}"`,
          );
        }
      }
    } finally {
      dynUi.close();
    }

    // 3. formatDurationMs carry-over edge cases
    assert.equal(formatDurationMs(-5), '0ms');
    assert.equal(formatDurationMs(0), '0ms');
    assert.equal(formatDurationMs(999.4), '999ms');
    assert.equal(formatDurationMs(999.6), '1.00s');
    assert.equal(formatDurationMs(9_995), '10.0s');
    assert.equal(formatDurationMs(59_950), '1m 0s');
    assert.equal(formatDurationMs(119_500), '2m 0s');
    assert.equal(formatDurationMs(3_599_500), '1h 0m');

    // 4. formatFrostOrMist blank rejection and exact BigInt division
    assert.equal(formatFrostOrMist(''), '');
    assert.equal(formatFrostOrMist('   '), '   ');
    assert.equal(formatFrostOrMist('abc'), 'abc');
    assert.equal(formatFrostOrMist('0'), '0.000000');
    assert.equal(formatFrostOrMist('499'), '0.000000');
    assert.equal(formatFrostOrMist('500'), '0.000001');
    assert.equal(formatFrostOrMist('-1500000000'), '-1.500000');
    assert.equal(formatFrostOrMist('9007199254740993123456'), '9007199254740.993123');
  });
});

describe('safe .env defaults, workspace boundaries, --no-env-files, and .local/renewal/state', () => {
  it('parses .env files, bounds workspace discovery at repoRoot, isolates mainnet, and enforces --env-file/--no-env-files', async () => {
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

    const parsedFlags = parseCliArgs([
      'plan',
      '--network',
      'testnet',
      '--env-file',
      '/tmp/a.env',
      '--env-file',
      '/tmp/b.env',
      '--no-env-files',
    ]);
    assert.deepEqual(parsedFlags.envFiles, ['/tmp/a.env', '/tmp/b.env']);
    assert.equal(parsedFlags.noEnvFiles, true);

    // Default stateDir points under .local/renewal/state when MEMWAL_RENEWAL_STATE_DIR is unset.
    const prevStateEnv = process.env.MEMWAL_RENEWAL_STATE_DIR;
    delete process.env.MEMWAL_RENEWAL_STATE_DIR;
    try {
      assert.equal(resolveStateDir(), path.resolve(resolveDefaultStateDir()));
      assert.ok(resolveStateDir().endsWith(path.join('.local', 'renewal', 'state')));
    } finally {
      if (prevStateEnv !== undefined) process.env.MEMWAL_RENEWAL_STATE_DIR = prevStateEnv;
    }

    // Hardened E2E runner secret redaction covers query password=, unencoded @, Bearer tokens,
    // and filters short/common dev passwords so URLs like relayer.dev.memwal.ai are never corrupted.
    const pwUrl = 'postgresql://u:s@cr3t@db.example.com/app?sslmode=require&password=QuerySecret99';
    const tokens = extractDatabasePasswordTokens(pwUrl);
    assert.ok(tokens.includes('QuerySecret99'));
    const scrubbed = scrubSecrets(
      `url=${pwUrl} bearer=Bearer abcdefghijklmnopqrstuvwx1234`,
      tokens,
    );
    assert.equal(scrubbed.includes('s@cr3t'), false);
    assert.equal(scrubbed.includes('QuerySecret99'), false);
    assert.equal(scrubbed.includes('abcdefghijklmnopqrstuvwx1234'), false);

    const commonDevTokens = extractDatabasePasswordTokens(
      'postgresql://user:memwal@localhost:5432/memwal?password=test',
    );
    assert.equal(commonDevTokens.includes('memwal'), false);
    assert.equal(commonDevTokens.includes('test'), false);
    assert.equal(
      scrubSecrets('relayer=https://relayer.dev.memwal.ai net=testnet', commonDevTokens),
      'relayer=https://relayer.dev.memwal.ai net=testnet',
    );

    const root = await mkdtemp(path.join(os.tmpdir(), 'renewal-env-defaults-'));
    try {
      const worktreeSub = path.join(root, '.worktrees', 'feat', 'tools', 'renewal');
      const localRenewal = path.join(root, '.local', 'renewal');
      const legacyLocalE2e = path.join(root, '.local', 'e2e-renewal');
      await mkdir(worktreeSub, { recursive: true });
      await mkdir(legacyLocalE2e, { recursive: true });

      const dotEnvPath = path.join(root, '.env');
      const extraEnvPath = path.join(root, 'override.env');
      const legacyWritersPath = path.join(legacyLocalE2e, 'writers.testnet.json');
      await writeFile(
        dotEnvPath,
        'DATABASE_URL=postgres://dev:pass@ep-dev.aws.neon.tech/memwal\nMEMWAL_SERVER_URL=https://relayer.dev.memwal.ai\nMEMWAL_PRIVATE_KEY=suiprivkey1shouldnotload\nMEMWAL_OWNER_BEARER_TOKEN=tok-secret\nMEMWAL_DELEGATE_KEY=del-secret\n',
      );
      await writeFile(extraEnvPath, 'MEMWAL_SERVER_URL=https://explicit-file.dev.memwal.ai\n');
      await writeFile(legacyWritersPath, '[]');

      assert.equal(resolveLocalRenewalDir([worktreeSub]), localRenewal);
      assert.equal(resolveDefaultStateDir([worktreeSub]), path.join(localRenewal, 'state'));

      // Discovery must stop strictly at repoRoot and ignore ancestor .env outside the repo.
      const outerHost = await mkdtemp(path.join(os.tmpdir(), 'renewal-outer-env-'));
      try {
        const innerRepo = path.join(outerHost, 'repo');
        const innerPkg = path.join(innerRepo, 'tools', 'renewal');
        await mkdir(innerPkg, { recursive: true });
        await writeFile(path.join(outerHost, '.env'), 'DATABASE_URL=postgres://leaked:ancestor@bad/db\n');
        await writeFile(path.join(innerRepo, 'pnpm-workspace.yaml'), 'packages:\n  - tools/*\n');
        const anchors = findWorkspaceAnchors([innerPkg]);
        assert.equal(anchors.repoRoot, innerRepo);
        assert.deepEqual(anchors.dotEnvPaths, [], 'Discovery must stop strictly at repoRoot and ignore ancestor .env');
      } finally {
        await rm(outerHost, { recursive: true, force: true });
      }

      // Testnet auto-loads .env (excluding E2E client secrets), honors shell env & explicit --env-file precedence,
      // and discovers legacy .local/e2e-renewal/writers.testnet.json (preferring .local/renewal/ when present).
      const cliEnv: NodeJS.ProcessEnv = { MEMWAL_ACCOUNT_ID: '0xfrom-shell' };
      const cliTestnet = resolveCliEnvDefaults({
        env: cliEnv,
        startDirs: [worktreeSub],
        explicitEnvFiles: [extraEnvPath],
        network: 'testnet',
      });
      assert.equal(cliEnv.DATABASE_URL, 'postgres://dev:pass@ep-dev.aws.neon.tech/memwal');
      assert.equal(cliEnv.MEMWAL_SERVER_URL, 'https://explicit-file.dev.memwal.ai');
      assert.equal(cliEnv.MEMWAL_ACCOUNT_ID, '0xfrom-shell');
      assert.equal(cliEnv.MEMWAL_PRIVATE_KEY, undefined, 'Implicit CLI .env loading must never load E2E client secrets');
      assert.equal(cliEnv.MEMWAL_OWNER_BEARER_TOKEN, undefined);
      assert.equal(cliEnv.MEMWAL_DELEGATE_KEY, undefined);
      assert.equal(cliTestnet.defaultTestnetWritersFile, legacyWritersPath);

      await mkdir(localRenewal, { recursive: true });
      const primaryWritersPath = path.join(localRenewal, 'writers.testnet.json');
      await writeFile(primaryWritersPath, '[]');
      const preferredRes = resolveCliEnvDefaults({ env: {}, startDirs: [worktreeSub], network: 'testnet' });
      assert.equal(preferredRes.defaultTestnetWritersFile, primaryWritersPath);

      // --no-env-files skips implicit testnet .env and writers.testnet.json discovery.
      const cliNoEnv: NodeJS.ProcessEnv = {};
      const cliDisabled = resolveCliEnvDefaults({
        env: cliNoEnv,
        startDirs: [worktreeSub],
        network: 'testnet',
        noEnvFiles: true,
      });
      assert.equal(cliNoEnv.DATABASE_URL, undefined);
      assert.equal(cliDisabled.defaultTestnetWritersFile, undefined);

      // Mainnet must never auto-load implicit workspace .env or testnet writers.
      const cliMainnetEnv: NodeJS.ProcessEnv = {};
      const cliMainnet = resolveCliEnvDefaults({
        env: cliMainnetEnv,
        startDirs: [worktreeSub],
        network: 'mainnet',
      });
      assert.equal(cliMainnetEnv.DATABASE_URL, undefined);
      assert.deepEqual(cliMainnet.loadedEnvFiles, []);
      assert.equal(cliMainnet.defaultTestnetWritersFile, undefined);

      // Missing explicit --env-file must fail closed on any network.
      const missingExplicit = path.join(root, 'does-not-exist.env');
      assert.throws(
        () =>
          resolveCliEnvDefaults({
            env: {},
            startDirs: [worktreeSub],
            network: 'mainnet',
            explicitEnvFiles: [missingExplicit],
          }),
        /Explicit --env-file does not exist/,
      );

      // Direct applyEnvFiles skips optional missing files cleanly.
      const applied = applyEnvFiles({ env: {}, filePaths: [path.join(root, 'missing.env'), dotEnvPath] });
      assert.deepEqual(applied.loadedFiles, [dotEnvPath]);
      assert.equal(applied.keySources.DATABASE_URL, dotEnvPath);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('prevents linked git worktree .git files from climbing into unrelated outer .git ancestors', async () => {
    const outer = await mkdtemp(path.join(os.tmpdir(), 'renewal-linked-wt-'));
    try {
      const outerGitDir = path.join(outer, '.git');
      const outerLocalRenewal = path.join(outer, '.local', 'renewal');
      const realRepo = path.join(outer, 'real-repo');
      const realRepoWtMeta = path.join(realRepo, '.git', 'worktrees', 'sibling-wt');
      const siblingWt = path.join(outer, 'sibling-wt');
      const siblingWtPkg = path.join(siblingWt, 'tools', 'renewal');

      const ownedNestedWtMeta = path.join(realRepo, '.git', 'worktrees', 'nested-wt');
      const ownedNestedWt = path.join(realRepo, 'nested-wt');
      const ownedNestedWtPkg = path.join(ownedNestedWt, 'tools', 'renewal');

      await mkdir(outerGitDir, { recursive: true });
      await mkdir(outerLocalRenewal, { recursive: true });
      await mkdir(realRepoWtMeta, { recursive: true });
      await mkdir(siblingWtPkg, { recursive: true });
      await mkdir(ownedNestedWtMeta, { recursive: true });
      await mkdir(ownedNestedWtPkg, { recursive: true });

      await writeFile(path.join(outer, '.env'), 'DATABASE_URL=postgres://leaked:outer@bad/db\n');
      await writeFile(path.join(realRepo, '.env'), 'DATABASE_URL=postgres://owned:inner@good/db\n');
      await writeFile(path.join(siblingWt, '.git'), 'gitdir: ../real-repo/.git/worktrees/sibling-wt\n');
      await writeFile(path.join(ownedNestedWt, '.git'), 'gitdir: ../.git/worktrees/nested-wt\n');

      // Sibling worktree points to real-repo, NOT outer — must stop at siblingWt and never load outer/.env.
      const siblingAnchors = findWorkspaceAnchors([siblingWtPkg]);
      assert.equal(siblingAnchors.repoRoot, siblingWt);
      assert.deepEqual(siblingAnchors.dotEnvPaths, []);
      assert.equal(siblingAnchors.localRenewalDir, null);

      // Nested worktree whose gitdir points into real-repo/.git/worktrees/ climbs once to realRepo and stops there.
      const ownedAnchors = findWorkspaceAnchors([ownedNestedWtPkg]);
      assert.equal(ownedAnchors.repoRoot, realRepo);
      assert.deepEqual(ownedAnchors.dotEnvPaths, [path.join(realRepo, '.env')]);
      assert.equal(ownedAnchors.localRenewalDir, null);
    } finally {
      await rm(outer, { recursive: true, force: true });
    }
  });

  it('applies MEMWAL_RENEWAL_STATE_DIR and DATABASE_URL scrubbing from --env-file and testnet .env in CLI status', async () => {
    const execFileAsync = promisify(execFile);
    const packageRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
    const cliEntry = path.join(packageRoot, 'src', 'cli.ts');
    const tsxLoader = path.join(packageRoot, 'node_modules', 'tsx', 'dist', 'esm', 'index.mjs');

    const root = await mkdtemp(path.join(os.tmpdir(), 'renewal-cli-status-env-'));
    try {
      const repoDir = path.join(root, 'repo');
      const mainnetStateDir = path.join(root, 'mainnet-state');
      const testnetStateDir = path.join(root, 'testnet-state');
      const cliOverrideDir = path.join(root, 'cli-override-state');
      await mkdir(path.join(repoDir, '.local', 'renewal'), { recursive: true });
      await mkdir(cliOverrideDir, { recursive: true });
      await writeFile(path.join(repoDir, 'pnpm-workspace.yaml'), 'packages:\n  - tools/*\n');

      const writers = [makeWriter('w1'), makeWriter('w2')];
      const seedRun = (dir: string, runId: string, network: 'mainnet' | 'testnet', lastError: string) => {
        const store = new RenewalStore(dir, { readOnly: false });
        try {
          store.createOrResumeRun({
            runId,
            network,
            runMode: 'blob',
            renewalEpochs: 5,
            maxEndEpoch: 100,
            targetCount: 10,
            writersFingerprint: writersFingerprint(writers),
            writers,
          });
          store.markRunStatus(runId, 'failed', lastError);
        } finally {
          store.close();
        }
      };

      const mainnetSecret = 'SuperSecretEnvFilePw99';
      seedRun(
        mainnetStateDir,
        'mainnet-env-run-1',
        'mainnet',
        `postgres auth failed with token ${mainnetSecret}`,
      );
      seedRun(testnetStateDir, 'testnet-dotenv-run-1', 'testnet', 'transient error');

      const mainnetEnvFile = path.join(root, 'mainnet.env');
      await writeFile(
        mainnetEnvFile,
        `MEMWAL_RENEWAL_STATE_DIR=${mainnetStateDir}\nDATABASE_URL=postgresql://admin:${mainnetSecret}@db.example.com/memwal\n`,
      );
      await writeFile(
        path.join(repoDir, '.env'),
        `MEMWAL_RENEWAL_STATE_DIR=${testnetStateDir}\n`,
      );

      const cleanEnv: NodeJS.ProcessEnv = { ...process.env };
      delete cleanEnv.MEMWAL_RENEWAL_STATE_DIR;
      delete cleanEnv.DATABASE_URL;

      const runCli = (args: string[], cwd = repoDir) =>
        execFileAsync(
          process.execPath,
          ['--no-deprecation', '--import', tsxLoader, '--', cliEntry, ...args],
          {
            cwd,
            env: cleanEnv,
          },
        );

      // 1. status --network mainnet --env-file loads MEMWAL_RENEWAL_STATE_DIR and scrubs DATABASE_URL password in lastError.
      const mainnetRes = await runCli(['status', '--network', 'mainnet', '--env-file', mainnetEnvFile]);
      const mainnetJson = JSON.parse(mainnetRes.stdout.trim());
      assert.equal(mainnetJson.runId, 'mainnet-env-run-1');
      assert.equal(mainnetJson.lastError.includes(mainnetSecret), false);
      assert.ok(mainnetJson.lastError.includes('[REDACTED]'));

      // 2. Explicit --state-dir still overrides MEMWAL_RENEWAL_STATE_DIR from --env-file.
      const overrideRes = await runCli([
        'status',
        '--network',
        'mainnet',
        '--env-file',
        mainnetEnvFile,
        '--state-dir',
        cliOverrideDir,
      ]);
      const overrideJson = JSON.parse(overrideRes.stdout.trim());
      assert.equal(overrideJson.status, 'no_matching_run');
      assert.equal(overrideJson.stateDir, path.resolve(cliOverrideDir));

      // 3. status --env-file <missing> fails closed instead of silently succeeding.
      await assert.rejects(
        () => runCli(['status', '--network', 'mainnet', '--env-file', path.join(root, 'missing.env')]),
        (err: any) => {
          assert.match(String(err?.stderr ?? err?.message ?? ''), /Explicit --env-file does not exist/);
          return true;
        },
      );

      // 4. Testnet status auto-loads MEMWAL_RENEWAL_STATE_DIR from workspace .env, and --no-env-files disables it.
      const testnetRes = await runCli(['status', '--network', 'testnet']);
      const testnetJson = JSON.parse(testnetRes.stdout.trim());
      assert.equal(testnetJson.runId, 'testnet-dotenv-run-1');

      const testnetNoEnvRes = await runCli(['status', '--network', 'testnet', '--no-env-files']);
      const testnetNoEnvJson = JSON.parse(testnetNoEnvRes.stdout.trim());
      assert.equal(testnetNoEnvJson.status, 'no_matching_run');
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});

