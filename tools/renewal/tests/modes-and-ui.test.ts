import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';
import { stripVTControlCharacters } from 'node:util';
import { Transaction, coinWithBalance } from '@mysten/sui/transactions';
import { normalizeStructTag, normalizeSuiAddress } from '@mysten/sui/utils';
import { blobIdFromInt, blobIdToInt } from '@mysten/walrus';
import {
  discoverLocalE2eSessions,
  finalizeE2eCleanupConfig,
  mergeE2eSessions,
  parseRunTagFromNamespace,
  promptInteractiveE2eCleanup,
  resolveE2eCleanupDraftConfig,
  type E2eSessionInfo,
} from '../src/e2e-cleanup-mode.js';
import {
  maskDatabaseUrl,
  promptInteractiveE2eConfig,
  renderE2eReviewTable,
  resolveE2eDraftConfig,
  resolveE2eRunConfig,
} from '../src/e2e-mode.js';
import {
  CLI_MODES,
  CLI_MODE_SPECS,
  buildE2eCleanupCommand,
  buildE2eRetryCommand,
  buildPlanRetryCommand,
  buildRehearsalSeedResumeCommand,
  buildRenewalResumeCommand,
  buildVerifyRetryCommand,
  formatMainUsage,
  formatModeUsage,
} from '../src/cli-modes.js';
import type { ChainClient } from '../src/chain.js';
import { parseCliArgs } from '../src/cli.js';
import {
  promptInteractivePlanOrRun,
  promptInteractiveRehearsalSeed,
  promptInteractiveStatus,
  promptInteractiveVerify,
  promptSelectCliMode,
} from '../src/interactive.js';
import { parseSeedArgs } from '../src/rehearsal-seed.js';
import { buildLivePlan, iterateCandidateOwners } from '../src/cohort.js';
import type { RenewalDb, VectorCandidateRow, VectorVerificationRow } from '../src/db.js';
import {
  applyEnvFiles,
  findWorkspaceAnchors,
  parseEnvFileContent,
  parseOwnerAddresses,
  resolveCliEnvDefaults,
  resolveDefaultSeedStateDir,
  resolveDefaultStateDir,
  resolveLocalRenewalDir,
  resolveRenewalLogPath,
} from '../src/env.js';
import { SUI_COIN_TYPE, resolveNetworkConfig } from '../src/network.js';
import { runAccountPipeline, runBlobPipeline } from '../src/renew.js';
import { RenewalStore } from '../src/store.js';
import {
  DEFAULT_TABLE_MAX_WIDTH,
  E2eTerminalUi,
  RenewalUi,
  classifyStderrLine,
  createReconcileProgressFormatter,
  createScanProgressFormatter,
  createVerifyProgressFormatter,
  displayWidth,
  renderTable,
  resolveOutputFormat,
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
  it('parses defaults, validates --mode, rejects removed --output, and auto-detects TTY vs pipe', () => {
    const def = parseCliArgs(['plan', '--network', 'testnet']);
    assert.equal(def.mode, 'blob');

    const acc = parseCliArgs(['run', '--network', 'mainnet', '--mode', 'account', '--count', '5']);
    assert.equal(acc.mode, 'account');
    assert.equal(acc.count, 5);

    const statusOut = parseCliArgs(['status', '--no-env-files']);
    assert.equal(statusOut.noEnvFiles, true);

    assert.throws(() => parseCliArgs(['run', '--mode', 'invalid']), /--mode must be blob or account/);
    assert.throws(() => parseCliArgs(['plan', '--output', 'json']), /Unknown option '--output'/);
    assert.throws(() => parseCliArgs(['run', '--output', 'pretty']), /Unknown option '--output'/);
    assert.throws(() => parseCliArgs(['status', '--output', 'json']), /Unknown option '--output'/);
    assert.throws(() => parseSeedArgs(['--output', 'json']), /Unknown option '--output'/);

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
      const res2 = await runBlobPipeline(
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
      wiredUi.close();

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
      resumeUi.emitEvent('run_resumed', {
        runId,
        runMode: 'account',
        alreadyMigrated: 1,
        alreadySkipped: 0,
        pendingCheckpoints: 0,
        completedAccounts: 0,
        inProgressAccounts: 1,
      });
      const resumeEvents: Array<{ event: string; data: Record<string, unknown> }> = [];
      const res2 = await runAccountPipeline(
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
      resumeUi.close();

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

      chunks.length = 0;
      const stoppedResumeCmd = 'npm --prefix tools/renewal start -- run --ci --network mainnet --mode account --count 2 --renewal-epochs 15 --run-id ui-stop-1 --execute';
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
      jsonUi.renderRunSummary(snap, { stoppedMidway: true });
      jsonUi.close();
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
      liveUi.renderRunSummary(liveBlobSnap, { stoppedMidway: false });
      const liveOut = liveChunks.join('');
      assert.match(liveOut, /RUN SUMMARY \(RUNNING\)/);
      assert.equal(liveOut.includes('STOPPED MIDWAY'), false);
      assert.match(liveOut, /Owners Touched\s+│\s+1/);
      assert.equal(liveOut.includes('in-progress'), false);

      store.markRunStatus('ui-blob-done', 'complete', null);
      const failedAuditSnap = buildRunSummarySnapshot({ store, runId: 'ui-blob-done' })!;
      failedAuditSnap.audit = {
        passed: false,
        dbChecked: 1,
        dbFailures: 1,
        chainChecked: 1,
        chainFailures: 0,
        deletedTolerated: 0,
      };
      const auditChunks: string[] = [];
      const auditUi = new RenewalUi({
        format: 'pretty',
        stream: { isTTY: true, columns: 80, write: (c) => { auditChunks.push(c); return true; } },
        animate: false,
        color: false,
      });
      auditUi.renderRunSummary(failedAuditSnap, { stoppedMidway: false });
      const auditOut = auditChunks.join('');
      assert.match(auditOut, /RUN SUMMARY \(FAILED\)/);
      assert.equal(auditOut.includes('Resume: re-run'), false, 'Must not suggest resuming an already-complete run');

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
      assert.match(failOut, /❌ \[ERR\] Run aborted \(\d+(?:ms|s)\): unexpected failure/);
      assert.equal(failOut.includes('#1/10'), false, 'failStep must unconditionally clear activeBlobs and stop repainting spinner');
      narrowUi.close();

      const prevTerm = process.env.TERM;
      try {
        process.env.TERM = 'dumb';
        const dumbChunks: string[] = [];
        const dumbUi = new RenewalUi({
          format: 'pretty',
          stream: { isTTY: true, columns: 80, write: (c) => { dumbChunks.push(c); return true; } },
        });
        dumbUi.startStep('Dumb term step');
        await new Promise((r) => setTimeout(r, 110));
        dumbUi.completeStep('Dumb term step');
        dumbUi.close();
        assert.equal(dumbChunks.some((c) => c.includes('\r\x1b[2K')), false, 'TERM=dumb must disable spinner animation');
      } finally {
        if (prevTerm === undefined) delete process.env.TERM;
        else process.env.TERM = prevTerm;
      }
    } finally {
      ui.close();
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe('env file auto-loading, repeatable owners, and E2E pretty UI + e2e-<runTag>.log', () => {
  it('parses E2E_OWNER_ADDRESSES, defaults --phase to preflight, rejects removed flags, and writes e2e-<runTag>.log even on errors', async () => {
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
      const localRenewal = path.join(root, '.local', 'renewal');
      const legacyLocalE2e = path.join(root, '.local', 'e2e-renewal');
      await mkdir(worktreeSub, { recursive: true });
      await mkdir(legacyLocalE2e, { recursive: true });

      const dotEnvPath = path.join(root, '.env');
      const acctEnvPath = path.join(legacyLocalE2e, 'e2e-account.env');
      const extraEnvPath = path.join(root, 'override.env');
      const writersPath = path.join(legacyLocalE2e, 'writers.testnet.json');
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
      assert.equal(cfg.stateDir, path.join(localRenewal, 'state', 'e2e', 'demo01'));
      assert.equal(cfg.logPath, path.join(localRenewal, 'e2e-demo01.log'));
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

      // Interactive wizard skips params already loaded from .env / e2e-account.env / shell env
      // on the initial pass and goes straight from phase selection to the Review E2E Configuration table.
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
        // Only 2 Enters: 1) select phase (default preflight), 2) confirm Proceed (Yes).
        await send('\r');
        await send('\r');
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
      assert.match(promptOutput, /About E2E/);
      assert.match(promptOutput, /Review E2E Configuration/);
      assert.match(promptOutput, /e2e-account\.env/);
      assert.equal(promptOutput.includes('Owner address(es'), false, 'Preloaded .env owners must not be prompted upfront');
      assert.equal(promptOutput.includes('Public writers file'), false, 'Auto-discovered writers file must not be prompted upfront');
      assert.equal(promptOutput.includes('MemWal server URL'), false, 'Preloaded .env server URL must not be prompted upfront');
      assert.equal(promptOutput.includes('Enter direct testnet Postgres DATABASE_URL'), false, 'Preloaded .env DB URL must not be prompted upfront');
      assert.equal(promptOutput.includes('MemWal Account ID'), false, 'Preloaded account ID must not be prompted upfront');
      assert.equal(promptOutput.includes('Enter MEMWAL_PRIVATE_KEY'), false, 'Preloaded private key must not be prompted upfront');
      assert.equal(promptOutput.includes('suiprivkey1test'), false, 'Interactive UI must never echo private key');
      assert.equal(promptOutput.includes('dev:pass'), false, 'Interactive UI must never echo DB password');

      // Selecting No after Review E2E Configuration opens the edit menu so .env values can be overridden.
      const editIn = new PassThrough();
      const editOutChunks: string[] = [];
      const editOut = new PassThrough();
      editOut.on('data', (chunk) => editOutChunks.push(chunk.toString('utf8')));
      Object.defineProperty(editIn, 'isTTY', { value: true });
      (editIn as any).setRawMode = () => editIn;
      Object.defineProperty(editOut, 'isTTY', { value: false });
      const driveDeferredEdit = (async () => {
        const send = async (data: string) => {
          await new Promise((r) => setTimeout(r, 25));
          editIn.write(data);
        };
        // 1) select phase (preflight)
        await send('\r');
        // 2) at Review E2E Configuration confirm, toggle Yes -> No and submit
        await send('\x1b[C');
        await send('\r');
        // 3) in edit picker, move Down 5x (phase -> owners -> writersFile -> runTag -> serverUrl -> databaseUrl)
        for (let i = 0; i < 5; i++) {
          await send('\x1b[B');
        }
        await send('\r');
        // 4) enter replacement Postgres DATABASE_URL
        await send('postgres://override:supersecret99@ep-override.aws.neon.tech/memwal\r');
        // 5) confirm Proceed (Yes) on updated Review E2E Configuration table
        await send('\r');
      })();
      const editedRes = await promptInteractiveE2eConfig(interactiveDraft, {
        input: editIn,
        output: editOut,
      });
      await driveDeferredEdit;
      editIn.end();
      assert.ok(editedRes, 'Deferred edit flow should succeed after confirming updated review table');
      assert.equal(editedRes.databaseUrl, 'postgres://override:supersecret99@ep-override.aws.neon.tech/memwal');
      assert.equal(editedRes.sources.databaseUrl, 'interactive input');
      const editOutput = editOutChunks.join('');
      assert.match(editOutput, /Which parameter would you like to edit/);
      assert.match(editOutput, /ep-override\.aws\.neon\.tech/);
      assert.equal(editOutput.includes('supersecret99'), false, 'Edited DB password must never be echoed');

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

      // E2eTerminalUi pretty-prints by default with spinner, emojis, summary, and saves scrubbed e2e-<runTag>.log on error.
      const e2eChunks: string[] = [];
      const logFile = path.join(localRenewal, 'e2e-demo01.log');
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

      // CLI helper loads .env on testnet (excluding E2E client secrets), never auto-loads on mainnet,
      // stops ancestor discovery at repoRoot, respects --no-env-files, and fails closed on missing --env-file.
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

      await writeFile(
        dotEnvPath,
        'DATABASE_URL=postgres://dev:pass@ep-dev.aws.neon.tech/memwal\nMEMWAL_SERVER_URL=https://relayer.dev.memwal.ai\nMEMWAL_PRIVATE_KEY=suiprivkey1shouldnotload\n',
      );
      const cliEnv: NodeJS.ProcessEnv = {};
      const cliTestnet = resolveCliEnvDefaults({
        env: cliEnv,
        startDirs: [worktreeSub],
        network: 'testnet',
      });
      assert.equal(cliEnv.DATABASE_URL, 'postgres://dev:pass@ep-dev.aws.neon.tech/memwal');
      assert.equal(cliEnv.MEMWAL_PRIVATE_KEY, undefined, 'Implicit CLI .env loading must never load E2E client secrets');
      assert.equal(cliTestnet.defaultTestnetWritersFile, writersPath);

      const cliNoEnv: NodeJS.ProcessEnv = {};
      const cliDisabled = resolveCliEnvDefaults({
        env: cliNoEnv,
        startDirs: [worktreeSub],
        network: 'testnet',
        noEnvFiles: true,
      });
      assert.equal(cliNoEnv.DATABASE_URL, undefined, '--no-env-files must skip implicit testnet .env auto-loading');
      assert.equal(cliDisabled.defaultTestnetWritersFile, undefined);

      const cliMainnetEnv: NodeJS.ProcessEnv = {};
      const cliMainnet = resolveCliEnvDefaults({
        env: cliMainnetEnv,
        startDirs: [worktreeSub],
        network: 'mainnet',
      });
      assert.equal(cliMainnetEnv.DATABASE_URL, undefined, 'Mainnet must never auto-load implicit workspace .env');
      assert.deepEqual(cliMainnet.loadedEnvFiles, []);
      assert.equal(cliMainnet.defaultTestnetWritersFile, undefined);

      // Missing explicit --env-file must fail closed on both CLI and E2E resolvers.
      const missingExplicit = path.join(root, 'does-not-exist.env');
      assert.throws(
        () => resolveCliEnvDefaults({ env: {}, startDirs: [worktreeSub], network: 'mainnet', explicitEnvFiles: [missingExplicit] }),
        /Explicit --env-file does not exist/,
      );
      assert.throws(
        () => resolveE2eRunConfig(['--ci', '--env-file', missingExplicit], { env: {}, startDirs: [worktreeSub] }),
        /Explicit --env-file does not exist/,
      );

      // Direct applyEnvFiles handles optional missing files gracefully.
      const applied = applyEnvFiles({ env: {}, filePaths: [path.join(root, 'missing.env'), dotEnvPath] });
      assert.deepEqual(applied.loadedFiles, [dotEnvPath]);
      assert.equal(applied.keySources.DATABASE_URL, dotEnvPath);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});

describe('unified CLI modes, grouped options, mode-first interactive wizard, and interrupt/resume banners', () => {
  it('enforces mode-grouped flags strictly and formats grouped help + resume commands', () => {
    const mainHelp = formatMainUsage();
    assert.match(mainHelp, /npm --prefix tools\/renewal start/);
    for (const mode of CLI_MODES) {
      assert.match(mainHelp, new RegExp(`\\b${mode}\\b`), `Main usage must list mode ${mode}`);
      const modeHelp = formatModeUsage(mode);
      assert.match(modeHelp, /Interrupt & Resume:/, `Mode ${mode} help must document interrupt/resume`);
      const wordCount = CLI_MODE_SPECS[mode].description.trim().split(/\s+/).length;
      assert.ok(
        wordCount >= 65 && wordCount <= 95,
        `Mode ${mode} description should be ~80 words, got ${wordCount}`,
      );
    }
    assert.match(formatModeUsage('run'), /Execution & Resume:/);
    assert.match(formatModeUsage('run'), /Target & Cohort:/);
    assert.match(formatModeUsage('run'), /Performance:/);
    assert.match(formatModeUsage('e2e'), /E2E Target:/);
    assert.match(formatModeUsage('e2e'), /Phase Tuning:/);
    assert.match(formatModeUsage('e2e-cleanup'), /Cleanup Target:/);
    assert.match(formatModeUsage('rehearsal-seed'), /Cohort Shape:/);
    assert.match(formatModeUsage('rehearsal-seed'), /Writers & Performance:/);

    // Flags belonging to other modes are rejected strictly per mode, and cleanup is no longer an e2e phase.
    assert.throws(() => parseCliArgs(['status', '--execute']), /Unknown option '--execute'/);
    assert.throws(() => parseCliArgs(['status', '--seed-tag', 'x']), /Unknown option '--seed-tag'/);
    assert.throws(() => parseCliArgs(['plan', '--execute']), /Unknown option '--execute'/);
    assert.throws(() => parseCliArgs(['plan', '--phase', 'preflight']), /Unknown option '--phase'/);
    assert.throws(() => parseCliArgs(['verify', '--count', '10']), /Unknown option '--count'/);
    assert.throws(() => parseSeedArgs(['--phase', 'all']), /Unknown option '--phase'/);
    assert.throws(() => resolveE2eDraftConfig(['--phase', 'cleanup'], { env: {} }), /Invalid --phase "cleanup"/);
    assert.throws(() => resolveE2eCleanupDraftConfig(['--phase', 'preflight'], { env: {} }), /Unknown option '--phase'/);
    assert.throws(
      () => parseCliArgs(['unknown-mode']),
      /expected plan, run, verify, status, e2e, e2e-cleanup, or rehearsal-seed/,
    );

    // Copy-pasteable resume/retry commands include required state & omit destructive flags.
    const runResume = buildRenewalResumeCommand({
      network: 'mainnet',
      mode: 'account',
      count: 25,
      renewalEpochs: 15,
      maxEndEpoch: 60,
      runId: 'renew-mainnet-abc',
      stateDir: '/tmp/renewal-state',
      writersFile: '/tmp/writers.mainnet.json',
      allowProduction: true,
    });
    assert.match(runResume, /start -- run/);
    assert.match(runResume, /--mode account/);
    assert.match(runResume, /--run-id renew-mainnet-abc/);
    assert.match(runResume, /--execute/);
    assert.equal(runResume.includes('--new-run'), false);

    const e2eRetry = buildE2eRetryCommand({
      phase: 'stop-resume',
      runTag: 'tag42',
      owners: [normalizeSuiAddress('0x11')],
      bulkCount: 50,
      renewalEpochs: 8,
    });
    assert.match(e2eRetry, /start -- e2e --ci --phase stop-resume --run-tag tag42/);
    assert.match(e2eRetry, /--owner 0x0+11/);
    assert.match(e2eRetry, /--bulk-count 50/);
    assert.match(e2eRetry, /--renewal-epochs 8/);

    const planRetry = buildPlanRetryCommand({
      network: 'testnet',
      mode: 'account',
      count: 10,
      renewalEpochs: 5,
      maxEndEpoch: 620,
      workers: 16,
      chainConcurrency: 8,
      owners: [normalizeSuiAddress('0x22')],
      writersFile: '/tmp/writers.testnet.json',
      allowProduction: true,
    });
    assert.match(planRetry, /start -- plan --ci --network testnet --mode account --count 10 --renewal-epochs 5 --max-end-epoch 620/);
    assert.match(planRetry, /--writers-file \/tmp\/writers\.testnet\.json/);
    assert.match(planRetry, /--owner 0x0+22/);
    assert.match(planRetry, /--workers 16 --chain-concurrency 8/);
    assert.match(planRetry, /--allow-production/);

    // When writersFile matches defaultWritersFile, omit --writers-file across plan/run/e2e/rehearsal-seed.
    const defaultWriters = '/tmp/.local/renewal/writers.testnet.json';
    const planDefaultWriters = buildPlanRetryCommand({
      network: 'testnet',
      mode: 'account',
      count: 10,
      renewalEpochs: 5,
      maxEndEpoch: null,
      writersFile: defaultWriters,
      defaultWritersFile: defaultWriters,
    });
    assert.equal(planDefaultWriters.includes('--writers-file'), false);
    const runDefaultWriters = buildRenewalResumeCommand({
      network: 'testnet',
      mode: 'blob',
      count: 10,
      renewalEpochs: 5,
      maxEndEpoch: null,
      runId: 'renew-testnet-1',
      stateDir: '/tmp/.local/renewal/state',
      defaultStateDir: '/tmp/.local/renewal/state',
      writersFile: defaultWriters,
      defaultWritersFile: defaultWriters,
    });
    assert.equal(runDefaultWriters.includes('--writers-file'), false);
    assert.equal(runDefaultWriters.includes('--state-dir'), false);
    const e2eDefaultWriters = buildE2eRetryCommand({
      phase: 'preflight',
      runTag: 'tag99',
      writersFile: defaultWriters,
      defaultWritersFile: defaultWriters,
    });
    assert.equal(e2eDefaultWriters.includes('--writers-file'), false);
    const seedDefaultWriters = buildRehearsalSeedResumeCommand({
      seedTag: 'scale-10k',
      count: 1000,
      ownerCount: 10,
      seedEpochs: 2,
      writersFile: defaultWriters,
      defaultWritersFile: defaultWriters,
      stateDir: '/tmp/.local/renewal/state/rehearsal-seed',
      defaultStateDir: '/tmp/.local/renewal/state/rehearsal-seed',
    });
    assert.equal(seedDefaultWriters.includes('--writers-file'), false);
    assert.equal(seedDefaultWriters.includes('--state-dir'), false);

    const verifyRetry = buildVerifyRetryCommand({
      network: 'testnet',
      runId: 'renew-testnet-99',
      verifyConcurrency: 12,
      allowProduction: true,
    });
    assert.match(verifyRetry, /start -- verify --ci --network testnet --run-id renew-testnet-99 --verify-concurrency 12 --allow-production/);

    const e2eCleanupCmd = buildE2eCleanupCommand({ runTags: ['tag42', 'tag99'], removeLocalState: true });
    assert.match(e2eCleanupCmd, /start -- e2e-cleanup --ci --run-tag tag42 --run-tag tag99 --remove-local-state/);
    assert.match(buildE2eCleanupCommand({ all: true }), /start -- e2e-cleanup --ci --all/);

    const seedResume = buildRehearsalSeedResumeCommand({
      seedTag: 'scale-10k',
      count: 10_000,
      ownerCount: 100,
      seedEpochs: 2,
      writersFile: '/tmp/writers.testnet.json',
      stateDir: '/tmp/seed-state',
      allowRehearsalDb: true,
    });
    assert.match(seedResume, /start -- rehearsal-seed/);
    assert.match(seedResume, /--seed-tag scale-10k/);
    assert.equal(seedResume.includes('--truncate-existing'), false);
  });

  it('asks CLI mode first interactively, then prompts only relevant args for the selected mode', async () => {
    const makeMockIo = () => {
      const input = new PassThrough();
      const output = new PassThrough();
      const chunks: string[] = [];
      output.on('data', (c) => chunks.push(c.toString('utf8')));
      Object.defineProperty(input, 'isTTY', { value: true });
      (input as any).setRawMode = () => input;
      Object.defineProperty(output, 'isTTY', { value: false });
      const send = async (data: string) => {
        await new Promise((r) => setTimeout(r, 20));
        input.write(data);
      };
      return { input, output, chunks, send };
    };

    // 1. Mode picker: press Down 3 times (plan -> run -> verify -> status) and Enter.
    const pickerIo = makeMockIo();
    const drivePicker = (async () => {
      await pickerIo.send('\x1b[B');
      await pickerIo.send('\x1b[B');
      await pickerIo.send('\x1b[B');
      await pickerIo.send('\r');
    })();
    const selectedMode = await promptSelectCliMode({
      input: pickerIo.input,
      output: pickerIo.output,
      interceptStderr: false,
    });
    await drivePicker;
    pickerIo.input.end();
    assert.equal(selectedMode, 'status');
    const pickerOut = pickerIo.chunks.join('');
    assert.match(pickerOut, /Select CLI mode/);
    assert.match(pickerOut, /rehearsal-seed/);
    assert.match(pickerOut, /e2e-cleanup/);
    assert.match(pickerOut, /e2e/);

    // 2. Status interactive wizard only prompts status-relevant fields (network, run-id) and uses default stateDir & auto output.
    const statusIo = makeMockIo();
    const driveStatus = (async () => {
      for (let i = 0; i < 2; i++) {
        await statusIo.send('\r');
      }
    })();
    const statusInitial = parseCliArgs(['status']);
    const statusRes = await promptInteractiveStatus(statusInitial, {
      input: statusIo.input,
      output: statusIo.output,
      interceptStderr: false,
      skipIntro: true,
    });
    await driveStatus;
    statusIo.input.end();
    assert.ok(statusRes);
    assert.equal(statusRes.command, 'status');
    assert.equal(statusRes.stateDir, statusInitial.stateDir);
    const statusOut = statusIo.chunks.join('');
    assert.match(statusOut, /Network to inspect/);
    assert.equal(
      statusOut.includes('Local SQLite state directory'),
      false,
      'Status wizard must use default stateDir instead of prompting upfront',
    );
    assert.equal(statusOut.includes('Output format'), false, 'Status wizard must not prompt for Output format');
    assert.equal(statusOut.includes('--writers-file'), false, 'Status wizard must not ask for writers file');
    assert.equal(statusOut.includes('DATABASE_URL'), false, 'Status wizard must not ask for DATABASE_URL');

    // 3. Rehearsal-seed dry-run interactive wizard only prompts cohort shape args and skips DB/writers.
    const seedIo = makeMockIo();
    const driveSeed = (async () => {
      // 1: select Dry run (Down + Enter), 2: seed-tag, 3: count, 4: owner-count, 5: seed-epochs, 6: proceed confirm
      await seedIo.send('\x1b[B');
      await seedIo.send('\r');
      for (let i = 0; i < 5; i++) {
        await seedIo.send('\r');
      }
    })();
    const seedInitial = parseSeedArgs([]);
    const seedRes = await promptInteractiveRehearsalSeed(seedInitial, {
      input: seedIo.input,
      output: seedIo.output,
      interceptStderr: false,
      skipIntro: true,
      env: {},
      startDirs: [os.tmpdir()],
    });
    await driveSeed;
    seedIo.input.end();
    assert.ok(seedRes);
    assert.equal(seedRes.dryRun, true);
    assert.equal(seedRes.seedTag, 'rehearsal');
    const seedOut = seedIo.chunks.join('');
    assert.match(seedOut, /About Rehearsal Seed/);
    assert.match(seedOut, /synthetic testnet cohort/i);
    assert.match(seedOut, /Review REHEARSAL-SEED Configuration/);
    assert.equal(seedOut.includes('DATABASE_URL'), false, 'Dry-run rehearsal-seed must not ask for DATABASE_URL');

    // 4. Verify wizard skips stateDir + .env DATABASE_URL upfront and lets the user override them when selecting No at Review.
    const verifyWs = await mkdtemp(path.join(os.tmpdir(), 'renewal-verify-wiz-'));
    try {
      await writeFile(path.join(verifyWs, 'pnpm-workspace.yaml'), 'packages:\n  - tools/*\n');
      await writeFile(
        path.join(verifyWs, '.env'),
        'DATABASE_URL=postgres://dev:pass@localhost:5432/memwal\n',
      );
      const verifyIo = makeMockIo();
      const driveVerify = (async () => {
        // 1: network (testnet), 2: runId (from initial), 3: verifyConcurrency
        for (let i = 0; i < 3; i++) {
          await verifyIo.send('\r');
        }
        // 4: Review VERIFY Configuration -> select No (Right arrow + Enter)
        await verifyIo.send('\x1b[C');
        await verifyIo.send('\r');
        // 5: Edit menu -> Database URL (first item, Enter)
        await verifyIo.send('\r');
        // 6: Enter new localhost DB URL
        await verifyIo.send('postgres://dev:newpass@127.0.0.1:5433/memwal_alt\r');
        // 7: Confirm Proceed (Yes) on updated Review table
        await verifyIo.send('\r');
      })();
      const verifyInitial = parseCliArgs(['verify', '--run-id', 'renew-test-42']);
      const verifyRes = await promptInteractiveVerify(verifyInitial, {
        input: verifyIo.input,
        output: verifyIo.output,
        interceptStderr: false,
        skipIntro: true,
        env: {},
        startDirs: [verifyWs],
      });
      await driveVerify;
      verifyIo.input.end();
      assert.ok(verifyRes, 'Verify wizard should return config after deferred DB edit');
      assert.equal(verifyRes.databaseUrl, 'postgres://dev:newpass@127.0.0.1:5433/memwal_alt');
      assert.equal(verifyRes.opts.stateDir, verifyInitial.stateDir);
      const verifyOut = verifyIo.chunks.join('');
      assert.match(verifyOut, /Review VERIFY Configuration/);
      assert.match(verifyOut, /Database Host\s+│\s+127\.0\.0\.1\s+│\s+interactive input/);
      assert.equal(verifyOut.includes('Local SQLite state directory'), false, 'Verify wizard must use default stateDir upfront');
      assert.equal(verifyOut.includes('Output format'), false, 'Verify wizard must not prompt for Output format');
      assert.equal(verifyOut.includes('Use Postgres host'), false, '.env DATABASE_URL must be skipped upfront');
      assert.equal(verifyOut.includes('newpass'), false, 'Edited DB password must never be echoed');
    } finally {
      await rm(verifyWs, { recursive: true, force: true });
    }

    // 5. Plan wizard skips Local SQLite state directory, Output format, and .env/writers upfront.
    const planWs = await mkdtemp(path.join(os.tmpdir(), 'renewal-plan-wiz-'));
    try {
      await mkdir(path.join(planWs, '.local', 'e2e-renewal'), { recursive: true });
      await writeFile(path.join(planWs, 'pnpm-workspace.yaml'), 'packages:\n  - tools/*\n');
      await writeFile(
        path.join(planWs, '.env'),
        'DATABASE_URL=postgres://dev:pass@localhost:5432/memwal\n',
      );
      await writeFile(path.join(planWs, '.local', 'e2e-renewal', 'writers.testnet.json'), '[]\n');

      const planIo = makeMockIo();
      const drivePlan = (async () => {
        // 1: network, 2: strategy, 3: count, 4: renewalEpochs, 5: maxEndEpoch, 6: owners,
        // 7: workers, 8: chainConcurrency, 9: Review confirm (Yes)
        for (let i = 0; i < 9; i++) {
          await planIo.send('\r');
        }
      })();
      const planInitial = parseCliArgs(['plan']);
      const planRes = await promptInteractivePlanOrRun('plan', planInitial, {
        input: planIo.input,
        output: planIo.output,
        interceptStderr: false,
        skipIntro: true,
        env: {},
        startDirs: [planWs],
      });
      await drivePlan;
      planIo.input.end();
      assert.ok(planRes, 'Plan wizard should complete using default stateDir');
      assert.equal(planRes.opts.stateDir, planInitial.stateDir);
      const planOut = stripVTControlCharacters(planIo.chunks.join(''));
      assert.match(planOut, /Review PLAN Configuration/);
      assert.match(planOut, /State Dir\s+│.+│\s+default/);
      assert.equal(
        planOut.includes('Local SQLite state directory'),
        false,
        'Plan wizard must not prompt for Local SQLite state directory upfront',
      );
      assert.equal(planOut.includes('Output format'), false, 'Plan wizard must not prompt for Output format');
    } finally {
      await rm(planWs, { recursive: true, force: true });
    }
  });

  it('discovers E2E run-tag sessions across Postgres + local state and lets e2e-cleanup pick multiple sessions', async () => {
    assert.deepEqual(parseRunTagFromNamespace('renew-e2e-33a584ee-bulk'), { runTag: '33a584ee', suffix: 'bulk' });
    assert.deepEqual(parseRunTagFromNamespace('renew-e2e-my-tag-1-short'), { runTag: 'my-tag-1', suffix: 'short' });
    assert.equal(parseRunTagFromNamespace('default'), null);

    const tmpWs = await mkdtemp(path.join(os.tmpdir(), 'renewal-e2e-cleanup-'));
    try {
      const localRenewal = path.join(tmpWs, '.local', 'renewal');
      const stateBase = path.join(localRenewal, 'state', 'e2e');
      await mkdir(path.join(stateBase, 'sess-alpha'), { recursive: true });
      await mkdir(path.join(stateBase, 'sess-local-only'), { recursive: true });
      await writeFile(path.join(tmpWs, 'pnpm-workspace.yaml'), 'packages:\n  - tools/*\n');
      await writeFile(path.join(localRenewal, 'e2e-sess-alpha.log'), 'log\n');
      await writeFile(path.join(localRenewal, 'e2e-cleanup-ignored.log'), 'cleanup log\n');
      await writeFile(path.join(localRenewal, 'output-cleanup-legacy.log'), 'legacy cleanup log\n');
      await writeFile(path.join(localRenewal, 'plan-testnet-ignored.log'), 'plan log\n');
      await writeFile(path.join(localRenewal, 'run-renew-ignored.log'), 'run log\n');
      await writeFile(
        path.join(tmpWs, '.env'),
        'DATABASE_URL=postgres://dev:secretpw@ep-dev.aws.neon.tech/memwal\nMEMWAL_SERVER_URL=https://relayer.dev.memwal.ai\n',
      );
      await writeFile(
        path.join(localRenewal, 'e2e-account.env'),
        'MEMWAL_PRIVATE_KEY=suiprivkey1cleanuptest\nMEMWAL_ACCOUNT_ID=0xacctclean\nE2E_OWNER_ADDRESSES=0x2222\n',
      );

      const localEntries = await discoverLocalE2eSessions(localRenewal, stateBase);
      assert.equal(localEntries.some((e) => e.runTag.includes('cleanup')), false, 'Cleanup logs must not appear as sessions');
      assert.equal(localEntries.some((e) => e.runTag.includes('ignored')), false, 'Non-e2e logs must not appear as sessions');
      assert.ok(localEntries.some((e) => e.runTag === 'sess-alpha' && e.hasLocalState && e.hasLogFile));
      assert.ok(localEntries.some((e) => e.runTag === 'sess-local-only' && e.hasLocalState && !e.hasLogFile));

      const merged = mergeE2eSessions({
        dbRows: [
          { namespace: 'renew-e2e-sess-alpha-bulk', rowCount: 100, lastUpdatedAt: '2026-12-10T10:00:00.000Z' },
          { namespace: 'renew-e2e-sess-alpha-short', rowCount: 3, lastUpdatedAt: '2026-12-10T10:05:00.000Z' },
          { namespace: 'renew-e2e-sess-beta-live', rowCount: 12, lastUpdatedAt: '2026-12-10T11:00:00.000Z' },
          { namespace: 'unrelated-ns', rowCount: 99, lastUpdatedAt: '2026-12-10T12:00:00.000Z' },
        ],
        localSessions: localEntries,
        defaultStateBaseDir: stateBase,
      });
      const alpha = merged.find((s) => s.runTag === 'sess-alpha');
      const beta = merged.find((s) => s.runTag === 'sess-beta');
      assert.ok(alpha && alpha.dbRowCount === 103 && alpha.hasLocalState && alpha.hasLogFile);
      assert.ok(beta && beta.dbRowCount === 12 && !beta.hasLocalState);

      // CI mode requires --run-tag or --all.
      const ciNoTags = resolveE2eCleanupDraftConfig(['--ci'], { env: {}, startDirs: [tmpWs] });
      assert.throws(() => finalizeE2eCleanupConfig(ciNoTags), /At least 1 E2E run tag is required/);

      const ciMulti = finalizeE2eCleanupConfig(
        resolveE2eCleanupDraftConfig(['--ci', '--run-tag', 'sess-alpha,sess-beta', '--remove-local-state'], {
          env: {},
          startDirs: [tmpWs],
        }),
      );
      assert.deepEqual(ciMulti.runTags, ['sess-alpha', 'sess-beta']);
      assert.equal(ciMulti.removeLocalState, true);
      assert.match(path.basename(ciMulti.logPath), /^e2e-cleanup-2tags-[0-9a-f]{6}\.log$/);
      assert.equal(path.dirname(ciMulti.logPath), localRenewal);

      // Interactive e2e-cleanup skips .env fields upfront, displays discovered sessions, lets user
      // pick 2 sessions with Space, then toggle --remove-local-state via Review -> No -> edit -> Yes.
      const draft = resolveE2eCleanupDraftConfig([], { env: {}, startDirs: [tmpWs] });
      const mockSessions: E2eSessionInfo[] = [
        {
          runTag: 'sess-beta',
          dbRowCount: 12,
          namespaces: [{ suffix: 'live', namespace: 'renew-e2e-sess-beta-live', rows: 12 }],
          hasLocalState: false,
          localStateDir: path.join(stateBase, 'sess-beta'),
          hasLogFile: false,
          lastActivityAt: '2026-12-10T11:00:00.000Z',
          sources: ['db'],
        },
        {
          runTag: 'sess-alpha',
          dbRowCount: 103,
          namespaces: [
            { suffix: 'bulk', namespace: 'renew-e2e-sess-alpha-bulk', rows: 100 },
            { suffix: 'short', namespace: 'renew-e2e-sess-alpha-short', rows: 3 },
          ],
          hasLocalState: true,
          localStateDir: path.join(stateBase, 'sess-alpha'),
          hasLogFile: true,
          lastActivityAt: '2026-12-10T10:05:00.000Z',
          sources: ['db', 'local-state', 'local-log'],
        },
      ];

      const input = new PassThrough();
      const output = new PassThrough();
      const chunks: string[] = [];
      output.on('data', (c) => chunks.push(c.toString('utf8')));
      Object.defineProperty(input, 'isTTY', { value: true });
      (input as any).setRawMode = () => input;
      Object.defineProperty(output, 'isTTY', { value: false });
      const send = async (data: string) => {
        await new Promise((r) => setTimeout(r, 25));
        input.write(data);
      };

      const driveCleanup = (async () => {
        // 1) multiselect: Space (check sess-beta), Down, Space (check sess-alpha), Enter
        await send(' ');
        await send('\x1b[B');
        await send(' ');
        await send('\r');
        // 2) Review E2E Cleanup Configuration -> No (Right arrow + Enter)
        await send('\x1b[C');
        await send('\r');
        // 3) Edit picker: Down 2x (sessions -> manualRunTags -> removeLocalState), Enter
        await send('\x1b[B');
        await send('\x1b[B');
        await send('\r');
        // 4) Remove local state confirm (initialValue false) -> toggle to Yes (Right arrow + Enter)
        await send('\x1b[C');
        await send('\r');
        // 5) Updated Review table -> confirm Yes (Enter)
        await send('\r');
      })();

      const res = await promptInteractiveE2eCleanup(draft, {
        input,
        output,
        interceptStderr: false,
        discoverSessions: async () => mockSessions,
      });
      await driveCleanup;
      input.end();

      assert.ok(res, 'Interactive e2e-cleanup should return selected sessions');
      assert.deepEqual(res.config.runTags, ['sess-beta', 'sess-alpha']);
      assert.equal(res.config.removeLocalState, true);
      const outText = chunks.join('');
      assert.match(outText, /About E2E Cleanup/);
      assert.match(outText, /Discovered E2E Sessions \(2\)/);
      assert.match(outText, /Select one or more E2E sessions to clean up/);
      assert.match(outText, /Review E2E Cleanup Configuration/);
      assert.equal(outText.includes('Enter direct testnet Postgres DATABASE_URL'), false, '.env DB URL must be skipped upfront');
      assert.equal(outText.includes('suiprivkey1cleanuptest'), false, 'Private key must never be echoed');
      assert.equal(outText.includes('secretpw'), false, 'DB password must never be echoed');
    } finally {
      await rm(tmpWs, { recursive: true, force: true });
    }
  });

  it('caps renderTable width to 120 columns while wrapping long cells cleanly without losing content', () => {
    const longPath =
      '/Users/operator/very/deep/nested/workspace/MystenLabs/walrus-memory/.worktrees/feature-branch/.local/e2e-renewal/state/2026-12-10/output-abcdef1234567890.log';
    const longError =
      'Transient RPC error while verifying certified Walrus Blob object 0x111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0000 after upload relay timeout';
    const table = renderTable(
      'Wide Table Verification',
      ['Phase', 'Status', 'Artifact / Details', 'Source'],
      [
        ['✅ stop-resume', 'PASSED', longPath, 'env .local/e2e-renewal/e2e-account.env'],
        ['❌ concurrency', 'FAILED', longError, 'interactive input'],
      ],
    );
    const lines = table.split('\n');
    for (const line of lines) {
      const w = displayWidth(line);
      assert.ok(
        w <= DEFAULT_TABLE_MAX_WIDTH,
        `Table line exceeded ${DEFAULT_TABLE_MAX_WIDTH} cols (got ${w}): ${line}`,
      );
    }
    const borderLines = lines.filter((l) => l.startsWith('│'));
    assert.ok(borderLines.length > 3, 'Expected multi-line wrapped rows for long values');
    const expectedBorderWidth = displayWidth(lines[1]);
    for (const l of borderLines) {
      assert.equal(displayWidth(l), expectedBorderWidth, `Misaligned table row: ${l}`);
    }
    assert.equal(table.includes('output-abcdef1234567890.log'), true, 'Wrapped cell must preserve trailing filename');
    assert.equal(table.includes('upload relay timeout'), true, 'Wrapped cell must preserve full error text');
  });

  it('renders interrupt-anytime + resume/retry banners in pretty mode and stays silent in json mode', async () => {
    const prettyChunks: string[] = [];
    const prettyUi = new RenewalUi({
      format: 'pretty',
      stream: { isTTY: true, columns: 90, write: (c) => { prettyChunks.push(c); return true; } },
      animate: false,
      color: false,
    });
    const resumeCmd = buildRenewalResumeCommand({
      network: 'testnet',
      mode: 'blob',
      count: 100,
      renewalEpochs: 5,
      maxEndEpoch: null,
      runId: 'renew-test-1',
      stateDir: '.memwal-renewal',
      writersFile: './writers.testnet.json',
    });
    prettyUi.renderInterruptBanner({
      message: 'Press Ctrl-C once at any time to pause cleanly.',
      resumeLabel: 'Resume / retry command:',
      resumeCommand: resumeCmd,
      extraCommands: [{ label: 'Monitor progress:', command: 'npm --prefix tools/renewal start -- status --network testnet' }],
    });
    prettyUi.renderCancelled({
      title: 'Plan cancelled by user',
      reason: 'Interrupted by SIGINT',
      retryLabel: 'Quick retry command:',
      retryCommand: resumeCmd,
    });
    prettyUi.close();
    const prettyOut = stripVTControlCharacters(prettyChunks.join(''));
    assert.match(prettyOut, /🛡️ Safe to Interrupt Anytime/);
    assert.match(prettyOut, /Ctrl-C/);
    const prettyLines = prettyOut.split('\n');
    const exactCmdLines = prettyLines.filter((l) => l === resumeCmd);
    assert.equal(
      exactCmdLines.length,
      2,
      'Retry/resume command must appear on its own borderless line outside clack.note in both banner and cancel summary',
    );
    assert.ok(
      prettyLines.includes('npm --prefix tools/renewal start -- status --network testnet'),
      'Extra monitor command must appear on its own borderless line outside clack.note',
    );
    assert.equal(
      prettyLines.some((l) => l.includes('--run-id renew-test-1') && /[│┌┐└┘├┤╮╯]/.test(l)),
      false,
      'Copyable command line must never contain box-drawing border characters',
    );

    const jsonChunks: string[] = [];
    const jsonUi = new RenewalUi({
      format: 'json',
      stream: { isTTY: false, write: (c) => { jsonChunks.push(c); return true; } },
    });
    jsonUi.renderInterruptBanner({
      message: 'Must not emit to JSONL stdout',
      resumeCommand: resumeCmd,
    });
    jsonUi.close();
    assert.equal(jsonChunks.join(''), '', 'Interrupt banner must not pollute JSONL stdout');

    const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'renewal-e2e-banner-'));
    try {
      const logPath = path.join(tmpDir, 'output-tag1.log');
      const e2eChunks: string[] = [];
      const e2eUi = new E2eTerminalUi({
        logPath,
        scrub: (t) => t,
        stream: { isTTY: true, columns: 90, write: (c) => { e2eChunks.push(c); return true; } },
        animate: false,
        color: false,
      });
      const retryCmd = buildE2eRetryCommand({ phase: 'all', runTag: 'tag1' });
      const cleanupCmd = buildE2eCleanupCommand({ runTags: ['tag1'] });
      e2eUi.renderInterruptBanner({
        message: 'Press Ctrl-C once at any time to stop cleanly.',
        resumeCommand: retryCmd,
        extraCommands: [{ label: 'Cleanup:', command: cleanupCmd }],
      });
      e2eUi.renderSummary({
        runTag: 'tag1',
        phase: 'all',
        network: 'testnet',
        serverUrl: 'https://relayer.dev.memwal.ai',
        owners: [normalizeSuiAddress('0x1')],
        outcome: 'STOPPED',
        durationMs: 500,
        logPath,
        phases: [],
        retryCommand: retryCmd,
        cleanupCommand: cleanupCmd,
      });
      e2eUi.close();
      const e2eOut = stripVTControlCharacters(e2eChunks.join(''));
      assert.match(e2eOut, /Safe to Interrupt Anytime/);
      const e2eLines = e2eOut.split('\n');
      assert.equal(
        e2eLines.filter((l) => l === retryCmd).length,
        2,
        'E2E retry command must appear borderless outside boxes in both banner and summary',
      );
      assert.equal(
        e2eLines.filter((l) => l === cleanupCmd).length,
        2,
        'E2E cleanup command must appear borderless outside boxes in both banner and summary',
      );
      assert.equal(
        e2eLines.some((l) => (l.includes(retryCmd) || l.includes(cleanupCmd)) && /[│┌┐└┘├┤╮╯]/.test(l)),
        false,
        'E2E copyable command lines must never contain box-drawing border characters',
      );
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('renders multi-row live spinner details for accounts/memories and persists full scrubbed log files', async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'renewal-multirow-spinner-'));
    try {
      const seedLogPath = path.join(tmpDir, 'output-seed-demo.log');
      const chunks: string[] = [];
      const ui = new RenewalUi({
        format: 'pretty',
        stream: { isTTY: true, columns: 115, write: (c) => { chunks.push(c); return true; } },
        animate: true,
        color: false,
        logPath: seedLogPath,
        scrub: (t) => t.replaceAll('topsecretpw', '[REDACTED]'),
        runHeader: '=== test multi-row seed ===',
      });

      ui.startStep('Seeding synthetic testnet memories');
      ui.updateStep('2/10 memories · 2/5 accounts · 60.0/min', [
        'active:  #3 acct 0x1111..aaaa · mem rehearsal-demo-000003 (work, 1.2 KiB) · register',
        'created: #2 acct 0x2222..bbbb [new acct] · mem rehearsal-demo-000002 (coding) · blob Blob0002..xyz · epoch 55',
      ]);
      ui.appendLogLines(
        'ACCOUNT_CREATED: account #2/5 owner=0x222222222222222222222222222222222222222222222222222222222222bbbb firstMemory=rehearsal-demo-000002',
      );
      ui.appendLogLines(
        'MEMORY_CREATED: seq=2 id=rehearsal-demo-000002 owner=0x2222bbbb ns=coding blobId=BlobFullId0000002 db=postgres://u:topsecretpw@host/db',
      );
      ui.completeStep('Seeding synthetic testnet memories', '2/2 done');

      const ownerA = normalizeSuiAddress('0xaaaa1111');
      const blobA = blobIdFromInt(5001n);
      ui.emitEvent('blob_step', {
        owner: ownerA,
        blobId: blobA,
        namespace: 'work',
        bytes: 49_152,
        objectId: normalizeSuiAddress('0x7a129f03'),
        relay: 'upload-relay.testnet.walrus.space',
        detail: 'obj 0x7a12..9f03 -> upload-relay.testnet.walrus.space',
        index: 1,
        total: 4,
        step: 'upload',
        status: 'started',
      });
      ui.emitEvent('blob_step', {
        owner: ownerA,
        blobId: blobA,
        namespace: 'work',
        bytes: 49_152,
        objectId: normalizeSuiAddress('0x7a129f03'),
        relay: 'upload-relay.testnet.walrus.space',
        detail: 'retry 2/4 in 400ms · obj 0x7a12..9f03',
        index: 1,
        total: 4,
        step: 'upload',
        status: 'progress',
      });
      ui.emitEvent('blob_step', {
        owner: ownerA,
        blobId: blobA,
        namespace: 'work',
        bytes: 49_152,
        objectId: normalizeSuiAddress('0x7a129f03'),
        relay: 'upload-relay.testnet.walrus.space',
        index: 1,
        total: 4,
        step: 'upload',
        status: 'completed',
        durationMs: 1234,
      });
      ui.close();

      const termOut = chunks.join('');
      assert.match(termOut, /2\/10 memories · 2\/5 accounts/, 'Headline progress detail must appear in spinner');
      assert.match(termOut, /active:\s+#3 acct 0x1111\.\.aaaa · mem rehearsal-demo-000003/, 'Active account/memory row must render');
      assert.match(termOut, /created: #2 acct 0x2222\.\.bbbb \[new acct\]/, 'Created account/memory row must render');
      assert.match(termOut, /\x1b\[2A\r\x1b\[J/, 'Multi-row spinner (3 lines) must clear cleanly before next log line');
      assert.match(
        termOut,
        /#1\/4 acct .* · blob .* \(work\) \[48\.0 KiB\] · upload: obj 0x7a12\.\.9f03 -> upload-relay\./,
        'Active blob upload spinner row must include account, blob, namespace, size, object, and relay detail',
      );
      assert.match(termOut, /retry 2\/4 in 400ms · obj 0x7a12\.\.9f03/, 'Upload retry progress must update active blob row');

      const diskLog = await readFile(seedLogPath, 'utf8');
      assert.match(diskLog, /ACCOUNT_CREATED: account #2\/5 owner=0x2222/);
      assert.match(diskLog, /MEMORY_CREATED: seq=2 id=rehearsal-demo-000002.*blobId=BlobFullId0000002/);
      assert.match(diskLog, /BLOB_UPLOAD_STARTED:.*bytes=49152.*relay=upload-relay\.testnet\.walrus\.space/);
      assert.match(diskLog, /BLOB_UPLOAD_PROGRESS:.*retry 2\/4 in 400ms/);
      assert.match(diskLog, /BLOB_UPLOAD_COMPLETED:.*bytes=49152.*durationMs=1234/);
      assert.equal(diskLog.includes('topsecretpw'), false, 'Full log file must scrub secrets');

      // E2eTerminalUi multi-row spinner clears cleanly before warnings and saves full log lines.
      const e2eLogPath = path.join(tmpDir, 'output-e2e.log');
      const e2eChunks: string[] = [];
      const e2eUi = new E2eTerminalUi({
        logPath: e2eLogPath,
        scrub: (t) => t.replaceAll('suiprivkey1hidden', '[REDACTED]'),
        stream: { isTTY: true, columns: 100, write: (c) => { e2eChunks.push(c); return true; } },
        animate: true,
        color: false,
      });
      e2eUi.startPhase('🌱', 'Phase: seed', 'seeding 40 memories', ['account 0xacct..1234 · owner 0x2f40..b403']);
      e2eUi.updateSpinner('batch 1/2 · 20/40 memories created', [
        'account 0xacct..1234 · owner 0x2f40..b403',
        'created: blob AbCd1234..wxyz90 · ns renew-e2e-demo-bulk',
      ]);
      e2eUi.appendLogLines(
        'MEMORY_CREATED [seed_batch]: accountId=0xacct1234 owner=0x2f40b403 ns=renew-e2e-demo-bulk blobId=FullBlobAbCd1234 key=suiprivkey1hidden',
      );
      e2eUi.warn('Transient 429 rate-limit backoff');
      e2eUi.completePhase('🌱', 'Phase seed passed', 'seeded bulk=40');
      e2eUi.close();

      const e2eOut = e2eChunks.join('');
      assert.match(e2eOut, /batch 1\/2 · 20\/40 memories created/);
      assert.match(e2eOut, /account 0xacct\.\.1234 · owner 0x2f40\.\.b403/);
      assert.match(e2eOut, /created: blob AbCd1234\.\.wxyz90 · ns renew-e2e-demo-bulk/);
      assert.match(e2eOut, /\x1b\[2A\r\x1b\[J/, 'E2E multi-row spinner must clear all rows before warning');
      const e2eDisk = await readFile(e2eLogPath, 'utf8');
      assert.match(e2eDisk, /MEMORY_CREATED \[seed_batch\]:.*blobId=FullBlobAbCd1234/);
      assert.equal(e2eDisk.includes('suiprivkey1hidden'), false, 'E2E log file must scrub secrets');
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('streams detailed multi-row scan progress during buildLivePlan and RenewalUi run scans without polluting JSONL', async () => {
    const ownerA = normalizeSuiAddress('0x2f404b3b');
    const blob1 = blobIdFromInt(7001n);
    const blobMissing = blobIdFromInt(7002n);
    const dbRows: VectorCandidateRow[] = [
      { id: 'v-1', owner: ownerA, namespace: 'renew-e2e-demo-bulk', blob_id: blob1, end_epoch: 612, blob_size_bytes: 2048 },
      { id: 'v-2', owner: ownerA, namespace: 'renew-e2e-demo-bulk', blob_id: blobMissing, end_epoch: 612, blob_size_bytes: 1024 },
    ];
    const fakeDb: RenewalDb = {
      serverVersion: async () => '16.0',
      fetchCandidateBatch: async ({ afterId }) => (afterId ? [] : dbRows),
      fetchDeleteTrackedKeys: async () => new Set(),
      updateRenewedEntries: async () => ({ updatedIds: [], missingIds: [], mismatchedIds: [] }),
      fetchEntriesByIds: async () => [],
      fetchTombstoneIds: async () => new Set(),
      close: async () => {},
    };
    const fakeChain = {
      network: resolveNetworkConfig('testnet'),
      getSystemState: async () => ({ epoch: 610, numShards: 1000 }),
      getEpochSchedule: async () => ({ epoch: 610, durationMs: 86_400_000 }),
      estimateStorageCost: async () => ({ storageCost: 1_000_000n, writeCost: 500_000n, totalCost: 1_500_000n }),
      listOwnerLeases: async ({ owner, onProgress }: any) => {
        onProgress?.({ owner, stage: 'objects_page', pages: 1, objectsSeen: 42, provenanceChecked: 0 });
        onProgress?.({ owner, stage: 'provenance', pages: 1, objectsSeen: 42, provenanceChecked: 18 });
        return {
          currentEpoch: 610,
          leasesByBlobId: new Map([
            [blob1, { objectId: normalizeSuiAddress('0x999'), storageEndEpoch: 612, deletable: true }],
          ]),
        };
      },
    } as unknown as ChainClient;

    const stages: string[] = [];
    const prettyChunks: string[] = [];
    const prettyUi = new RenewalUi({
      format: 'pretty',
      stream: { isTTY: true, columns: 110, write: (c) => { prettyChunks.push(c); return true; } },
      animate: true,
      color: false,
    });
    const formatScan = createScanProgressFormatter('blob', 10);
    prettyUi.startStep('Scan eligible cohort & estimate cost', 'starting...');
    const plan = await buildLivePlan({
      db: fakeDb,
      chain: fakeChain,
      mode: 'blob',
      limit: 10,
      renewalEpochs: 5,
      maxEndEpoch: null,
      optOutOwners: new Set(),
      writers: [makeWriter('w1'), makeWriter('w2')],
      workers: 4,
      chainConcurrency: 2,
      onProgress: (u) => {
        stages.push(u.stage);
        const f = formatScan(u);
        prettyUi.updateStep(f.detail, f.detailLines);
      },
    });
    prettyUi.completeStep('Scan eligible cohort & estimate cost', `${plan.eligibleUniqueBlobs} blobs`);
    prettyUi.close();

    assert.equal(plan.eligibleUniqueBlobs, 1);
    assert.equal(plan.skipsTotal, 1);
    assert.ok(stages.includes('db_page'));
    assert.ok(stages.includes('owner_leases_start'));
    assert.ok(stages.includes('owner_leases_progress'));
    assert.ok(stages.includes('owner_leases_done'));
    assert.ok(stages.includes('page_done'));
    assert.ok(stages.includes('pricing'));

    const prettyOut = stripVTControlCharacters(prettyChunks.join(''));
    assert.match(prettyOut, /gRPC p1 \(42 objs\)/);
    assert.match(prettyOut, /GraphQL provenance 18/);
    assert.match(prettyOut, /1 trusted lease\(s\)/);
    assert.match(prettyOut, /skips:\s+missing_object=1/);
    assert.match(prettyOut, /matched: blob .* \(renew-e2e-demo-bulk\) · endEpoch 612/);
    assert.match(prettyOut, /pricing 1\/1 blobs · est WAL 0\.001500/);

    // Verify RenewalUi emits zero scan_progress noise in piped JSONL mode.
    const jsonChunks: string[] = [];
    const jsonUi = new RenewalUi({
      format: 'auto',
      stream: { isTTY: false, write: (c) => { jsonChunks.push(c); return true; } },
    });
    jsonUi.emitEvent('scan_progress', {
      mode: 'blob',
      stage: 'owner_leases_progress',
      owner: ownerA,
      scannedRows: 2,
      uniqueOwnersScanned: 1,
      eligibleBlobs: 1,
      skipsTotal: 0,
    });
    jsonUi.emitEvent('cohort_scanned', { mode: 'blob', totalWork: 1, newlyEligible: 1, resumedPending: 0 });
    jsonUi.close();
    const jsonOut = jsonChunks.join('');
    assert.equal(jsonOut.includes('scan_progress'), false, 'Piped JSONL must not emit scan_progress ticks');
    assert.match(jsonOut, /"event":"cohort_scanned"/);
  });

  it('formats live multi-row progress for verifyRun audits and reconcilePending transactions', () => {
    const ownerA = normalizeSuiAddress('0x2f404b3b');
    const blob1 = blobIdFromInt(8001n);
    const obj1 = normalizeSuiAddress('0x9999');

    const fmtVerify = createVerifyProgressFormatter();
    const dbFetch = fmtVerify({
      step: 'db_audit',
      phase: 'fetch_rows',
      checked: 0,
      total: 100,
      failures: 0,
      deletedTolerated: 0,
    });
    assert.match(dbFetch.detail, /fetching 100 vector_entries/);

    const chainBatch = fmtVerify({
      step: 'chain_audit',
      phase: 'batch_metadata',
      checked: 50,
      total: 100,
      failures: 0,
      deletedTolerated: 1,
      batchIndex: 1,
      totalBatches: 2,
      batchSize: 50,
      activeBatches: ['batch 1/2 (50 objs) · fetching dynamic-field metadata'],
    });
    assert.match(chainBatch.detail, /50\/100 blobs audited · batch 1\/2 · deleted 1/);
    assert.match(chainBatch.detailLines[0], /fetching dynamic-field metadata/);

    const chainDone = fmtVerify({
      step: 'chain_audit',
      phase: 'batch_done',
      checked: 100,
      total: 100,
      failures: 0,
      deletedTolerated: 1,
      batchIndex: 2,
      totalBatches: 2,
      batchSize: 50,
      activeBatches: [],
      latestOwner: ownerA,
      latestBlobId: blob1,
      latestObjectId: obj1,
    });
    assert.match(chainDone.detailLines[0], /done:\s+batch 2\/2 \(50 objs\)/);
    assert.match(chainDone.logLine ?? '', /VERIFY \[chain_audit\]: batch=2\/2 checked=100\/100/);

    const fmtReconcile = createReconcileProgressFormatter();
    const recChecking = fmtReconcile({
      index: 1,
      total: 3,
      stage: 'checking_chain',
      owner: ownerA,
      blobId: blob1,
      phase: 'renew.register',
      digest: 'Digest1234567890abcdef',
      finalized: 0,
      replayed: 0,
      expiredUnsubmitted: 0,
      failedOnChain: 0,
    });
    assert.match(recChecking.detail, /1\/3 pending TXs · finalized=0/);
    assert.match(recChecking.detailLines[0], /checking tx digest on Sui/);

    const recDone = fmtReconcile({
      index: 1,
      total: 3,
      stage: 'resolved',
      outcome: 'replayed',
      owner: ownerA,
      blobId: blob1,
      phase: 'renew.register',
      digest: 'Digest1234567890abcdef',
      finalized: 0,
      replayed: 1,
      expiredUnsubmitted: 0,
      failedOnChain: 0,
    });
    assert.match(recDone.detail, /replayed=1/);
    assert.match(recDone.detailLines[0], /done:\s+\[replayed\] renew\.register/);
    assert.match(recDone.logLine ?? '', /RECONCILE \[replayed\]:/);
  });

  it('standardizes .local/renewal/ state & <mode>-<id>.log paths and logs plan progress + cancellation cleanly', async () => {
    const tmpRepo = await mkdtemp(path.join(os.tmpdir(), 'renewal-std-paths-'));
    try {
      await writeFile(path.join(tmpRepo, 'pnpm-workspace.yaml'), 'packages:\n  - tools/*\n');
      const localRenewal = resolveLocalRenewalDir([tmpRepo]);
      const defaultState = resolveDefaultStateDir([tmpRepo]);
      const defaultSeedState = resolveDefaultSeedStateDir([tmpRepo]);
      assert.equal(localRenewal, path.join(tmpRepo, '.local', 'renewal'));
      assert.equal(defaultState, path.join(localRenewal, 'state'));
      assert.equal(defaultSeedState, path.join(localRenewal, 'state', 'rehearsal-seed'));

      // Default state dir writes flat <mode>-<id>.log under .local/renewal/.
      assert.equal(
        resolveRenewalLogPath({
          mode: 'plan',
          id: 'testnet-2026-12-11-abcd1234',
          stateDir: defaultState,
          defaultStateDir: defaultState,
          localRenewalDir: localRenewal,
        }),
        path.join(localRenewal, 'plan-testnet-2026-12-11-abcd1234.log'),
      );
      assert.equal(
        resolveRenewalLogPath({
          mode: 'run',
          id: 'run-42',
          stateDir: defaultState,
          defaultStateDir: defaultState,
          localRenewalDir: localRenewal,
        }),
        path.join(localRenewal, 'run-run-42.log'),
      );
      assert.equal(
        resolveRenewalLogPath({
          mode: 'verify',
          id: 'run-42',
          stateDir: defaultState,
          defaultStateDir: defaultState,
          localRenewalDir: localRenewal,
        }),
        path.join(localRenewal, 'verify-run-42.log'),
      );
      assert.equal(
        resolveRenewalLogPath({
          mode: 'e2e',
          id: '33a584ee',
          localRenewalDir: localRenewal,
        }),
        path.join(localRenewal, 'e2e-33a584ee.log'),
      );
      assert.equal(
        resolveRenewalLogPath({
          mode: 'e2e-cleanup',
          id: '33a584ee',
          localRenewalDir: localRenewal,
        }),
        path.join(localRenewal, 'e2e-cleanup-33a584ee.log'),
      );
      assert.equal(
        resolveRenewalLogPath({
          mode: 'rehearsal-seed',
          id: 'scale-10k',
          stateDir: defaultSeedState,
          defaultStateDir: defaultSeedState,
          localRenewalDir: localRenewal,
        }),
        path.join(localRenewal, 'rehearsal-seed-scale-10k.log'),
      );

      // Custom --state-dir isolates logs inside that state directory instead of .local/renewal/.
      const customState = path.join(tmpRepo, 'custom-state');
      assert.equal(
        resolveRenewalLogPath({
          mode: 'plan',
          id: 'testnet-1',
          stateDir: customState,
          defaultStateDir: defaultState,
          localRenewalDir: localRenewal,
        }),
        path.join(customState, 'plan-testnet-1.log'),
      );

      // RenewalUi logs plan scan lines and clean Ctrl-C cancellation summary to plan-<id>.log without touching SQLite.
      const planLog = path.join(localRenewal, 'plan-testnet-cancel.log');
      const prettyChunks: string[] = [];
      const planUi = new RenewalUi({
        format: 'pretty',
        stream: { isTTY: true, columns: 100, write: (c) => { prettyChunks.push(c); return true; } },
        animate: false,
        color: false,
        scrub: (t) => t.replaceAll('secret-db-pass', '[REDACTED]'),
      });
      planUi.setLogPath(planLog, '=== renewal plan id=testnet-cancel ===');
      planUi.startStep('Scan eligible cohort & estimate cost');
      planUi.appendLogLines('SCAN [db_page]: rows=200 owners=5 eligible=18 skips=2 pass=secret-db-pass');
      planUi.failStep('Scan eligible cohort & estimate cost', 'Interrupted by SIGINT');
      planUi.renderCancelled({
        title: 'Plan cancelled by user',
        reason: 'Interrupted by SIGINT',
        summaryLines: ['Progress before cancel: rows=200 · owners=5 · eligible=18 blobs · skips=2'],
      });
      planUi.close();

      const prettyOut = stripVTControlCharacters(prettyChunks.join(''));
      assert.match(prettyOut, /Cancelled Summary/);
      assert.match(prettyOut, /Full log saved to:[\s\S]*plan-testnet-cancel\.log/);
      assert.match(prettyOut, /Progress before cancel: rows=200/);

      const diskPlanLog = await readFile(planLog, 'utf8');
      assert.match(diskPlanLog, /renewal plan id=testnet-cancel/);
      assert.match(diskPlanLog, /SCAN \[db_page\]: rows=200 owners=5 eligible=18 skips=2/);
      assert.match(diskPlanLog, /CANCELLED \[Plan cancelled by user\]/);
      assert.equal(diskPlanLog.includes('secret-db-pass'), false, 'Plan log must scrub secrets');
      assert.match(diskPlanLog, /\[REDACTED\]/);

      // Piped JSONL plan still writes to plan-<id>.log while keeping stdout pure JSON.
      const jsonPlanLog = path.join(localRenewal, 'plan-testnet-json.log');
      const jsonChunks: string[] = [];
      const jsonPlanUi = new RenewalUi({
        format: 'json',
        stream: { isTTY: false, write: (c) => { jsonChunks.push(c); return true; } },
        animate: false,
        color: false,
      });
      jsonPlanUi.setLogPath(jsonPlanLog, '=== renewal plan json ===');
      jsonPlanUi.startStep('Scan eligible cohort & estimate cost');
      jsonPlanUi.completeStep('Scan eligible cohort & estimate cost', '5 blobs');
      jsonPlanUi.renderPlanSummary({
        network: 'testnet',
        mode: 'blob',
        currentEpoch: 100,
        epochDurationMs: 86_400_000,
        renewalEpochs: 5,
        maxEndEpoch: null,
        targetCount: 10,
        targetOwnersCount: 1,
        scannedRows: 5,
        eligibleAccounts: 1,
        eligibleUniqueBlobs: 5,
        eligibleVectorEntries: 5,
        skipsTotal: 0,
        skipsByReason: {},
        totalCiphertextBytes: 1024,
        avgCiphertextBytes: 205,
        estimatedWalFrost: '1000000',
        estimatedWal: '0.001000',
        estimatedSuiMist: '5000000',
        estimatedSui: '0.005000',
        estimatedMinutes: 0.2,
        writerCount: 2,
        workers: 8,
        chainConcurrency: 4,
        note: 'Read-only test plan',
      });
      jsonPlanUi.close();
      const parsedPlanJson = JSON.parse(jsonChunks.join('').trim());
      assert.equal(parsedPlanJson.eligibleUniqueBlobs, 5);
      const diskJsonPlanLog = await readFile(jsonPlanLog, 'utf8');
      assert.match(diskJsonPlanLog, /STEP_START: Scan eligible cohort/);
      assert.match(diskJsonPlanLog, /STEP_OK: Scan eligible cohort/);
      assert.match(diskJsonPlanLog, /PLAN_SUMMARY:/);

      // createScanProgressFormatter logs throttled owner_leases_progress milestones & db blob target count.
      const fmtScan = createScanProgressFormatter('account', 10);
      const ownerBig = normalizeSuiAddress('0x158a78f0');
      const startEvt = fmtScan({
        stage: 'owner_leases_start',
        owner: ownerBig,
        ownerTargetBlobs: 1,
        scannedRows: 95,
        uniqueOwnersScanned: 7,
        eligibleBlobs: 0,
        eligibleAccounts: 0,
        skipsTotal: 94,
        ownersInFlight: [ownerBig],
      });
      assert.match(startEvt.detailLines[0], /\(1 db blob\)/);

      const p1 = fmtScan({
        stage: 'owner_leases_progress',
        owner: ownerBig,
        ownerTargetBlobs: 1,
        leasePages: 1,
        leaseObjectsSeen: 709,
        provenanceChecked: 0,
        scannedRows: 95,
        uniqueOwnersScanned: 7,
        eligibleBlobs: 0,
        eligibleAccounts: 0,
        skipsTotal: 94,
        ownersInFlight: [ownerBig],
      });
      assert.equal(p1.logLine, undefined, 'Single-page owner should not spam log');

      const p5 = fmtScan({
        stage: 'owner_leases_progress',
        owner: ownerBig,
        ownerTargetBlobs: 1,
        leasePages: 5,
        leaseObjectsSeen: 3545,
        provenanceChecked: 0,
        scannedRows: 95,
        uniqueOwnersScanned: 7,
        eligibleBlobs: 0,
        eligibleAccounts: 0,
        skipsTotal: 94,
        ownersInFlight: [ownerBig],
      });
      assert.match(p5.logLine ?? '', /SCAN \[owner_leases_progress\]:.*dbBlobs=1 pages=5 objs=3545 prov=0/);

      const p10 = fmtScan({
        stage: 'owner_leases_progress',
        owner: ownerBig,
        ownerTargetBlobs: 1,
        leasePages: 10,
        leaseObjectsSeen: 7090,
        provenanceChecked: 0,
        scannedRows: 95,
        uniqueOwnersScanned: 7,
        eligibleBlobs: 0,
        eligibleAccounts: 0,
        skipsTotal: 94,
        ownersInFlight: [ownerBig],
      });
      assert.equal(p10.logLine, undefined, 'Throttled until +10 pages past previous logged milestone');

      const p15 = fmtScan({
        stage: 'owner_leases_progress',
        owner: ownerBig,
        ownerTargetBlobs: 1,
        leasePages: 15,
        leaseObjectsSeen: 10635,
        provenanceChecked: 0,
        scannedRows: 95,
        uniqueOwnersScanned: 7,
        eligibleBlobs: 0,
        eligibleAccounts: 0,
        skipsTotal: 94,
        ownersInFlight: [ownerBig],
      });
      assert.match(p15.logLine ?? '', /SCAN \[owner_leases_progress\]:.*pages=15 objs=10635/);

      const doneEvt = fmtScan({
        stage: 'owner_leases_done',
        owner: ownerBig,
        ownerTargetBlobs: 1,
        leasesFound: 0,
        leasePages: 55,
        leaseObjectsSeen: 38674,
        provenanceChecked: 0,
        scannedRows: 95,
        uniqueOwnersScanned: 7,
        eligibleBlobs: 0,
        eligibleAccounts: 0,
        skipsTotal: 94,
      });
      assert.match(doneEvt.logLine ?? '', /SCAN \[owner_leases_done\]:.*dbBlobs=1 leases=0 pages=55 objs=38674 prov=0/);
    } finally {
      await rm(tmpRepo, { recursive: true, force: true });
    }
  });
});
