import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify, stripVTControlCharacters } from 'node:util';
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
  resolveSafeLocalStateDirForRemoval,
  selectActionableCleanupSessions,
  type E2eSessionInfo,
} from '../src/e2e-cleanup-mode.js';
import {
  createE2eFatalErrorHandler,
  finalizeE2eConfig,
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
  shellQuote,
  validateE2eRunTag,
} from '../src/cli-modes.js';
import type { ChainClient } from '../src/chain.js';
import { parseCliArgs, registerFatalSecrets, scrubFatalText } from '../src/cli.js';
import {
  promptInteractivePlanOrRun,
  promptInteractiveRehearsalSeed,
  promptInteractiveStatus,
  promptInteractiveVerify,
  promptSelectCliMode,
} from '../src/interactive.js';
import { parseSeedArgs } from '../src/rehearsal-seed.js';
import { buildLivePlan, iterateCandidateOwners } from '../src/cohort.js';
import {
  PostgresRenewalDb,
  normalizeOwnerKey,
  type RenewalDb,
  type VectorCandidateRow,
  type VectorVerificationRow,
} from '../src/db.js';
import {
  applyEnvFiles,
  findWorkspaceAnchors,
  parseEnvFileContent,
  parseOwnerAddresses,
  resolveCliEnvDefaults,
  resolveDefaultSeedStateDir,
  resolveDefaultStateDir,
  resolveE2eDefaults,
  resolveLocalRenewalDir,
  resolveRenewalLogPath,
} from '../src/env.js';
import { SUI_COIN_TYPE, formatDatabaseIdentity, resolveNetworkConfig } from '../src/network.js';
import { runAccountPipeline, runBlobPipeline } from '../src/renew.js';
import { fetchBlobWithRetry } from '../src/retry.js';
import { extractDatabasePasswordTokens, scrubSecrets } from '../scripts/e2e/runner.js';
import { RenewalStore, resolveStateDir } from '../src/store.js';
import {
  DEFAULT_TABLE_MAX_WIDTH,
  E2eTerminalUi,
  RenewalUi,
  attachStderrInterceptor,
  classifyStderrLine,
  createReconcileProgressFormatter,
  createScanProgressFormatter,
  createVerifyProgressFormatter,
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

function createPromptOutputWaiter(stream: PassThrough, chunks: string[]) {
  let cursor = 0;
  let disposed = false;
  const waiters: Array<{
    pattern: RegExp;
    fromIndex: number;
    resolve: () => void;
    reject: (err: Error) => void;
    timer: NodeJS.Timeout;
  }> = [];
  const checkAll = () => {
    if (disposed) return;
    const full = stripVTControlCharacters(chunks.join(''));
    for (let i = waiters.length - 1; i >= 0; i--) {
      const w = waiters[i];
      const slice = full.slice(w.fromIndex);
      const m = w.pattern.exec(slice);
      if (m) {
        clearTimeout(w.timer);
        cursor = w.fromIndex + m.index + m[0].length;
        waiters.splice(i, 1);
        w.resolve();
      }
    }
  };
  stream.on('data', (chunk) => {
    chunks.push(chunk.toString('utf8'));
    checkAll();
  });
  const waitFor = (pattern: RegExp, timeoutMs = 5_000): Promise<void> => {
    if (disposed) {
      return Promise.reject(new Error(`Prompt output waiter already disposed before waiting for ${pattern}`));
    }
    const fromIndex = cursor;
    const full = stripVTControlCharacters(chunks.join(''));
    const slice = full.slice(fromIndex);
    const m = pattern.exec(slice);
    if (m) {
      cursor = fromIndex + m.index + m[0].length;
      return Promise.resolve();
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = waiters.findIndex((w) => w.resolve === resolve);
        if (idx >= 0) waiters.splice(idx, 1);
        const tail = stripVTControlCharacters(chunks.join('')).slice(-400);
        reject(new Error(`Timed out waiting for prompt matching ${pattern} after ${timeoutMs}ms (tail: ${JSON.stringify(tail)})`));
      }, timeoutMs);
      waiters.push({ pattern, fromIndex, resolve, reject, timer });
    });
  };
  const dispose = () => {
    disposed = true;
    while (waiters.length > 0) {
      const w = waiters.pop()!;
      clearTimeout(w.timer);
      w.reject(new Error(`Prompt output waiter disposed while waiting for ${w.pattern}`));
    }
  };
  const sendAfter = async (pattern: RegExp, keys: string[], input: PassThrough): Promise<void> => {
    await waitFor(pattern);
    for (const key of keys) {
      if (disposed || input.writableEnded) return;
      await new Promise<void>((r) => setImmediate(r));
      if (disposed || input.writableEnded) return;
      input.write(key);
    }
  };
  return { waitFor, sendAfter, dispose };
}

async function runDrivenPrompt<T>(
  promptFn: (io: { input: PassThrough; output: PassThrough }) => Promise<T>,
  driveFn: (
    waiter: ReturnType<typeof createPromptOutputWaiter>,
    input: PassThrough,
    chunks: string[],
  ) => Promise<void>,
  postDriveTimeoutMs = 2_000,
): Promise<{ result: T; chunks: string[] }> {
  const input = new PassThrough();
  const output = new PassThrough();
  const chunks: string[] = [];
  const waiter = createPromptOutputWaiter(output, chunks);
  Object.defineProperty(input, 'isTTY', { value: true });
  (input as any).setRawMode = () => input;
  Object.defineProperty(output, 'isTTY', { value: false });
  let promptSettled = false;
  let postDriveTimer: NodeJS.Timeout | undefined;
  let resolvePromptDone!: () => void;
  const promptDone = new Promise<void>((resolve) => {
    resolvePromptDone = resolve;
  });
  const promptPromise = promptFn({ input, output }).finally(() => {
    promptSettled = true;
    if (postDriveTimer) {
      clearTimeout(postDriveTimer);
      postDriveTimer = undefined;
    }
    waiter.dispose();
    resolvePromptDone();
  });
  const drivePromise = (async () => {
    try {
      await driveFn(waiter, input, chunks);
      if (!promptSettled) {
        await new Promise<void>((resolve, reject) => {
          postDriveTimer = setTimeout(() => {
            if (!input.writableEnded) {
              input.write('\u0003');
              input.end();
            }
            const tail = stripVTControlCharacters(chunks.join('')).slice(-400);
            reject(
              new Error(
                `Prompt did not settle within ${postDriveTimeoutMs}ms after driver finished (tail: ${JSON.stringify(tail)})`,
              ),
            );
          }, postDriveTimeoutMs);
          promptDone.then(resolve);
        });
      }
    } catch (err) {
      if (!input.writableEnded) {
        input.write('\u0003');
        input.end();
      }
      throw err;
    }
  })();
  try {
    const [result] = await Promise.all([promptPromise, drivePromise]);
    return { result, chunks };
  } finally {
    if (postDriveTimer) clearTimeout(postDriveTimer);
    waiter.dispose();
    if (!input.writableEnded) input.end();
    await Promise.allSettled([promptPromise, drivePromise]);
  }
}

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
  const objectMetadataOwner = new Map<string, string>();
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
      const owner = objectMetadataOwner.get(objectId) ?? obj?.owner?.AddressOwner ?? normalizeSuiAddress('0x0');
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
        objectMetadataOwner.set(createdId, expectedOwner);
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

describe('env file auto-loading, repeatable owners, and E2E pretty UI + e2e-<runTag>.log', () => {
  it('parses E2E_OWNER_ADDRESSES, defaults --phase to preflight, rejects removed flags, and writes e2e-<runTag>.log even on errors', async () => {
    const parsed = parseEnvFileContent(`
      # comment line
      TOOLS_RENEWAL_DATABASE_URL="postgres://u:p@localhost:5432/db"
      export MEMWAL_ACCOUNT_ID='0x1234'
      EMPTY_VAL=
      MEMWAL_PRIVATE_KEY=suiprivkey1abc
    `);
    assert.deepEqual(parsed, {
      TOOLS_RENEWAL_DATABASE_URL: 'postgres://u:p@localhost:5432/db',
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
      const acctEnvPath = path.join(legacyLocalE2e, 'e2e-account.env');
      const extraEnvPath = path.join(root, 'override.env');
      const writersPath = path.join(legacyLocalE2e, 'writers.testnet.json');
      await writeFile(
        dotEnvPath,
        'TOOLS_RENEWAL_DATABASE_URL=postgres://dev:pass@ep-dev.aws.neon.tech/memwal\nMEMWAL_SERVER_URL=https://relayer.dev.memwal.ai\n',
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
      const { result: interactiveRes, chunks: mockOutChunks } = await runDrivenPrompt(
        ({ input, output }) => promptInteractiveE2eConfig(interactiveDraft, { input, output }),
        async (waiter, input) => {
          // Only 2 Enters: 1) select phase (default preflight), 2) confirm Proceed (Yes).
          await waiter.sendAfter(/E2E phase/, ['\r'], input);
          await waiter.sendAfter(/Proceed with these parameters\?/, ['\r'], input);
        },
      );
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
      assert.equal(promptOutput.includes('Enter direct testnet Postgres TOOLS_RENEWAL_DATABASE_URL'), false, 'Preloaded .env DB URL must not be prompted upfront');
      assert.equal(promptOutput.includes('MemWal Account ID'), false, 'Preloaded account ID must not be prompted upfront');
      assert.equal(promptOutput.includes('Enter MEMWAL_PRIVATE_KEY'), false, 'Preloaded private key must not be prompted upfront');
      assert.equal(promptOutput.includes('suiprivkey1test'), false, 'Interactive UI must never echo private key');
      assert.equal(promptOutput.includes('dev:pass'), false, 'Interactive UI must never echo DB password');

      // Selecting No after Review E2E Configuration opens the edit menu so .env values can be overridden.
      const { result: editedRes, chunks: editOutChunks } = await runDrivenPrompt(
        ({ input, output }) => promptInteractiveE2eConfig(interactiveDraft, { input, output }),
        async (waiter, input) => {
          // 1) select phase (preflight)
          await waiter.sendAfter(/E2E phase/, ['\r'], input);
          // 2) at Review E2E Configuration confirm, toggle Yes -> No and submit
          await waiter.sendAfter(/Proceed with these parameters\?/, ['\x1b[C', '\r'], input);
          // 3) in edit picker, move Down 5x (phase -> owners -> writersFile -> runTag -> serverUrl -> databaseUrl)
          await waiter.sendAfter(
            /Which parameter would you like to edit\?/,
            ['\x1b[B', '\x1b[B', '\x1b[B', '\x1b[B', '\x1b[B', '\r'],
            input,
          );
          // 4) enter replacement Postgres TOOLS_RENEWAL_DATABASE_URL
          await waiter.sendAfter(
            /Enter direct testnet Postgres TOOLS_RENEWAL_DATABASE_URL/,
            ['postgres://override:supersecret99@ep-override.aws.neon.tech/memwal', '\r'],
            input,
          );
          // 5) confirm Proceed (Yes) on updated Review E2E Configuration table
          await waiter.sendAfter(/Proceed with these parameters\?/, ['\r'], input);
        },
      );
      assert.ok(editedRes, 'Deferred edit flow should succeed after confirming updated review table');
      assert.equal(editedRes.databaseUrl, 'postgres://override:supersecret99@ep-override.aws.neon.tech/memwal');
      assert.equal(editedRes.sources.databaseUrl, 'interactive input');
      const editOutput = editOutChunks.join('');
      assert.match(editOutput, /Which parameter would you like to edit/);
      assert.match(editOutput, /ep-override\.aws\.neon\.tech/);
      assert.equal(editOutput.includes('supersecret99'), false, 'Edited DB password must never be echoed');

      // Interactive wizard buffers async stderr warnings while a prompt is active so @clack/prompts
      // cursor-relative option rendering is never corrupted, then flushes cleanly between prompts.
      const origStderrWrite = process.stderr.write;
      let outputWhileSelectOpen = '';
      const { result: cancelledRes, chunks: warnOutChunks } = await runDrivenPrompt(
        ({ input, output }) =>
          promptInteractiveE2eConfig(interactiveDraft, {
            input,
            output,
            interceptStderr: true,
          }),
        async (waiter, input, chunks) => {
          await waiter.waitFor(/E2E phase/);
          // Emit a Node DEP0205 warning + trace hint while clack.select is mounted.
          process.stderr.write(
            '(node:47819) [DEP0205] DeprecationWarning: `module.register()` is deprecated (secret suiprivkey1test).\n' +
              '(Use `node --trace-deprecation ...` to show where the warning was created)\n',
          );
          await new Promise<void>((r) => setImmediate(r));
          outputWhileSelectOpen = chunks.join('');
          // Cancel cleanly with Ctrl-C after verifying warning did not render mid-prompt.
          input.write('\u0003');
        },
      );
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
      try {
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
        const depLine = '(node:47085) [DEP0205] DeprecationWarning: `module.register()` is deprecated.';
        const traceLine = '(Use `node --trace-deprecation ...` to show where the warning was created)';
        assert.equal(classifyStderrLine(depLine), 'warning');
        assert.equal(classifyStderrLine(traceLine), 'ignore');
        assert.equal(classifyStderrLine('Unhandled RPC socket timeout'), 'error');
        for (const rawLine of [depLine, traceLine]) {
          const kind = classifyStderrLine(rawLine);
          if (kind !== 'ignore') e2eUi.handleCapturedStderrLine(kind, rawLine);
        }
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
      } finally {
        e2eUi.close();
      }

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
        await writeFile(path.join(outerHost, '.env'), 'TOOLS_RENEWAL_DATABASE_URL=postgres://leaked:ancestor@bad/db\n');
        await writeFile(path.join(innerRepo, 'pnpm-workspace.yaml'), 'packages:\n  - tools/*\n');
        const anchors = findWorkspaceAnchors([innerPkg]);
        assert.equal(anchors.repoRoot, innerRepo);
        assert.deepEqual(anchors.dotEnvPaths, [], 'Discovery must stop strictly at repoRoot and ignore ancestor .env');
      } finally {
        await rm(outerHost, { recursive: true, force: true });
      }

      await writeFile(
        dotEnvPath,
        'TOOLS_RENEWAL_DATABASE_URL=postgres://dev:pass@ep-dev.aws.neon.tech/memwal\nMEMWAL_SERVER_URL=https://relayer.dev.memwal.ai\nMEMWAL_PRIVATE_KEY=suiprivkey1shouldnotload\nMEMWAL_OWNER_BEARER_TOKEN=tok-secret\nMEMWAL_DELEGATE_KEY=del-secret\n',
      );
      const cliEnv: NodeJS.ProcessEnv = { MEMWAL_ACCOUNT_ID: '0xfrom-shell' };
      const cliTestnet = resolveCliEnvDefaults({
        env: cliEnv,
        startDirs: [worktreeSub],
        explicitEnvFiles: [extraEnvPath],
        network: 'testnet',
      });
      assert.equal(cliEnv.TOOLS_RENEWAL_DATABASE_URL, 'postgres://dev:pass@ep-dev.aws.neon.tech/memwal');
      assert.equal(cliEnv.MEMWAL_SERVER_URL, 'https://explicit-file.dev.memwal.ai');
      assert.equal(cliEnv.MEMWAL_ACCOUNT_ID, '0xfrom-shell');
      assert.equal(cliEnv.MEMWAL_PRIVATE_KEY, undefined, 'Implicit CLI .env loading must never load E2E client secrets');
      assert.equal(cliEnv.MEMWAL_OWNER_BEARER_TOKEN, undefined);
      assert.equal(cliEnv.MEMWAL_DELEGATE_KEY, undefined);
      assert.equal(cliTestnet.defaultTestnetWritersFile, writersPath);

      await mkdir(localRenewal, { recursive: true });
      const primaryWritersPath = path.join(localRenewal, 'writers.testnet.json');
      await writeFile(primaryWritersPath, '[]');
      const preferredRes = resolveCliEnvDefaults({ env: {}, startDirs: [worktreeSub], network: 'testnet' });
      assert.equal(preferredRes.defaultTestnetWritersFile, primaryWritersPath);

      const cliNoEnv: NodeJS.ProcessEnv = {};
      const cliDisabled = resolveCliEnvDefaults({
        env: cliNoEnv,
        startDirs: [worktreeSub],
        network: 'testnet',
        noEnvFiles: true,
      });
      assert.equal(cliNoEnv.TOOLS_RENEWAL_DATABASE_URL, undefined, '--no-env-files must skip implicit testnet .env auto-loading');
      assert.equal(cliDisabled.defaultTestnetWritersFile, undefined);

      const cliMainnetEnv: NodeJS.ProcessEnv = {};
      const cliMainnet = resolveCliEnvDefaults({
        env: cliMainnetEnv,
        startDirs: [worktreeSub],
        network: 'mainnet',
      });
      assert.equal(cliMainnetEnv.TOOLS_RENEWAL_DATABASE_URL, undefined, 'Mainnet must never auto-load implicit workspace .env');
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
      assert.equal(applied.keySources.TOOLS_RENEWAL_DATABASE_URL, dotEnvPath);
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

      await writeFile(path.join(outer, '.env'), 'TOOLS_RENEWAL_DATABASE_URL=postgres://leaked:outer@bad/db\n');
      await writeFile(path.join(realRepo, '.env'), 'TOOLS_RENEWAL_DATABASE_URL=postgres://owned:inner@good/db\n');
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

  it('applies MEMWAL_RENEWAL_STATE_DIR and TOOLS_RENEWAL_DATABASE_URL scrubbing from --env-file and testnet .env in CLI status', async () => {
    const execFileAsync = promisify(execFile);
    const packageRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
    const cliEntry = path.join(packageRoot, 'src', 'cli.ts');
    const tsxLoader = import.meta.resolve('tsx');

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
        `MEMWAL_RENEWAL_STATE_DIR=${mainnetStateDir}\nTOOLS_RENEWAL_DATABASE_URL=postgresql://admin:${mainnetSecret}@db.example.com/memwal\n`,
      );
      await writeFile(
        path.join(repoDir, '.env'),
        `MEMWAL_RENEWAL_STATE_DIR=${testnetStateDir}\n`,
      );

      const cleanEnv: NodeJS.ProcessEnv = { ...process.env };
      delete cleanEnv.MEMWAL_RENEWAL_STATE_DIR;
      delete cleanEnv.TOOLS_RENEWAL_DATABASE_URL;

      const runCli = (args: string[], cwd = repoDir) =>
        execFileAsync(
          process.execPath,
          ['--no-deprecation', '--import', tsxLoader, '--', cliEntry, ...args],
          {
            cwd,
            env: cleanEnv,
          },
        );

      // 1. status --network mainnet --env-file loads MEMWAL_RENEWAL_STATE_DIR and scrubs TOOLS_RENEWAL_DATABASE_URL password in lastError.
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

describe('unified CLI modes, grouped options, mode-first interactive wizard, and interrupt/resume banners', () => {
  it('enforces mode-grouped flags strictly and formats grouped help + resume commands', () => {
    const mainHelp = formatMainUsage();
    assert.match(mainHelp, /pnpm --filter @memwal\/internal-renewal start/);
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
    // 1. Mode picker: press Down 3 times (plan -> run -> verify -> status) and Enter.
    const { result: selectedMode, chunks: pickerChunks } = await runDrivenPrompt(
      ({ input, output }) =>
        promptSelectCliMode({
          input,
          output,
          interceptStderr: false,
        }),
      async (waiter, input) => {
        await waiter.sendAfter(/Select CLI mode:/, ['\x1b[B', '\x1b[B', '\x1b[B', '\r'], input);
      },
    );
    assert.equal(selectedMode, 'status');
    const pickerOut = pickerChunks.join('');
    assert.match(pickerOut, /Select CLI mode/);
    assert.match(pickerOut, /rehearsal-seed/);
    assert.match(pickerOut, /e2e-cleanup/);
    assert.match(pickerOut, /e2e/);

    // 2. Status interactive wizard only prompts status-relevant fields (network, run-id) and uses default stateDir & auto output.
    const statusInitial = parseCliArgs(['status']);
    const { result: statusRes, chunks: statusChunks } = await runDrivenPrompt(
      ({ input, output }) =>
        promptInteractiveStatus(statusInitial, {
          input,
          output,
          interceptStderr: false,
          skipIntro: true,
        }),
      async (waiter, input) => {
        await waiter.sendAfter(/Network to inspect:/, ['\r'], input);
        await waiter.sendAfter(/Run ID \(leave blank for latest run\):/, ['\r'], input);
      },
    );
    assert.ok(statusRes);
    assert.equal(statusRes.command, 'status');
    assert.equal(statusRes.stateDir, statusInitial.stateDir);
    const statusOut = statusChunks.join('');
    assert.match(statusOut, /Network to inspect/);
    assert.equal(
      statusOut.includes('Local SQLite state directory'),
      false,
      'Status wizard must use default stateDir instead of prompting upfront',
    );
    assert.equal(statusOut.includes('Output format'), false, 'Status wizard must not prompt for Output format');
    assert.equal(statusOut.includes('--writers-file'), false, 'Status wizard must not ask for writers file');
    assert.equal(statusOut.includes('TOOLS_RENEWAL_DATABASE_URL'), false, 'Status wizard must not ask for TOOLS_RENEWAL_DATABASE_URL');

    // 3. Rehearsal-seed dry-run interactive wizard only prompts cohort shape args and skips DB/writers.
    const seedInitial = parseSeedArgs([]);
    const { result: seedRes, chunks: seedChunks } = await runDrivenPrompt(
      ({ input, output }) =>
        promptInteractiveRehearsalSeed(seedInitial, {
          input,
          output,
          interceptStderr: false,
          skipIntro: true,
          env: {},
          startDirs: [os.tmpdir()],
        }),
      async (waiter, input) => {
        // 1: select Dry run (Down + Enter), 2: seed-tag, 3: count, 4: owner-count, 5: seed-epochs, 6: proceed confirm
        await waiter.sendAfter(/Seeding action:/, ['\x1b[B', '\r'], input);
        await waiter.sendAfter(/Cohort --seed-tag/, ['\r'], input);
        await waiter.sendAfter(/Synthetic memories --count/, ['\r'], input);
        await waiter.sendAfter(/Synthetic owners --owner-count/, ['\r'], input);
        await waiter.sendAfter(/Initial testnet lease epochs/, ['\r'], input);
        await waiter.sendAfter(/Proceed with rehearsal seed\?/, ['\r'], input);
      },
    );
    assert.ok(seedRes);
    assert.equal(seedRes.dryRun, true);
    assert.equal(seedRes.seedTag, 'rehearsal');
    const seedOut = seedChunks.join('');
    assert.match(seedOut, /About Rehearsal Seed/);
    assert.match(seedOut, /synthetic testnet cohort/i);
    assert.match(seedOut, /Review REHEARSAL-SEED Configuration/);
    assert.equal(seedOut.includes('TOOLS_RENEWAL_DATABASE_URL'), false, 'Dry-run rehearsal-seed must not ask for TOOLS_RENEWAL_DATABASE_URL');

    // 4. Verify wizard skips stateDir + .env TOOLS_RENEWAL_DATABASE_URL upfront and lets the user override them when selecting No at Review.
    const verifyWs = await mkdtemp(path.join(os.tmpdir(), 'renewal-verify-wiz-'));
    try {
      await writeFile(path.join(verifyWs, 'pnpm-workspace.yaml'), 'packages:\n  - tools/*\n');
      await writeFile(
        path.join(verifyWs, '.env'),
        'TOOLS_RENEWAL_DATABASE_URL=postgres://dev:pass@localhost:5432/memwal\n',
      );
      const verifyInitial = parseCliArgs(['verify', '--run-id', 'renew-test-42']);
      const expectedEditedStateDir = path.resolve(`${verifyInitial.stateDir}-edited`);
      const { result: verifyRes, chunks: verifyChunks } = await runDrivenPrompt(
        ({ input, output }) =>
          promptInteractiveVerify(verifyInitial, {
            input,
            output,
            interceptStderr: false,
            skipIntro: true,
            env: {},
            startDirs: [verifyWs],
          }),
        async (waiter, input) => {
          // 1: network (testnet), 2: runId (from initial), 3: verifyConcurrency
          await waiter.sendAfter(/Target network:/, ['\r'], input);
          await waiter.sendAfter(/Run ID to verify/, ['\r'], input);
          await waiter.sendAfter(/Audit concurrency/, ['\r'], input);
          // 4: Review VERIFY Configuration -> select No (Right arrow + Enter)
          await waiter.sendAfter(/Proceed with verification audit\?/, ['\x1b[C', '\r'], input);
          // 5: Edit menu -> Database URL (first item, Enter)
          await waiter.sendAfter(/Which parameter would you like to edit\?/, ['\r'], input);
          // 6: Enter new localhost DB URL
          await waiter.sendAfter(
            /Enter direct testnet Postgres TOOLS_RENEWAL_DATABASE_URL/,
            ['postgres://dev:newpass@127.0.0.1:5433/memwal_alt', '\r'],
            input,
          );
          // 7: Edit State Dir too (No -> Down 2x -> append -edited -> Yes)
          await waiter.sendAfter(/Proceed with verification audit\?/, ['\x1b[C', '\r'], input);
          await waiter.sendAfter(/Which parameter would you like to edit\?/, ['\x1b[B', '\x1b[B', '\r'], input);
          await waiter.sendAfter(/Local SQLite state directory/, ['-edited', '\r'], input);
          // 8: Confirm Proceed (Yes) on updated Review table
          await waiter.sendAfter(/Proceed with verification audit\?/, ['\r'], input);
        },
      );
      assert.ok(verifyRes, 'Verify wizard should return config after deferred DB and stateDir edit');
      assert.equal(verifyRes.databaseUrl, 'postgres://dev:newpass@127.0.0.1:5433/memwal_alt');
      assert.equal(verifyRes.opts.stateDir, expectedEditedStateDir);
      assert.equal(
        verifyRes.opts.stateDirOverride,
        expectedEditedStateDir,
        'Interactive stateDir edit must propagate stateDirOverride so executeRenewalCommand preserves it',
      );
      const verifyOut = verifyChunks.join('');
      assert.match(verifyOut, /Review VERIFY Configuration/);
      assert.match(verifyOut, /Database Host\s+│\s+127\.0\.0\.1\s+│\s+interactive input/);
      assert.equal(verifyOut.includes('Output format'), false, 'Verify wizard must not prompt for Output format');
      assert.equal(verifyOut.includes('Use Postgres host'), false, '.env TOOLS_RENEWAL_DATABASE_URL must be skipped upfront');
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
        'TOOLS_RENEWAL_DATABASE_URL=postgres://dev:pass@localhost:5432/memwal\n',
      );
      await writeFile(path.join(planWs, '.local', 'e2e-renewal', 'writers.testnet.json'), '[]\n');

      const planInitial = parseCliArgs(['plan']);
      const { result: planRes, chunks: planChunks } = await runDrivenPrompt(
        ({ input, output }) =>
          promptInteractivePlanOrRun('plan', planInitial, {
            input,
            output,
            interceptStderr: false,
            skipIntro: true,
            env: {},
            startDirs: [planWs],
          }),
        async (waiter, input) => {
          await waiter.sendAfter(/Target network:/, ['\r'], input);
          await waiter.sendAfter(/Execution strategy \(--mode\):/, ['\r'], input);
          await waiter.sendAfter(/Target --count/, ['\r'], input);
          await waiter.sendAfter(/Renewal epochs \(--renewal-epochs/, ['\r'], input);
          await waiter.sendAfter(/Max end epoch cap/, ['\r'], input);
          await waiter.sendAfter(/Target owner address/, ['\r'], input);
          await waiter.sendAfter(/Concurrent workers/, ['\r'], input);
          await waiter.sendAfter(/Chain concurrency/, ['\r'], input);
          await waiter.sendAfter(/Proceed with `renewal plan`\?/, ['\r'], input);
        },
      );
      assert.ok(planRes, 'Plan wizard should complete using default stateDir');
      assert.equal(planRes.opts.stateDir, planInitial.stateDir);
      const planOut = stripVTControlCharacters(planChunks.join(''));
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
        'TOOLS_RENEWAL_DATABASE_URL=postgres://dev:secretpw@ep-dev.aws.neon.tech/memwal\nMEMWAL_SERVER_URL=https://relayer.dev.memwal.ai\n',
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

      const { result: res, chunks } = await runDrivenPrompt(
        ({ input, output }) =>
          promptInteractiveE2eCleanup(draft, {
            input,
            output,
            interceptStderr: false,
            discoverSessions: async () => mockSessions,
          }),
        async (waiter, input) => {
          // 1) multiselect: Space (check sess-beta), Down, Space (check sess-alpha), Enter
          await waiter.sendAfter(
            /Select one or more E2E sessions to clean up:/,
            [' ', '\x1b[B', ' ', '\r'],
            input,
          );
          // 2) Review E2E Cleanup Configuration -> No (Right arrow + Enter)
          await waiter.sendAfter(/Proceed with cleaning up 2 E2E session\(s\)\?/, ['\x1b[C', '\r'], input);
          // 3) Edit picker: Down 2x (sessions -> manualRunTags -> removeLocalState), Enter
          await waiter.sendAfter(/Which parameter would you like to edit\?/, ['\x1b[B', '\x1b[B', '\r'], input);
          // 4) Remove local state confirm (initialValue false) -> toggle to Yes (Right arrow + Enter)
          await waiter.sendAfter(/Also delete local/, ['\x1b[C', '\r'], input);
          // 5) Updated Review table -> confirm Yes (Enter)
          await waiter.sendAfter(/Proceed with cleaning up 2 E2E session\(s\)\?/, ['\r'], input);
        },
      );

      assert.ok(res, 'Interactive e2e-cleanup should return selected sessions');
      assert.deepEqual(res.config.runTags, ['sess-beta', 'sess-alpha']);
      assert.equal(res.config.removeLocalState, true);
      const outText = chunks.join('');
      assert.match(outText, /About E2E Cleanup/);
      assert.match(outText, /Discovered E2E Sessions \(2\)/);
      assert.match(outText, /Select one or more E2E sessions to clean up/);
      assert.match(outText, /Review E2E Cleanup Configuration/);
      assert.equal(outText.includes('Enter direct testnet Postgres TOOLS_RENEWAL_DATABASE_URL'), false, '.env DB URL must be skipped upfront');
      assert.equal(outText.includes('suiprivkey1cleanuptest'), false, 'Private key must never be echoed');
      assert.equal(outText.includes('secretpw'), false, 'DB password must never be echoed');

      // Interactive --all pre-selects only actionable sessions (excluding log-only/local-only when removeLocalState is false).
      const allDraft = resolveE2eCleanupDraftConfig(['--all'], { env: {}, startDirs: [tmpWs] });
      const sessionsWithLogOnly: E2eSessionInfo[] = [
        ...mockSessions,
        {
          runTag: 'sess-log-only',
          dbRowCount: 0,
          namespaces: [],
          hasLocalState: false,
          localStateDir: path.join(stateBase, 'sess-log-only'),
          hasLogFile: true,
          lastActivityAt: '2026-12-08T00:00:00.000Z',
          sources: ['local-log'],
        },
      ];
      const { result: allRes } = await runDrivenPrompt(
        ({ input, output }) =>
          promptInteractiveE2eCleanup(allDraft, {
            input,
            output,
            interceptStderr: false,
            discoverSessions: async () => sessionsWithLogOnly,
          }),
        async (waiter, input) => {
          // Accept default pre-selected sessions (only actionable sess-beta + sess-alpha) and confirm.
          await waiter.sendAfter(/Select one or more E2E sessions to clean up:/, ['\r'], input);
          await waiter.sendAfter(/Proceed with cleaning up 2 E2E session\(s\)\?/, ['\r'], input);
        },
      );
      assert.ok(allRes);
      assert.deepEqual(allRes.config.runTags, ['sess-beta', 'sess-alpha']);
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
      try {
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
      } finally {
        ui.close();
      }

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
      try {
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
      } finally {
        e2eUi.close();
      }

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
    let plan: Awaited<ReturnType<typeof buildLivePlan>>;
    try {
      prettyUi.startStep('Scan eligible cohort & estimate cost', 'starting...');
      plan = await buildLivePlan({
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
    } finally {
      prettyUi.close();
    }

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

  it('enforces run-tag containment, symlink-safe cleanup removal, dynamic CLI imports, POSIX shellQuote, bulkCount>=2, fatal abort guard, and log-only filtering', async () => {
    // 1. Dynamic imports in cli.ts & zero upward script imports in rehearsal-seed.ts (safe under --omit=dev).
    const pkgRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
    const cliSrc = await readFile(path.join(pkgRoot, 'src', 'cli.ts'), 'utf8');
    assert.equal(/^import\s+.*from\s+['"]\.\/(?:e2e-mode|e2e-cleanup-mode|rehearsal-seed)\.js['"]/m.test(cliSrc), false);
    assert.match(cliSrc, /await import\(['"]\.\/e2e-mode\.js['"]\)/);
    assert.match(cliSrc, /await import\(['"]\.\/e2e-cleanup-mode\.js['"]\)/);
    assert.match(cliSrc, /await import\(['"]\.\/rehearsal-seed\.js['"]\)/);
    const seedSrc = await readFile(path.join(pkgRoot, 'src', 'rehearsal-seed.ts'), 'utf8');
    assert.equal(seedSrc.includes('../scripts/e2e/'), false);
    const interactiveSrc = await readFile(path.join(pkgRoot, 'src', 'interactive.ts'), 'utf8');
    assert.equal(interactiveSrc.includes('../scripts/e2e/'), false);
    assert.equal(
      /^import\s+(?!type\b).*from\s+['"]\.\/(?:e2e-mode|e2e-cleanup-mode|rehearsal-seed)\.js['"]/m.test(interactiveSrc),
      false,
    );

    // 2. Strict --run-tag validation blocks traversal, separators, dots, and blanks.
    assert.equal(validateE2eRunTag('run_1.2-ok'), 'run_1.2-ok');
    for (const badTag of ['', '   ', '.', '..', '../../escaped', 'sub/nested', 'sub\\nested', 'a..b', '.hidden', 'bad tag', 'tag$(id)']) {
      assert.throws(() => validateE2eRunTag(badTag), /--run-tag must match/);
      assert.throws(() => resolveE2eDraftConfig(['--run-tag', badTag], { env: {}, startDirs: [pkgRoot] }), /--run-tag must match/);
      assert.throws(
        () => resolveE2eCleanupDraftConfig(['--run-tag', badTag], { env: {}, startDirs: [pkgRoot] }),
        /--run-tag/,
      );
    }

    // 3. Symlink-safe local state removal refuses symlinks, non-dirs, and traversal tags, while resolving real direct children.
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'renewal-safe-rm-'));
    try {
      const stateBase = path.join(tmpDir, 'state-e2e');
      const outsideDir = path.join(tmpDir, 'outside-target');
      await mkdir(path.join(stateBase, 'real-tag'), { recursive: true });
      await mkdir(outsideDir, { recursive: true });
      await writeFile(path.join(stateBase, 'file-tag'), 'not-a-dir');
      await symlink(outsideDir, path.join(stateBase, 'link-tag'));

      const realTarget = await resolveSafeLocalStateDirForRemoval(stateBase, 'real-tag');
      assert.ok(realTarget && realTarget.endsWith(path.join('state-e2e', 'real-tag')));
      assert.equal(await resolveSafeLocalStateDirForRemoval(stateBase, 'missing-tag'), null);
      await assert.rejects(() => resolveSafeLocalStateDirForRemoval(stateBase, 'link-tag'), /symlinked/);
      await assert.rejects(() => resolveSafeLocalStateDirForRemoval(stateBase, 'file-tag'), /non-directory/);
      await assert.rejects(() => resolveSafeLocalStateDirForRemoval(stateBase, '../outside-target'), /--run-tag must match/);
      const symlinkedBase = path.join(tmpDir, 'state-e2e-link');
      await symlink(outsideDir, symlinkedBase);
      await assert.rejects(() => resolveSafeLocalStateDirForRemoval(symlinkedBase, 'real-tag'), /symlinked base/);
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }

    // 4. POSIX single-quoting prevents bash/zsh expansion and preserves --env-file / --no-env-files.
    assert.equal(shellQuote('safe-tag_1.0'), 'safe-tag_1.0');
    assert.equal(shellQuote('$(whoami)`id`$HOME'), "'$(whoami)`id`$HOME'");
    assert.equal(shellQuote("it's $BAD"), "'it'\\''s $BAD'");
    const retryCmd = buildE2eRetryCommand({
      phase: 'all',
      runTag: 'tag1',
      envFiles: ['/tmp/my env/$dir.env'],
    });
    assert.ok(retryCmd.includes("--env-file '/tmp/my env/$dir.env'"));
    const cleanupCmd = buildE2eCleanupCommand({
      runTags: ['$(rm -rf /)'],
      envFiles: ['/tmp/custom.env'],
    });
    assert.ok(cleanupCmd.includes("--run-tag '$(rm -rf /)'"));
    assert.ok(cleanupCmd.includes('--env-file /tmp/custom.env'));
    const seedResume = buildRehearsalSeedResumeCommand({
      seedTag: 'rehearsal-1',
      count: 100,
      ownerCount: 10,
      seedEpochs: 2,
      stateDir: '/tmp/state dir',
      envFiles: ['/tmp/seed.env'],
      noEnvFiles: true,
    });
    assert.ok(seedResume.includes('start -- rehearsal-seed --ci'));
    assert.ok(seedResume.includes("--state-dir '/tmp/state dir'"));
    assert.ok(seedResume.includes('--env-file /tmp/seed.env'));
    assert.ok(seedResume.includes('--no-env-files'));

    // 5. Log-only sessions are filtered out of actionable --ci --all cleanup targets.
    const sessions: E2eSessionInfo[] = [
      { runTag: 'has-db', dbRowCount: 5, namespaces: [], hasLocalState: false, localStateDir: '/tmp/a', hasLogFile: true, lastActivityAt: null, sources: ['db', 'local-log'] },
      { runTag: 'local-only', dbRowCount: 0, namespaces: [], hasLocalState: true, localStateDir: '/tmp/b', hasLogFile: true, lastActivityAt: null, sources: ['local-state', 'local-log'] },
      { runTag: 'log-only', dbRowCount: 0, namespaces: [], hasLocalState: false, localStateDir: '/tmp/c', hasLogFile: true, lastActivityAt: null, sources: ['local-log'] },
    ];
    assert.deepEqual(selectActionableCleanupSessions(sessions, false).map((s) => s.runTag), ['has-db']);
    assert.deepEqual(selectActionableCleanupSessions(sessions, true).map((s) => s.runTag), ['has-db', 'local-only']);

    // 6. bulkCount < 2 rejected for all & stop-resume with --bulk-count error (no deleted --stop-after mention).
    const emptyWs = await mkdtemp(path.join(os.tmpdir(), 'renewal-e2e-isolation-'));
    try {
      const writersFile = path.join(emptyWs, 'writers.json');
      await writeFile(writersFile, '[]');
      const baseEnv: NodeJS.ProcessEnv = {
        TOOLS_RENEWAL_DATABASE_URL: 'postgresql://user:pass@ep-dev.aws.neon.tech/memwal',
        MEMWAL_PRIVATE_KEY: 'suiprivkey1test',
        MEMWAL_ACCOUNT_ID: '0xacct',
        E2E_OWNER_ADDRESSES: 'not-a-valid-owner',
      };
      // resolveE2eDefaults isolated to startDirs & defers invalid E2E_OWNER_ADDRESSES when CLI --owner overrides it.
      const isolatedDefaults = resolveE2eDefaults({ env: { ...baseEnv }, startDirs: [emptyWs] });
      assert.equal(isolatedDefaults.defaultWritersFile, undefined);
      assert.deepEqual(isolatedDefaults.defaultOwners, []);
      assert.match(isolatedDefaults.defaultOwnersError ?? '', /Invalid Sui owner address/);

      const overridden = resolveE2eRunConfig(
        ['--ci', '--phase', 'preflight', '--owner', '0x1234', '--writers-file', writersFile],
        { env: { ...baseEnv }, startDirs: [emptyWs] },
      );
      assert.equal(overridden.owner, normalizeSuiAddress('0x1234'));

      // Without --owner override, --ci surfaces the deferred E2E_OWNER_ADDRESSES validation error.
      assert.throws(
        () => resolveE2eRunConfig(['--ci', '--writers-file', writersFile], { env: { ...baseEnv }, startDirs: [emptyWs] }),
        /Invalid Sui owner address/,
      );

      for (const phase of ['all', 'stop-resume'] as const) {
        assert.throws(
          () =>
            finalizeE2eConfig(
              resolveE2eDraftConfig(
                ['--ci', '--phase', phase, '--bulk-count', '1', '--owner', '0x1234', '--writers-file', writersFile],
                { env: { ...baseEnv }, startDirs: [emptyWs] },
              ),
            ),
          (err: unknown) => {
            const msg = String((err as Error)?.message ?? err);
            assert.match(msg, /--bulk-count/);
            assert.equal(msg.includes('--stop-after'), false);
            return true;
          },
        );
      }
    } finally {
      await rm(emptyWs, { recursive: true, force: true });
    }

    // 7. Fatal process error handler aborts runAbort, clears timer, guards re-entrancy on throwing UI, and exits once.
    const abortCtrl = new AbortController();
    let timerCleared = false;
    const dummyTimer = setInterval(() => {}, 60_000);
    dummyTimer.unref?.();
    const exits: number[] = [];
    let uiCalls = 0;
    const throwingUi = {
      appendLogLines: () => {
        uiCalls += 1;
        throw new Error('ENOSPC: no space left on device');
      },
      failPhase: () => {},
      renderSummary: () => {},
      close: () => {
        timerCleared = true;
      },
    } as unknown as E2eTerminalUi;
    const handler = createE2eFatalErrorHandler({
      runAbort: abortCtrl,
      getTicker: () => dummyTimer,
      getUi: () => throwingUi,
      getActivePhaseLabel: () => 'Phase: stop-resume',
      scrub: (t) => t,
      buildSummary: (errorMessage) => ({
        runTag: 't1',
        phase: 'stop-resume',
        network: 'testnet',
        serverUrl: 'https://relayer.dev.memwal.ai',
        owners: [],
        outcome: 'FAILED',
        durationMs: 10,
        logPath: '/tmp/x.log',
        phases: [],
        errorMessage,
      }),
      exit: (code) => {
        exits.push(code);
      },
    });
    handler('uncaughtException', new Error('boom'));
    handler('unhandledRejection', new Error('re-entrant'));
    assert.equal(abortCtrl.signal.aborted, true);
    assert.equal(uiCalls, 1, 'Re-entrant fatal error must be ignored');
    assert.equal(timerCleared, true);
    assert.deepEqual(exits, [1]);
  });

  it('catches unwritable log paths without crashing, scrubs JSON secrets with quotes/backslashes, persists JSON-mode logs, caps summary rows, and recovers interactive e2e-cleanup DB errors', async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'renewal-ui-hardening-'));
    try {
      // 1. Unwritable logPath (pointing at an existing directory triggers EISDIR) degrades gracefully with 1 warning.
      const dirAsLog = path.join(tmpDir, 'already-a-dir');
      await mkdir(dirAsLog, { recursive: true });
      const prettyChunks: string[] = [];
      const badRenewalUi = new RenewalUi({
        format: 'pretty',
        stream: { isTTY: true, columns: 100, write: (c) => { prettyChunks.push(c); return true; } },
        animate: false,
        color: false,
        logPath: dirAsLog,
      });
      try {
        badRenewalUi.appendLogLines('line after failure');
        badRenewalUi.startStep('Step 1');
        badRenewalUi.completeStep('Step 1', 'ok');
      } finally {
        badRenewalUi.close();
      }
      const warnMatches = prettyChunks.join('').match(/Log file disabled/g) ?? [];
      assert.equal(warnMatches.length, 1, 'Log write failure must warn exactly once');

      const e2eBadChunks: string[] = [];
      const badE2eUi = new E2eTerminalUi({
        logPath: dirAsLog,
        scrub: (t) => t,
        stream: { isTTY: true, columns: 100, write: (c) => { e2eBadChunks.push(c); return true; } },
        animate: false,
        color: false,
      });
      try {
        badE2eUi.intro({
          runTag: 'badlog',
          phase: 'preflight',
          owners: [normalizeSuiAddress('0x1')],
          serverUrl: 'https://relayer.dev.memwal.ai',
          stateDir: '/tmp/state',
          logPath: dirAsLog,
        });
        badE2eUi.appendLogLines('ignored after failure');
        badE2eUi.info('still prints to terminal');
        badE2eUi.renderSummary({
          runTag: 'badlog',
          phase: 'preflight',
          network: 'testnet',
          serverUrl: 'https://relayer.dev.memwal.ai',
          owners: [normalizeSuiAddress('0x1')],
          outcome: 'FAILED',
          durationMs: 10,
          logPath: dirAsLog,
          phases: [],
        });
      } finally {
        badE2eUi.close();
      }
      const badE2eOut = e2eBadChunks.join('');
      assert.equal((badE2eOut.match(/Log file disabled/g) ?? []).length, 1);
      assert.match(badE2eOut, /still prints to terminal/);
      assert.equal(badE2eOut.includes('Log file:'), false, 'Disabled E2eTerminalUi log must not print Log file: line');
      assert.equal(badE2eOut.includes('Saved Log'), false, 'Disabled E2eTerminalUi log must not print Saved Log row');
      assert.equal(badE2eOut.includes('Log Artifact'), false, 'Disabled E2eTerminalUi log must not print Log Artifact note');
      assert.equal(badE2eOut.includes('— inspect '), false, 'Disabled E2eTerminalUi log must not print inspect log suffix');

      // 2. JSON log payloads scrub secrets containing `"` and `\` BEFORE JSON.stringify escaping,
      // and JSON-mode RenewalUi persists scan_progress, blob_step uploads (with error), and renderRunSummary to disk,
      // while resetting scanFormatter across cohort_scanned/account_started boundaries.
      const quoteSecret = 'My"Secret\\Pass99';
      const jsonLogFile = path.join(tmpDir, 'json-run.log');
      const jsonOut: string[] = [];
      const jsonUi = new RenewalUi({
        format: 'json',
        stream: { isTTY: false, write: (c) => { jsonOut.push(c); return true; } },
        logPath: jsonLogFile,
        scrub: (t) => scrubCredentials(t, [quoteSecret]),
      });
      try {
        jsonUi.emitEvent('custom_err', { error: `auth failed: ${quoteSecret}` });
        jsonUi.emitEvent('scan_progress', {
          mode: 'account',
          stage: 'owner_leases_done',
          owner: normalizeSuiAddress('0x1'),
          ownerTargetBlobs: 1,
          leasesFound: 1,
          leasePages: 1,
          leaseObjectsSeen: 5,
          provenanceChecked: 1,
          scannedRows: 1,
          uniqueOwnersScanned: 1,
          eligibleBlobs: 1,
          skipsTotal: 0,
        });
        // Reset scanFormatter on account_started in JSON mode so an identical subsequent scan_progress is not deduped away.
        jsonUi.emitEvent('account_started', {
          owner: normalizeSuiAddress('0x1'),
          accountIndex: 1,
          accountTotal: 2,
          eligibleBlobs: 1,
        });
        jsonUi.emitEvent('scan_progress', {
          mode: 'account',
          stage: 'owner_leases_done',
          owner: normalizeSuiAddress('0x1'),
          ownerTargetBlobs: 1,
          leasesFound: 1,
          leasePages: 1,
          leaseObjectsSeen: 5,
          provenanceChecked: 1,
          scannedRows: 1,
          uniqueOwnersScanned: 1,
          eligibleBlobs: 1,
          skipsTotal: 0,
        });
        jsonUi.emitEvent('blob_step', {
          owner: normalizeSuiAddress('0x1'),
          blobId: 'BlobJsonLog1',
          namespace: 'work',
          bytes: 512,
          step: 'upload',
          status: 'completed',
          durationMs: 42,
        });
        jsonUi.emitEvent('blob_step', {
          owner: normalizeSuiAddress('0x1'),
          blobId: 'BlobJsonFail1',
          namespace: 'work',
          bytes: 512,
          step: 'upload',
          status: 'failed',
          durationMs: 12,
          error: `relay 503 for ${quoteSecret}`,
        });
        jsonUi.renderRunSummary({
          runId: 'run-json-1',
          network: 'testnet',
          runMode: 'blob',
          status: 'complete',
          lastError: `db err ${quoteSecret}`,
          targetCount: 1,
          ownersTouched: 1,
          counts: { totalSeeded: 1, pendingSeeded: 0, migrated: 1, skipped: 0, failedAfterPayment: 0, pendingPrepared: 0, incompleteAccounts: 0 },
          costAudit: {
            totalSuiGasMist: '0',
            totalSuiTipMist: '0',
            totalSuiMist: '0',
            totalSui: '0.000000',
            totalWalFrost: '0',
            totalWal: '0.000000',
            writers: [],
          },
          performance: {
            phaseDurationsMs: { preflight: 0, reconcile: 0, prepare: 0, migrate: 0, verify: 0, totalActive: 0 },
            segments: [],
            migratedMemoriesPerMinute: 0,
            endToEndMemoriesPerMinute: 0,
            sizeMix: { count: 1, totalBytes: 512, avgBytes: 512, minBytes: 512, p50Bytes: 512, p95Bytes: 512, p99Bytes: 512, maxBytes: 512 },
          },
          skipsByReason: {},
        });
      } finally {
        jsonUi.close();
      }
      const stdoutLines = jsonOut.join('').trim().split('\n');
      assert.equal(stdoutLines.length, 3, 'JSON stdout must only contain custom_err + account_started + run_summary (no scan_progress/blob_step)');
      for (const l of stdoutLines) {
        assert.doesNotThrow(() => JSON.parse(l));
        assert.equal(l.includes('Secret'), false, 'Quote/backslash secret must not leak in JSON stdout');
      }
      const diskJsonLog = await readFile(jsonLogFile, 'utf8');
      assert.equal(diskJsonLog.includes('Secret'), false, 'Quote/backslash secret must not leak escaped in disk log');
      assert.equal(
        (diskJsonLog.match(/SCAN \[owner_leases_done\]:/g) ?? []).length,
        2,
        'account_started must reset scanFormatter before JSON early return',
      );
      assert.match(diskJsonLog, /BLOB_UPLOAD_COMPLETED:.*BlobJsonLog1/);
      assert.match(diskJsonLog, /BLOB_UPLOAD_FAILED:.*BlobJsonFail1.*error=relay 503 for \[REDACTED\]/);
      assert.match(diskJsonLog, /RUN_SUMMARY:.*"runId":"run-json-1"/);

      // 3. E2eTerminalUi scrubs intro/startPhase/failPhase/title before boxing & 120-char truncation and caps >20 diagnostic rows.
      const straddleSecret = 'VeryLongSecretTokenStraddle99';
      const capLog = path.join(tmpDir, 'cap-e2e.log');
      const capOut: string[] = [];
      const capUi = new E2eTerminalUi({
        logPath: capLog,
        scrub: (t) => t.replaceAll(straddleSecret, '[REDACTED]'),
        stream: { isTTY: true, columns: 100, write: (c) => { capOut.push(c); return true; } },
        animate: false,
        color: false,
      });
      try {
        capUi.intro({
          title: `Intro ${straddleSecret}`,
          runTag: 'cap1',
          phase: 'preflight',
          owners: [normalizeSuiAddress('0x1')],
          serverUrl: `https://relayer.dev.memwal.ai/${straddleSecret}`,
          stateDir: `/tmp/${straddleSecret}`,
          logPath: capLog,
        });
        capUi.startPhase('🔍', `Phase ${straddleSecret}`);
        for (let i = 0; i < 25; i++) {
          capUi.warn(`warning #${i + 1}`);
        }
        // Place secret straddling index 110..139 so pre-slice scrubbing is required to prevent partial prefix leak.
        capUi.failPhase(`${'x'.repeat(110)}${straddleSecret}`, 'boom');
        capUi.renderSummary({
          title: `Summary ${straddleSecret}`,
          runTag: 'cap1',
          phase: 'preflight',
          network: 'testnet',
          serverUrl: 'https://relayer.dev.memwal.ai',
          owners: [normalizeSuiAddress('0x1')],
          outcome: 'FAILED',
          durationMs: 10,
          logPath: capLog,
          phases: [],
        });
      } finally {
        capUi.close();
      }
      const capText = capOut.join('');
      assert.equal(capText.includes('VeryLongSecret'), false, 'Secret must be scrubbed before clack boxing and 120-char slice');
      assert.match(capText, /⚠️ Warnings \(25\)/);
      assert.match(capText, /5 more warning\(s\) omitted/);

      // 4. Interactive e2e-cleanup catches DB discovery error (e.g. pooled .env TOOLS_RENEWAL_DATABASE_URL), scrubs secret, and lets user fix it.
      const ws = path.join(tmpDir, 'cleanup-recover');
      await mkdir(path.join(ws, '.local', 'renewal'), { recursive: true });
      await writeFile(path.join(ws, 'pnpm-workspace.yaml'), 'packages:\n  - tools/*\n');
      const leakedPw = 'PooledDbSecretPw99';
      await writeFile(
        path.join(ws, '.env'),
        `TOOLS_RENEWAL_DATABASE_URL=postgresql://user:${leakedPw}@ep-foo-pooler.aws.neon.tech/memwal\nMEMWAL_SERVER_URL=https://relayer.dev.memwal.ai\n`,
      );
      await writeFile(
        path.join(ws, '.local', 'renewal', 'e2e-account.env'),
        'MEMWAL_PRIVATE_KEY=suiprivkey1cleanuptest\nMEMWAL_ACCOUNT_ID=0xacctclean\nE2E_OWNER_ADDRESSES=0x2222\n',
      );
      const recoverDraft = resolveE2eCleanupDraftConfig([], { env: {}, startDirs: [ws] });
      let discoverCalls = 0;
      const { result: recovered, chunks: recChunks } = await runDrivenPrompt(
        ({ input, output }) =>
          promptInteractiveE2eCleanup(recoverDraft, {
            input,
            output,
            interceptStderr: false,
            discoverSessions: async (d) => {
              discoverCalls += 1;
              if (d.databaseUrl?.includes('-pooler')) {
                throw new Error(`Pooled host rejected for ${d.databaseUrl}`);
              }
              return [
                {
                  runTag: 'recovered-1',
                  dbRowCount: 4,
                  namespaces: [{ suffix: 'bulk', namespace: 'renew-e2e-recovered-1-bulk', rows: 4 }],
                  hasLocalState: false,
                  localStateDir: path.join(ws, '.local', 'renewal', 'state', 'e2e', 'recovered-1'),
                  hasLogFile: false,
                  lastActivityAt: '2026-12-10T11:00:00.000Z',
                  sources: ['db'],
                },
              ];
            },
          }),
        async (waiter, input) => {
          // Initial DB discovery fails on pooled URL -> select first option ("Edit database URL or owner")
          await waiter.sendAfter(/Database discovery failed/, ['\r'], input);
          // Confirm existing owner
          await waiter.sendAfter(/Owner address\(es/, ['\r'], input);
          // Enter direct testnet Postgres TOOLS_RENEWAL_DATABASE_URL
          await waiter.sendAfter(
            /Enter direct testnet Postgres TOOLS_RENEWAL_DATABASE_URL/,
            ['postgresql://user:DirectSecretPw99@ep-direct.aws.neon.tech/memwal', '\r'],
            input,
          );
          // Pick recovered session & confirm
          await waiter.sendAfter(/Select one or more E2E sessions to clean up:/, [' ', '\r'], input);
          await waiter.sendAfter(/Proceed with cleaning up 1 E2E session\(s\)\?/, ['\r'], input);
        },
      );
      assert.ok(recovered);
      assert.equal(discoverCalls, 2);
      assert.deepEqual(recovered.config.runTags, ['recovered-1']);
      assert.equal(recChunks.join('').includes(leakedPw), false, 'Discovery warning must scrub DB password');
      assert.equal(recChunks.join('').includes('DirectSecretPw99'), false, 'Edited DB password must never echo');
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('enforces mainnet run safety defaults, explicit renewal-epochs, DB validation/re-confirm, run-id/stateDir hydration, CLI flag propagation, fatal scrub, and EPIPE-safe cancel logs', async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'renewal-wiz-hardening-'));
    try {
      const ws = path.join(tmpDir, 'ws');
      await mkdir(ws, { recursive: true });
      await writeFile(path.join(ws, 'pnpm-workspace.yaml'), 'packages:\n  - tools/*\n');
      const writersFile = path.join(ws, 'writers.testnet.json');
      await writeFile(writersFile, '[]\n');

      // 1. Mainnet `run --network mainnet --execute --renewal-epochs 5 -i` with CLI funding key pairs:
      // - preserves explicit 5 epochs (never triples to 15)
      // - skips upfront --writers-file prompt when matched --funding-alias/--funding-public-key are provided
      // - defaults --allow-production to false on mainnet (Enter -> offers re-enter/cancel instead of crashing)
      // - re-confirms remote host on edit & clears allowProduction when switching to localhost
      // - defaults final Proceed on live mainnet run to false (Enter opens Edit menu; Left+Enter proceeds)
      const mainnetRemotePw = 'MainnetWizSecret99';
      const mainnetRemote2Pw = 'MainnetWizSecond88';
      const mainnetInitial = parseCliArgs([
        'run',
        '--network', 'mainnet',
        '--execute',
        '--renewal-epochs', '5',
        '--funding-alias', 'writer-a',
        '--funding-public-key', 'AA==',
        '--funding-alias', 'writer-b',
        '--funding-public-key', 'AB==',
        '--opt-out-file', '/tmp/opt-out.txt',
      ]);
      assert.equal(mainnetInitial.renewalEpochsExplicit, true);
      const { result: mainnetRes, chunks: mainnetChunks } = await runDrivenPrompt(
        ({ input, output }) =>
          promptInteractivePlanOrRun('run', mainnetInitial, {
            input,
            output,
            interceptStderr: false,
            skipIntro: true,
            env: {
              TOOLS_RENEWAL_DATABASE_URL: `postgresql://ops:${mainnetRemotePw}@db-prod-1.example.com/memwal`,
            },
            startDirs: [ws],
          }),
        async (waiter, input) => {
          // Network (mainnet), strategy, count, renewalEpochs (stays 5!), maxEndEpoch, owners
          await waiter.sendAfter(/Target network:/, ['\r'], input);
          await waiter.sendAfter(/Execution strategy \(--mode\):/, ['\r'], input);
          await waiter.sendAfter(/Target --count/, ['\r'], input);
          await waiter.sendAfter(/Renewal epochs \(--renewal-epochs/, ['\r'], input);
          await waiter.sendAfter(/Max end epoch cap/, ['\r'], input);
          await waiter.sendAfter(/Target owner address/, ['\r'], input);
          // --allow-production defaults to false on mainnet -> press Enter (No) -> select "Enter a different TOOLS_RENEWAL_DATABASE_URL"
          await waiter.sendAfter(/--allow-production\?/, ['\r'], input);
          await waiter.sendAfter(/What next\?/, ['\r'], input);
          // Enter second remote DB -> re-prompts --allow-production (default false) -> toggle Left to Yes + Enter
          await waiter.sendAfter(
            /Enter direct mainnet Postgres TOOLS_RENEWAL_DATABASE_URL/,
            [`postgresql://ops:${mainnetRemote2Pw}@db-prod-2.example.com/memwal`, '\r'],
            input,
          );
          await waiter.sendAfter(/--allow-production\?/, ['\x1b[D', '\r'], input);
          // Workers & chain concurrency
          await waiter.sendAfter(/Concurrent workers/, ['\r'], input);
          await waiter.sendAfter(/Chain concurrency/, ['\r'], input);
          // Final live-mainnet Proceed defaults to false -> press Enter (No) -> opens Edit menu -> edit DB to localhost
          await waiter.sendAfter(/LIVE MAINNET RUN/, ['\r'], input);
          await waiter.sendAfter(/Which parameter would you like to edit\?/, ['\r'], input);
          await waiter.sendAfter(
            /Enter direct mainnet Postgres TOOLS_RENEWAL_DATABASE_URL/,
            ['postgresql://ops:localpass@127.0.0.1:5432/memwal', '\r'],
            input,
          );
          // Back at Review -> explicitly toggle Proceed from default No -> Yes (Left arrow + Enter)
          await waiter.sendAfter(/LIVE MAINNET RUN/, ['\x1b[D', '\r'], input);
        },
      );
      assert.ok(mainnetRes);
      assert.equal(mainnetRes.opts.network, 'mainnet');
      assert.equal(mainnetRes.opts.renewalEpochs, 5, 'Explicit --renewal-epochs 5 on mainnet must not be tripled to 15');
      assert.equal(mainnetRes.opts.writersFile, undefined, 'Matched CLI funding key pairs must not be overridden by writersFile');
      assert.deepEqual(mainnetRes.opts.fundingAliases, ['writer-a', 'writer-b']);
      assert.equal(mainnetRes.opts.allowProduction, false, 'Switching DB back to localhost must clear stale --allow-production');
      assert.equal(mainnetRes.databaseUrl, 'postgresql://ops:localpass@127.0.0.1:5432/memwal');
      const mainnetOut = stripVTControlCharacters(mainnetChunks.join(''));
      assert.match(mainnetOut, /Opt-Out File\s+│\s+\/tmp\/opt-out\.txt/);
      assert.match(mainnetOut, /CLI --funding-alias \(2\)/);
      assert.equal(mainnetOut.includes('Public writers JSON file'), false, 'Matched CLI funding pairs must skip upfront writers file prompt');
      assert.equal(mainnetOut.includes(mainnetRemotePw), false);
      assert.equal(mainnetOut.includes(mainnetRemote2Pw), false);

      // 2. Pooled `.env` TOOLS_RENEWAL_DATABASE_URL on `run` (advisory lock enabled) is caught upfront with scrubbed warning & re-prompted.
      const pooledPw = 'PooledRunSecret77';
      const runPooledInitial = parseCliArgs(['run', '--writers-file', writersFile]);
      const { result: pooledRunRes, chunks: pooledRunChunks } = await runDrivenPrompt(
        ({ input, output }) =>
          promptInteractivePlanOrRun('run', runPooledInitial, {
            input,
            output,
            interceptStderr: false,
            skipIntro: true,
            env: {
              TOOLS_RENEWAL_DATABASE_URL: `postgresql://dev:${pooledPw}@ep-bad-pooler.aws.neon.tech/memwal`,
            },
            startDirs: [ws],
          }),
        async (waiter, input) => {
          await waiter.sendAfter(/Target network:/, ['\r'], input);
          await waiter.sendAfter(/Execution strategy \(--mode\):/, ['\r'], input);
          await waiter.sendAfter(/Target --count/, ['\r'], input);
          await waiter.sendAfter(/Renewal epochs \(--renewal-epochs/, ['\r'], input);
          await waiter.sendAfter(/Max end epoch cap/, ['\r'], input);
          await waiter.sendAfter(/Target owner address/, ['\r'], input);
          // Invalid -pooler env DB triggers upfront re-prompt; enter localhost direct DB
          await waiter.sendAfter(
            /Enter direct testnet Postgres TOOLS_RENEWAL_DATABASE_URL/,
            ['postgresql://dev:directpw@127.0.0.1:5432/memwal', '\r'],
            input,
          );
          await waiter.sendAfter(/Concurrent workers/, ['\r'], input);
          await waiter.sendAfter(/Chain concurrency/, ['\r'], input);
          await waiter.sendAfter(/Enable --execute/, ['\r'], input);
          await waiter.sendAfter(/Proceed with `renewal run`\?/, ['\r'], input);
        },
      );
      assert.ok(pooledRunRes);
      assert.equal(pooledRunRes.databaseUrl, 'postgresql://dev:directpw@127.0.0.1:5432/memwal');
      const pooledOut = stripVTControlCharacters(pooledRunChunks.join(''));
      assert.match(pooledOut, /Invalid TOOLS_RENEWAL_DATABASE_URL/);
      assert.match(pooledOut, /connection pooler/);
      assert.equal(pooledOut.includes(pooledPw), false, 'Invalid DB warning must never leak password');

      // 3. `run --run-id <existing> -i` hydrates & locks saved cohort fields, clears --owners-file, rejects wrong-network / completed runs upfront,
      // and editing State Dir re-queries RenewalStore without leaking stale saved-run state or wiping custom cohort inputs.
      const stateDirEmpty = path.join(tmpDir, 'state-dir');
      const stateDirWithRun = `${stateDirEmpty}-with-run`;
      await mkdir(stateDirEmpty, { recursive: true });
      await mkdir(stateDirWithRun, { recursive: true });
      const w1 = makeWriter('w1');
      const w2 = makeWriter('w2');
      const setupStore = new RenewalStore(stateDirWithRun, { readOnly: false });
      try {
        setupStore.createOrResumeRun({
          runId: 'inc-run-1',
          network: 'testnet',
          runMode: 'account',
          renewalEpochs: 7,
          maxEndEpoch: 42,
          targetCount: 12,
          targetOwners: [normalizeSuiAddress('0xabc')],
          writersFingerprint: writersFingerprint([w1, w2]),
          writers: [w1, w2],
          pipelined: true,
        });
        setupStore.createOrResumeRun({
          runId: 'done-run-1',
          network: 'testnet',
          runMode: 'blob',
          renewalEpochs: 5,
          maxEndEpoch: null,
          targetCount: 1,
          targetOwners: [],
          writersFingerprint: writersFingerprint([w1, w2]),
          writers: [w1, w2],
          pipelined: true,
        });
        setupStore.markRunStatus('done-run-1', 'complete', null);
      } finally {
        setupStore.close();
      }

      // 3a. Completed --run-id fails upfront before prompting cohort/execute.
      const doneInitial = parseCliArgs([
        'run', '--state-dir', stateDirWithRun, '--run-id', 'done-run-1', '--writers-file', writersFile,
      ]);
      await assert.rejects(
        () =>
          runDrivenPrompt(
            ({ input, output }) =>
              promptInteractivePlanOrRun('run', doneInitial, {
                input,
                output,
                interceptStderr: false,
                skipIntro: true,
                env: { TOOLS_RENEWAL_DATABASE_URL: 'postgresql://dev:pw@127.0.0.1:5432/memwal' },
                startDirs: [ws],
              }),
            async (waiter, input) => {
              await waiter.sendAfter(/Target network:/, ['\r'], input);
            },
          ),
        /already complete/,
      );

      // 3b. Existing incomplete --run-id hydrates saved run (mode=account, count=12, epochs=7, maxEndEpoch=42) and clears --owners-file.
      const hydrateInitial = parseCliArgs([
        'run',
        '--state-dir', stateDirWithRun,
        '--run-id', 'inc-run-1',
        '--owners-file', '/tmp/stale-owners.txt',
        '--writers-file', writersFile,
        '--execute',
      ]);
      const { result: hydratedRes } = await runDrivenPrompt(
        ({ input, output }) =>
          promptInteractivePlanOrRun('run', hydrateInitial, {
            input,
            output,
            interceptStderr: false,
            skipIntro: true,
            env: { TOOLS_RENEWAL_DATABASE_URL: 'postgresql://dev:pw@127.0.0.1:5432/memwal' },
            startDirs: [ws],
          }),
        async (waiter, input) => {
          await waiter.sendAfter(/Target network:/, ['\r'], input);
          // Skips all cohort prompts because saved run was hydrated! Goes straight to workers -> chain -> Proceed.
          await waiter.sendAfter(/Concurrent workers/, ['\r'], input);
          await waiter.sendAfter(/Chain concurrency/, ['\r'], input);
          await waiter.sendAfter(/Proceed with `renewal run`\?/, ['\r'], input);
        },
      );
      assert.ok(hydratedRes);
      assert.equal(hydratedRes.opts.runId, 'inc-run-1');
      assert.equal(hydratedRes.opts.mode, 'account');
      assert.equal(hydratedRes.opts.count, 12);
      assert.equal(hydratedRes.opts.renewalEpochs, 7);
      assert.equal(hydratedRes.opts.maxEndEpoch, 42);
      assert.deepEqual(hydratedRes.opts.owners, [normalizeSuiAddress('0xabc')]);
      assert.equal(hydratedRes.opts.ownersFile, undefined, 'Hydrated saved run must clear stale --owners-file');

      // 3c. Editing State Dir from stateDirWithRun -> stateDirEmpty resets stale hydrated runId & unlocks cohort fields.
      const switchDirInitial = parseCliArgs([
        'run',
        '--state-dir', stateDirWithRun,
        '--writers-file', writersFile,
        '--execute',
      ]);
      const { result: switchedDirRes } = await runDrivenPrompt(
        ({ input, output }) =>
          promptInteractivePlanOrRun('run', switchDirInitial, {
            input,
            output,
            interceptStderr: false,
            skipIntro: true,
            env: { TOOLS_RENEWAL_DATABASE_URL: 'postgresql://dev:pw@127.0.0.1:5432/memwal' },
            startDirs: [ws],
          }),
        async (waiter, input) => {
          await waiter.sendAfter(/Target network:/, ['\r'], input);
          // Resume inc-run-1 initially
          await waiter.sendAfter(/Incomplete testnet run found \(inc-run-1\):/, ['\r'], input);
          await waiter.sendAfter(/Concurrent workers/, ['\r'], input);
          await waiter.sendAfter(/Chain concurrency/, ['\r'], input);
          // Review -> No -> Edit State Dir (Down 2x: databaseUrl -> writersFile -> stateDir) -> append "-empty-alt"
          await waiter.sendAfter(/Proceed with `renewal run`\?/, ['\x1b[C', '\r'], input);
          await waiter.sendAfter(/Which parameter would you like to edit\?/, ['\x1b[B', '\x1b[B', '\r'], input);
          await waiter.sendAfter(/Local SQLite state directory/, ['-empty-alt', '\r'], input);
          // Proceed on updated Review table (runId cleared & cohort reset to defaults)
          await waiter.sendAfter(/Proceed with `renewal run`\?/, ['\r'], input);
        },
      );
      assert.ok(switchedDirRes);
      assert.equal(switchedDirRes.opts.stateDir, path.resolve(`${stateDirWithRun}-empty-alt`));
      assert.equal(switchedDirRes.opts.runId, undefined, 'Switching to empty State Dir must clear stale saved runId');
      assert.equal(switchedDirRes.opts.mode, 'blob', 'Switching to empty State Dir must reset stale saved run mode');
      assert.equal(switchedDirRes.opts.count, 100);

      // 3d. Starting in an empty State Dir, customizing cohort fields, then editing State Dir to one with an older
      // incomplete run and choosing "Start a fresh run (--new-run)" must preserve all custom cohort fields.
      const customOwner = normalizeSuiAddress('0x9999');
      const freshCohortInitial = parseCliArgs([
        'run',
        '--state-dir', stateDirEmpty,
        '--writers-file', writersFile,
        '--execute',
      ]);
      const { result: freshCohortRes } = await runDrivenPrompt(
        ({ input, output }) =>
          promptInteractivePlanOrRun('run', freshCohortInitial, {
            input,
            output,
            interceptStderr: false,
            skipIntro: true,
            env: { TOOLS_RENEWAL_DATABASE_URL: 'postgresql://dev:pw@127.0.0.1:5432/memwal' },
            startDirs: [ws],
          }),
        async (waiter, input) => {
          await waiter.sendAfter(/Target network:/, ['\r'], input);
          // Customize strategy=account (Down + Enter), count=1007, renewalEpochs=52, maxEndEpoch=55, owner=0x9999
          await waiter.sendAfter(/Execution strategy \(--mode\):/, ['\x1b[B', '\r'], input);
          await waiter.sendAfter(/Target --count/, ['7', '\r'], input);
          await waiter.sendAfter(/Renewal epochs \(--renewal-epochs/, ['2', '\r'], input);
          await waiter.sendAfter(/Max end epoch cap/, ['55', '\r'], input);
          await waiter.sendAfter(/Target owner address/, [customOwner, '\r'], input);
          await waiter.sendAfter(/Concurrent workers/, ['\r'], input);
          await waiter.sendAfter(/Chain concurrency/, ['\r'], input);
          // Review -> No -> Edit State Dir -> append "-with-run" -> pick "Start a fresh run (--new-run)" (Down + Enter)
          await waiter.sendAfter(/Proceed with `renewal run`\?/, ['\x1b[C', '\r'], input);
          await waiter.sendAfter(/Which parameter would you like to edit\?/, ['\x1b[B', '\x1b[B', '\r'], input);
          await waiter.sendAfter(/Local SQLite state directory/, ['-with-run', '\r'], input);
          await waiter.sendAfter(/Incomplete testnet run found \(inc-run-1\):/, ['\x1b[B', '\r'], input);
          // Proceed on Review table
          await waiter.sendAfter(/Proceed with `renewal run`\?/, ['\r'], input);
        },
      );
      assert.ok(freshCohortRes);
      assert.equal(freshCohortRes.opts.stateDir, path.resolve(stateDirWithRun));
      assert.equal(freshCohortRes.opts.newRun, true);
      assert.equal(freshCohortRes.opts.runId, undefined);
      assert.equal(freshCohortRes.opts.mode, 'account', 'Custom strategy must survive State Dir -> Start a fresh run');
      assert.equal(freshCohortRes.opts.count, 1007, 'Custom count must survive State Dir -> Start a fresh run');
      assert.equal(freshCohortRes.opts.renewalEpochs, 52, 'Custom renewalEpochs must survive State Dir -> Start a fresh run');
      assert.equal(freshCohortRes.opts.maxEndEpoch, 55, 'Custom maxEndEpoch must survive State Dir -> Start a fresh run');
      assert.deepEqual(freshCohortRes.opts.owners, [customOwner], 'Custom owners must survive State Dir -> Start a fresh run');

      // 4. Live (non-dry-run) `promptInteractiveRehearsalSeed` confirms --allow-rehearsal-db and shows it in Review.
      const liveSeedPw = 'LiveSeedSecret66';
      const liveSeedInitial = parseSeedArgs(['--writers-file', writersFile]);
      const { result: liveSeedRes, chunks: liveSeedChunks } = await runDrivenPrompt(
        ({ input, output }) =>
          promptInteractiveRehearsalSeed(liveSeedInitial, {
            input,
            output,
            interceptStderr: false,
            skipIntro: true,
            env: {
              TOOLS_RENEWAL_DATABASE_URL: `postgresql://seed:${liveSeedPw}@rehearsal-db.example.com/memwal`,
            },
            startDirs: [ws],
          }),
        async (waiter, input) => {
          // Select Live testnet seed (default first option)
          await waiter.sendAfter(/Seeding action:/, ['\r'], input);
          await waiter.sendAfter(/Cohort --seed-tag/, ['\r'], input);
          await waiter.sendAfter(/Synthetic memories --count/, ['\r'], input);
          await waiter.sendAfter(/Synthetic owners --owner-count/, ['\r'], input);
          await waiter.sendAfter(/Initial testnet lease epochs/, ['\r'], input);
          // Remote DB triggers --allow-rehearsal-db confirm (default true)
          await waiter.sendAfter(/--allow-rehearsal-db\?/, ['\r'], input);
          // Truncate existing, workers, chain concurrency, Proceed
          await waiter.sendAfter(/Truncate existing/, ['\r'], input);
          await waiter.sendAfter(/Seeding workers/, ['\r'], input);
          await waiter.sendAfter(/Chain concurrency/, ['\r'], input);
          await waiter.sendAfter(/Proceed with rehearsal seed\?/, ['\r'], input);
        },
      );
      assert.ok(liveSeedRes);
      assert.equal(liveSeedRes.dryRun, false);
      assert.equal(liveSeedRes.allowRehearsalDb, true);
      assert.equal(liveSeedRes.databaseUrlOverride, `postgresql://seed:${liveSeedPw}@rehearsal-db.example.com/memwal`);
      const liveSeedOut = stripVTControlCharacters(liveSeedChunks.join(''));
      assert.match(liveSeedOut, /Allow Rehearsal DB\s+│\s+YES \(--allow-rehearsal-db\)/);
      assert.equal(liveSeedOut.includes(liveSeedPw), false);

      // 5. Top-level fatal scrubber scrubs interactively registered DB passwords even when not in process.env.TOOLS_RENEWAL_DATABASE_URL.
      const interactiveOnlyPw = 'InteractiveFatalSecret9182';
      registerFatalSecrets(`postgresql://u:${interactiveOnlyPw}@ep-custom.example.com/memwal`);
      const scrubbedFatal = scrubFatalText(`Crash outside URI containing ${interactiveOnlyPw}`, {});
      assert.equal(scrubbedFatal.includes(interactiveOnlyPw), false);
      assert.match(scrubbedFatal, /\[REDACTED\]/);

      // 6. Retry/resume command builders preserve --funding-alias/--funding-public-key, --no-advisory-lock,
      // --no-env-files, and CLI endpoint overrides (POSIX single-quoted).
      const planFundingCmd = buildPlanRetryCommand({
        network: 'mainnet',
        mode: 'blob',
        count: 10,
        renewalEpochs: 15,
        maxEndEpoch: null,
        fundingAliases: ['writer one'],
        fundingPublicKeys: ['AA+key=='],
        noEnvFiles: true,
        relayerUrl: 'https://relayer.custom.example',
        suiGrpcUrl: 'https://grpc.custom.example',
        suiGraphqlUrl: 'https://gql.custom.example',
        walrusPackageId: '0x1234',
        walCoinType: '0x2::wal::WAL',
        relayUrl: 'https://relay.custom.example',
        walrusAggregatorUrl: 'https://agg.custom.example',
      });
      assert.ok(planFundingCmd.includes("--funding-alias 'writer one' --funding-public-key AA+key=="));
      assert.ok(planFundingCmd.includes('--no-env-files'));
      assert.ok(planFundingCmd.includes('--relayer-url https://relayer.custom.example'));
      assert.ok(planFundingCmd.includes('--wal-coin-type 0x2::wal::WAL'));

      const verifyOverrideCmd = buildVerifyRetryCommand({
        network: 'testnet',
        runId: 'run-42',
        noEnvFiles: true,
        suiGrpcUrl: 'https://grpc.verify.example',
        walrusAggregatorUrl: 'https://agg.verify.example',
      });
      assert.ok(verifyOverrideCmd.includes('--no-env-files'));
      assert.ok(verifyOverrideCmd.includes('--sui-grpc-url https://grpc.verify.example'));
      assert.ok(verifyOverrideCmd.includes('--walrus-aggregator-url https://agg.verify.example'));

      const runResumeFullCmd = buildRenewalResumeCommand({
        network: 'mainnet',
        mode: 'account',
        count: 5,
        renewalEpochs: 15,
        maxEndEpoch: 100,
        runId: 'run-99',
        stateDir: '/tmp/state dir',
        fundingAliases: ['w1', 'w2'],
        fundingPublicKeys: ['pk1', 'pk2'],
        useAdvisoryLock: false,
        noEnvFiles: true,
        relayerUrl: 'https://relayer.run.example',
      });
      assert.ok(runResumeFullCmd.includes('--funding-alias w1 --funding-public-key pk1 --funding-alias w2 --funding-public-key pk2'));
      assert.ok(runResumeFullCmd.includes('--no-advisory-lock'));
      assert.ok(runResumeFullCmd.includes('--no-env-files'));
      assert.ok(runResumeFullCmd.includes('--relayer-url https://relayer.run.example'));

      const seedOverrideCmd = buildRehearsalSeedResumeCommand({
        seedTag: 'rehearsal-2',
        count: 100,
        ownerCount: 10,
        seedEpochs: 2,
        stateDir: '/tmp/seed',
        suiGrpcUrl: 'https://grpc.testnet.example',
        relayUrl: 'https://relay.testnet.example',
      });
      assert.ok(seedOverrideCmd.includes('--sui-grpc-url https://grpc.testnet.example'));
      assert.ok(seedOverrideCmd.includes('--relay-url https://relay.testnet.example'));

      // 7. RenewalUi / E2eTerminalUi survive EPIPE in close() (even with animated spinners), renderLogArtifactNote,
      // renderCancelled, and persist CANCELLED / RUN_SUMMARY lines to disk BEFORE close()/stdout.
      const epipeLog = path.join(tmpDir, 'epipe-cancel.log');
      let failStdout = false;
      const epipeStream = {
        isTTY: true,
        columns: 80,
        write: () => {
          if (failStdout) throw new Error('EPIPE');
          return true;
        },
      };
      const epipeUi = new RenewalUi({
        format: 'pretty',
        logPath: epipeLog,
        stream: epipeStream,
        animate: true,
        color: false,
      });
      epipeUi.startStep('Active animated step');
      failStdout = true;
      assert.doesNotThrow(() => epipeUi.renderLogArtifactNote('Log Artifact'));
      assert.doesNotThrow(() =>
        epipeUi.renderCancelled({
          title: 'Plan cancelled by user',
          reason: 'Interrupted by SIGINT',
          summaryLines: ['rows=10'],
          retryCommand: 'npm --prefix tools/renewal start -- plan --ci',
        }),
      );
      assert.doesNotThrow(() => epipeUi.close());
      const epipeDiskLog = await readFile(epipeLog, 'utf8');
      assert.match(epipeDiskLog, /CANCELLED \[Plan cancelled by user\]: Interrupted by SIGINT · rows=10/);

      // renderRunSummary persists RUN_SUMMARY to disk before close()/stdout even if stdout throws EPIPE.
      const epipeSummaryLog = path.join(tmpDir, 'epipe-summary.log');
      let failSummaryStdout = false;
      const epipeSummaryUi = new RenewalUi({
        format: 'json',
        logPath: epipeSummaryLog,
        stream: {
          isTTY: false,
          write: () => {
            if (failSummaryStdout) throw new Error('EPIPE');
            return true;
          },
        },
      });
      failSummaryStdout = true;
      try {
        epipeSummaryUi.renderRunSummary({
          runId: 'epipe-sum-1',
          network: 'testnet',
          runMode: 'blob',
          status: 'failed',
          lastError: 'Interrupted by signal',
          targetCount: 1,
          ownersTouched: 0,
          counts: { totalSeeded: 1, pendingSeeded: 1, migrated: 0, skipped: 0, failedAfterPayment: 0, pendingPrepared: 0, incompleteAccounts: 0 },
          costAudit: {
            totalSuiGasMist: '0',
            totalSuiTipMist: '0',
            totalSuiMist: '0',
            totalSui: '0.000000',
            totalWalFrost: '0',
            totalWal: '0.000000',
            writers: [],
          },
          performance: {
            phaseDurationsMs: { preflight: 0, reconcile: 0, prepare: 0, migrate: 0, verify: 0, totalActive: 0 },
            segments: [],
            migratedMemoriesPerMinute: 0,
            endToEndMemoriesPerMinute: 0,
            sizeMix: { count: 0, totalBytes: 0, avgBytes: 0, minBytes: 0, p50Bytes: 0, p95Bytes: 0, p99Bytes: 0, maxBytes: 0 },
          },
          skipsByReason: {},
        });
      } catch {
        // writeJsonLine may throw EPIPE on stdout, which is fine — RUN_SUMMARY must already be persisted to disk.
      }
      const summaryDiskLog = await readFile(epipeSummaryLog, 'utf8');
      assert.match(summaryDiskLog, /RUN_SUMMARY:.*"runId":"epipe-sum-1"/);

      // E2eTerminalUi.close() with an active animated spinner also survives EPIPE.
      const e2eEpipeLog = path.join(tmpDir, 'e2e-epipe.log');
      let failE2eStdout = false;
      const e2eEpipeUi = new E2eTerminalUi({
        logPath: e2eEpipeLog,
        scrub: (t) => t,
        stream: {
          isTTY: true,
          columns: 80,
          write: () => {
            if (failE2eStdout) throw new Error('EPIPE');
            return true;
          },
        },
        animate: true,
        color: false,
      });
      e2eEpipeUi.startPhase('🧪', 'Animated phase');
      failE2eStdout = true;
      assert.doesNotThrow(() => e2eEpipeUi.close());
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  });
});

describe('resume opt-out enforcement and database identity binding', () => {
  it('runBlobPipeline skips newly opted-out unpaid seeded rows with zero new payments while finishing already-paid checkpoints', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-blob-optout-resume-'));
    const store = new RenewalStore(dir);
    try {
      const w1 = makeSigner('w1');
      const w2 = makeSigner('w2');
      const writers = [w1.spec, w2.spec];
      const ownerA = normalizeSuiAddress('0xaa01');
      const ownerB = normalizeSuiAddress('0xbb02');
      const bPaid = blobIdFromInt(4101n);
      const bUnpaid = blobIdFromInt(4102n);
      const bOther = blobIdFromInt(4103n);

      const rows: VectorCandidateRow[] = [
        { id: 'v1', owner: ownerA, namespace: 'default', blob_id: bPaid, end_epoch: 52, blob_size_bytes: 4 },
        { id: 'v2', owner: ownerA, namespace: 'default', blob_id: bUnpaid, end_epoch: 52, blob_size_bytes: 5 },
        { id: 'v3', owner: ownerB, namespace: 'default', blob_id: bOther, end_epoch: 53, blob_size_bytes: 6 },
      ];
      const blobBytes = new Map([
        [bPaid, new Uint8Array([1, 2, 3, 4])],
        [bUnpaid, new Uint8Array([5, 6, 7, 8, 9])],
        [bOther, new Uint8Array([10, 11, 12, 13, 14, 15])],
      ]);
      const leases = [
        { owner: ownerA, blobId: bPaid, objectId: normalizeSuiAddress('0x401'), storageEndEpoch: 52 },
        { owner: ownerA, blobId: bUnpaid, objectId: normalizeSuiAddress('0x402'), storageEndEpoch: 52 },
        { owner: ownerB, blobId: bOther, objectId: normalizeSuiAddress('0x403'), storageEndEpoch: 53 },
      ];

      const runId = 'blob-optout-resume-1';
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
        pipelined: true,
      });

      const registerCalls: string[] = [];
      const abort1 = new AbortController();
      const h = makePipelineTestHarness({
        rows,
        blobBytes,
        leases,
        writers: [w1, w2],
        onExecuteRegister: (blobId) => {
          registerCalls.push(blobId);
          // Abort right after the first blob registers (paid checkpoint created, not yet certified).
          if (blobId === bPaid && !abort1.signal.aborted) {
            abort1.abort(new Error('Interrupted after first register'));
          }
        },
      });

      // Pass 1: runs blob 1 (registers & aborts before certify); also stage blob 2 unpaid in SQLite.
      await runBlobPipeline(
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
        },
        { limit: 3, maxEndEpoch: 60, optOutOwners: new Set(), writers },
      );

      // Seed unpaid blob 2 for ownerA directly via store (simulating interruption right after seedMemory).
      const bPaidRow = store.getMemory(runId, ownerA, bPaid);
      assert.ok(bPaidRow, 'Expected bPaid row in store');
      assert.equal(bPaidRow.stage, 'failed_after_payment');
      assert.equal(store.getJournalEntries(runId, ownerA, bPaid, 'renew.register', 'finalized').length, 1);

      const abortSeed = new AbortController();
      const origSeed = store.seedMemory.bind(store);
      store.seedMemory = ((input: Parameters<typeof origSeed>[0]) => {
        const res = origSeed(input);
        if (input.blobId === bUnpaid && !abortSeed.signal.aborted) {
          abortSeed.abort(new Error('Interrupted right after seeding unpaid blob'));
        }
        return res;
      }) as typeof store.seedMemory;
      try {
        // Seed bUnpaid via a second interrupted pass before adding ownerA to opt-out.
        await runBlobPipeline(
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
            retryOptions: { fetchImpl: h.fetchImpl, sleep: async () => {}, maxAttempts: 2, baseDelayMs: 1, signal: abortSeed.signal },
            signal: abortSeed.signal,
          },
          { limit: 3, maxEndEpoch: 60, optOutOwners: new Set(), writers },
        );
      } finally {
        store.seedMemory = origSeed;
      }

      // Now seed a second unpaid blob if bUnpaid wasn't reached before bPaid finished, or verify both states.
      // Ensure bUnpaid is strictly unpaid `seeded` with zero registrations before adding ownerA to optOutOwners.
      const unpaidRow = store.getMemory(runId, ownerA, bUnpaid);
      assert.ok(unpaidRow, 'Expected bUnpaid to be seeded before resume');
      assert.equal(unpaidRow.stage, 'seeded');
      assert.equal(store.getJournalEntries(runId, ownerA, bUnpaid, 'renew.register', 'finalized').length, 0);

      // Also verify paid-but-unmigrated case on a separate run below; here resume with ownerA newly opted out.
      const registerCallsBeforeResume = registerCalls.length;
      const resumed = await runBlobPipeline(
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
          retryOptions: { fetchImpl: h.fetchImpl, sleep: async () => {}, maxAttempts: 2, baseDelayMs: 1 },
        },
        { limit: 3, maxEndEpoch: 60, optOutOwners: new Set([ownerA]), writers },
      );

      // Zero new register payments for ownerA's unpaid blob; only ownerB registered on resume.
      const newRegisters = registerCalls.slice(registerCallsBeforeResume);
      assert.deepEqual(newRegisters, [bOther]);
      assert.equal(store.getMemory(runId, ownerA, bPaid)?.stage, 'migrated');
      assert.equal(store.getMemory(runId, ownerA, bUnpaid)?.stage, 'skipped');
      assert.equal(store.getMemory(runId, ownerA, bUnpaid)?.skipReason, 'opted_out');
      assert.equal(store.getMemory(runId, ownerB, bOther)?.stage, 'migrated');
      assert.equal(resumed.skipped, 1);
      assert.equal(resumed.migrated, 2);

      const report = await verifyRun({ db: h.db, chain: h.chain, store, runId, runDir });
      assert.equal(report.passed, true);
      assert.equal(report.counts.pendingSeeded, 0);
      assert.equal(report.skipsByReason.opted_out, 1);
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('runBlobPipeline reconciles an already-registered checkpoint even when its owner is newly opted out on resume', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-blob-optout-paid-'));
    const store = new RenewalStore(dir);
    try {
      const w1 = makeSigner('w1');
      const w2 = makeSigner('w2');
      const writers = [w1.spec, w2.spec];
      const ownerA = normalizeSuiAddress('0xaa09');
      const bPaid = blobIdFromInt(4201n);
      const rows: VectorCandidateRow[] = [
        { id: 'v1', owner: ownerA, namespace: 'default', blob_id: bPaid, end_epoch: 52, blob_size_bytes: 4 },
      ];
      const blobBytes = new Map([[bPaid, new Uint8Array([1, 2, 3, 4])]]);
      const leases = [{ owner: ownerA, blobId: bPaid, objectId: normalizeSuiAddress('0x409'), storageEndEpoch: 52 }];

      const runId = 'blob-optout-paid-1';
      const runDir = path.join(dir, 'runs', runId);
      await mkdir(path.join(runDir, 'ciphertext'), { recursive: true });
      store.createOrResumeRun({
        runId,
        network: 'mainnet',
        runMode: 'blob',
        renewalEpochs: 15,
        maxEndEpoch: 60,
        targetCount: 1,
        writersFingerprint: writersFingerprint(writers),
        writers,
        pipelined: true,
      });

      const registerCalls: string[] = [];
      const abort1 = new AbortController();
      const h = makePipelineTestHarness({
        rows,
        blobBytes,
        leases,
        writers: [w1, w2],
        onExecuteRegister: (blobId) => {
          registerCalls.push(blobId);
          abort1.abort(new Error('Interrupted immediately after register'));
        },
      });

      await runBlobPipeline(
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
        },
        { limit: 1, maxEndEpoch: 60, optOutOwners: new Set(), writers },
      );

      assert.equal(store.getMemory(runId, ownerA, bPaid)?.stage, 'failed_after_payment');
      assert.equal(registerCalls.length, 1);

      // Simulate a hard crash right after finalized registration before stage transitioned
      // away from `seeded` so we verify journal-level paid-work detection as well.
      const crashDb = new DatabaseSync(path.join(dir, 'renewal.sqlite'));
      try {
        crashDb
          .prepare(`UPDATE memories SET stage = 'seeded', last_error = NULL WHERE run_id = ? AND owner = ? AND blob_id = ?`)
          .run(runId, ownerA, bPaid);
      } finally {
        crashDb.close();
      }
      assert.equal(store.getMemory(runId, ownerA, bPaid)?.stage, 'seeded');
      assert.equal(store.getJournalEntries(runId, ownerA, bPaid, 'renew.register', 'finalized').length, 1);

      // Resume with ownerA opted out: must finish the paid checkpoint without re-registering.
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
          workers: 1,
          chainConcurrency: 1,
          execute: true,
          retryOptions: { fetchImpl: h.fetchImpl, sleep: async () => {}, maxAttempts: 2, baseDelayMs: 1 },
        },
        { limit: 1, maxEndEpoch: 60, optOutOwners: new Set([ownerA]), writers },
      );

      assert.equal(registerCalls.length, 1, 'Must reuse finalized register checkpoint with zero new register payments');
      assert.equal(res2.migrated, 1);
      assert.equal(store.getMemory(runId, ownerA, bPaid)?.stage, 'migrated');
      const report = await verifyRun({ db: h.db, chain: h.chain, store, runId, runDir });
      assert.equal(report.passed, true);
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('runAccountPipeline skips newly opted-out unpaid seeded rows on resume with zero payments and completes the account cleanly', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-acct-optout-resume-'));
    const store = new RenewalStore(dir);
    try {
      const w1 = makeSigner('w1');
      const w2 = makeSigner('w2');
      const writers = [w1.spec, w2.spec];
      const ownerA = normalizeSuiAddress('0xaa11');
      const ownerB = normalizeSuiAddress('0xbb22');
      const b1 = blobIdFromInt(4301n);
      const b2 = blobIdFromInt(4302n);
      const b3 = blobIdFromInt(4303n);

      const rows: VectorCandidateRow[] = [
        { id: 'v1', owner: ownerA, namespace: 'default', blob_id: b1, end_epoch: 52, blob_size_bytes: 4 },
        { id: 'v2', owner: ownerA, namespace: 'default', blob_id: b2, end_epoch: 52, blob_size_bytes: 5 },
        { id: 'v3', owner: ownerB, namespace: 'default', blob_id: b3, end_epoch: 53, blob_size_bytes: 6 },
      ];
      const blobBytes = new Map([
        [b1, new Uint8Array([1, 2, 3, 4])],
        [b2, new Uint8Array([5, 6, 7, 8, 9])],
        [b3, new Uint8Array([10, 11, 12, 13, 14, 15])],
      ]);
      const leases = [
        { owner: ownerA, blobId: b1, objectId: normalizeSuiAddress('0x431'), storageEndEpoch: 52 },
        { owner: ownerA, blobId: b2, objectId: normalizeSuiAddress('0x432'), storageEndEpoch: 52 },
        { owner: ownerB, blobId: b3, objectId: normalizeSuiAddress('0x433'), storageEndEpoch: 53 },
      ];

      const runId = 'acct-optout-resume-1';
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
        pipelined: true,
      });

      const registerCalls: Array<{ owner: string; blobId: string }> = [];
      const abort1 = new AbortController();
      const h = makePipelineTestHarness({
        rows,
        blobBytes,
        leases,
        writers: [w1, w2],
        onExecuteRegister: (blobId, owner) => registerCalls.push({ owner, blobId }),
      });

      // Abort immediately after seeding ownerA's first blob so it stays `seeded` with zero registrations.
      const origSeed = store.seedMemory.bind(store);
      store.seedMemory = ((input: Parameters<typeof origSeed>[0]) => {
        const res = origSeed(input);
        if (!abort1.signal.aborted) {
          abort1.abort(new Error('Interrupted after seeding first blob before payment'));
        }
        return res;
      }) as typeof store.seedMemory;
      try {
        await runAccountPipeline(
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
          },
          { limit: 2, maxEndEpoch: 60, optOutOwners: new Set(), writers },
        );
      } finally {
        store.seedMemory = origSeed;
      }

      assert.equal(registerCalls.length, 0, 'Pass 1 must abort before any registration');
      assert.equal(store.getMemory(runId, ownerA, b1)?.stage, 'seeded');
      assert.equal(store.getRunAccount(runId, ownerA)?.status, 'running');

      // Add ownerA to optOutOwners and resume: zero payments for ownerA, ownerA completes, ownerB migrates.
      const res2 = await runAccountPipeline(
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
          retryOptions: { fetchImpl: h.fetchImpl, sleep: async () => {}, maxAttempts: 2, baseDelayMs: 1 },
        },
        { limit: 2, maxEndEpoch: 60, optOutOwners: new Set([ownerA]), writers },
      );

      assert.deepEqual(
        registerCalls,
        [{ owner: ownerB, blobId: b3 }],
        'Zero new payments must occur for newly opted-out ownerA',
      );
      assert.equal(store.getMemory(runId, ownerA, b1)?.stage, 'skipped');
      assert.equal(store.getMemory(runId, ownerA, b1)?.skipReason, 'opted_out');
      assert.equal(store.getRunAccount(runId, ownerA)?.status, 'complete');
      assert.equal(store.getRunAccount(runId, ownerB)?.status, 'complete');
      assert.equal(store.getMemory(runId, ownerB, b3)?.stage, 'migrated');
      assert.equal(res2.migrated, 1);
      assert.equal(res2.skipped, 1);

      const report = await verifyRun({ db: h.db, chain: h.chain, store, runId, runDir });
      assert.equal(report.passed, true);
      assert.equal(report.counts.pendingSeeded, 0);
      assert.equal(report.counts.incompleteAccounts, 0);
      assert.equal(report.skipsByReason.opted_out, 2); // b1 (resumed unpaid) + b2 (freshly scanned)
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('CLI run and verify fail closed on A->B database identity mismatch before chain/DB work without printing credentials', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-db-bind-cli-'));
    try {
      const stateDir = path.join(dir, 'state');
      const writersPath = path.join(dir, 'writers.json');
      const writers = [makeWriter('w1'), makeWriter('w2')];
      await writeFile(writersPath, JSON.stringify(writers));

      const dbUrlAlpha = 'postgresql://operator_a:AlphaSuperSecret99@127.0.0.1:5432/alpha?sslmode=disable';
      const dbUrlBeta = 'postgresql://operator_b:BetaSuperSecret88@127.0.0.1:5432/beta?sslmode=disable';
      const betaIdentity = formatDatabaseIdentity(dbUrlBeta);
      const alphaIdentity = formatDatabaseIdentity(dbUrlAlpha);
      assert.equal(betaIdentity, 'postgresql://127.0.0.1:5432/beta');
      assert.equal(alphaIdentity, 'postgresql://127.0.0.1:5432/alpha');

      const runId = 'db-bind-test-1';
      const store = new RenewalStore(stateDir, { readOnly: false });
      try {
        store.createOrResumeRun({
          runId,
          network: 'testnet',
          runMode: 'blob',
          dbIdentity: betaIdentity,
          renewalEpochs: 5,
          maxEndEpoch: 60,
          targetCount: 1,
          writersFingerprint: writersFingerprint(writers),
          writers,
          pipelined: true,
        });
      } finally {
        store.close();
      }

      // Generated resume command must never include credentials or TOOLS_RENEWAL_DATABASE_URL.
      const resumeCmd = buildRenewalResumeCommand({
        network: 'testnet',
        mode: 'blob',
        count: 1,
        renewalEpochs: 5,
        maxEndEpoch: 60,
        runId,
        stateDir,
        defaultStateDir: path.join(dir, 'default-state'),
        writersFile: writersPath,
        noEnvFiles: true,
        allowProduction: false,
        allowSingleWriter: false,
        useAdvisoryLock: true,
        skipProvenanceCheck: false,
      });
      assert.ok(!resumeCmd.includes('BetaSuperSecret88'));
      assert.ok(!resumeCmd.includes('TOOLS_RENEWAL_DATABASE_URL'));

      const cliPath = fileURLToPath(new URL('../src/cli.ts', import.meta.url));
      const execFileAsync = promisify(execFile);
      const childEnv: NodeJS.ProcessEnv = {
        ...process.env,
        TOOLS_RENEWAL_DATABASE_URL: dbUrlAlpha,
      };

      // Running resume with TOOLS_RENEWAL_DATABASE_URL=alpha against a run bound to beta must fail closed before RPC/DB.
      let runErr: any = null;
      try {
        await execFileAsync(
          process.execPath,
          [
            '--import',
            'tsx',
            cliPath,
            'run',
            '--ci',
            '--network',
            'testnet',
            '--mode',
            'blob',
            '--count',
            '1',
            '--renewal-epochs',
            '5',
            '--max-end-epoch',
            '60',
            '--state-dir',
            stateDir,
            '--writers-file',
            writersPath,
            '--no-env-files',
            '--run-id',
            runId,
            '--execute',
          ],
          { env: childEnv, timeout: 15_000 },
        );
      } catch (err) {
        runErr = err;
      }
      assert.ok(runErr, 'Expected resumed run against mismatched DB alpha to fail closed');
      const runOutput = `${runErr.stdout ?? ''}\n${runErr.stderr ?? ''}`;
      assert.match(runOutput, /bound to database postgresql:\/\/127\.0\.0\.1:5432\/beta/);
      assert.match(runOutput, /cannot run against postgresql:\/\/127\.0\.0\.1:5432\/alpha/);
      assert.ok(!runOutput.includes('AlphaSuperSecret99'), 'Must never leak alpha DB password');
      assert.ok(!runOutput.includes('BetaSuperSecret88'), 'Must never leak beta DB password');

      // Implicit resume (without --run-id) also fails closed against mismatched DB alpha.
      let implicitErr: any = null;
      try {
        await execFileAsync(
          process.execPath,
          [
            '--import',
            'tsx',
            cliPath,
            'run',
            '--ci',
            '--network',
            'testnet',
            '--mode',
            'blob',
            '--count',
            '1',
            '--renewal-epochs',
            '5',
            '--max-end-epoch',
            '60',
            '--state-dir',
            stateDir,
            '--writers-file',
            writersPath,
            '--no-env-files',
            '--execute',
          ],
          { env: childEnv, timeout: 15_000 },
        );
      } catch (err) {
        implicitErr = err;
      }
      assert.ok(implicitErr, 'Expected implicit resume against mismatched DB alpha to fail closed');
      const implicitOut = `${implicitErr.stdout ?? ''}\n${implicitErr.stderr ?? ''}`;
      assert.match(implicitOut, /bound to database postgresql:\/\/127\.0\.0\.1:5432\/beta/);
      assert.ok(!implicitOut.includes('AlphaSuperSecret99'));

      // Verify against mismatched DB alpha also fails closed before querying alpha.
      let verifyErr: any = null;
      try {
        await execFileAsync(
          process.execPath,
          [
            '--import',
            'tsx',
            cliPath,
            'verify',
            '--ci',
            '--network',
            'testnet',
            '--state-dir',
            stateDir,
            '--no-env-files',
            '--run-id',
            runId,
          ],
          { env: childEnv, timeout: 15_000 },
        );
      } catch (err) {
        verifyErr = err;
      }
      assert.ok(verifyErr, 'Expected verify against mismatched DB alpha to fail closed');
      const verifyOut = `${verifyErr.stdout ?? ''}\n${verifyErr.stderr ?? ''}`;
      assert.match(verifyOut, /bound to database postgresql:\/\/127\.0\.0\.1:5432\/beta/);
      assert.match(verifyOut, /cannot verify against postgresql:\/\/127\.0\.0\.1:5432\/alpha/);
      assert.ok(!verifyOut.includes('AlphaSuperSecret99'));

      // Setting DATABASE_URL alone without TOOLS_RENEWAL_DATABASE_URL must fail closed (no fallback).
      const strictEnv: NodeJS.ProcessEnv = { ...process.env, DATABASE_URL: dbUrlAlpha };
      delete strictEnv.TOOLS_RENEWAL_DATABASE_URL;
      let strictErr: any = null;
      try {
        await execFileAsync(
          process.execPath,
          ['--import', 'tsx', cliPath, 'verify', '--ci', '--network', 'testnet', '--state-dir', stateDir, '--no-env-files', '--run-id', runId],
          { env: strictEnv, timeout: 15_000 },
        );
      } catch (err) {
        strictErr = err;
      }
      assert.ok(strictErr, 'Expected verify without TOOLS_RENEWAL_DATABASE_URL to fail closed');
      const strictOut = `${strictErr.stdout ?? ''}\n${strictErr.stderr ?? ''}`;
      assert.match(strictOut, /TOOLS_RENEWAL_DATABASE_URL environment variable is required/);
      assert.ok(!strictOut.includes('AlphaSuperSecret99'));
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
