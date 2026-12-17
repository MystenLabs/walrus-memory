import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { Ed25519Keypair } from '@mysten/sui/keypairs/ed25519';
import { normalizeSuiAddress } from '@mysten/sui/utils';
import {
  assertMcpRecallHealthy,
  parseEd25519Seed,
  pollRememberJobsWithProgress,
  rememberViaMcpAndWait,
  withRateLimitRetry,
} from '../scripts/e2e/client.js';
import { runConcurrencyPhase } from '../scripts/e2e/concurrency.js';
import {
  assertNoStaleE2eSessions,
  findStaleE2eNamespaces,
  runExpiryVerifyPhase,
  runPreflightPhase,
  runStopResumePhase,
  StaleE2eSessionsError,
} from '../scripts/e2e/phases.js';
import {
  assertExactlyOnceRenewalJournal,
  assertNoSecretOrPlaintextLeak,
  assertSafeRelayerConfig,
  assertSafeTestnetCleanupTarget,
  assertSafeTestnetDatabaseUrl,
  assertSafeTestnetServerUrl,
  assertSafeTestnetTarget,
  assertTestnetDatabaseChainId,
  buildSanitizedChildEnv,
  extractDatabasePasswordTokens,
  scrubSecrets,
  spawnRenewalCli,
  validateStopAfterBounds,
  type E2eSqlQueryable,
  type VectorChecksumRow,
} from '../scripts/e2e/runner.js';
import { RenewalStore } from '../src/store.js';
import { writersFingerprint } from '../src/writers.js';
import { makeWriter } from './helpers.js';

const OWNER_A = normalizeSuiAddress('0xaaaa');

test('assertExactlyOnceRenewalJournal passes on single finalized txs and rejects duplicates', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'memwal-e2e-journal-'));
  try {
    const writers = [makeWriter('w1'), makeWriter('w2')];
    const runId = 'journal-check';
    const store = new RenewalStore(dir, { readOnly: false });
    try {
      store.createOrResumeRun({
        runId,
        network: 'testnet',
        renewalEpochs: 5,
        maxEndEpoch: 55,
        targetCount: 1,
        targetOwners: [OWNER_A],
        writersFingerprint: writersFingerprint(writers),
        writers,
      });
      store.seedMemory({
        runId,
        seq: 1,
        owner: OWNER_A,
        blobId: 'blob-1',
        vectorEntryIds: ['v-1'],
        namespace: 'bulk',
        sourceObjectId: normalizeSuiAddress('0x101'),
        sourceEndEpoch: 52,
        ciphertextSha256: 'abc',
        ciphertextBytes: 16,
        sourceMetadata: {},
        writerAddress: writers[0].fundingAddress,
      });
      store.appendJournal({
        runId,
        owner: OWNER_A,
        blobId: 'blob-1',
        phase: 'renew.register',
        state: 'finalized',
        digest: 'reg-1',
        payload: {},
      });
      store.appendJournal({
        runId,
        owner: OWNER_A,
        blobId: 'blob-1',
        phase: 'renew.certify_transfer',
        state: 'finalized',
        digest: 'cert-1',
        payload: {},
      });
      store.markMemoryMigrated({
        runId,
        owner: OWNER_A,
        blobId: 'blob-1',
        newObjectId: normalizeSuiAddress('0x201'),
        newEndEpoch: 57,
        registerDigest: 'reg-1',
        certifyDigest: 'cert-1',
        registerGasMist: '100',
        certifyGasMist: '100',
        suiTipMist: '0',
        walCostFrost: '1000',
      });
    } finally {
      store.close();
    }

    assert.deepEqual(assertExactlyOnceRenewalJournal(dir, runId), {
      migrated: 1,
      finalizedRegisters: 1,
      finalizedCertifies: 1,
    });

    // Inject a duplicate finalized register entry and verify it is caught.
    const dupStore = new RenewalStore(dir, { readOnly: false });
    try {
      dupStore.appendJournal({
        runId,
        owner: OWNER_A,
        blobId: 'blob-1',
        phase: 'renew.register',
        state: 'finalized',
        digest: 'reg-2',
        payload: {},
      });
    } finally {
      dupStore.close();
    }
    assert.throws(() => assertExactlyOnceRenewalJournal(dir, runId), /Double register detected/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('upfront testnet safety guards normalize URLs, block production/non-http(s), and check --stop-after bounds', () => {
  assert.equal(assertSafeTestnetServerUrl('https://relayer.dev.memwal.ai/'), 'https://relayer.dev.memwal.ai');
  assert.equal(assertSafeTestnetServerUrl('http://127.0.0.1:8000///'), 'http://127.0.0.1:8000');
  assert.throws(() => assertSafeTestnetServerUrl('ftp://relayer.dev.memwal.ai'), /http or https/);
  assert.throws(() => assertSafeTestnetServerUrl('file:///tmp/x'), /http or https/);
  assert.throws(() => assertSafeTestnetServerUrl('https://relayer.memwal.ai'), /production\/mainnet/);
  assert.throws(() => assertSafeTestnetServerUrl('https://relayer.memory.walrus.xyz'), /production\/mainnet/);
  assert.throws(() => assertSafeTestnetServerUrl('https://relayer-prod.example.com'), /production\/mainnet/);
  assert.throws(() => assertSafeTestnetServerUrl('https://relayer.mainnet.memwal.ai'), /production\/mainnet/);

  assert.doesNotThrow(() =>
    assertSafeTestnetDatabaseUrl('postgresql://user:pass@ep-cool-dev-123.us-east-2.aws.neon.tech/memwal?sslmode=require'),
  );
  assert.throws(
    () => assertSafeTestnetDatabaseUrl('postgresql://user:pass@ep-cool-pooler.us-east-2.aws.neon.tech/memwal'),
    /pooler/i,
  );
  assert.throws(
    () => assertSafeTestnetDatabaseUrl('postgresql://user:pass@db-prod.example.com/memwal'),
    /production\/mainnet/,
  );
  assert.throws(
    () => assertSafeTestnetDatabaseUrl('postgresql://user:pass@ep-cool-123.aws.neon.tech/memwal_mainnet'),
    /production\/mainnet/,
  );

  assert.doesNotThrow(() => assertSafeRelayerConfig({ network: 'testnet' }));
  assert.throws(() => assertSafeRelayerConfig({ network: 'mainnet' }), /expected "testnet"/);
  assert.throws(() => assertSafeRelayerConfig({ network: '' }), /expected "testnet"/);

  assert.doesNotThrow(() => validateStopAfterBounds('all', 100, 35));
  assert.doesNotThrow(() => validateStopAfterBounds('concurrency', 20, 35));
  assert.throws(() => validateStopAfterBounds('all', 1, 1), /--bulk-count/);
  assert.throws(() => validateStopAfterBounds('all', 20, 35), /strictly less than --bulk-count/);
  assert.throws(() => validateStopAfterBounds('stop-resume', 20, 20), /strictly less than --bulk-count/);
});

test('assertTestnetDatabaseChainId fails closed on mainnet/missing/non-testnet watermarks even for neutral managed URLs', async () => {
  const makeMockSql = (opts: {
    hasWatermarks: boolean;
    watermarks?: Array<string | null>;
  }): E2eSqlQueryable => {
    return (async (strings: TemplateStringsArray) => {
      const q = strings.join(' ');
      if (q.includes("to_regclass('watermarks')")) {
        return [{ exists: opts.hasWatermarks }];
      }
      if (q.includes('FROM watermarks')) {
        return (opts.watermarks ?? []).map((hex) => ({ hex_chain_id: hex }));
      }
      throw new Error(`Unexpected SQL query in mock: ${q}`);
    }) as E2eSqlQueryable;
  };

  await assert.rejects(
    () => assertTestnetDatabaseChainId(makeMockSql({ hasWatermarks: false })),
    /without a watermarks table/,
  );
  await assert.rejects(
    () => assertTestnetDatabaseChainId(makeMockSql({ hasWatermarks: true, watermarks: [] })),
    /empty watermarks table/,
  );
  await assert.rejects(
    () => assertTestnetDatabaseChainId(makeMockSql({ hasWatermarks: true, watermarks: [null] })),
    /NULL watermarks\.chain_id/,
  );
  await assert.rejects(
    () => assertTestnetDatabaseChainId(makeMockSql({ hasWatermarks: true, watermarks: ['35834a8a01'] })),
    /MAINNET database/,
  );
  await assert.rejects(
    () => assertTestnetDatabaseChainId(makeMockSql({ hasWatermarks: true, watermarks: ['deadbeef01'] })),
    /non-testnet database/,
  );
  assert.equal(
    await assertTestnetDatabaseChainId(makeMockSql({ hasWatermarks: true, watermarks: ['4c78adac01'] })),
    '4c78adac',
  );

  // Managed Postgres URL without `prod`/`mainnet` tokens must still be blocked upfront
  // by `assertSafeTestnetTarget` and `assertSafeTestnetCleanupTarget` before touching client/relayer.
  let clientStatsCalled = false;
  const fakeClient = {
    stats: async () => {
      clientStatsCalled = true;
      return { owner: OWNER_A, count: 0 };
    },
  } as any;
  const mainnetDbGuard = {
    assertTestnetChainId: () => assertTestnetDatabaseChainId(makeMockSql({ hasWatermarks: true, watermarks: ['35834a8a01'] })),
  };
  const neutralManagedUrl = 'postgresql://user:pass@ep-cool-dev-123.us-east-2.aws.neon.tech/neondb';

  await assert.rejects(
    () =>
      assertSafeTestnetTarget({
        serverUrl: 'https://relayer.dev.memwal.ai',
        databaseUrl: neutralManagedUrl,
        db: mainnetDbGuard,
        writersFile: '/nonexistent/writers.json',
        owner: OWNER_A,
        statsNamespace: 'renew-e2e-test-live',
        client: fakeClient,
      }),
    /MAINNET database/,
  );
  await assert.rejects(
    () =>
      assertSafeTestnetCleanupTarget({
        serverUrl: 'https://relayer.dev.memwal.ai',
        databaseUrl: neutralManagedUrl,
        db: mainnetDbGuard,
        owner: OWNER_A,
        statsNamespace: 'renew-e2e-test-live',
        client: fakeClient,
      }),
    /MAINNET database/,
  );
  assert.equal(clientStatsCalled, false, 'chain_id guard must fail before calling client.stats');
});

test('MCP helpers verify recall hits, handle async polling, and cancel promptly on AbortSignal', async () => {
  assert.doesNotThrow(() =>
    assertMcpRecallHealthy(
      { isError: false, text: '1. [score=0.912 distance=0.088] [written=2026-12-09] e2e-sentinel-abc-live-1: ok' },
      'e2e-sentinel-abc-live',
    ),
  );
  assert.throws(
    () => assertMcpRecallHealthy({ isError: false, text: 'No matching memories found in namespace "live".' }),
    /no hits/,
  );
  assert.throws(
    () => assertMcpRecallHealthy({ isError: false, text: 'All matching memories were outside maxDistance.' }),
    /no hits/,
  );
  assert.throws(
    () =>
      assertMcpRecallHealthy({
        isError: false,
        text: '1. [score=0.900 distance=0.100] ok\n\n(2 additional matches could not be decrypted and were omitted.)',
      }),
    /dropped\/undecryptable/,
  );
  assert.throws(
    () =>
      assertMcpRecallHealthy(
        { isError: false, text: '1. [score=0.900 distance=0.100] unrelated memory' },
        'e2e-sentinel-abc-live',
      ),
    /expected namespace sentinel/,
  );

  // 1. Inline completion (`blob_id=` with no `job_id=`).
  let statusCalls = 0;
  const inlineRes = await rememberViaMcpAndWait(
    {
      callTool: async (name) => {
        if (name === 'memwal_remember') {
          return { isError: false, text: 'Saved to Walrus Memory. blob_id=InlineBlob_123 namespace=live' };
        }
        statusCalls += 1;
        return { isError: true, text: 'should not poll' };
      },
    },
    { namespace: 'live', text: 'inline fact' },
  );
  assert.deepEqual(inlineRes, { blobId: 'InlineBlob_123', jobId: null });
  assert.equal(statusCalls, 0);

  // 2. Async job: STILL UPLOADING once, then blob_id= on second poll.
  let pollAttempt = 0;
  const asyncRes = await rememberViaMcpAndWait(
    {
      callTool: async (name) => {
        if (name === 'memwal_remember') {
          return { isError: false, text: 'Accepted job_id=11111111-2222-3333-4444-555555555555' };
        }
        pollAttempt += 1;
        if (pollAttempt === 1) {
          return {
            isError: false,
            text: 'STILL UPLOADING — not saved yet (state: running).\njob_id=11111111-2222-3333-4444-555555555555',
          };
        }
        return { isError: false, text: 'Saved to Walrus Memory. blob_id=AsyncBlob-456 namespace=live' };
      },
    },
    { namespace: 'live', text: 'async fact', timeoutMs: 2_000, pollWaitMs: 200, pollDelayMs: 5 },
  );
  assert.deepEqual(asyncRes, { blobId: 'AsyncBlob-456', jobId: '11111111-2222-3333-4444-555555555555' });
  assert.equal(pollAttempt, 2);

  // 3. Persistent STILL UPLOADING fails instead of false-passing on isError === false.
  await assert.rejects(
    () =>
      rememberViaMcpAndWait(
        {
          callTool: async (name) => {
            if (name === 'memwal_remember') {
              return { isError: false, text: 'Accepted job_id=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee' };
            }
            return { isError: false, text: 'STILL UPLOADING — not saved yet (state: pending).' };
          },
        },
        { namespace: 'live', text: 'stuck fact', timeoutMs: 40, pollWaitMs: 10, pollDelayMs: 10 },
      ),
    /did not produce blob_id/,
  );

  // 4. AbortSignal cancels polling immediately without waiting for timeoutMs.
  const abort = new AbortController();
  const startedAt = Date.now();
  setTimeout(() => abort.abort(new Error('teardown')), 25);
  await assert.rejects(
    () =>
      rememberViaMcpAndWait(
        {
          callTool: async (name) => {
            if (name === 'memwal_remember') {
              return { isError: false, text: 'Accepted job_id=bbbbbbbb-cccc-dddd-eeee-ffffffffffff' };
            }
            return { isError: false, text: 'STILL UPLOADING — not saved yet (state: pending).' };
          },
        },
        {
          namespace: 'live',
          text: 'aborted fact',
          timeoutMs: 60_000,
          pollWaitMs: 30_000,
          pollDelayMs: 5_000,
          signal: abort.signal,
        },
      ),
    /teardown/,
  );
  assert.ok(Date.now() - startedAt < 1_000, 'MCP polling did not cancel promptly on AbortSignal');
});

test('withRateLimitRetry retries HTTP 429, propagates non-429 immediately, and cancels on AbortSignal', async () => {
  let attempts = 0;
  const ok = await withRateLimitRetry(
    async () => {
      attempts += 1;
      if (attempts === 1) {
        throw Object.assign(
          new Error('Walrus Memory server error (429): {"error":"Rate limit exceeded","retry_after_seconds":1} [status=429]'),
          { status: 429 },
        );
      }
      return 'recovered';
    },
    { maxAttempts: 3, defaultWaitMs: 10, maxWaitMs: 25 },
  );
  assert.equal(ok, 'recovered');
  assert.equal(attempts, 2);

  let non429Attempts = 0;
  await assert.rejects(
    () =>
      withRateLimitRetry(
        async () => {
          non429Attempts += 1;
          throw Object.assign(new Error('HTTP 500 internal error'), { status: 500 });
        },
        { maxAttempts: 3, defaultWaitMs: 10, maxWaitMs: 25 },
      ),
    /HTTP 500/,
  );
  assert.equal(non429Attempts, 1);

  const abort = new AbortController();
  const startedAt = Date.now();
  setTimeout(() => abort.abort(new Error('rate-limit-abort')), 25);
  await assert.rejects(
    () =>
      withRateLimitRetry(
        async () => {
          throw Object.assign(new Error('Rate limit exceeded'), { status: 429, retryAfterSeconds: 60 });
        },
        { signal: abort.signal, maxAttempts: 3, defaultWaitMs: 60_000, maxWaitMs: 65_000 },
      ),
    /rate-limit-abort/,
  );
  assert.ok(Date.now() - startedAt < 1_000, 'Rate-limit retry did not abort promptly');
});

test('runExpiryVerifyPhase waits for sweep write-back (expiry_synced_at + expires_at) and catches regression', async () => {
  const nsShort = 'renew-e2e-tag1-short';
  let fetches = 0;
  let sweptEpoch = 60;
  let repopulateExpiresAt = true;
  const fakeDb = {
    resetExpiryForSweep: async () => 1,
    fetchVectorChecksums: async (): Promise<Map<string, VectorChecksumRow>> => {
      fetches += 1;
      if (fetches === 1) {
        return new Map([
          [
            'v-short-1',
            {
              blobId: 'blob-short-1',
              namespace: nsShort,
              endEpoch: 60,
              expiresAt: '2026-12-20T00:00:00Z',
              expirySyncedAt: '2026-12-09T00:00:00Z',
              importance: 0.5,
              embeddingMd5: 'md5',
            },
          ],
        ]);
      }
      // Poll 2 simulates mark_expiry_scheduled (expirySyncedAt stamped, expiresAt still NULL);
      // poll 3 simulates set_memory_expiry write-back completing (both non-null).
      return new Map([
        [
          'v-short-1',
          {
            blobId: 'blob-short-1',
            namespace: nsShort,
            endEpoch: sweptEpoch,
            expiresAt: fetches >= 3 && repopulateExpiresAt ? '2026-12-20T00:00:00Z' : null,
            expirySyncedAt: '2026-12-09T00:05:00Z',
            importance: 0.5,
            embeddingMd5: 'md5',
          },
        ],
      ]);
    },
  };
  const fakeClient = {
    sdk: {
      recall: async () => ({ results: [{ blob_id: 'blob-short-1', text: 'ok', distance: 0.1 }], total: 1 }),
    },
    listAllMemories: async () => ({
      memories: [
        {
          memory_id: 'v-short-1',
          namespace_id: nsShort,
          blob_id: 'blob-short-1',
          status: 'active',
          end_epoch: sweptEpoch,
          expires_at: '2026-12-20T00:00:00Z',
        },
      ],
      deleted: [],
      cursor: 'c1',
      mustResync: false,
    }),
  };

  const okRes = await runExpiryVerifyPhase(
    {
      runTag: 'tag1',
      owner: OWNER_A,
      db: fakeDb as any,
      client: fakeClient as any,
      expirySweepTimeoutSec: 5,
      signal: new AbortController().signal,
    },
    10,
  );
  assert.equal(okRes.checkedCount, 1);
  assert.equal(fetches, 3);

  // If sweep schedules (expirySyncedAt != NULL) but query_blob_storage_leases fails (expiresAt stays NULL), must timeout.
  fetches = 0;
  repopulateExpiresAt = false;
  await assert.rejects(
    () =>
      runExpiryVerifyPhase(
        {
          runTag: 'tag1',
          owner: OWNER_A,
          db: fakeDb as any,
          client: fakeClient as any,
          expirySweepTimeoutSec: 0.04,
          signal: new AbortController().signal,
        },
        10,
      ),
    /waiting for relayer expiry sweep write-back/,
  );

  // Regression after sweep (end_epoch drops from 60 -> 52) must fail.
  fetches = 0;
  repopulateExpiresAt = true;
  sweptEpoch = 52;
  await assert.rejects(
    () =>
      runExpiryVerifyPhase(
        {
          runTag: 'tag1',
          owner: OWNER_A,
          db: fakeDb as any,
          client: fakeClient as any,
          expirySweepTimeoutSec: 5,
          signal: new AbortController().signal,
        },
        10,
      ),
    /end_epoch regressed during expiry sweep: 60 -> 52/,
  );
});

test('child env stripping, AbortSignal teardown, DB password scrubbing, and leak sanitizer', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'memwal-e2e-sec-'));
  try {
    const childEnv = buildSanitizedChildEnv(undefined, {
      TOOLS_RENEWAL_DATABASE_URL: 'postgresql://u:p@localhost:5432/memwal',
      MEMWAL_SERVER_URL: 'https://relayer.dev.memwal.ai',
      MEMWAL_PRIVATE_KEY: 'super-secret-delegate-key',
      MEMWAL_OWNER_BEARER_TOKEN: 'super-secret-owner-bearer',
      MEMWAL_DELEGATE_KEY: 'legacy-secret',
    });
    assert.equal(childEnv.MEMWAL_PRIVATE_KEY, undefined);
    assert.equal(childEnv.MEMWAL_OWNER_BEARER_TOKEN, undefined);
    assert.equal(childEnv.MEMWAL_DELEGATE_KEY, undefined);
    assert.equal(childEnv.TOOLS_RENEWAL_DATABASE_URL, 'postgresql://u:p@localhost:5432/memwal');
    assert.equal(childEnv.MEMWAL_SERVER_URL, 'https://relayer.dev.memwal.ai');

    const abort = new AbortController();
    setTimeout(() => abort.abort(new Error('teardown')), 60);
    const proc = await spawnRenewalCli({
      args: [],
      signal: abort.signal,
      graceMs: 100,
      killMs: 100,
      commandOverride: {
        command: process.execPath,
        args: ['-e', 'setInterval(() => {}, 1000)'],
      },
    });
    assert.ok(proc.signal === 'SIGINT' || proc.signal === 'SIGTERM' || proc.exitCode !== 0);

    const kp = new Ed25519Keypair();
    const parsed = parseEd25519Seed(kp.getSecretKey());
    assert.equal(parsed.seedHex.length, 64);
    assert.equal(parsed.publicKeyHex.length, 64);
    assert.ok(parsed.privKey);

    const dbUrl = 'postgresql://memwal_user:s3cr3t%21Pass@ep-dev.aws.neon.tech/memwal';
    const dbTokens = extractDatabasePasswordTokens(dbUrl);
    assert.ok(dbTokens.includes('s3cr3t%21Pass'));
    assert.ok(dbTokens.includes('s3cr3t!Pass'));

    const scrubbed = scrubSecrets(
      `failed connecting ${dbUrl} with s3cr3t!Pass and ${kp.getSecretKey()} and Bearer abcdefghijklmnopqrstuv`,
      [...dbTokens, kp.getSecretKey(), 'e2e-sentinel-xyz'],
    );
    assert.equal(scrubbed.includes('s3cr3t!Pass'), false);
    assert.equal(scrubbed.includes('s3cr3t%21Pass'), false);
    assert.equal(scrubbed.includes('suiprivkey1'), false);
    assert.equal(scrubbed.includes('abcdefghijklmnopqrstuv'), false);

    const skipsFile = path.join(dir, 'skips.json');
    await writeFile(skipsFile, JSON.stringify([{ reason: 's3cr3t!Pass' }]));
    await assert.rejects(
      () => assertNoSecretOrPlaintextLeak([{ label: 'skips.json', filePath: skipsFile }], dbTokens),
      /Sensitive\/plaintext/,
    );
    await assert.rejects(
      () => assertNoSecretOrPlaintextLeak([{ label: 'stderr', content: `err ${kp.getSecretKey()}` }], []),
      /Secret pattern/,
    );
    await assert.rejects(
      () =>
        assertNoSecretOrPlaintextLeak(
          [{ label: 'evidence.json', content: '{"note":"e2e-sentinel-xyz"}' }],
          ['e2e-sentinel-xyz'],
        ),
      /Sensitive\/plaintext/,
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('stale E2E session guard excludes current runTag, flags stale tags, and fails preflight fast', async () => {
  const onlyOwn = findStaleE2eNamespaces(
    [
      { namespace: 'renew-e2e-cur123-bulk', rowCount: 100, lastUpdatedAt: '2026-12-10T10:00:00Z' },
      { namespace: 'renew-e2e-cur123-live', rowCount: 15, lastUpdatedAt: '2026-12-10T10:01:00Z' },
      { namespace: 'renew-e2e-zero-bulk', rowCount: 0, lastUpdatedAt: null },
    ],
    'cur123',
  );
  assert.deepEqual(onlyOwn, { staleNamespaces: [], staleRunTags: [], totalStaleRows: 0 });

  // Prefix-colliding run tags (cur123 vs cur123-extra) must still be caught.
  const mixed = findStaleE2eNamespaces(
    [
      { namespace: 'renew-e2e-cur123-bulk', rowCount: 100, lastUpdatedAt: '2026-12-10T10:05:00Z' },
      { namespace: 'renew-e2e-19f39f77-bulk', rowCount: 15, lastUpdatedAt: '2026-12-10T09:00:00Z' },
      { namespace: 'renew-e2e-19f39f77-live', rowCount: 5, lastUpdatedAt: '2026-12-10T09:01:00Z' },
      { namespace: 'renew-e2e-cur123-extra-bulk', rowCount: 7, lastUpdatedAt: '2026-12-10T08:00:00Z' },
      { namespace: 'renew-e2e-legacy-custom', rowCount: 2, lastUpdatedAt: '2026-12-10T07:00:00Z' },
    ],
    'cur123',
  );
  assert.equal(mixed.totalStaleRows, 29);
  assert.equal(mixed.staleNamespaces.length, 4);
  assert.deepEqual(mixed.staleRunTags, ['19f39f77', 'cur123-extra']);

  // Untagged stale namespaces fall back to interactive e2e-cleanup hint.
  await assert.rejects(
    () =>
      assertNoStaleE2eSessions(
        {
          listE2eNamespaces: async () => [
            { namespace: 'renew-e2e-custom-ns', rowCount: 3, lastUpdatedAt: null },
          ],
        },
        OWNER_A,
        'cur123',
      ),
    (err: unknown) => {
      assert.ok(err instanceof StaleE2eSessionsError);
      assert.deepEqual(err.staleRunTags, []);
      assert.equal(err.cleanupCommand, 'pnpm --filter @memwal/internal-renewal start -- e2e-cleanup');
      assert.match(err.message, /Found 3 stale E2E row\(s\)/);
      return true;
    },
  );

  // runPreflightPhase must fail fast before checking writer balances when stale rows exist.
  let balanceCalls = 0;
  const fakeClient = {
    sdk: {
      health: async () => ({ status: 'ok', write_ready: true, version: '0.1.0-test' }),
    },
  };
  const fakeGuard = {
    relayerConfig: { network: 'testnet' },
    graphqlShortChainId: '4c78adac',
    writers: [makeWriter('w1'), makeWriter('w2')],
    trustedUploaderCount: 2,
    chain: {
      getWriterBalances: async () => {
        balanceCalls += 1;
        return [];
      },
    },
  };

  await assert.rejects(
    () =>
      runPreflightPhase(
        {
          runTag: 'cur123',
          owner: OWNER_A,
          client: fakeClient as any,
          db: {
            isRenewalAdvisoryLockHeld: async () => false,
            listE2eNamespaces: async () => [
              { namespace: 'renew-e2e-19f39f77-bulk', rowCount: 15, lastUpdatedAt: null },
              { namespace: 'renew-e2e-2cec0005-bulk', rowCount: 15, lastUpdatedAt: null },
            ],
          } as any,
        } as any,
        fakeGuard as any,
      ),
    (err: unknown) => {
      assert.ok(err instanceof StaleE2eSessionsError);
      assert.deepEqual(err.staleRunTags, ['19f39f77', '2cec0005']);
      assert.equal(err.totalStaleRows, 30);
      assert.equal(
        err.cleanupCommand,
        'pnpm --filter @memwal/internal-renewal start -- e2e-cleanup --ci --run-tag 19f39f77 --run-tag 2cec0005',
      );
      assert.match(err.message, /renew-e2e-19f39f77-bulk \(15\)/);
      assert.match(err.message, /e2e-cleanup --ci --run-tag 19f39f77 --run-tag 2cec0005/);
      return true;
    },
  );
  assert.equal(balanceCalls, 0, 'preflight should fail fast before querying writer balances');

  // Explicit --owner and --env-file are preserved in StaleE2eSessionsError.cleanupCommand
  // across direct helper calls as well as runStopResumePhase and runConcurrencyPhase.
  const staleDbWithExplicit = {
    listE2eNamespaces: async () => [
      { namespace: 'renew-e2e-stale01-bulk', rowCount: 4, lastUpdatedAt: null },
    ],
  };
  const expectedExplicitCleanup =
    `pnpm --filter @memwal/internal-renewal start -- e2e-cleanup --ci --run-tag stale01 --owner ${OWNER_A} --env-file '/tmp/my env.env'`;
  await assert.rejects(
    () =>
      assertNoStaleE2eSessions(
        staleDbWithExplicit,
        OWNER_A,
        'cur123',
        { explicitOwners: [OWNER_A], explicitEnvFiles: ['/tmp/my env.env'] },
      ),
    (err: unknown) => {
      assert.ok(err instanceof StaleE2eSessionsError);
      assert.equal(err.cleanupCommand, expectedExplicitCleanup);
      return true;
    },
  );
  const directPhaseCtx = {
    runTag: 'cur123',
    owner: OWNER_A,
    explicitOwners: [OWNER_A],
    explicitEnvFiles: ['/tmp/my env.env'],
    db: staleDbWithExplicit as any,
  } as any;
  await assert.rejects(
    () => runStopResumePhase(directPhaseCtx, []),
    (err: unknown) => {
      assert.ok(err instanceof StaleE2eSessionsError);
      assert.equal(err.cleanupCommand, expectedExplicitCleanup);
      return true;
    },
  );
  await assert.rejects(
    () => runConcurrencyPhase(directPhaseCtx, fakeGuard as any, []),
    (err: unknown) => {
      assert.ok(err instanceof StaleE2eSessionsError);
      assert.equal(err.cleanupCommand, expectedExplicitCleanup);
      return true;
    },
  );

  // When only current runTag rows exist, runPreflightPhase proceeds cleanly.
  const okResult = await runPreflightPhase(
    {
      runTag: 'cur123',
      owner: OWNER_A,
      client: fakeClient as any,
      db: {
        isRenewalAdvisoryLockHeld: async () => false,
        listE2eNamespaces: async () => [
          { namespace: 'renew-e2e-cur123-bulk', rowCount: 100, lastUpdatedAt: null },
        ],
      } as any,
    } as any,
    fakeGuard as any,
  );
  assert.equal(balanceCalls, 1);
  assert.equal(okResult.relayerNetwork, 'testnet');
});

test('pollRememberJobsWithProgress streams live per-job statuses and aborts promptly on signal', async () => {
  let pollNum = 0;
  const snapshots: Array<{ done: number; uploaded: number; running: number; pending: number; newly: number }> = [];
  const res = await pollRememberJobsWithProgress(
    {
      getRememberBulkStatus: async (ids) => {
        pollNum += 1;
        if (pollNum === 1) {
          return {
            results: [
              { job_id: ids[0], status: 'done', blob_id: 'BlobLive1', namespace: 'renew-e2e-t-bulk' },
              { job_id: ids[1], status: 'uploaded', namespace: 'renew-e2e-t-bulk' },
              { job_id: ids[2], status: 'running', namespace: 'renew-e2e-t-bulk' },
            ],
          };
        }
        return {
          results: ids.map((id, i) => ({
            job_id: id,
            status: 'done' as const,
            blob_id: `BlobLive${i + 2}`,
            namespace: 'renew-e2e-t-bulk',
          })),
        };
      },
    },
    ['job-1', 'job-2', 'job-3'],
    ['renew-e2e-t-bulk', 'renew-e2e-t-bulk', 'renew-e2e-t-bulk'],
    {
      timeoutMs: 2_000,
      pollIntervalMs: 5,
      onPoll: (info) => {
        snapshots.push({
          done: info.done,
          uploaded: info.uploaded,
          running: info.running,
          pending: info.pending,
          newly: info.newlyCompleted.length,
        });
      },
    },
  );
  assert.equal(res.succeeded, 3);
  assert.equal(res.failed, 0);
  assert.deepEqual(snapshots[0], { done: 1, uploaded: 1, running: 1, pending: 0, newly: 1 });
  assert.deepEqual(snapshots[1], { done: 3, uploaded: 0, running: 0, pending: 0, newly: 2 });

  const abort = new AbortController();
  const startedAt = Date.now();
  setTimeout(() => abort.abort(new Error('cancel-poll')), 25);
  await assert.rejects(
    () =>
      pollRememberJobsWithProgress(
        {
          getRememberBulkStatus: async (ids) => ({
            results: ids.map((id) => ({ job_id: id, status: 'pending' as const })),
          }),
        },
        ['job-slow'],
        ['renew-e2e-t-bulk'],
        { timeoutMs: 30_000, pollIntervalMs: 10_000, signal: abort.signal },
      ),
    /cancel-poll/,
  );
  assert.ok(Date.now() - startedAt < 1_000, 'Bulk job polling must cancel immediately on AbortSignal');
});
