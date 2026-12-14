import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';
import { normalizeSuiAddress } from '@mysten/sui/utils';
import { parseCliArgs } from '../src/cli.js';
import { buildLivePlan, loadOptOutOwners, loadTargetOwners, prepareLiveCohort } from '../src/cohort.js';
import type { VectorCandidateRow } from '../src/db.js';
import { ownerBlobKey } from '../src/db.js';
import { formatDatabaseIdentity } from '../src/network.js';
import { TransientExhaustedError, fetchBlobWithRetry } from '../src/retry.js';
import { RenewalStore } from '../src/store.js';
import { writersFingerprint } from '../src/writers.js';
import { makeStubChain, makeStubDb, makeWriter } from './helpers.js';

describe('opt-out loader, read-only SQLite, and aggregator retry behavior', () => {
  it('loads opt-out addresses from both newline text and JSON files', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-optout-'));
    try {
      const txtPath = path.join(dir, 'optout.txt');
      await writeFile(txtPath, '# comment\n0x1\n  0x02 # inline comment\n\n');
      const txtSet = await loadOptOutOwners(txtPath);
      assert.equal(txtSet.has(normalizeSuiAddress('0x1')), true);
      assert.equal(txtSet.has(normalizeSuiAddress('0x2')), true);

      const jsonPath = path.join(dir, 'optout.json');
      await writeFile(jsonPath, JSON.stringify(['0x3', { owner: '0x4' }]));
      const jsonSet = await loadOptOutOwners(jsonPath);
      assert.equal(jsonSet.has(normalizeSuiAddress('0x3')), true);
      assert.equal(jsonSet.has(normalizeSuiAddress('0x4')), true);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('loads target owners from --owner and --owners-file and fails closed when --owners-file is empty', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-owners-'));
    try {
      const txtPath = path.join(dir, 'owners.txt');
      await writeFile(txtPath, '# pilot cohort\n0xAAAA\n0xbbbb # inline comment\n');
      const parsed = parseCliArgs([
        'plan',
        '--network',
        'testnet',
        '--owner',
        '0xbbbb',
        '--owner',
        '0xcccc',
        '--owners-file',
        txtPath,
      ]);
      assert.deepEqual(await loadTargetOwners(parsed.owners, parsed.ownersFile), [
        normalizeSuiAddress('0xaaaa'),
        normalizeSuiAddress('0xbbbb'),
        normalizeSuiAddress('0xcccc'),
      ]);

      const jsonPath = path.join(dir, 'owners.json');
      await writeFile(jsonPath, JSON.stringify([{ owner: '0x2' }, '0x1']));
      assert.deepEqual(await loadTargetOwners([], jsonPath), [
        normalizeSuiAddress('0x1'),
        normalizeSuiAddress('0x2'),
      ]);

      // Unscoped when neither --owner nor --owners-file is provided.
      assert.deepEqual(await loadTargetOwners([], undefined), []);

      // Fail closed on empty, comments-only, or empty-JSON --owners-file.
      const emptyPath = path.join(dir, 'empty.txt');
      await writeFile(emptyPath, '   \n\t\n');
      await assert.rejects(() => loadTargetOwners([], emptyPath), /contains no valid Sui addresses/);

      const commentsOnlyPath = path.join(dir, 'comments.txt');
      await writeFile(commentsOnlyPath, '# only comments\n# still no addresses\n');
      await assert.rejects(() => loadTargetOwners([], commentsOnlyPath), /contains no valid Sui addresses/);

      const emptyJsonPath = path.join(dir, 'empty.json');
      await writeFile(emptyJsonPath, '[]');
      await assert.rejects(() => loadTargetOwners([], emptyJsonPath), /contains no valid Sui addresses/);
      await assert.rejects(
        () => loadTargetOwners([normalizeSuiAddress('0xaaaa')], emptyJsonPath),
        /contains no valid Sui addresses/,
      );

      // Fail closed on empty --owners-file CLI value or invalid --owner.
      assert.throws(
        () => parseCliArgs(['plan', '--network', 'testnet', '--owners-file', '   ']),
        /--owners-file must be a non-empty/,
      );
      await assert.rejects(() => loadTargetOwners([], '   '), /must be non-empty/);
      await assert.rejects(() => loadTargetOwners(['not-an-address']), /Invalid Sui address/);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('upgrades pre-existing SQLite runs table lacking target_owners_json and enforces owner filter on resume', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-legacy-db-'));
    try {
      const ownerA = normalizeSuiAddress('0xaaaa');
      const ownerB = normalizeSuiAddress('0xbbbb');
      const writers = [makeWriter('w1'), makeWriter('w2')];
      const fp = writersFingerprint(writers);

      // Seed a legacy SQLite DB whose `runs` table predates `target_owners_json`.
      const legacyDb = new DatabaseSync(path.join(dir, 'renewal.sqlite'));
      legacyDb.exec(`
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
      legacyDb
        .prepare(
          `INSERT INTO runs (run_id, network, renewal_epochs, max_end_epoch, target_count, writers_fingerprint, writers_json, status, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, 'running', ?)`,
        )
        .run('legacy-run', 'testnet', 5, 55, 10, fp, JSON.stringify(writers), '2026-12-01T00:00:00Z');
      legacyDb.close();

      // Read-only open must read legacy row cleanly without modifying schema.
      const roStore = new RenewalStore(dir, { readOnly: true });
      try {
        const legacy = roStore.getRun('legacy-run');
        assert.equal(legacy?.runId, 'legacy-run');
        assert.deepEqual(legacy?.targetOwners, []);
      } finally {
        roStore.close();
      }

      // Writable open adds target_owners_json, resumes unscoped legacy run, and guards scoped runs.
      const rwStore = new RenewalStore(dir, { readOnly: false });
      try {
        const resumed = rwStore.createOrResumeRun({
          runId: 'legacy-run',
          network: 'testnet',
          dbIdentity: 'postgresql://127.0.0.1:5432/alpha',
          renewalEpochs: 5,
          maxEndEpoch: 55,
          targetCount: 10,
          targetOwners: [],
          writersFingerprint: fp,
          writers,
        });
        assert.equal(resumed.resumed, true);
        assert.deepEqual(resumed.run.targetOwners, []);
        assert.equal(resumed.run.dbIdentity, 'postgresql://127.0.0.1:5432/alpha');

        // Once bound to alpha, resuming against beta or an unspecified DB must fail closed.
        assert.throws(
          () =>
            rwStore.createOrResumeRun({
              runId: 'legacy-run',
              network: 'testnet',
              dbIdentity: 'postgresql://127.0.0.1:5432/beta',
              renewalEpochs: 5,
              maxEndEpoch: 55,
              targetCount: 10,
              targetOwners: [],
              writersFingerprint: fp,
              writers,
            }),
          /bound to database postgresql:\/\/127\.0\.0\.1:5432\/alpha, cannot resume against postgresql:\/\/127\.0\.0\.1:5432\/beta/,
        );
        assert.throws(
          () =>
            rwStore.createOrResumeRun({
              runId: 'legacy-run',
              network: 'testnet',
              renewalEpochs: 5,
              maxEndEpoch: 55,
              targetCount: 10,
              targetOwners: [],
              writersFingerprint: fp,
              writers,
            }),
          /bound to database postgresql:\/\/127\.0\.0\.1:5432\/alpha/,
        );

        assert.throws(
          () =>
            rwStore.createOrResumeRun({
              runId: 'legacy-run',
              network: 'testnet',
              dbIdentity: 'postgresql://127.0.0.1:5432/alpha',
              renewalEpochs: 5,
              maxEndEpoch: 55,
              targetCount: 10,
              targetOwners: [ownerA],
              writersFingerprint: fp,
              writers,
            }),
          /targetOwners/,
        );

        rwStore.createOrResumeRun({
          runId: 'scoped-run',
          network: 'testnet',
          renewalEpochs: 5,
          maxEndEpoch: 55,
          targetCount: 10,
          targetOwners: [ownerA],
          writersFingerprint: fp,
          writers,
        });
        assert.throws(
          () =>
            rwStore.createOrResumeRun({
              runId: 'scoped-run',
              network: 'testnet',
              renewalEpochs: 5,
              maxEndEpoch: 55,
              targetCount: 10,
              targetOwners: [],
              writersFingerprint: fp,
              writers,
            }),
          /targetOwners/,
        );
        assert.throws(
          () =>
            rwStore.createOrResumeRun({
              runId: 'scoped-run',
              network: 'testnet',
              renewalEpochs: 5,
              maxEndEpoch: 55,
              targetCount: 10,
              targetOwners: [ownerA, ownerB],
              writersFingerprint: fp,
              writers,
            }),
          /targetOwners/,
        );
        const resumedScoped = rwStore.createOrResumeRun({
          runId: 'scoped-run',
          network: 'testnet',
          renewalEpochs: 5,
          maxEndEpoch: 55,
          targetCount: 10,
          targetOwners: ['0xAAAA'],
          writersFingerprint: fp,
          writers,
        });
        assert.equal(resumedScoped.resumed, true);
        assert.deepEqual(resumedScoped.run.targetOwners, [ownerA]);
      } finally {
        rwStore.close();
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('derives canonical non-secret database identities without leaking credentials', () => {
    const emptyEnv: NodeJS.ProcessEnv = {};
    assert.equal(
      formatDatabaseIdentity(
        'postgres://alice:TopSecret123@DB.Example.COM./alpha?sslmode=require&password=leak',
        emptyEnv,
      ),
      'postgresql://db.example.com:5432/alpha',
    );
    assert.equal(
      formatDatabaseIdentity('postgresql://bob:OtherSecret@db.example.com:5432/alpha', emptyEnv),
      'postgresql://db.example.com:5432/alpha',
    );
    assert.equal(
      formatDatabaseIdentity('postgresql://bob:OtherSecret@db.example.com:6432/beta', emptyEnv),
      'postgresql://db.example.com:6432/beta',
    );
    // Percent-encoded Unix socket host & PGHOST/PGPORT/PGDATABASE env fallbacks (matching postgres.js).
    assert.equal(
      formatDatabaseIdentity('postgresql://u:p@%2Fvar%2Frun%2Fpostgresql/gamma', emptyEnv),
      'postgresql://socket(/var/run/postgresql):5432/gamma',
    );
    assert.equal(
      formatDatabaseIdentity('postgresql://alice:TopSecret123@db.example.com/', {
        PGDATABASE: 'alpha',
        PGPORT: '6432',
      }),
      'postgresql://db.example.com:6432/alpha',
    );
    assert.equal(
      formatDatabaseIdentity('postgresql://bob:OtherSecret@db.example.com/', {
        PGDATABASE: 'beta',
        PGPORT: '6432',
      }),
      'postgresql://db.example.com:6432/beta',
    );
    assert.equal(
      formatDatabaseIdentity('postgresql:///gamma', {
        PGHOST: '/var/run/postgresql',
        PGPORT: '05433',
      }),
      'postgresql://socket(/var/run/postgresql):5433/gamma',
    );
    assert.equal(
      formatDatabaseIdentity('postgresql://alice:TopSecret123@db.example.com/alpha', {
        PGPORT: '05432',
      }),
      formatDatabaseIdentity('postgresql://bob:OtherSecret@db.example.com:05432/alpha', emptyEnv),
    );
    // Fail closed when no explicit DB name is provided in URL or PGDATABASE.
    assert.throws(
      () => formatDatabaseIdentity('postgresql://alice:TopSecret123@db.example.com:5432/', emptyEnv),
      (err: any) =>
        /explicit database name/.test(String(err?.message)) &&
        !String(err?.message).includes('TopSecret123') &&
        !String(err?.message).includes('alice'),
    );
    // Reject malformed URLs where an unencoded `/` in the password spills into pathname, without leaking the secret.
    assert.throws(
      () => formatDatabaseIdentity('postgres://localhost:1234/SecretPass99@db.example.com:5432/alpha', emptyEnv),
      (err: any) =>
        /single-segment database name/.test(String(err?.message)) &&
        !String(err?.message).includes('SecretPass99'),
    );
    // Reject control characters in percent-encoded DB name or socket host without echoing raw input.
    assert.throws(
      () => formatDatabaseIdentity('postgresql://u:p@db.example.com:5432/alpha%0Asecret', emptyEnv),
      (err: any) =>
        /single-segment database name/.test(String(err?.message)) &&
        !String(err?.message).includes('alpha') &&
        !String(err?.message).includes('secret'),
    );
    assert.throws(
      () => formatDatabaseIdentity('not-a-url-with-SuperSecretPassword', emptyEnv),
      (err: any) =>
        /DATABASE_URL must be a valid/.test(String(err?.message)) &&
        !String(err?.message).includes('SuperSecretPassword'),
    );
  });

  it('does not create SQLite files when opened read-only and cleanly reads existing WAL SQLite DBs', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-ro-'));
    const subDir = path.join(dir, 'fresh-state');
    try {
      const roStore = new RenewalStore(subDir, { readOnly: true });
      assert.equal(roStore.getLatestRun('mainnet'), null);
      assert.equal(existsSync(subDir), false, 'read-only store must not create state directory');
      assert.equal(existsSync(roStore.dbPath), false, 'read-only store must not create renewal.sqlite');
      roStore.close();

      // Create an existing WAL-mode SQLite DB, then open it read-only (while closed and while open).
      const rwStore = new RenewalStore(subDir, { readOnly: false });
      const writers = [makeWriter('w1'), makeWriter('w2')];
      rwStore.createOrResumeRun({
        runId: 'wal-ro-test',
        network: 'mainnet',
        renewalEpochs: 15,
        maxEndEpoch: 60,
        targetCount: 10,
        writersFingerprint: writersFingerprint(writers),
        writers,
      });

      const roConcurrent = new RenewalStore(subDir, { readOnly: true });
      assert.equal(roConcurrent.getRun('wal-ro-test')?.runId, 'wal-ro-test');
      assert.throws(() => roConcurrent.markRunStatus('wal-ro-test', 'complete'), /read-only/);
      roConcurrent.close();
      rwStore.close();

      const roAfterClose = new RenewalStore(subDir, { readOnly: true });
      assert.equal(roAfterClose.getLatestRun('mainnet')?.runId, 'wal-ro-test');
      roAfterClose.close();
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('enforces matching maxEndEpoch, targetCount, and incomplete status on resume', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-resume-check-'));
    const store = new RenewalStore(dir);
    try {
      const writers = [makeWriter('w1'), makeWriter('w2')];
      const fp = writersFingerprint(writers);
      store.createOrResumeRun({
        runId: 'r1',
        network: 'mainnet',
        renewalEpochs: 15,
        maxEndEpoch: 55,
        targetCount: 100,
        writersFingerprint: fp,
        writers,
      });

      assert.throws(
        () =>
          store.createOrResumeRun({
            runId: 'r1',
            network: 'mainnet',
            renewalEpochs: 15,
            maxEndEpoch: null,
            targetCount: 100,
            writersFingerprint: fp,
            writers,
          }),
        /maxEndEpoch/,
      );
      assert.throws(
        () =>
          store.createOrResumeRun({
            runId: 'r1',
            network: 'mainnet',
            renewalEpochs: 15,
            maxEndEpoch: 55,
            targetCount: 50,
            writersFingerprint: fp,
            writers,
          }),
        /count=100/,
      );

      store.markRunStatus('r1', 'complete', null);
      assert.throws(
        () =>
          store.createOrResumeRun({
            runId: 'r1',
            network: 'mainnet',
            renewalEpochs: 15,
            maxEndEpoch: 55,
            targetCount: 100,
            writersFingerprint: fp,
            writers,
          }),
        /already complete/,
      );
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('retries 429/5xx/network errors and only returns not_found on verified 404/410', async () => {
    let calls = 0;
    const recovered = await fetchBlobWithRetry('https://example.invalid/v1/blobs/ok', {
      maxAttempts: 4,
      baseDelayMs: 1,
      sleep: async () => {},
      fetchImpl: async () => {
        calls += 1;
        if (calls === 1) return new Response('rate limit', { status: 429 });
        if (calls === 2) return new Response('server err', { status: 503 });
        return new Response(new Uint8Array([1, 2, 3]), { status: 200 });
      },
    });
    assert.equal(recovered.status, 'ok');
    assert.equal(recovered.attempts, 3);
    assert.deepEqual([...recovered.bytes], [1, 2, 3]);

    const missing = await fetchBlobWithRetry('https://example.invalid/v1/blobs/missing', {
      maxAttempts: 4,
      baseDelayMs: 1,
      sleep: async () => {},
      fetchImpl: async () => new Response('not found', { status: 404 }),
    });
    assert.equal(missing.status, 'not_found');
    assert.equal(missing.attempts, 1);

    await assert.rejects(
      () =>
        fetchBlobWithRetry('https://example.invalid/v1/blobs/flaky', {
          maxAttempts: 3,
          baseDelayMs: 1,
          sleep: async () => {},
          fetchImpl: async () => new Response('unavailable', { status: 503 }),
        }),
      TransientExhaustedError,
    );
  });

  it('retries transient 404s only when retryNotFound is true, exhausts persistent 404s, and never retries 410', async () => {
    // 1. retryNotFound: true retries transient 404s with backoff and succeeds on 200.
    let transientCalls = 0;
    const retryEvents: Array<{ attempt: number; maxAttempts: number; delayMs: number; error: string }> = [];
    const sleepDelays: number[] = [];
    const recovered = await fetchBlobWithRetry('https://example.invalid/v1/blobs/by-object-id/0x1', {
      maxAttempts: 4,
      baseDelayMs: 10,
      maxDelayMs: 5_000,
      retryNotFound: true,
      sleep: async (ms) => {
        sleepDelays.push(ms);
      },
      onRetry: (info) => retryEvents.push(info),
      fetchImpl: async () => {
        transientCalls += 1;
        if (transientCalls === 1) {
          return new Response('not indexed yet', { status: 404, headers: { 'retry-after': '1' } });
        }
        if (transientCalls === 2) {
          return new Response('still catching up', { status: 404 });
        }
        return new Response(new Uint8Array([9, 8, 7]), { status: 200 });
      },
    });
    assert.equal(recovered.status, 'ok');
    assert.equal(recovered.httpStatus, 200);
    assert.equal(recovered.attempts, 3);
    assert.deepEqual([...recovered.bytes], [9, 8, 7]);
    assert.equal(retryEvents.length, 2);
    assert.deepEqual(
      retryEvents.map((e) => ({ attempt: e.attempt, maxAttempts: e.maxAttempts, error: e.error })),
      [
        { attempt: 1, maxAttempts: 4, error: 'HTTP 404' },
        { attempt: 2, maxAttempts: 4, error: 'HTTP 404' },
      ],
    );
    assert.equal(retryEvents[0].delayMs, 1000, 'Retry-After header must be honored on 404 retry');
    assert.deepEqual(
      sleepDelays,
      retryEvents.map((e) => e.delayMs),
    );

    // 2. retryNotFound: true exhausts maxAttempts on persistent 404 and returns not_found (never throws).
    let persistentCalls = 0;
    const persistentRetries: number[] = [];
    const persistent = await fetchBlobWithRetry('https://example.invalid/v1/blobs/by-object-id/0x2', {
      maxAttempts: 3,
      baseDelayMs: 1,
      retryNotFound: true,
      sleep: async () => {},
      onRetry: (info) => persistentRetries.push(info.attempt),
      fetchImpl: async () => {
        persistentCalls += 1;
        return new Response('missing', { status: 404 });
      },
    });
    assert.deepEqual(persistent, { status: 'not_found', httpStatus: 404, attempts: 3 });
    assert.equal(persistentCalls, 3);
    assert.deepEqual(persistentRetries, [1, 2]);

    // 3. HTTP 410 is never retried even when retryNotFound: true.
    let goneCalls = 0;
    let goneRetries = 0;
    const gone = await fetchBlobWithRetry('https://example.invalid/v1/blobs/by-object-id/0x3', {
      maxAttempts: 4,
      baseDelayMs: 1,
      retryNotFound: true,
      sleep: async () => {
        goneRetries += 1;
      },
      onRetry: () => {
        goneRetries += 1;
      },
      fetchImpl: async () => {
        goneCalls += 1;
        return new Response('gone', { status: 410 });
      },
    });
    assert.deepEqual(gone, { status: 'not_found', httpStatus: 410, attempts: 1 });
    assert.equal(goneCalls, 1);
    assert.equal(goneRetries, 0);

    // 4. Default (omitted) and explicit retryNotFound: false immediately return not_found on 404 in 1 attempt.
    for (const retryNotFound of [undefined, false] as const) {
      let calls = 0;
      let retries = 0;
      const res = await fetchBlobWithRetry('https://example.invalid/v1/blobs/missing', {
        maxAttempts: 4,
        baseDelayMs: 1,
        ...(retryNotFound === undefined ? {} : { retryNotFound }),
        sleep: async () => {
          retries += 1;
        },
        onRetry: () => {
          retries += 1;
        },
        fetchImpl: async () => {
          calls += 1;
          return new Response('not found', { status: 404 });
        },
      });
      assert.deepEqual(res, { status: 'not_found', httpStatus: 404, attempts: 1 });
      assert.equal(calls, 1);
      assert.equal(retries, 0);
    }
  });
});

describe('live plan and resume-safe cohort preparation', () => {
  it('computes live plan from real cohort, skip reasons, live WAL pricing, and resolved writers', async () => {
    const ownerA = normalizeSuiAddress('0x11');
    const ownerOptOut = normalizeSuiAddress('0x22');
    const writers = [makeWriter('w1'), makeWriter('w2'), makeWriter('w3')];

    const rows: VectorCandidateRow[] = [
      { id: 'm1', owner: ownerA, namespace: 'ns', blob_id: 'blob-1', end_epoch: 52, blob_size_bytes: 2000 },
      { id: 'm2', owner: ownerA, namespace: 'ns', blob_id: 'blob-1', end_epoch: 52, blob_size_bytes: 2000 },
      { id: 'm3', owner: ownerA, namespace: 'ns', blob_id: 'blob-2', end_epoch: 51, blob_size_bytes: 6000 },
      { id: 'm4', owner: ownerOptOut, namespace: 'ns', blob_id: 'blob-opt', end_epoch: 52, blob_size_bytes: 1000 },
      { id: 'm5', owner: ownerA, namespace: 'ns', blob_id: 'blob-del', end_epoch: 52, blob_size_bytes: 1000 },
      { id: 'm6', owner: ownerA, namespace: 'ns', blob_id: 'blob-exp', end_epoch: 49, blob_size_bytes: 1000 },
      { id: 'm7', owner: ownerA, namespace: 'ns', blob_id: 'blob-max', end_epoch: 103, blob_size_bytes: 1000 },
    ];

    const db = makeStubDb(rows, new Set([ownerBlobKey(ownerA, 'blob-del')]));
    const chain = makeStubChain({
      network: 'mainnet',
      currentEpoch: 50,
      leases: new Map([
        ['blob-1', { objectId: '0xobj1', storageEndEpoch: 52 }],
        ['blob-2', { objectId: '0xobj2', storageEndEpoch: 53 }],
        ['blob-exp', { objectId: '0xobjexp', storageEndEpoch: 49 }],
        ['blob-max', { objectId: '0xobjmax', storageEndEpoch: 103 }],
      ]),
    });

    const plan = await buildLivePlan({
      db,
      chain,
      limit: 10,
      renewalEpochs: 15,
      maxEndEpoch: null,
      optOutOwners: new Set([ownerOptOut]),
      writers,
      workers: 8,
      chainConcurrency: 4,
    });

    assert.equal(plan.eligibleUniqueBlobs, 2);
    assert.equal(plan.eligibleVectorEntries, 3);
    assert.equal(plan.targetOwnersCount, 0);
    assert.equal(plan.avgCiphertextBytes, 4000);
    assert.equal(plan.writerCount, 3);
    assert.ok(BigInt(plan.estimatedWalFrost) > 0n, 'live plan must compute non-zero WAL cost');
    assert.equal(plan.skipsByReason.opted_out, 1);
    assert.equal(plan.skipsByReason.delete_blobs_tracking, 1);
    assert.equal(plan.skipsByReason.expired, 1);
    assert.equal(plan.skipsByReason.at_max_horizon, 1);

    // Owner-scoped plan isolates cohort to listed owners and still respects opt-out exclusions.
    const ownerScopedPlan = await buildLivePlan({
      db,
      chain,
      limit: 10,
      renewalEpochs: 15,
      maxEndEpoch: null,
      targetOwners: [ownerA],
      optOutOwners: new Set([ownerOptOut]),
      writers,
      workers: 8,
      chainConcurrency: 4,
    });
    assert.equal(ownerScopedPlan.targetOwnersCount, 1);
    assert.equal(ownerScopedPlan.eligibleUniqueBlobs, 2);
    assert.equal(ownerScopedPlan.skipsByReason.opted_out, undefined);
  });

  it('resumes prepare without resetting seeded count, skips already-skipped 404s and trailing siblings on resume, and stops on 503', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-prep-'));
    const store = new RenewalStore(dir);
    try {
      const ownerA = normalizeSuiAddress('0x11');
      const writers = [makeWriter('w1'), makeWriter('w2')];
      store.createOrResumeRun({
        runId: 'run-1',
        network: 'testnet',
        renewalEpochs: 5,
        maxEndEpoch: 60,
        targetCount: 10,
        writersFingerprint: writersFingerprint(writers),
        writers,
      });

      const rows: VectorCandidateRow[] = [
        { id: 'v1', owner: ownerA, namespace: 'ns', blob_id: 'b1', end_epoch: 52, blob_size_bytes: 4 },
        { id: 'v2', owner: ownerA, namespace: 'ns', blob_id: 'b2', end_epoch: 52, blob_size_bytes: 4 },
        { id: 'v3', owner: ownerA, namespace: 'ns', blob_id: 'b3', end_epoch: 52, blob_size_bytes: 4 },
      ];
      const db = makeStubDb(rows);
      const chain = makeStubChain({
        currentEpoch: 50,
        leases: new Map([
          ['b1', { objectId: '0xo1', storageEndEpoch: 52 }],
          ['b2', { objectId: '0xo2', storageEndEpoch: 52 }],
          ['b3', { objectId: '0xo3', storageEndEpoch: 52 }],
        ]),
      });

      // Pass 1: b1 succeeds, b2 gets persistent 503 -> throws TransientExhaustedError.
      await assert.rejects(
        () =>
          prepareLiveCohort({
            db,
            chain,
            store,
            runId: 'run-1',
            runDir: path.join(dir, 'runs', 'run-1'),
            limit: 10,
            renewalEpochs: 5,
            maxEndEpoch: 60,
            optOutOwners: new Set(),
            writers,
            prepareConcurrency: 1,
            retryOptions: {
              maxAttempts: 2,
              baseDelayMs: 1,
              sleep: async () => {},
              fetchImpl: async (url) => {
                if (String(url).endsWith('/b1')) return new Response(new Uint8Array([1, 2, 3, 4]), { status: 200 });
                return new Response('rate limited', { status: 503 });
              },
            },
          }),
        TransientExhaustedError,
      );
      assert.equal(store.countRunMemories('run-1'), 1);
      assert.equal(store.listSkips('run-1').length, 0, '503 must not create permanent skip');

      // Add a trailing sibling row for b1 (already tracked in memories!) and verify resume does not re-fetch b1.
      rows.push({ id: 'v1-sibling', owner: ownerA, namespace: 'ns', blob_id: 'b1', end_epoch: 52, blob_size_bytes: 4 });

      // Pass 2: b2 recovers, b3 returns 404 -> b2 seeded, b3 skipped, v1-sibling ignored cleanly.
      let b1FetchesPass2 = 0;
      let b3Fetches = 0;
      const resumed = await prepareLiveCohort({
        db,
        chain,
        store,
        runId: 'run-1',
        runDir: path.join(dir, 'runs', 'run-1'),
        limit: 10,
        renewalEpochs: 5,
        maxEndEpoch: 60,
        optOutOwners: new Set(),
        writers,
        retryOptions: {
          maxAttempts: 2,
          baseDelayMs: 1,
          sleep: async () => {},
          fetchImpl: async (url) => {
            if (String(url).endsWith('/b1')) b1FetchesPass2 += 1;
            if (String(url).endsWith('/b3')) {
              b3Fetches += 1;
              return new Response('missing', { status: 404 });
            }
            return new Response(new Uint8Array([5, 6, 7, 8]), { status: 200 });
          },
        },
      });
      assert.equal(resumed.totalSeeded, 2);
      assert.equal(resumed.newlySeeded, 1);
      assert.equal(b1FetchesPass2, 0, 'trailing sibling for already-seeded (owner, blob_id) must not re-fetch');
      assert.equal(b3Fetches, 1);
      assert.equal(store.listSkips('run-1').map((s) => s.reason).join(','), 'unavailable');

      // Mark b2 skipped and verify seedMemory refuses to mutate skipped rows.
      store.markMemorySkipped('run-1', ownerA, 'b2', 'expired', 'gone', ['v2']);
      const mutatedSkipped = store.seedMemory({
        runId: 'run-1',
        seq: 99,
        owner: ownerA,
        blobId: 'b2',
        vectorEntryIds: ['v2-extra'],
        namespace: 'ns',
        sourceObjectId: '0xo2',
        sourceEndEpoch: 52,
        ciphertextSha256: 'deadbeef',
        ciphertextBytes: 4,
        sourceMetadata: {},
        writerAddress: writers[0].fundingAddress,
      });
      assert.equal(mutatedSkipped, false);
      assert.deepEqual(store.getMemory('run-1', ownerA, 'b2')?.vectorEntryIds, ['v2']);

      // Pass 3 (another resume): b3 is already in skips, so it is NOT re-fetched.
      await prepareLiveCohort({
        db,
        chain,
        store,
        runId: 'run-1',
        runDir: path.join(dir, 'runs', 'run-1'),
        limit: 10,
        renewalEpochs: 5,
        maxEndEpoch: 60,
        optOutOwners: new Set(),
        writers,
        retryOptions: {
          maxAttempts: 2,
          baseDelayMs: 1,
          sleep: async () => {},
          fetchImpl: async (url) => {
            if (String(url).endsWith('/b3')) b3Fetches += 1;
            return new Response(new Uint8Array([9]), { status: 200 });
          },
        },
      });
      assert.equal(b3Fetches, 1, 'already-skipped 404 must not be re-fetched on resume');
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });
});
