import assert from 'node:assert/strict';
import test from 'node:test';
import type postgres from 'postgres';
import {
  DEFAULT_CREATED_FROM,
  DEFAULT_CREATED_TO,
  REPLAY_ADVISORY_LOCK_KEY,
  chunkArray,
  createReplayAdvisoryLock,
  createReplayDb,
  runReplay,
  runVerify,
  selectTargetIds,
  summarizeBatchVerification,
  type AdvisoryLockHandle,
} from '../src/index.js';
import { ID1, ID2, ID3, makeBaseConfig, makeSealFetch, makeStubDb } from './helpers.js';

test('createReplayDb enforces --allow-production, rejects -pooler for advisory locks, and verifies watermarks', async () => {
  assert.notEqual(REPLAY_ADVISORY_LOCK_KEY, '5567943435898061381');
  assert.throws(
    () =>
      createReplayDb({
        databaseUrl: 'postgresql://u:secretPass123@db.prod.example.com:5432/memwal',
        allowProduction: false,
        requireDirectForAdvisoryLock: false,
      }),
    /--allow-production/,
  );
  assert.throws(
    () =>
      createReplayDb({
        databaseUrl: 'postgresql://u:secretPass123@ep-foo-pooler.us-east-2.aws.neon.tech:5432/memwal',
        allowProduction: true,
        requireDirectForAdvisoryLock: true,
      }),
    /-pooler/,
  );
  assert.throws(
    () => createReplayAdvisoryLock('postgresql://u:secretPass123@ep-foo-pooler.aws.neon.tech:5432/memwal'),
    /-pooler/,
  );

  let ended = false;
  const fakeSqlFactory = (() => {
    const fn = (async (strings: TemplateStringsArray) => {
      if (strings.join('').includes("to_regclass('watermarks')")) return [{ exists: true }];
      return [{ hex_chain_id: '4c78adac0000' }];
    }) as unknown as ReturnType<typeof postgres>;
    (fn as unknown as Record<string, unknown>).unsafe = async () => [{ rows_json: JSON.stringify([{ ok: 1 }]) }];
    (fn as unknown as Record<string, unknown>).end = async () => { ended = true; };
    return fn;
  }) as unknown as typeof postgres;

  const db = createReplayDb({
    databaseUrl: 'postgresql://u:secretPass123@db.prod.example.com:5432/memwal',
    allowProduction: true,
    requireDirectForAdvisoryLock: true,
    sqlFactory: fakeSqlFactory,
  });
  assert.equal(db.identity, 'postgresql://db.prod.example.com:5432/memwal');
  assert.deepEqual(await db.queryJson('SELECT 1'), [{ ok: 1 }]);
  await assert.rejects(() => db.assertChainWatermark('mainnet'), /TESTNET database/);
  assert.equal(await db.assertChainWatermark('testnet'), '4c78adac');
  await db.close();
  assert.equal(ended, true);
});

test('selectTargetIds picks diverse canary mix and batch helpers work cleanly', () => {
  assert.deepEqual(chunkArray([1, 2, 3, 4, 5], 2), [[1, 2], [3, 4], [5]]);
  assert.deepEqual(
    selectTargetIds(
      [
        { remember_job_id: ID1, has_claim_token: true },
        { remember_job_id: ID2, has_claim_token: true },
        { remember_job_id: ID3, has_claim_token: false },
      ],
      { canary: 2 },
    ),
    [ID1, ID3],
  );
  assert.deepEqual(
    selectTargetIds([{ remember_job_id: ID1, has_claim_token: true }], { ids: [ID1, ID2] }),
    [ID1],
  );
  assert.deepEqual(
    summarizeBatchVerification([
      { remember_status: 'done', blob_id: 'b1', vector_rows: 1, active_reservations: 0 },
      { remember_status: 'running', blob_id: null, vector_rows: 0, active_reservations: 1 },
    ]),
    { total: 2, done: 1, inFlight: 1, failed: 0, vectorOk: 1, duplicateVectors: 0, leakedReservations: 1 },
  );
});

test('runReplay defaults to dry-run, gates --execute with watermark + lock, checks quota, and settles/fails fast', async () => {
  let lockAcquired = 0;
  let lockReleased = 0;
  const makeLock = (): AdvisoryLockHandle => ({
    isLost: false,
    async acquire() { lockAcquired += 1; },
    async release() { lockReleased += 1; },
  });

  const dryStub = makeStubDb();
  const dryRes = await runReplay(makeBaseConfig({ execute: false }), {
    db: dryStub.db,
    fetchImpl: makeSealFetch('0'),
    createAdvisoryLock: () => makeLock(),
  });
  assert.equal(dryRes.execute, false);
  assert.equal(lockAcquired, 0);
  assert.ok(dryStub.queries.every((q) => !q.includes('INSERT INTO apalis.jobs')));

  const badWm = makeStubDb({ watermarkError: new Error('REFUSING to execute replay against a TESTNET database') });
  await assert.rejects(
    () => runReplay(makeBaseConfig({ execute: true }), { db: badWm.db, fetchImpl: makeSealFetch(), createAdvisoryLock: () => makeLock() }),
    /TESTNET database/,
  );
  assert.equal(lockAcquired, 0);

  const quotaStub = makeStubDb({ audit: { owners_over_quota: 2 } });
  await assert.rejects(
    () => runReplay(makeBaseConfig({ execute: false }), { db: quotaStub.db, fetchImpl: makeSealFetch() }),
    /exceed storage quota/,
  );

  const okStub = makeStubDb({
    verifyPolls: [
      [{ remember_job_id: ID1, remember_status: 'running', blob_id: null, error_msg: null, apalis_status: 'Running', apalis_attempts: 1, vector_rows: 0, active_reservations: 0 }],
      [{ remember_job_id: ID1, remember_status: 'done', blob_id: 'b1', error_msg: null, apalis_status: 'Done', apalis_attempts: 1, vector_rows: 1, active_reservations: 0 }],
    ],
  });
  const okRes = await runReplay(makeBaseConfig({ execute: true, ids: [ID1] }), {
    db: okStub.db,
    fetchImpl: makeSealFetch('0'),
    createAdvisoryLock: () => makeLock(),
    sleep: async () => {},
  });
  assert.equal(okRes.execute, true);
  assert.equal(okRes.completedBatches, 1);
  assert.equal(okRes.settledDoneTotal, 1);
  assert.equal(lockAcquired, 1);
  assert.equal(lockReleased, 1);

  const leakStub = makeStubDb({
    verifyPolls: [[{ remember_job_id: ID1, remember_status: 'done', blob_id: 'b1', error_msg: null, apalis_status: 'Done', apalis_attempts: 1, vector_rows: 1, active_reservations: 1 }]],
  });
  await assert.rejects(
    () =>
      runReplay(makeBaseConfig({ execute: true, ids: [ID1] }), {
        db: leakStub.db,
        fetchImpl: makeSealFetch('0'),
        createAdvisoryLock: () => makeLock(),
        sleep: async () => {},
      }),
    /failed verification/,
  );
  assert.equal(lockAcquired, 2);
  assert.equal(lockReleased, 2);
});

test('runReplay aborts immediately on lock loss, stops cleanly on SIGINT, and runVerify validates window anomalies', async () => {
  let releaseCount = 0;
  let triggerLoss: ((reason: string) => void) | null = null;
  const lossStub = makeStubDb({
    verifyPolls: [[{ remember_job_id: ID1, remember_status: 'running', blob_id: null, error_msg: null, apalis_status: 'Running', apalis_attempts: 1, vector_rows: 0, active_reservations: 0 }]],
  });
  await assert.rejects(
    () =>
      runReplay(makeBaseConfig({ execute: true, ids: [ID1] }), {
        db: lossStub.db,
        fetchImpl: makeSealFetch('0'),
        createAdvisoryLock: (onLoss) => {
          triggerLoss = onLoss;
          return { isLost: false, async acquire() {}, async release() { releaseCount += 1; } };
        },
        sleep: async (_ms, sig) => {
          triggerLoss?.('Postgres advisory lock heartbeat timed out');
          if (sig?.aborted) throw sig.reason;
        },
      }),
    /advisory lock heartbeat timed out/,
  );
  assert.equal(releaseCount, 1);

  const sigintAc = new AbortController();
  let sigRelease = 0;
  let polls = 0;
  const sigStub = makeStubDb({
    verifyPolls: [[{ remember_job_id: ID1, remember_status: 'running', blob_id: null, error_msg: null, apalis_status: 'Running', apalis_attempts: 1, vector_rows: 0, active_reservations: 0 }]],
  });
  const res = await runReplay(makeBaseConfig({ execute: true, batchSize: 1, ids: [ID1, ID2] }), {
    db: sigStub.db,
    fetchImpl: makeSealFetch('0'),
    signal: sigintAc.signal,
    createAdvisoryLock: () => ({ isLost: false, async acquire() {}, async release() { sigRelease += 1; } }),
    sleep: async () => {
      polls += 1;
      sigintAc.abort(new Error('SIGINT'));
    },
  });
  assert.equal(res.interrupted, true);
  assert.equal(polls, 1);
  assert.equal(res.enqueuedTotal, 1);
  assert.equal(sigRelease, 1);

  const okVerify = await runVerify(
    { network: 'mainnet', createdFrom: DEFAULT_CREATED_FROM, createdTo: DEFAULT_CREATED_TO, tag: 'walm-1141-v1', ids: [ID1] },
    { db: makeStubDb().db },
  );
  assert.equal(okVerify.ok, true);
  assert.equal(okVerify.windowSummary.pre_replay_done_untouched, 2);

  const badVerify = await runVerify(
    { network: 'mainnet', createdFrom: DEFAULT_CREATED_FROM, createdTo: DEFAULT_CREATED_TO, tag: 'walm-1141-v1' },
    { db: makeStubDb({ windowOutcome: { pre_replay_done_replayed: 1 } }).db },
  );
  assert.equal(badVerify.ok, false);
});
