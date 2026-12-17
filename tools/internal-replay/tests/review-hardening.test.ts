import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import type postgres from 'postgres';
import {
  DEFAULT_CREATED_FROM,
  DEFAULT_CREATED_TO,
  buildAuditSummarySql,
  buildReplayBatchSql,
  buildReplayResumeCommand,
  buildSealCheckInputsSql,
  buildWindowOutcomeSummarySql,
  createReplayDb,
  parseReplayArgs,
  runReplay,
  runReplayCli,
  runVerify,
  selectTargetIds,
} from '../src/index.js';
import { ID1, ID2, ID3, OWNER, makeBaseConfig, makeBufferStream, makeSealFetch, makeStubDb } from './helpers.js';

const ID4 = '00000000-0000-4000-8000-000000000004';
const ID5 = '00000000-0000-4000-8000-000000000005';
const ID6 = '00000000-0000-4000-8000-000000000006';
const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');

test('Finding 1: rejects empty --ids/--ids-file selectors and --canary combined with explicit IDs', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'replay-f1-'));
  try {
    const emptyJson = path.join(dir, 'empty.json');
    const emptyTxt = path.join(dir, 'empty.txt');
    writeFileSync(emptyJson, '[]\n', 'utf8');
    writeFileSync(emptyTxt, '\n  \n', 'utf8');

    assert.throws(() => parseReplayArgs(['run', '--execute', '--ids-file', '/dev/null']), /0 job IDs/);
    assert.throws(() => parseReplayArgs(['run', '--execute', '--ids-file', emptyJson]), /0 job IDs/);
    assert.throws(() => parseReplayArgs(['run', '--execute', '--ids-file', emptyTxt]), /0 job IDs/);
    assert.throws(() => parseReplayArgs(['run', '--execute', '--ids', '  ,  ']), /0 job IDs/);
    assert.throws(
      () => parseReplayArgs(['run', '--ids', `${ID1},${ID2},${ID3},${ID4},${ID5},${ID6}`, '--canary', '1']),
      /not both/,
    );
    assert.throws(
      () => selectTargetIds([{ remember_job_id: ID1, has_claim_token: true }], { ids: [], explicitIdsProvided: true }),
      /0 job IDs/,
    );
    assert.throws(
      () => selectTargetIds([{ remember_job_id: ID1, has_claim_token: true }], { ids: [ID1], canary: 1 }),
      /not both/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Finding 2: resume command preserves custom windows/exclusions, suppresses widened >5 inline IDs, and CLI persists target-ids file', async () => {
  const sixInline = parseReplayArgs([
    'run',
    '--execute',
    '--allow-production',
    '--ids',
    [ID1, ID2, ID3, ID4, ID5, ID6].join(','),
    '--exclude-ids',
    ID6,
    '--exclude-owners',
    OWNER,
    '--created-from',
    '2026-12-14T17:00:00Z',
    '--created-to',
    '2026-12-15T01:00:00Z',
    '--error-substring',
    'CUSTOM_ERR',
  ]);
  assert.equal(
    buildReplayResumeCommand(sixInline),
    undefined,
    'resume must suppress command instead of dropping >5 inline IDs',
  );
  const withPersisted = buildReplayResumeCommand(sixInline, { persistedIdsFile: '/tmp/approved-ids.json' });
  assert.ok(withPersisted);
  assert.match(withPersisted, /--ids-file \/tmp\/approved-ids\.json/);
  assert.match(withPersisted, /--exclude-ids /);
  assert.match(withPersisted, /--exclude-owners /);
  assert.match(withPersisted, /--created-from /);
  assert.match(withPersisted, /--created-to /);
  assert.match(withPersisted, /--error-substring CUSTOM_ERR/);

  const dir = mkdtempSync(path.join(tmpdir(), 'replay-f2-'));
  try {
    const out = makeBufferStream(true);
    const code = await runReplayCli(
      ['run', '--dry-run', '--ids', [ID1, ID2, ID3, ID4, ID5, ID6].join(','), '--state-dir', dir],
      {
        stdout: out.stream,
        env: { TOOLS_REPLAY_DATABASE_URL: 'postgresql://u:p@localhost:5432/memwal' },
        createDb: () => makeStubDb().db,
        fetchImpl: makeSealFetch('0'),
        registerSignals: false,
      },
    );
    assert.equal(code, 0);
    const idsFiles = readdirSync(dir).filter((f) => f.endsWith('-target-ids.json'));
    assert.equal(idsFiles.length, 1);
    const savedPath = path.join(dir, idsFiles[0]);
    assert.equal(statSync(savedPath).mode & 0o777, 0o600);
    assert.deepEqual(JSON.parse(readFileSync(savedPath, 'utf8')), [ID1, ID2, ID3, ID4, ID5, ID6]);
    assert.match(out.output(), /--ids-file/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Finding 3: enforces effective PGHOST on postgres:/// URLs and forbids bypassing advisory lock on --execute', async () => {
  assert.throws(() => parseReplayArgs(['run', '--execute', '--no-advisory-lock']), /Unknown option/);
  assert.throws(
    () =>
      createReplayDb({
        databaseUrl: 'postgres:///memwal',
        allowProduction: false,
        requireDirectForAdvisoryLock: false,
        env: { PGHOST: 'example-pooler.invalid' },
      }),
    /--allow-production/,
  );
  assert.throws(
    () =>
      createReplayDb({
        databaseUrl: 'postgres:///memwal',
        allowProduction: true,
        requireDirectForAdvisoryLock: true,
        env: { PGHOST: 'example-pooler.invalid' },
      }),
    /-pooler/,
  );
  let capturedHostOpt: unknown;
  const fakeSqlFactory = ((_url: string, opts?: Record<string, unknown>) => {
    capturedHostOpt = opts?.host;
    return { unsafe: async () => [], end: async () => {} } as unknown as ReturnType<typeof postgres>;
  }) as unknown as typeof postgres;
  const db = createReplayDb({
    databaseUrl: 'postgres:///memwal',
    allowProduction: false,
    requireDirectForAdvisoryLock: true,
    env: {},
    sqlFactory: fakeSqlFactory,
  });
  assert.equal(capturedHostOpt, 'localhost');
  await db.close();

  await assert.rejects(
    () => runReplay(makeBaseConfig({ execute: true }), { db: makeStubDb().db, fetchImpl: makeSealFetch('0') }),
    /advisory lock/,
  );
});

test('Finding 4: aborts on SEAL drift (empty sealInputs with eligible rows) and binds exact source_apalis_id into batch writes', async () => {
  const driftStub = makeStubDb({ sealInputs: [] });
  await assert.rejects(
    () =>
      runReplay(makeBaseConfig({ execute: true }), {
        db: driftStub.db,
        fetchImpl: makeSealFetch('0'),
        createAdvisoryLock: () => ({ isLost: false, async acquire() {}, async release() {} }),
      }),
    /drift/i,
  );
  assert.equal(
    driftStub.queries.filter((q) => q.includes('INSERT INTO apalis.jobs')).length,
    0,
    'zero INSERT statements may run when SEAL inputs fail to cover eligible rows',
  );

  const boundSealSql = buildSealCheckInputsSql({
    createdFrom: DEFAULT_CREATED_FROM,
    createdTo: DEFAULT_CREATED_TO,
    candidateTargets: [{ rememberJobId: ID1, sourceApalisId: '01SOURCE_A' }],
  });
  assert.match(boundSealSql, /candidate_targets\(remember_job_id, source_apalis_id\)/);
  assert.match(boundSealSql, /aj\.id = ct\.source_apalis_id/);

  const boundBatchSql = buildReplayBatchSql({
    createdFrom: DEFAULT_CREATED_FROM,
    createdTo: DEFAULT_CREATED_TO,
    batchTargets: [{ rememberJobId: ID1, sourceApalisId: '01SOURCE_A' }],
    tag: 'walm-1141-v1',
  });
  assert.match(boundBatchSql, /requested\(remember_job_id, source_apalis_id, apalis_task_id, wallet_index\)/);
  assert.match(boundBatchSql, /aj\.id = req\.source_apalis_id/);
  assert.match(boundBatchSql, /'01SOURCE_A'/);
});

test('Finding 5 & 6: verification proves completion, distinguishes congestion requeues from duplicate effects, and scopes keys by namespace', async () => {
  const incompleteVerify = await runVerify(
    { network: 'mainnet', createdFrom: DEFAULT_CREATED_FROM, createdTo: DEFAULT_CREATED_TO, tag: 'walm-1141-v1' },
    {
      db: makeStubDb({
        windowOutcome: {
          window_total: 208,
          excluded_count: 0,
          expected_done_count: 208,
          done_count: 0,
          done_with_blob_count: 0,
          done_with_vector_count: 0,
          failed_count: 208,
        },
      }).db,
    },
  );
  assert.equal(incompleteVerify.ok, false, '208 failed / 0 done must fail verification');

  const requeuedOk = await runVerify(
    { network: 'mainnet', createdFrom: DEFAULT_CREATED_FROM, createdTo: DEFAULT_CREATED_TO, tag: 'walm-1141-v1' },
    {
      db: makeStubDb({
        windowOutcome: { requeued_apalis_jobs: 7, duplicate_apalis_done_jobs: 0 },
      }).db,
    },
  );
  assert.equal(requeuedOk.ok, true, 'valid congestion requeues must not fail verification');

  const dupEffectFail = await runVerify(
    { network: 'mainnet', createdFrom: DEFAULT_CREATED_FROM, createdTo: DEFAULT_CREATED_TO, tag: 'walm-1141-v1' },
    {
      db: makeStubDb({
        windowOutcome: { duplicate_apalis_done_jobs: 1 },
      }).db,
    },
  );
  assert.equal(dupEffectFail.ok, false, 'duplicate post-window apalis effects must fail verification');

  const canaryScopedOk = await runVerify(
    { network: 'mainnet', createdFrom: DEFAULT_CREATED_FROM, createdTo: DEFAULT_CREATED_TO, tag: 'walm-1141-v1', ids: [ID1] },
    {
      db: makeStubDb({
        windowOutcome: {
          window_total: 210,
          expected_done_count: 210,
          done_count: 3,
          done_with_blob_count: 3,
          done_with_vector_count: 3,
          failed_count: 207,
        },
      }).db,
    },
  );
  assert.equal(canaryScopedOk.ok, true, 'explicit --ids canary verify succeeds when target batch is settled');

  const auditSql = buildAuditSummarySql({ createdFrom: DEFAULT_CREATED_FROM, createdTo: DEFAULT_CREATED_TO });
  assert.match(auditSql, /r2\.owner = r\.owner\s+AND r2\.namespace = r\.namespace\s+AND r2\.idempotency_key = r\.idempotency_key/);
  assert.match(auditSql, /r2\.owner = r\.owner\s+AND r2\.namespace = r\.namespace\s+AND r2\.request_fingerprint = r\.request_fingerprint/);

  const winSql = buildWindowOutcomeSummarySql({ createdFrom: DEFAULT_CREATED_FROM, createdTo: DEFAULT_CREATED_TO });
  assert.match(winSql, /requeued_apalis_jobs/);
  assert.match(winSql, /expected_done_count/);
  assert.match(winSql, /post_window_apalis/);
});

test('Finding 7: rejects --database-url in argv and verifies silent pnpm -s launcher emits clean stdout with zero credential leaks', () => {
  assert.throws(
    () => parseReplayArgs(['run', '--database-url', 'postgresql://u:secret@localhost:5432/memwal']),
    /Unknown option/,
  );
  const dummySecret = 'LauncherDummyPass_776655!';
  const proc = spawnSync(
    'pnpm',
    ['-s', '--filter', '@memwal/internal-replay', 'start', '--', 'audit', '--network', 'mainnet', '--no-env-files'],
    {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      env: {
        ...process.env,
        TOOLS_REPLAY_DATABASE_URL: `postgresql://ops:${dummySecret}@db.prod.example.com:5432/memwal`,
      },
    },
  );
  assert.equal(proc.status, 1);
  assert.ok(!proc.stdout.includes(dummySecret), 'stdout must never leak TOOLS_REPLAY_DATABASE_URL secret');
  assert.ok(!proc.stderr.includes(dummySecret), 'stderr must never leak TOOLS_REPLAY_DATABASE_URL secret');
  assert.doesNotMatch(proc.stdout, /^> @memwal\/internal-replay/m, 'silent launcher must not emit pnpm header');
  const parsed = JSON.parse(proc.stdout.trim()) as { event: string; error: string };
  assert.equal(parsed.event, 'fatal');
  assert.match(parsed.error, /--allow-production/);
});
