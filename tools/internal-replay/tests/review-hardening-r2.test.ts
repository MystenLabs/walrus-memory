import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import postgres from 'postgres';
import {
  DEFAULT_CREATED_FROM,
  DEFAULT_CREATED_TO,
  buildAuditSummarySql,
  buildReplayResumeCommand,
  buildReplayVerifyIdsCommand,
  buildWindowOutcomeSummarySql,
  createReplayAdvisoryLock,
  createReplayDb,
  parseReplayArgs,
  runReplayCli,
} from '../src/index.js';
import { ID1, makeBufferStream, makeSealFetch, makeStubDb } from './helpers.js';

const WINDOW = {
  createdFrom: DEFAULT_CREATED_FROM,
  createdTo: DEFAULT_CREATED_TO,
  errorSubstring: 'NO_SIDE_EFFECT',
};

test('Round 2 #1: verify SQL never excludes failed jobs that already had a post-window replay attempt', () => {
  const sql = buildWindowOutcomeSummarySql(WINDOW);
  assert.match(sql, /wj\.status = 'failed' AND COALESCE\(pwa\.total_rows, 0\) = 0 AND \(/);
});

test('Round 2 #2: live --execute --canary suppresses runnable canary resume and persists actual selected IDs for read-only verify', async () => {
  const liveCanary = parseReplayArgs(['run', '--execute', '--canary', '1']);
  assert.equal(
    buildReplayResumeCommand(liveCanary),
    undefined,
    'live --execute --canary must not advertise a runnable canary resume command',
  );
  const dryCanary = parseReplayArgs(['run', '--dry-run', '--canary', '1']);
  assert.match(buildReplayResumeCommand(dryCanary) ?? '', /--dry-run.*--canary 1/);

  const dir = mkdtempSync(path.join(tmpdir(), 'replay-r2-canary-'));
  try {
    const ac = new AbortController();
    const out = makeBufferStream(true);
    const stub = makeStubDb({
      verifyPolls: [[{
        remember_job_id: ID1,
        remember_status: 'running',
        blob_id: null,
        error_msg: null,
        apalis_status: 'Running',
        apalis_attempts: 1,
        vector_rows: 0,
        active_reservations: 0,
      }]],
    });
    const code = await runReplayCli(
      ['run', '--execute', '--canary', '1', '--poll-interval-secs', '1', '--state-dir', dir],
      {
        stdout: out.stream,
        env: { TOOLS_REPLAY_DATABASE_URL: 'postgresql://u:p@localhost:5432/memwal' },
        createDb: () => stub.db,
        createLock: () => ({ isLost: false, async acquire() {}, async release() {} }),
        fetchImpl: makeSealFetch('0'),
        signal: ac.signal,
        sleep: async () => { ac.abort(new Error('SIGINT')); },
        registerSignals: false,
      },
    );
    assert.equal(code, 130);
    assert.doesNotMatch(out.output(), /--execute.*--canary 1/, 'must never emit live --execute --canary resume');
    const canaryFiles = readdirSync(dir).filter((f) => f.endsWith('-canary-ids.json'));
    assert.equal(canaryFiles.length, 1);
    const savedPath = path.join(dir, canaryFiles[0]);
    assert.equal(statSync(savedPath).mode & 0o777, 0o600);
    assert.deepEqual(JSON.parse(readFileSync(savedPath, 'utf8')), [ID1]);
    assert.match(out.output(), /verify --network mainnet/);
    assert.match(out.output(), /--ids-file/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Round 2 #3: live resume pins --expected-db-identity, suppresses interactive DB overrides, and rejects identity mismatches', async () => {
  const execArgs = parseReplayArgs(['run', '--execute', '--allow-production', '--batch-size', '10']);
  assert.equal(
    buildReplayResumeCommand(execArgs, { hasInteractiveDbOverride: true, databaseIdentity: 'postgresql://rehearsal:5432/memwal' }),
    undefined,
    'interactive DB override must suppress live resume command',
  );
  assert.equal(
    buildReplayVerifyIdsCommand(execArgs, '/tmp/c.json', { hasInteractiveDbOverride: true }),
    undefined,
  );
  const pinnedCmd = buildReplayResumeCommand(execArgs, {
    hasInteractiveDbOverride: false,
    databaseIdentity: 'postgresql://db.rehearsal.example:5432/memwal',
  });
  assert.ok(pinnedCmd);
  assert.match(pinnedCmd, /--expected-db-identity postgresql:\/\/db\.rehearsal\.example:5432\/memwal/);

  assert.throws(
    () =>
      createReplayDb({
        databaseUrl: 'postgresql://u:p@db.prod.example:5432/memwal',
        allowProduction: true,
        requireDirectForAdvisoryLock: true,
        expectedDbIdentity: 'postgresql://db.rehearsal.example:5432/memwal',
      }),
    /Database identity mismatch/,
  );

  const out = makeBufferStream(false);
  const code = await runReplayCli(
    ['audit', '--network', 'mainnet', '--expected-db-identity', 'postgresql://other-host:5432/memwal'],
    {
      stdout: out.stream,
      env: { TOOLS_REPLAY_DATABASE_URL: 'postgresql://u:p@localhost:5432/memwal' },
      createDb: () => makeStubDb().db,
      registerSignals: false,
    },
  );
  assert.equal(code, 1);
  assert.match(out.output(), /Database identity mismatch/);
});

test('Round 2 #4: createReplayDb and PostgresAdvisoryLock connect with the exact resolved host, port, and database from CLI env', async () => {
  let dbClientOpts: { host: string[]; port: number[]; database: string } | null = null;
  const spyDbFactory = ((url: string, opts?: Record<string, unknown>) => {
    const real = postgres(url, { ...(opts ?? {}), max: 1 });
    dbClientOpts = {
      host: [...real.options.host],
      port: [...real.options.port],
      database: real.options.database,
    };
    return real;
  }) as unknown as typeof postgres;

  const db = createReplayDb({
    databaseUrl: 'postgres:///memwal',
    allowProduction: false,
    requireDirectForAdvisoryLock: true,
    env: { PGPORT: '41003' },
    sqlFactory: spyDbFactory,
  });
  assert.equal(db.identity, 'postgresql://localhost:41003/memwal');
  assert.deepEqual(dbClientOpts, { host: ['localhost'], port: [41003], database: 'memwal' });
  await db.close();

  let lockClientOpts: { host: string[]; port: number[]; database: string } | null = null;
  const spyLockFactory = ((url: string, opts?: Record<string, unknown>) => {
    const real = postgres(url, { ...(opts ?? {}), max: 1 });
    lockClientOpts = {
      host: [...real.options.host],
      port: [...real.options.port],
      database: real.options.database,
    };
    void real.end({ timeout: 1 });
    return {
      reserve: async () => {
        const reserved = (async () => [{ acquired: true }]) as unknown as Record<string, unknown>;
        reserved.release = () => {};
        return reserved;
      },
      end: async () => {},
    } as unknown as ReturnType<typeof postgres>;
  }) as unknown as typeof postgres;

  const lock = createReplayAdvisoryLock('postgres:///memwal', undefined, {
    env: { PGPORT: '41003' },
    sqlFactory: spyLockFactory,
  });
  await lock.acquire();
  assert.deepEqual(lockClientOpts, { host: ['localhost'], port: [41003], database: 'memwal' });
  await lock.release();
});

test('Round 2 #5: blocks credential-bearing --sui-graphql-url in argv, suppresses resume, and scrubs SUI_GRAPHQL_URL secrets from pretty stdout and logs', async () => {
  const secretKey = 'DummyGqlSecretKey_998877!';
  assert.throws(
    () => parseReplayArgs(['audit', '--sui-graphql-url', `https://gql.example.com/graphql?api_key=${secretKey}`]),
    /SUI_GRAPHQL_URL/,
  );
  const crafted = {
    ...parseReplayArgs(['audit']),
    suiGraphqlUrl: `https://gql.example.com/graphql?api_key=${secretKey}`,
  };
  assert.equal(buildReplayResumeCommand(crafted), undefined);

  const dir = mkdtempSync(path.join(tmpdir(), 'replay-r2-gql-'));
  try {
    const out = makeBufferStream(true);
    const code = await runReplayCli(['audit', '--network', 'mainnet', '--state-dir', dir], {
      stdout: out.stream,
      env: {
        TOOLS_REPLAY_DATABASE_URL: 'postgresql://u:p@localhost:5432/memwal',
        SUI_GRAPHQL_URL: `https://gql.example.com/graphql?api_key=${secretKey}`,
      },
      createDb: () => makeStubDb().db,
      fetchImpl: makeSealFetch('0'),
      registerSignals: false,
    });
    assert.equal(code, 0);
    assert.ok(!out.output().includes(secretKey), 'pretty stdout must never contain SUI_GRAPHQL_URL api_key');
    const logs = readdirSync(dir).filter((f) => f.endsWith('.log'));
    assert.equal(logs.length, 1);
    const logBody = readFileSync(path.join(dir, logs[0]), 'utf8');
    assert.ok(!logBody.includes(secretKey), 'log file must never contain SUI_GRAPHQL_URL api_key');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Round 2 #6: rejects empty --error-substring and uses literal strpos matching without LIKE wildcards', () => {
  assert.throws(() => parseReplayArgs(['audit', '--error-substring', '']), /non-empty/);
  assert.throws(() => parseReplayArgs(['audit', '--error-substring', '   ']), /non-empty/);
  assert.throws(() => buildAuditSummarySql({ ...WINDOW, errorSubstring: '' }), /non-empty/);
  assert.throws(() => buildWindowOutcomeSummarySql({ ...WINDOW, errorSubstring: '' }), /non-empty/);

  const auditSql = buildAuditSummarySql(WINDOW);
  const verifySql = buildWindowOutcomeSummarySql(WINDOW);
  assert.match(auditSql, /strpos\(COALESCE\(r\.error_msg, ''\), 'NO_SIDE_EFFECT'\) > 0/);
  assert.doesNotMatch(auditSql, /error_msg.*LIKE/i);
  assert.match(verifySql, /strpos\(COALESCE\(wj\.error_msg, ''\), 'NO_SIDE_EFFECT'\) = 0/);
  assert.doesNotMatch(verifySql, /error_msg.*LIKE/i);
});

test('Dedicated DB env var: requires TOOLS_REPLAY_DATABASE_URL strictly without falling back to DATABASE_URL', async () => {
  const out = makeBufferStream(false);
  const code = await runReplayCli(['audit', '--network', 'mainnet', '--no-env-files'], {
    stdout: out.stream,
    env: { DATABASE_URL: 'postgresql://app:AppSecret99!@localhost:5432/memwal' },
    registerSignals: false,
  });
  assert.equal(code, 1);
  assert.ok(!out.output().includes('AppSecret99!'));
  const parsed = JSON.parse(out.output().trim()) as { event: string; error: string };
  assert.equal(parsed.event, 'fatal');
  assert.match(parsed.error, /TOOLS_REPLAY_DATABASE_URL is required/);
});
