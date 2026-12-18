import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { normalizeSuiAddressStrict } from '@memwal/tools-shared/network';
import {
  DEFAULT_CREATED_FROM,
  DEFAULT_CREATED_TO,
  DEFAULT_KILLED_FROM,
  DEFAULT_KILLED_TO,
  assertSuiAddr,
  buildAuditSummarySql,
  buildEligibleJobsSql,
  buildReplayBatchSql,
  buildReplayResumeCommand,
  buildWindowOutcomeSummarySql,
  parseReplayArgs,
  runReplayCli,
  sqlNormalizeSuiAddr,
} from '../src/index.js';
import { ID1, ID2, ID3, makeBufferStream, makeSealFetch, makeStubDb } from './helpers.js';

const ID4 = 'a1b2c3d4-1111-4000-8000-000000000004';
const ID5 = 'a1b2c3d4-1111-4000-8000-000000000005';
const ID6 = 'a1b2c3d4-1111-4000-8000-000000000006';
const ID_OTHER = 'f9e8d7c6-9999-4000-8000-000000000099';

const WINDOW = {
  createdFrom: DEFAULT_CREATED_FROM,
  createdTo: DEFAULT_CREATED_TO,
  killedFrom: DEFAULT_KILLED_FROM,
  killedTo: DEFAULT_KILLED_TO,
  errorSubstring: 'NO_SIDE_EFFECT',
};

test('PR #1446 review #1: live --execute --ids-file snapshots approved IDs and suppresses unpinned resume commands', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'replay-r3-pin-'));
  try {
    const inputIdsPath = path.join(dir, 'mutable-targets.json');
    writeFileSync(inputIdsPath, JSON.stringify([ID1, ID2]), 'utf8');

    const liveFromFile = parseReplayArgs(['run', '--execute', '--ids-file', inputIdsPath]);
    assert.equal(
      buildReplayResumeCommand(liveFromFile),
      undefined,
      'live --execute with --ids-file must suppress resume when no pinned snapshot is provided',
    );

    const liveInline = parseReplayArgs(['run', '--execute', '--ids', `${ID1},${ID2}`]);
    const inlineResume = buildReplayResumeCommand(liveInline, {
      databaseIdentity: 'postgresql://localhost:5432/memwal',
    });
    assert.ok(inlineResume, 'inline <=5 IDs without --ids-file are pinned directly in argv');
    assert.match(inlineResume, new RegExp(`--ids ${ID1},${ID2}`));

    const dryFromFile = parseReplayArgs(['run', '--dry-run', '--ids-file', inputIdsPath]);
    assert.match(
      buildReplayResumeCommand(dryFromFile) ?? '',
      new RegExp(`--ids-file ${inputIdsPath.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`),
      'read-only dry-run may keep the original --ids-file path',
    );

    const verifyFromFile = parseReplayArgs(['verify', '--ids-file', inputIdsPath]);
    assert.match(
      buildReplayResumeCommand(verifyFromFile) ?? '',
      new RegExp(`--ids-file ${inputIdsPath.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`),
      'read-only verify may keep the original --ids-file path',
    );

    const stateDir = path.join(dir, 'state');
    const out = makeBufferStream(true);
    const stub = makeStubDb({
      verifyPolls: [[
        {
          remember_job_id: ID1,
          remember_status: 'done',
          blob_id: 'blob-1',
          error_msg: null,
          apalis_status: 'Done',
          apalis_attempts: 1,
          vector_rows: 1,
          active_reservations: 0,
        },
        {
          remember_job_id: ID2,
          remember_status: 'done',
          blob_id: 'blob-2',
          error_msg: null,
          apalis_status: 'Done',
          apalis_attempts: 1,
          vector_rows: 1,
          active_reservations: 0,
        },
      ]],
    });
    const code = await runReplayCli(
      ['run', '--execute', '--ids-file', inputIdsPath, '--state-dir', stateDir],
      {
        stdout: out.stream,
        env: { TOOLS_REPLAY_DATABASE_URL: 'postgresql://u:p@localhost:5432/memwal' },
        createDb: () => stub.db,
        createLock: () => ({
          get isLost() { return false; },
          async acquire() {},
          async release() {},
        }),
        fetchImpl: makeSealFetch('0'),
        sleep: async () => {},
        registerSignals: false,
      },
    );
    assert.equal(code, 0);

    // Mutate the original input file after the run: the snapshot must remain untouched.
    writeFileSync(inputIdsPath, JSON.stringify([ID_OTHER]), 'utf8');

    const snapshotFiles = readdirSync(stateDir).filter((f) => f.endsWith('-target-ids.json'));
    assert.equal(snapshotFiles.length, 1, 'live --execute --ids-file must persist a pinned target-ids snapshot');
    const snapshotPath = path.join(stateDir, snapshotFiles[0]!);
    assert.equal(statSync(snapshotPath).mode & 0o777, 0o600);
    assert.deepEqual(JSON.parse(readFileSync(snapshotPath, 'utf8')), [ID1, ID2]);

    const normalizedOut = out.output().replace(/\s+/g, ' ');
    assert.ok(normalizedOut.includes(snapshotFiles[0]!), 'resume output must reference pinned snapshot file');
    assert.ok(!normalizedOut.includes('mutable-targets.json'), 'resume output must never reuse mutable input path');

    // Also verify >5 IDs from --ids-file on live --execute gets snapshotted.
    const sixPath = path.join(dir, 'six-targets.json');
    writeFileSync(sixPath, JSON.stringify([ID1, ID2, ID3, ID4, ID5, ID6]), 'utf8');
    const liveSix = parseReplayArgs(['run', '--execute', '--ids-file', sixPath]);
    assert.equal(buildReplayResumeCommand(liveSix), undefined);
    const pinnedSix = buildReplayResumeCommand(liveSix, {
      persistedIdsFile: snapshotPath,
      databaseIdentity: 'postgresql://localhost:5432/memwal',
    });
    assert.ok(pinnedSix?.includes(snapshotPath));
    assert.ok(!pinnedSix?.includes('six-targets.json'));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('PR #1446 review #2: normalizes short and padded Sui owner/account exclusions consistently on both sides', () => {
  const shortOwner = '0x1';
  const paddedOwner = normalizeSuiAddressStrict(shortOwner);
  const shortAccount = '0xAbCd';
  const paddedAccount = normalizeSuiAddressStrict(shortAccount);

  assert.equal(paddedOwner, `0x${'0'.repeat(63)}1`);
  assert.equal(paddedAccount, `0x${'0'.repeat(60)}abcd`);
  assert.equal(assertSuiAddr(shortOwner, 'owner'), paddedOwner);
  assert.equal(assertSuiAddr(paddedOwner.toUpperCase().replace('0X', '0x'), 'owner'), paddedOwner);
  assert.equal(assertSuiAddr(shortAccount, 'account'), paddedAccount);
  assert.throws(() => assertSuiAddr('not-an-addr', 'owner'), /Invalid Sui address for owner/);

  const parsed = parseReplayArgs([
    'audit',
    '--exclude-owners',
    `${shortOwner},${paddedOwner}`,
    '--exclude-accounts',
    `${shortAccount},${paddedAccount.toUpperCase().replace('0X', '0x')}`,
  ]);
  assert.deepEqual(parsed.excludeOwners, [paddedOwner]);
  assert.deepEqual(parsed.excludeAccounts, [paddedAccount]);
  assert.throws(() => parseReplayArgs(['audit', '--exclude-owners', 'xyz']), /Invalid Sui address/);
  assert.throws(() => parseReplayArgs(['verify', '--exclude-accounts', '0xZZZ']), /Invalid Sui address/);

  const normOwnerSql = sqlNormalizeSuiAddr('r.owner');
  assert.match(normOwnerSql, /lpad\(lower\(substring\(\(r\.owner\) FROM 3\)\), 64, '0'\)/);

  const auditShort = buildAuditSummarySql({
    ...WINDOW,
    excludeOwners: [shortOwner],
    excludeAccounts: [shortAccount],
  });
  const auditPadded = buildAuditSummarySql({
    ...WINDOW,
    excludeOwners: [paddedOwner],
    excludeAccounts: [paddedAccount],
  });
  assert.equal(auditShort, auditPadded, 'short and padded exclusions must generate identical audit SQL');
  assert.ok(auditShort.includes(paddedOwner));
  assert.ok(auditShort.includes(paddedAccount));
  assert.ok(auditShort.includes(sqlNormalizeSuiAddr('r.owner')));
  assert.ok(auditShort.includes(sqlNormalizeSuiAddr("aj.job->'operation'->>'account_id'")));

  const eligibleShort = buildEligibleJobsSql({
    ...WINDOW,
    excludeOwners: [shortOwner],
    excludeAccounts: [shortAccount],
  });
  const eligiblePadded = buildEligibleJobsSql({
    ...WINDOW,
    excludeOwners: [paddedOwner],
    excludeAccounts: [paddedAccount],
  });
  assert.equal(eligibleShort, eligiblePadded);

  const batchShort = buildReplayBatchSql({
    ...WINDOW,
    batchIds: [ID1],
    tag: 'walm-1141-v1',
    excludeOwners: [shortOwner],
    excludeAccounts: [shortAccount],
  });
  const batchPadded = buildReplayBatchSql({
    ...WINDOW,
    batchIds: [ID1],
    tag: 'walm-1141-v1',
    excludeOwners: [paddedOwner],
    excludeAccounts: [paddedAccount],
  });
  assert.equal(batchShort, batchPadded);

  const verifyShort = buildWindowOutcomeSummarySql({
    ...WINDOW,
    excludeOwners: [shortOwner],
    excludeAccounts: [shortAccount],
  });
  const verifyPadded = buildWindowOutcomeSummarySql({
    ...WINDOW,
    excludeOwners: [paddedOwner],
    excludeAccounts: [paddedAccount],
  });
  assert.equal(verifyShort, verifyPadded, 'short and padded exclusions must generate identical verify SQL');
  assert.ok(verifyShort.includes(paddedOwner));
  assert.ok(verifyShort.includes(paddedAccount));
  assert.ok(verifyShort.includes(sqlNormalizeSuiAddr('wj.owner')));
  assert.ok(verifyShort.includes(sqlNormalizeSuiAddr('wj.preparation_account_id')));
  assert.ok(verifyShort.includes(sqlNormalizeSuiAddr("aj.job->'operation'->>'account_id'")));
});
