import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { parseReplayArgs, promptInteractiveReplayOptions, runReplayCli } from '../src/index.js';
import { ID1, ID2, makeBufferStream, makeSealFetch, makeStubDb } from './helpers.js';

const CLI_PATH = fileURLToPath(new URL('../src/cli.ts', import.meta.url));

test('CLI help, arg parsing, --ids-file, and offline emit-sql work across all kinds', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'replay-args-'));
  try {
    const jsonFile = path.join(dir, 'ids.json');
    const txtFile = path.join(dir, 'ids.txt');
    writeFileSync(jsonFile, JSON.stringify([ID1]), 'utf8');
    writeFileSync(txtFile, `${ID2}\n`, 'utf8');

    assert.deepEqual(parseReplayArgs(['--', 'run', '--ids-file', jsonFile]).ids, [ID1]);
    assert.deepEqual(parseReplayArgs(['verify', '--ids-file', txtFile]).ids, [ID2]);
    assert.throws(() => parseReplayArgs(['run', '--dry-run', '--execute']), /not both/);
    assert.throws(() => parseReplayArgs(['run', '--ids-file', jsonFile, '--canary', '5']), /not both/);

    const helpOut = makeBufferStream(false);
    assert.equal(await runReplayCli(['--', '--help'], { stdout: helpOut.stream, registerSignals: false }), 0);
    assert.match(helpOut.output(), /pnpm -s --filter @memwal\/internal-replay start/);
    assert.match(helpOut.output(), /emit-sql/);

    for (const [kind, extra, pat] of [
      ['audit', [], /window_failed_total/],
      ['seal-inputs', [], /all_headers_valid/],
      ['eligible', [], /source_apalis_id/],
      ['batch', ['--dry-run', '--ids', ID1], /rebuilt_congestion_requeues/],
      ['batch', ['--ids', ID1], /INSERT INTO apalis\.jobs/],
      ['verify', ['--ids', ID1], /storage_reservations/],
      ['window-summary', [], /pre_replay_done_untouched/],
    ] as const) {
      const out = makeBufferStream(false);
      assert.equal(
        await runReplayCli(['emit-sql', '--kind', kind, ...extra], {
          stdout: out.stream,
          registerSignals: false,
        }),
        0,
      );
      assert.match(out.output(), pat);
    }

    const proc = spawnSync(process.execPath, ['--import', 'tsx', CLI_PATH, 'emit-sql', '--kind', 'window-summary'], {
      encoding: 'utf8',
    });
    assert.equal(proc.status, 0, proc.stderr);
    assert.match(proc.stdout, /pre_replay_done_untouched/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('dual-mode output renders JSONL when piped, pretty tables + Safe-to-Interrupt on TTY, and writes 0700/0600 scrubbed logs', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'replay-ui-'));
  const secretPass = 'UltraSecretPgPass_987654321!';
  const dbUrl = `postgresql://admin:${secretPass}@localhost:5432/memwal`;
  try {
    const stateJson = path.join(dir, 'state-json');
    const jsonOut = makeBufferStream(false);
    const codeJson = await runReplayCli(['audit', '--network', 'mainnet', '--state-dir', stateJson], {
      stdout: jsonOut.stream,
      env: { TOOLS_REPLAY_DATABASE_URL: dbUrl },
      createDb: () => makeStubDb().db,
      fetchImpl: makeSealFetch('0'),
      registerSignals: false,
    });
    assert.equal(codeJson, 0);
    const lines = jsonOut.output().trim().split('\n').map((l) => JSON.parse(l) as Record<string, unknown>);
    assert.ok(lines.some((l) => l.stage === 'audit'));
    assert.ok(lines.some((l) => l.event === 'run_summary' && l.mode === 'audit'));
    assert.ok(!jsonOut.output().includes(secretPass));

    const stateTty = path.join(dir, 'state-tty');
    const ttyOut = makeBufferStream(true);
    const codeTty = await runReplayCli(['audit', '--network', 'mainnet', '--state-dir', stateTty], {
      stdout: ttyOut.stream,
      env: { TOOLS_REPLAY_DATABASE_URL: dbUrl },
      createDb: () => makeStubDb().db,
      fetchImpl: makeSealFetch('0'),
      registerSignals: false,
    });
    assert.equal(codeTty, 0);
    assert.match(ttyOut.output(), /Safe to Interrupt Anytime/);
    assert.match(ttyOut.output(), /pnpm -s --filter @memwal\/internal-replay start -- audit/);
    assert.match(ttyOut.output(), /Audit Summary/);
    assert.ok(!ttyOut.output().includes(secretPass));

    const logFiles = readdirSync(stateTty).filter((f) => f.endsWith('.log'));
    assert.equal(logFiles.length, 1);
    const logPath = path.join(stateTty, logFiles[0]);
    assert.equal(statSync(stateTty).mode & 0o777, 0o700);
    assert.equal(statSync(logPath).mode & 0o777, 0o600);
    assert.ok(!readFileSync(logPath, 'utf8').includes(secretPass));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('fatal errors scrub TOOLS_REPLAY_DATABASE_URL credentials and mainnet never auto-loads implicit .env', async () => {
  const secretPass = 'FatalSecretPass_XyZ987654!';
  const dbUrl = `postgresql://ops:${secretPass}@db.prod.example.com:5432/memwal`;
  const fatalOut = makeBufferStream(false);
  const fatalCode = await runReplayCli(['audit', '--network', 'mainnet'], {
    stdout: fatalOut.stream,
    env: { TOOLS_REPLAY_DATABASE_URL: dbUrl },
    createDb: () => {
      throw new Error(`connect failed for ${dbUrl} (password=${secretPass})`);
    },
    registerSignals: false,
  });
  assert.equal(fatalCode, 1);
  assert.ok(!fatalOut.output().includes(secretPass));
  const fatalParsed = JSON.parse(fatalOut.output().trim()) as { event: string; error: string };
  assert.equal(fatalParsed.event, 'fatal');
  assert.match(fatalParsed.error, /\[REDACTED\]/);

  const wsDir = mkdtempSync(path.join(tmpdir(), 'replay-env-'));
  try {
    writeFileSync(path.join(wsDir, 'pnpm-workspace.yaml'), 'packages:\n  - tools/*\n', 'utf8');
    writeFileSync(path.join(wsDir, '.env'), 'TOOLS_REPLAY_DATABASE_URL=postgresql://u:p@localhost:5432/memwal\n', 'utf8');

    let seenUrlMainnet = '';
    const mainnetOut = makeBufferStream(false);
    const mainnetCode = await runReplayCli(['audit', '--network', 'mainnet', '--state-dir', path.join(wsDir, 'logs-m')], {
      stdout: mainnetOut.stream,
      env: {},
      startDirs: [wsDir],
      createDb: (opts) => {
        seenUrlMainnet = opts.databaseUrl;
        if (!opts.databaseUrl) throw new Error('TOOLS_REPLAY_DATABASE_URL is required');
        return makeStubDb().db;
      },
      registerSignals: false,
    });
    assert.equal(mainnetCode, 1);
    assert.equal(seenUrlMainnet, '', 'mainnet must never auto-load implicit .env');

    let seenUrlTestnet = '';
    const testnetOut = makeBufferStream(false);
    const testnetCode = await runReplayCli(['audit', '--network', 'testnet', '--state-dir', path.join(wsDir, 'logs-t')], {
      stdout: testnetOut.stream,
      env: {},
      startDirs: [wsDir],
      createDb: (opts) => {
        seenUrlTestnet = opts.databaseUrl;
        return makeStubDb().db;
      },
      fetchImpl: makeSealFetch('0'),
      registerSignals: false,
    });
    assert.equal(testnetCode, 0);
    assert.equal(seenUrlTestnet, 'postgresql://u:p@localhost:5432/memwal');

    const missingEnvOut = makeBufferStream(false);
    const missingEnvCode = await runReplayCli(
      ['audit', '--network', 'mainnet', '--env-file', path.join(wsDir, 'does-not-exist.env')],
      { stdout: missingEnvOut.stream, env: {}, startDirs: [wsDir], registerSignals: false },
    );
    assert.equal(missingEnvCode, 1);
    assert.match(missingEnvOut.output(), /does not exist/);
  } finally {
    rmSync(wsDir, { recursive: true, force: true });
  }
});

test('interactive TTY wizard works via PassThrough streams for emit-sql', async () => {
  const input = new PassThrough();
  const output = new PassThrough();
  let captured = '';
  output.on('data', (chunk) => {
    captured += chunk.toString('utf8');
  });
  Object.assign(input, { isTTY: true, setRawMode: () => {} });
  Object.assign(output, { isTTY: true, columns: 100 });

  const stdoutBuf = makeBufferStream(true);
  const runPromise = runReplayCli(['emit-sql', '-i'], {
    stdout: stdoutBuf.stream,
    isStdinTTY: true,
    io: { input, output, interceptStderr: false, skipIntro: true },
    registerSignals: false,
  });

  setTimeout(() => input.write('\r'), 30);
  setTimeout(() => input.write('\r'), 90);

  const code = await runPromise;
  assert.equal(code, 0);
  assert.match(captured, /Review SQL Emission Options/);
  assert.match(stdoutBuf.output(), /window_failed_total/);
});

test('failed createReplayDb leaves no orphan log file and leaks zero signal listeners', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'replay-orphan-'));
  const stateDir = path.join(dir, 'logs');
  const sigIntBefore = process.listenerCount('SIGINT');
  const sigTermBefore = process.listenerCount('SIGTERM');
  try {
    const out = makeBufferStream(false);
    const code = await runReplayCli(
      ['run', '--execute', '--network', 'mainnet', '--state-dir', stateDir, '--no-env-files'],
      {
        stdout: out.stream,
        env: { TOOLS_REPLAY_DATABASE_URL: 'postgresql://ops:SecretPass_998877!@db.prod.example.com:5432/memwal' },
        registerSignals: true,
      },
    );
    assert.equal(code, 1);
    assert.match(out.output(), /--allow-production/);
    assert.ok(!out.output().includes('SecretPass_998877!'));
    assert.equal(existsSync(stateDir), false, 'failed DB init must not leave an orphan log dir/file');
    assert.equal(process.listenerCount('SIGINT'), sigIntBefore);
    assert.equal(process.listenerCount('SIGTERM'), sigTermBefore);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('interactive wizard re-validates -pooler and recomputes default-No live confirm when toggling dry-run to --execute', async () => {
  const mkPair = () => {
    const input = new PassThrough();
    const output = new PassThrough();
    let captured = '';
    output.on('data', (c) => { captured += c.toString('utf8'); });
    Object.assign(input, { isTTY: true, setRawMode: () => {} });
    Object.assign(output, { isTTY: true, columns: 100 });
    return { input, output, getCaptured: () => captured };
  };
  const initial = parseReplayArgs(['run', '--network', 'mainnet', '--allow-production']);
  const env = { TOOLS_REPLAY_DATABASE_URL: 'postgresql://u:SecretPass_123456!@ep-db-pooler.aws.neon.tech:5432/memwal' };

  // Bare Enter after toggling to LIVE --execute must default to No (re-enter edit menu -> Cancel).
  const p1 = mkPair();
  const res1Promise = promptInteractiveReplayOptions('run', initial, { ...p1, interceptStderr: false, skipIntro: true, env });
  for (const [d, k] of [
    [25, '\r'], [70, '\r'], [120, 'n\r'], [170, '\x1b[B\r'], [220, 'y\r'],
    [280, 'postgresql://u:DirectPass_123456!@localhost:5432/memwal\r'],
    [350, '\r'], [410, '\x1b[B\x1b[B\x1b[B\x1b[B\r'],
  ] as const) setTimeout(() => p1.input.write(k), d);
  assert.equal(await res1Promise, null, 'bare Enter on toggled LIVE confirm must default to No');
  assert.match(p1.getCaptured(), /-pooler/);
  assert.match(p1.getCaptured(), /Proceed with LIVE --execute replay/);
  assert.ok(!p1.getCaptured().includes('SecretPass_123456!'));
  assert.ok(!p1.getCaptured().includes('DirectPass_123456!'));

  // Explicit 'y' confirms LIVE --execute with the new direct URL.
  const p2 = mkPair();
  const res2Promise = promptInteractiveReplayOptions('run', initial, { ...p2, interceptStderr: false, skipIntro: true, env });
  for (const [d, k] of [
    [25, '\r'], [70, '\r'], [120, 'n\r'], [170, '\x1b[B\r'], [220, 'y\r'],
    [280, 'postgresql://u:DirectPass_123456!@localhost:5432/memwal\r'], [350, 'y\r'],
  ] as const) setTimeout(() => p2.input.write(k), d);
  const updated = await res2Promise;
  assert.ok(updated);
  assert.equal(updated.execute, true);
  assert.equal(updated.interactiveDatabaseUrl, 'postgresql://u:DirectPass_123456!@localhost:5432/memwal');
});
