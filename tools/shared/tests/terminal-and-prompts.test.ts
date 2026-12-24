import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';
import * as clack from '@clack/prompts';
import {
  createDatabaseWizardControls,
  createPromptSession,
  renderModeDescriptionNote,
  runReviewEditLoop,
  validateInteractiveDatabaseUrl,
} from '../src/prompts.js';
import { createSecretTracker } from '../src/scrub.js';
import {
  ScrubbedFileLogger,
  TerminalUi,
  attachStderrInterceptor,
  classifyStderrLine,
} from '../src/terminal.js';

function makeTtyPair(columns = 90) {
  const input = new PassThrough() as PassThrough & { isTTY?: boolean; setRawMode?: (m: boolean) => void };
  const output = new PassThrough() as PassThrough & { isTTY?: boolean; columns?: number };
  input.isTTY = true;
  input.setRawMode = () => {};
  output.isTTY = true;
  output.columns = columns;
  let captured = '';
  output.on('data', (chunk) => {
    captured += chunk.toString('utf8');
  });
  return { input, output, getOutput: () => captured };
}

function feedKeys(input: PassThrough, keys: string[], intervalMs = 20): void {
  let idx = 0;
  const tick = () => {
    if (idx >= keys.length) return;
    input.write(keys[idx++]);
    if (idx < keys.length) setTimeout(tick, intervalMs);
  };
  setTimeout(tick, intervalMs);
}

describe('terminal UI, stderr interceptor, and scrubbed file logger', () => {
  it('classifies and intercepts stderr lines while restoring process.stderr.write on detach', () => {
    assert.equal(classifyStderrLine(''), 'ignore');
    assert.equal(classifyStderrLine('(Use `node --trace-warnings ...` to show)'), 'ignore');
    assert.equal(classifyStderrLine('\x1b[33mExperimentalWarning: SQLite\x1b[0m'), 'warning');
    assert.equal(classifyStderrLine('Unhandled failure'), 'error');

    const captured: Array<{ kind: string; line: string }> = [];
    const savedWrite = process.stderr.write;
    const detach = attachStderrInterceptor((kind, line) => captured.push({ kind, line }));
    try {
      process.stderr.write('DeprecationWarning: test\n(Use `node --trace-deprecation`)\npartial');
      assert.deepEqual(captured, [{ kind: 'warning', line: 'DeprecationWarning: test' }]);
    } finally {
      detach();
    }
    assert.equal(process.stderr.write, savedWrite);
    assert.deepEqual(captured, [
      { kind: 'warning', line: 'DeprecationWarning: test' },
      { kind: 'error', line: 'partial' },
    ]);
  });

  it('writes 0700/0600 scrubbed logs and renders both pretty TTY and JSONL modes', () => {
    const tmp = mkdtempSync(path.join(os.tmpdir(), 'tools-shared-ui-'));
    try {
      const secret = 'UltraSecretPass99';
      const tracker = createSecretTracker({ DATABASE_URL: `postgresql://u:${secret}@db.example.com/app` });
      const logPath = path.join(tmp, 'logs', 'run-1.log');

      let outText = '';
      const prettyUi = new TerminalUi({
        title: '🚀 Test Tool',
        format: 'pretty',
        animate: false,
        color: false,
        logPath,
        runHeader: `Starting with ${secret}`,
        scrub: tracker.scrub,
        stream: { isTTY: true, columns: 88, write: (c) => { outText += c; return true; } },
      });
      prettyUi.section('Audit');
      prettyUi.startStep('Check DB', `connecting with ${secret}`);
      assert.equal(prettyUi.activeStepLabel, 'Check DB');
      prettyUi.completeStep('Check DB', 'ok');
      prettyUi.table('Results', ['Key', 'Val'], [['token', secret]]);
      prettyUi.renderInterruptBanner({
        message: 'Safe to stop.',
        resumeCommand: 'pnpm --filter @memwal/internal-replay start -- run --tag t1',
      });
      prettyUi.renderLogArtifactNote();
      prettyUi.renderCancelled({
        title: 'Interrupted',
        reason: 'SIGINT',
        summaryLines: [`url=postgresql://u:${secret}@db.example.com/app`],
        retryCommand: 'pnpm --filter @memwal/internal-replay start -- run --tag t1',
      });

      assert.doesNotMatch(outText, /UltraSecretPass99/);
      assert.match(outText, /Safe to Interrupt Anytime/);
      assert.match(outText, /pnpm --filter @memwal\/internal-replay start -- run --tag t1/);

      assert.equal(statSync(path.dirname(logPath)).mode & 0o777, 0o700);
      assert.equal(statSync(logPath).mode & 0o777, 0o600);
      const logBody = readFileSync(logPath, 'utf8');
      assert.doesNotMatch(logBody, /UltraSecretPass99/);
      assert.match(logBody, /STEP_START: Check DB/);
      assert.match(logBody, /CANCELLED \[Interrupted\]/);

      // JSON mode emits compact scrubbed JSONL.
      let jsonOut = '';
      const jsonUi = new TerminalUi({
        format: 'auto',
        scrub: tracker.scrub,
        stream: { isTTY: false, write: (c) => { jsonOut += c; return true; } },
      });
      assert.equal(jsonUi.format, 'json');
      jsonUi.writeJsonLine({ event: 'audit', msg: `leak ${secret}`, count: 3n });
      jsonUi.renderCancelled({ title: 'Stopped', reason: `err ${secret}` });
      const lines = jsonOut.trim().split('\n').map((l) => JSON.parse(l) as Record<string, string>);
      assert.equal(lines.length, 2);
      assert.equal(lines[0].msg, 'leak [REDACTED]');
      assert.equal(lines[0].count, '3');
      assert.equal(lines[1].event, 'cancelled');
      assert.equal(lines[1].reason, 'err [REDACTED]');

      // ScrubbedFileLogger disables cleanly on write errors.
      const errors: string[] = [];
      const logger = new ScrubbedFileLogger({
        onWriteError: (p) => errors.push(p),
      });
      logger.setLogPath(path.join(logPath, 'cannot-mkdir-under-file.log'));
      assert.equal(logger.activeLogPath, null);
      assert.equal(errors.length, 1);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe('interactive prompt session, DB wizard, and review-edit loop', () => {
  it('validates interactive DB URLs and renders wrapped mode notes', () => {
    assert.equal(validateInteractiveDatabaseUrl('', { requireDirectLock: true }), 'DATABASE_URL is required');
    assert.equal(
      validateInteractiveDatabaseUrl('', { requireDirectLock: true, envVarName: 'TOOLS_REPLAY_DATABASE_URL' }),
      'TOOLS_REPLAY_DATABASE_URL is required',
    );
    assert.match(
      validateInteractiveDatabaseUrl('postgresql://u:p@ep-x-pooler.neon.tech/db', { requireDirectLock: true }) ?? '',
      /pooler/,
    );
    assert.equal(
      validateInteractiveDatabaseUrl('postgresql://u:p@ep-x-pooler.neon.tech/db', { requireDirectLock: false }),
      undefined,
    );
    const { output, getOutput } = makeTtyPair(70);
    renderModeDescriptionNote(
      { emoji: '🔁', title: 'Replay', description: 'Safely replays failed remember jobs.' },
      { output },
    );
    assert.match(getOutput(), /About Replay/);
    assert.match(getOutput(), /Safely replays failed remember jobs/);
  });

  it('runs DB remote-host confirmation and review-edit loop over PassThrough TTY', async () => {
    const { input, output } = makeTtyPair(90);
    const secrets = createSecretTracker({});
    const session = createPromptSession({ input, output, interceptStderr: false }, secrets.getTokens);
    try {
      const dbWizard = createDatabaseWizardControls({
        session,
        secrets,
        initialUrl: 'postgresql://u:RemotePass99@db.example.com:5432/memwal',
        initialSource: 'shell env',
        initialAllowRemote: false,
        networkLabel: 'mainnet',
        requireDirectLock: true,
        defaultConfirmValue: true,
      });
      // Confirm remote host (default true -> Enter).
      feedKeys(input, ['\r']);
      assert.equal(await dbWizard.ensureValidAndConfirmed(), true);
      assert.equal(dbWizard.allowRemote, true);
      assert.equal(dbWizard.allowRemoteSource, 'confirmed');

      // Review loop: choose No (left/n + Enter), select first field (Enter), edit value, then confirm Yes (Enter).
      let batchSize = 10;
      feedKeys(input, ['n', '\r', '\r', '\r', 'y', '\r'], 35);
      const proceeded = await runReviewEditLoop<'batchSize'>({
        session,
        reviewTitle: 'Review Replay',
        getRows: () => [['Batch Size', String(batchSize), 'default']],
        confirmMessage: 'Proceed?',
        confirmInitialValue: true,
        getEditOptions: () => [{ value: 'batchSize', label: 'Batch Size', hint: String(batchSize) }],
        onEditField: async (field) => {
          if (field === 'batchSize') {
            const val = await session.runPrompt(() =>
              clack.text({ ...session.common, message: 'Batch size:', initialValue: '20' }),
            );
            if (val === null) return false;
            batchSize = Number(val);
          }
          return true;
        },
      });
      assert.equal(proceeded, true);
      assert.equal(batchSize, 20);
    } finally {
      session.close();
    }
  });
});
