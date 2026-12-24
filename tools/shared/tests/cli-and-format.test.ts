import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { parseArgs } from 'node:util';
import {
  buildParseArgsOptions,
  formatMainUsage,
  formatModeUsage,
  isSameResolvedPath,
  parseOptionalNonNegInt,
  parsePositiveInt,
  shellQuote,
  validateSafeId,
  type CliModeSpec,
} from '../src/cli.js';
import {
  clipDisplayText,
  displayWidth,
  formatByteSize,
  formatDurationMs,
  formatFrostOrMist,
  renderTable,
  resolveOutputFormat,
  shortIdentifier,
  wrapDisplayText,
} from '../src/format.js';
import * as sharedBarrel from '../src/index.js';

describe('CLI spec parsing, help formatting, and quoting', () => {
  const specs: Record<'audit' | 'run', CliModeSpec<'audit' | 'run'>> = {
    audit: {
      id: 'audit',
      emoji: '🔍',
      title: 'Audit',
      summary: 'Read-only audit of failed jobs',
      description: 'Inspects failed jobs without mutating Postgres.',
      usage: 'audit [options]',
      envNotes: ['DATABASE_URL  Postgres connection URL'],
      interruptNote: 'Read-only; safe to interrupt anytime.',
      optionGroups: [
        {
          title: 'Target',
          options: [
            { name: 'tag', type: 'string', valueHint: '<tag>', description: 'Replay batch tag' },
            { name: 'id', type: 'string', multiple: true, description: 'Repeatable job ID' },
            { name: 'help', short: 'h', type: 'boolean', default: false, description: 'Show help' },
          ],
        },
      ],
    },
    run: {
      id: 'run',
      emoji: '🚀',
      title: 'Run',
      summary: 'Execute paced replay',
      description: 'Enqueues batches with advisory lock.',
      usage: 'run [options] --execute',
      envNotes: [],
      interruptNote: 'Safe to Ctrl-C between batches.',
      optionGroups: [
        {
          title: 'Execution',
          options: [{ name: 'execute', type: 'boolean', default: false, description: 'Mutate DB' }],
        },
      ],
    },
  };

  it('builds parseArgs schemas and formats parameterized usage text', () => {
    const parsed = parseArgs({
      args: ['--tag', 'walm-1141', '--id', 'a', '--id', 'b', '-h'],
      options: buildParseArgsOptions(specs.audit),
    });
    assert.equal(parsed.values.tag, 'walm-1141');
    assert.deepEqual(parsed.values.id, ['a', 'b']);
    assert.equal(parsed.values.help, true);

    const mainUsage = formatMainUsage(
      'pnpm --filter @memwal/internal-replay start',
      ['audit', 'run'],
      specs,
      { localBinPrefix: 'pnpm start', localDirHint: 'from tools/internal-replay/' },
    );
    assert.match(mainUsage, /Usage: pnpm --filter @memwal\/internal-replay start -- \[mode\] \[options\]/);
    assert.match(mainUsage, /or: pnpm start -- \[mode\] \[options\]  \(from tools\/internal-replay\/\)/);
    assert.match(mainUsage, /pnpm --filter @memwal\/internal-replay start -- <mode> --help/);

    const modeUsage = formatModeUsage(specs.audit, 'pnpm --filter @memwal/internal-replay start');
    assert.match(modeUsage, /Usage: pnpm --filter @memwal\/internal-replay start -- audit \[options\]/);
    assert.match(modeUsage, /-h, --help/);
    assert.match(modeUsage, /DATABASE_URL/);
  });

  it('validates numeric bounds, safe IDs, paths, and shell quoting', () => {
    assert.equal(parsePositiveInt(undefined, 10, '--batch-size', 50), 10);
    assert.equal(parsePositiveInt('25', 10, '--batch-size', 50), 25);
    assert.throws(() => parsePositiveInt('0', 10, '--batch-size', 50), /between 1 and 50/);
    assert.throws(() => parsePositiveInt('51', 10, '--batch-size', 50), /between 1 and 50/);
    assert.throws(() => parsePositiveInt('1.5', 10, '--batch-size', 50), /between 1 and 50/);

    assert.equal(parseOptionalNonNegInt(undefined, '--canary'), null);
    assert.equal(parseOptionalNonNegInt('0', '--canary'), 0);
    assert.throws(() => parseOptionalNonNegInt('-1', '--canary'), /non-negative integer/);

    assert.equal(validateSafeId('walm-1141.v1', '--tag'), 'walm-1141.v1');
    assert.throws(() => validateSafeId('../escape', '--tag'), /without "\.\."/);
    assert.throws(() => validateSafeId('bad/slash', '--tag'), /without "\.\."/);

    assert.equal(shellQuote('simple_arg-1.txt'), 'simple_arg-1.txt');
    assert.equal(shellQuote("has space & 'quote'"), "'has space & '\\''quote'\\'''");
    assert.equal(shellQuote(''), "''");
    assert.equal(isSameResolvedPath('./foo/..', '.'), true);
    assert.equal(isSameResolvedPath('./a', undefined), false);
  });
});

describe('formatting and Unicode-aware table rendering', () => {
  it('formats output mode, durations, byte sizes, identifiers, and frost/mist values', () => {
    assert.equal(resolveOutputFormat('auto', true), 'pretty');
    assert.equal(resolveOutputFormat('auto', false), 'json');
    assert.equal(resolveOutputFormat('pretty', false), 'pretty');
    assert.equal(resolveOutputFormat('json', true), 'json');

    assert.equal(formatDurationMs(-5), '0ms');
    assert.equal(formatDurationMs(450), '450ms');
    assert.equal(formatDurationMs(2_340), '2.34s');
    assert.equal(formatDurationMs(12_340), '12.3s');
    assert.equal(formatDurationMs(125_000), '2m 5s');
    assert.equal(formatDurationMs(3_720_000), '1h 2m');

    assert.equal(formatByteSize(512), '512 B');
    assert.equal(formatByteSize(2_048), '2.0 KiB');
    assert.equal(formatByteSize(2 * 1024 * 1024), '2.00 MiB');

    assert.equal(shortIdentifier('0x1234567890abcdef123456', 8, 6), '0x123456..123456');
    assert.equal(shortIdentifier('short', 8, 6), 'short');

    assert.equal(formatFrostOrMist('1500000000'), '1.500000');
    assert.equal(formatFrostOrMist('-500000000'), '-0.500000');
    assert.equal(formatFrostOrMist('not-a-num'), 'not-a-num');
  });

  it('measures Unicode/ANSI display widths and wraps tables strictly within maxWidth', () => {
    assert.equal(displayWidth('\x1b[32mhello\x1b[0m'), 5);
    assert.equal(displayWidth('🚀'), 2);
    assert.equal(displayWidth('中文'), 4);
    assert.equal(clipDisplayText('abcdefghij', 7), 'abcd...');
    assert.equal(wrapDisplayText('alpha beta gamma', 10), 'alpha\nbeta gamma');

    const rendered = renderTable(
      '🚀 Summary Table',
      ['Metric', 'Value'],
      [
        ['Long Description Field', 'https://very-long-hostname.example.com/path/to/resource/1234567890'],
        ['Emoji', '✅ Done 🎉'],
      ],
      44,
    );
    for (const line of rendered.split('\n')) {
      assert.ok(displayWidth(line) <= 44, `Line exceeded maxWidth 44 (${displayWidth(line)}): ${line}`);
    }
    assert.match(rendered, /┌/);
    assert.match(rendered, /└/);
  });

  it('re-exports core symbols cleanly from src/index.ts barrel', () => {
    for (const key of [
      'scrubCredentials',
      'resolveToolEnvDefaults',
      'resolveNetworkConfig',
      'withBackoffRetry',
      'PostgresAdvisoryLock',
      'querySuiGraphql',
      'formatMainUsage',
      'renderTable',
      'TerminalUi',
      'runReviewEditLoop',
    ] as const) {
      assert.equal(typeof sharedBarrel[key], 'function', `Missing barrel export ${key}`);
    }
  });
});
