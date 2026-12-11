import path from 'node:path';
import { parseArgs } from 'node:util';

export type CliMode = 'e2e' | 'e2e-cleanup' | 'rehearsal-seed';

export interface CliOptionDef {
  name: string;
  type: 'string' | 'boolean';
  multiple?: boolean;
  short?: string;
  default?: string | boolean;
  valueHint?: string;
  description: string;
}

export interface CliOptionGroup {
  title: string;
  options: readonly CliOptionDef[];
}

export interface CliModeSpec {
  id: CliMode;
  emoji: string;
  title: string;
  summary: string;
  description: string;
  usage: string;
  envNotes: readonly string[];
  interruptNote: string;
  optionGroups: readonly CliOptionGroup[];
}

export function parsePositiveInt(
  raw: string | undefined,
  fallback: number,
  label: string,
  max: number,
): number {
  if (raw === undefined) return fallback;
  const trimmed = raw.trim();
  if (!trimmed || !/^\d+$/.test(trimmed)) {
    throw new Error(`${label} must be an integer between 1 and ${max}, got ${JSON.stringify(raw)}`);
  }
  const n = Number(trimmed);
  if (!Number.isInteger(n) || n < 1 || n > max) {
    throw new Error(`${label} must be an integer between 1 and ${max}, got ${JSON.stringify(raw)}`);
  }
  return n;
}

export const E2E_RUN_TAG_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

export function validateE2eRunTag(raw: string, label = '--run-tag'): string {
  const trimmed = raw.trim();
  if (!trimmed || !E2E_RUN_TAG_RE.test(trimmed) || trimmed.includes('..')) {
    throw new Error(
      `${label} must match /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/ without ".." or path separators, got ${JSON.stringify(raw)}`,
    );
  }
  return trimmed;
}

export const CLI_MODE_SPECS: Readonly<Record<CliMode, CliModeSpec>> = {
  e2e: {
    id: 'e2e',
    emoji: '🧪',
    title: 'E2E (live dev/testnet suite)',
    summary: 'Live dev/testnet E2E orchestrator (preflight, seed, stop-resume, concurrency, expiry-verify)',
    description:
      'Validates the full renewal lifecycle end to end against a live dev/testnet MemWal relayer, Postgres DB, and Sui/Walrus testnet before mainnet execution. Upfront guards verify testnet chain identity, relayer /config uploader provenance, and non-production DB hosts before mutating anything.\n\n' +
      'Depending on --phase, it seeds encrypted SDK memories, checks read-only plan, tests SIGINT stop/resume with zero double-spend, runs concurrent SDK/MCP/Read API traffic alongside renewal, or verifies post-expiry sweep survival (expiry-verify). Every run saves a scrubbed e2e-<runTag>.log; clean sessions later with e2e-cleanup.',
    usage: 'npm --prefix tools/renewal start -- e2e [options]',
    envNotes: [
      'Required env (auto-loaded from .env / .local/renewal/e2e-account.env when present):',
      '  DATABASE_URL, MEMWAL_PRIVATE_KEY, MEMWAL_ACCOUNT_ID',
      'Optional env: E2E_OWNER_ADDRESSES (max 2, comma-separated), MEMWAL_SERVER_URL, MEMWAL_OWNER_BEARER_TOKEN',
      'State & logs: .local/renewal/state/e2e/<runTag> and .local/renewal/e2e-<runTag>.log',
    ],
    interruptNote: 'Safe to interrupt with Ctrl-C anytime; full scrubbed log is always saved to .local/renewal/e2e-<runTag>.log. Retry by reusing --run-tag <tag>.',
    optionGroups: [
      {
        title: 'E2E Target',
        options: [
          { name: 'phase', type: 'string', valueHint: '<preflight|all|seed|stop-resume|concurrency|expiry-verify>', description: 'E2E phase to run (default: preflight)' },
          { name: 'owner', type: 'string', multiple: true, valueHint: '<0x...>', description: 'E2E owner address (repeatable, max 2; default: E2E_OWNER_ADDRESSES)' },
          { name: 'writers-file', type: 'string', valueHint: '<path>', description: 'Public writers JSON with >= 2 testnet writers (default: .local/renewal/writers.testnet.json)' },
          { name: 'run-tag', type: 'string', valueHint: '<tag>', description: 'Namespace & log tag (reuse across seed -> expiry-verify; default: random 8-char hex)' },
        ],
      },
      {
        title: 'Phase Tuning',
        options: [
          { name: 'bulk-count', type: 'string', valueHint: '<N>', description: 'Stop/resume bulk memory count (default: 100)' },
          { name: 'renewal-epochs', type: 'string', valueHint: '<N>', description: 'Target testnet epochs (default: 6)' },
          { name: 'concurrency-max-per-minute', type: 'string', valueHint: '<N>', description: 'Rate cap during concurrency phase (default: 30)' },
          { name: 'expiry-sweep-timeout-sec', type: 'string', valueHint: '<N>', description: 'Max wait for 5-min relayer expiry sweep in expiry-verify (default: 420)' },
          { name: 'delete-old-blob', type: 'boolean', description: 'Run walrus delete --object-id on 1 renewed short-lease blob' },
        ],
      },
      {
        title: 'Environment',
        options: [
          { name: 'env-file', type: 'string', multiple: true, valueHint: '<path>', description: 'Load explicit .env file(s) before resolving defaults (fails closed if missing)' },
        ],
      },
      {
        title: 'Interaction (default: interactive on TTY)',
        options: [
          { name: 'ci', type: 'boolean', default: false, description: 'Non-interactive mode: use CLI flags, env vars, and defaults directly' },
          { name: 'interactive', short: 'i', type: 'boolean', default: false, description: 'Explicitly request interactive wizard (default when --ci is omitted)' },
          { name: 'help', short: 'h', type: 'boolean', default: false, description: 'Show grouped help for e2e mode' },
        ],
      },
    ],
  },

  'e2e-cleanup': {
    id: 'e2e-cleanup',
    emoji: '🧹',
    title: 'E2E Cleanup (dev/testnet sessions)',
    summary: 'Discover E2E run-tag sessions and forget their dev/testnet namespaces (and optional local state)',
    description:
      'Discovers previous dev/testnet E2E run-tag sessions by scanning both Postgres vector_entries (renew-e2e-<tag>-* namespaces) and local .local/renewal/ state and logs. Upfront guards verify the relayer and database target testnet before forgetting any memories.\n\n' +
      'In interactive mode, you can pick one or more discovered sessions to clean up at once; in --ci mode, pass repeatable --run-tag or --all. For each selected tag, it forgets all five E2E namespaces via /api/forget, optionally removes local state (--remove-local-state), and writes a scrubbed cleanup log.',
    usage: 'npm --prefix tools/renewal start -- e2e-cleanup [options]',
    envNotes: [
      'Required env (auto-loaded from .env / .local/renewal/e2e-account.env when present):',
      '  DATABASE_URL, MEMWAL_PRIVATE_KEY, MEMWAL_ACCOUNT_ID',
      'Optional env: E2E_OWNER_ADDRESSES (max 2, comma-separated), MEMWAL_SERVER_URL, MEMWAL_OWNER_BEARER_TOKEN',
      'Logs: .local/renewal/e2e-cleanup-<id>.log',
    ],
    interruptNote: 'Safe to interrupt with Ctrl-C anytime; already-forgotten namespaces are idempotent. Re-run e2e-cleanup for remaining tags.',
    optionGroups: [
      {
        title: 'Cleanup Target',
        options: [
          { name: 'run-tag', type: 'string', multiple: true, valueHint: '<tag>', description: 'E2E run tag(s) to clean up (repeatable; interactive lets you pick from discovered sessions)' },
          { name: 'all', type: 'boolean', default: false, description: 'Select all discovered E2E run-tag sessions for cleanup' },
          { name: 'owner', type: 'string', multiple: true, valueHint: '<0x...>', description: 'E2E owner address (repeatable, max 2; default: E2E_OWNER_ADDRESSES)' },
          { name: 'remove-local-state', type: 'boolean', default: false, description: 'Also delete .local/renewal/state/e2e/<tag> after forgetting remote namespaces' },
        ],
      },
      {
        title: 'Environment',
        options: [
          { name: 'env-file', type: 'string', multiple: true, valueHint: '<path>', description: 'Load explicit .env file(s) before resolving defaults (fails closed if missing)' },
        ],
      },
      {
        title: 'Interaction (default: interactive on TTY)',
        options: [
          { name: 'ci', type: 'boolean', default: false, description: 'Non-interactive mode: clean up --run-tag <tag> (repeatable) or --all directly' },
          { name: 'interactive', short: 'i', type: 'boolean', default: false, description: 'Explicitly request interactive session picker (default when --ci is omitted)' },
          { name: 'help', short: 'h', type: 'boolean', default: false, description: 'Show grouped help for e2e-cleanup mode' },
        ],
      },
    ],
  },

  'rehearsal-seed': {
    id: 'rehearsal-seed',
    emoji: '🌱',
    title: 'Rehearsal Seed (testnet scale seeder)',
    summary: 'Seed a synthetic testnet Walrus Blob + vector_entries cohort for scale rehearsal (strictly testnet-only)',
    description:
      'Generates a synthetic testnet cohort (up to 100,000 memories across 5,000 owners) to benchmark renewal throughput, concurrency, WAL/SUI cost, and crash recovery without touching real user data. Strictly testnet-only, it fails closed on non-testnet watermarks or any non-rehearsal DB rows.\n\n' +
      'It samples production-like payload sizes (256B-768KiB) with skewed owners, registers and certifies deletable Walrus Blobs from writer address balances, and upserts vector_entries. Checkpoints save to seed.sqlite so you can interrupt anytime and resume; use --dry-run for shape only.',
    usage: 'npm --prefix tools/renewal start -- rehearsal-seed [options]',
    envNotes: [
      'DATABASE_URL      Dedicated rehearsal-only testnet Postgres URL (required unless --dry-run)',
      'SUI_GRPC_URL      Optional testnet Sui gRPC fullnode override',
      'WALRUS_RELAY_URL  Optional testnet Walrus upload relay override',
      'Logs: .local/renewal/rehearsal-seed-<seedTag>.log (or <state-dir>/rehearsal-seed-<seedTag>.log)',
    ],
    interruptNote: 'Safe to interrupt with Ctrl-C anytime; completed items checkpoint in seed.sqlite. Re-run with the same --seed-tag and --state-dir (without --truncate-existing) to resume.',
    optionGroups: [
      {
        title: 'Cohort Shape',
        options: [
          { name: 'count', type: 'string', valueHint: '<1..100000>', description: 'Number of synthetic memories to seed (default: 10000)' },
          { name: 'owner-count', type: 'string', valueHint: '<1..5000>', description: 'Distinct synthetic owners with skewed distribution (default: 100)' },
          { name: 'seed-tag', type: 'string', default: 'rehearsal', valueHint: '<tag>', description: 'Deterministic cohort tag [A-Za-z0-9-] (default: rehearsal)' },
          { name: 'seed-epochs', type: 'string', valueHint: '<1..53>', description: 'Initial Walrus testnet lease epochs (default: 2)' },
          { name: 'dry-run', type: 'boolean', default: false, description: 'Print cohort shape & size percentiles without touching chain or DB' },
        ],
      },
      {
        title: 'Writers & Performance',
        options: [
          { name: 'writers-file', type: 'string', valueHint: '<path>', description: 'Public writers JSON file with >= 2 testnet writers (required unless --dry-run)' },
          { name: 'workers', type: 'string', valueHint: '<1..64>', description: 'Concurrent seeding workers (default: 16)' },
          { name: 'chain-concurrency', type: 'string', valueHint: '<1..32>', description: 'Concurrent Sui transactions (default: 16)' },
          { name: 'metadata-threads', type: 'string', valueHint: '<1..16>', description: 'WASM metadata encoding threads (default: 8)' },
        ],
      },
      {
        title: 'State, Safety & Environment',
        options: [
          { name: 'state-dir', type: 'string', valueHint: '<dir>', description: 'Local resumable SQLite directory (default: .local/renewal/state/rehearsal-seed)' },
          { name: 'allow-rehearsal-db', type: 'boolean', default: false, description: 'Required for non-localhost DATABASE_URL (still rejects non-rehearsal DBs)' },
          { name: 'truncate-existing', type: 'boolean', default: false, description: 'Delete existing ^rehearsal-<seed-tag>-[0-9]+$ rows before seeding' },
          { name: 'env-file', type: 'string', multiple: true, valueHint: '<path>', description: 'Load explicit .env file(s) before resolving env vars (fails closed if missing)' },
          { name: 'no-env-files', type: 'boolean', default: false, description: 'Disable implicit testnet repo .env auto-loading' },
        ],
      },
      {
        title: 'Endpoint Overrides',
        options: [
          { name: 'sui-grpc-url', type: 'string', valueHint: '<url>', description: 'Override testnet Sui gRPC fullnode URL' },
          { name: 'relay-url', type: 'string', valueHint: '<url>', description: 'Override testnet Walrus upload relay URL' },
        ],
      },
      {
        title: 'Help',
        options: [
          { name: 'help', short: 'h', type: 'boolean', default: false, description: 'Show grouped help for rehearsal-seed mode' },
        ],
      },
    ],
  },
};

type ParseArgsOptionConfig = NonNullable<Parameters<typeof parseArgs>[0]>['options'];

/** Derive the exact `node:util` `parseArgs` schema for a given CLI mode from its grouped option spec. */
export function buildParseArgsOptions(mode: CliMode): NonNullable<ParseArgsOptionConfig> {
  const options: NonNullable<ParseArgsOptionConfig> = {};
  for (const group of CLI_MODE_SPECS[mode].optionGroups) {
    for (const opt of group.options) {
      const entry: Record<string, unknown> = { type: opt.type };
      if (opt.multiple) entry.multiple = true;
      if (opt.short) entry.short = opt.short;
      if (opt.default !== undefined) entry.default = opt.default;
      options[opt.name] = entry as any;
    }
  }
  return options;
}

export function formatModeUsage(mode: CliMode): string {
  const spec = CLI_MODE_SPECS[mode];
  const lines: string[] = [
    `Usage: ${spec.usage}`,
    '',
    `${spec.emoji} ${spec.title} — ${spec.summary}`,
    '',
    `Interrupt & Resume: ${spec.interruptNote}`,
  ];

  if (spec.envNotes.length > 0) {
    lines.push('', 'Environment:');
    for (const note of spec.envNotes) {
      lines.push(`  ${note}`);
    }
  }

  for (const group of spec.optionGroups) {
    lines.push('', `${group.title}:`);
    for (const opt of group.options) {
      const shortPart = opt.short ? `-${opt.short}, ` : '    ';
      const valPart = opt.valueHint ? ` ${opt.valueHint}` : '';
      const flagLabel = `${shortPart}--${opt.name}${valPart}`;
      lines.push(`  ${flagLabel.padEnd(36)} ${opt.description}`);
    }
  }

  return lines.join('\n');
}

export function shellQuote(arg: string): string {
  if (arg.length > 0 && /^[A-Za-z0-9_./:@%+=,-]+$/.test(arg)) return arg;
  return `'${arg.replace(/'/g, "'\\''")}'`;
}

function isSamePath(a: string, b?: string): boolean {
  return Boolean(b && path.resolve(a) === path.resolve(b));
}

export function buildE2eRetryCommand(params: {
  phase: string;
  runTag: string;
  owners?: string[];
  writersFile?: string;
  defaultWritersFile?: string;
  envFiles?: string[];
  bulkCount?: number;
  renewalEpochs?: number;
  concurrencyMaxPerMinute?: number;
  expirySweepTimeoutSec?: number;
  deleteOldBlob?: boolean;
}): string {
  const parts = [
    'npm --prefix tools/renewal start -- e2e --ci',
    '--phase', shellQuote(params.phase),
    '--run-tag', shellQuote(params.runTag),
  ];
  for (const owner of params.owners ?? []) {
    parts.push('--owner', shellQuote(owner));
  }
  if (params.writersFile && !isSamePath(params.writersFile, params.defaultWritersFile)) {
    parts.push('--writers-file', shellQuote(params.writersFile));
  }
  for (const envFile of params.envFiles ?? []) {
    parts.push('--env-file', shellQuote(envFile));
  }
  if (
    params.bulkCount !== undefined &&
    params.bulkCount !== 100 &&
    (params.phase === 'all' || params.phase === 'seed' || params.phase === 'stop-resume')
  ) {
    parts.push('--bulk-count', String(params.bulkCount));
  }
  if (
    params.renewalEpochs !== undefined &&
    params.renewalEpochs !== 6 &&
    (params.phase === 'all' || params.phase === 'stop-resume' || params.phase === 'concurrency')
  ) {
    parts.push('--renewal-epochs', String(params.renewalEpochs));
  }
  if (
    params.concurrencyMaxPerMinute !== undefined &&
    params.concurrencyMaxPerMinute !== 30 &&
    (params.phase === 'all' || params.phase === 'concurrency')
  ) {
    parts.push('--concurrency-max-per-minute', String(params.concurrencyMaxPerMinute));
  }
  if (
    params.expirySweepTimeoutSec !== undefined &&
    params.expirySweepTimeoutSec !== 420 &&
    params.phase === 'expiry-verify'
  ) {
    parts.push('--expiry-sweep-timeout-sec', String(params.expirySweepTimeoutSec));
  }
  if (params.deleteOldBlob) {
    parts.push('--delete-old-blob');
  }
  return parts.join(' ');
}

export function buildE2eCleanupCommand(params: {
  runTags?: string[];
  all?: boolean;
  owners?: string[];
  envFiles?: string[];
  removeLocalState?: boolean;
}): string {
  const parts = ['npm --prefix tools/renewal start -- e2e-cleanup --ci'];
  if (params.all) {
    parts.push('--all');
  } else {
    for (const tag of params.runTags ?? []) {
      parts.push('--run-tag', shellQuote(tag));
    }
  }
  for (const owner of params.owners ?? []) {
    parts.push('--owner', shellQuote(owner));
  }
  for (const envFile of params.envFiles ?? []) {
    parts.push('--env-file', shellQuote(envFile));
  }
  if (params.removeLocalState) {
    parts.push('--remove-local-state');
  }
  return parts.join(' ');
}

export function buildRehearsalSeedResumeCommand(params: {
  seedTag: string;
  count: number;
  ownerCount: number;
  seedEpochs: number;
  writersFile?: string;
  defaultWritersFile?: string;
  workers?: number;
  chainConcurrency?: number;
  metadataThreads?: number;
  stateDir: string;
  defaultStateDir?: string;
  allowRehearsalDb?: boolean;
  envFiles?: string[];
  noEnvFiles?: boolean;
}): string {
  const parts = [
    'npm --prefix tools/renewal start -- rehearsal-seed',
    '--seed-tag', shellQuote(params.seedTag),
    '--count', String(params.count),
    '--owner-count', String(params.ownerCount),
    '--seed-epochs', String(params.seedEpochs),
  ];
  if (params.writersFile && !isSamePath(params.writersFile, params.defaultWritersFile)) {
    parts.push('--writers-file', shellQuote(params.writersFile));
  }
  if (params.workers !== undefined && params.workers !== 16) {
    parts.push('--workers', String(params.workers));
  }
  if (params.chainConcurrency !== undefined && params.chainConcurrency !== 16) {
    parts.push('--chain-concurrency', String(params.chainConcurrency));
  }
  if (params.metadataThreads !== undefined && params.metadataThreads !== 8) {
    parts.push('--metadata-threads', String(params.metadataThreads));
  }
  if (!isSamePath(params.stateDir, params.defaultStateDir)) {
    parts.push('--state-dir', shellQuote(params.stateDir));
  }
  if (params.allowRehearsalDb) {
    parts.push('--allow-rehearsal-db');
  }
  for (const envFile of params.envFiles ?? []) {
    parts.push('--env-file', shellQuote(envFile));
  }
  if (params.noEnvFiles) {
    parts.push('--no-env-files');
  }
  return parts.join(' ');
}
