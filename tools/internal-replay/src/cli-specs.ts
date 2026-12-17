import {
  formatMainUsage,
  formatModeUsage,
  type CliModeSpec,
  type CliOptionDef,
} from '@memwal/tools-shared/cli';
import {
  DEFAULT_CREATED_FROM,
  DEFAULT_CREATED_TO,
  DEFAULT_ERROR_SUBSTRING,
  DEFAULT_KILLED_FROM,
  DEFAULT_KILLED_TO,
  DEFAULT_MAX_ATTEMPTS,
  DEFAULT_REPLAY_TAG,
  DEFAULT_WALLET_POOL_SIZE,
  type EmitSqlKind,
  type ReplayCliMode,
} from './types.js';

export const REPLAY_BIN_PREFIX = 'pnpm -s --filter @memwal/internal-replay start';
export const REPLAY_CLI_MODES: readonly ReplayCliMode[] = ['audit', 'run', 'verify', 'emit-sql'];
export const EMIT_SQL_KINDS: readonly EmitSqlKind[] = [
  'audit',
  'seal-inputs',
  'eligible',
  'batch',
  'verify',
  'window-summary',
];

const WINDOW_OPTIONS: readonly CliOptionDef[] = [
  { name: 'created-from', type: 'string', valueHint: '<iso>', description: `Outage window start (default: ${DEFAULT_CREATED_FROM})` },
  { name: 'created-to', type: 'string', valueHint: '<iso>', description: `Outage window end (default: ${DEFAULT_CREATED_TO})` },
  { name: 'killed-from', type: 'string', valueHint: '<iso>', description: `Killed apalis window start (default: ${DEFAULT_KILLED_FROM})` },
  { name: 'killed-to', type: 'string', valueHint: '<iso>', description: `Killed apalis window end (default: ${DEFAULT_KILLED_TO})` },
  { name: 'error-substring', type: 'string', valueHint: '<text>', description: `Required literal error_msg substring (non-empty; default: ${DEFAULT_ERROR_SUBSTRING})` },
  { name: 'exclude-ids', type: 'string', multiple: true, valueHint: '<id,...>', description: 'Comma-separated remember_job_id values to exclude' },
  { name: 'exclude-owners', type: 'string', multiple: true, valueHint: '<0x...>', description: 'Comma-separated Sui owner addresses to exclude' },
  { name: 'exclude-accounts', type: 'string', multiple: true, valueHint: '<0x...>', description: 'Comma-separated MemWal account object IDs to exclude' },
];

const DB_AND_NETWORK_OPTIONS: readonly CliOptionDef[] = [
  { name: 'network', type: 'string', default: 'mainnet', valueHint: '<mainnet|testnet>', description: 'Target Sui network (default: mainnet)' },
  { name: 'sui-graphql-url', type: 'string', valueHint: '<url>', description: 'Public Sui GraphQL URL override (use SUI_GRAPHQL_URL env var for private/credential-bearing endpoints)' },
  { name: 'expected-db-identity', type: 'string', valueHint: '<uri>', description: 'Require resolved non-secret DB identity (postgresql://host:port/db) to match before connecting' },
  { name: 'allow-production', type: 'boolean', default: false, description: 'Required to connect to a non-localhost Postgres host' },
  { name: 'env-file', type: 'string', multiple: true, valueHint: '<path>', description: 'Load env vars from file (fails closed if missing; shell env wins)' },
  { name: 'no-env-files', type: 'boolean', default: false, description: 'Disable implicit testnet .env auto-loading' },
];

const OUTPUT_AND_UX_OPTIONS: readonly CliOptionDef[] = [
  { name: 'format', type: 'string', default: 'auto', valueHint: '<auto|pretty|json>', description: 'Output format: auto (TTY pretty / piped JSONL), pretty, or json' },
  { name: 'state-dir', type: 'string', valueHint: '<dir>', description: 'Override log output directory (default: .local/replay)' },
  { name: 'interactive', short: 'i', type: 'boolean', default: false, description: 'Launch interactive setup wizard for this mode' },
  { name: 'ci', type: 'boolean', default: false, description: 'Disable interactive prompts (non-interactive CI/script mode)' },
  { name: 'help', short: 'h', type: 'boolean', default: false, description: 'Show grouped help for this mode' },
];

const BATCH_OPTIONS: readonly CliOptionDef[] = [
  { name: 'tag', type: 'string', default: DEFAULT_REPLAY_TAG, valueHint: '<tag>', description: `Deterministic ULID replay tag (default: ${DEFAULT_REPLAY_TAG})` },
  { name: 'ids', type: 'string', multiple: true, valueHint: '<id,...>', description: 'Explicit comma-separated remember_job_id values' },
  { name: 'ids-file', type: 'string', valueHint: '<path>', description: 'JSON array or newline-delimited list of remember_job_id values' },
  { name: 'canary', type: 'string', valueHint: '<N>', description: 'Select N diverse canary jobs (claim-token + tokenless /api/analyze)' },
  { name: 'batch-size', type: 'string', valueHint: '<N>', description: 'Jobs per paced batch (default: 10)' },
  { name: 'wallet-pool-size', type: 'string', valueHint: '<N>', description: `Relayer wallet pool size for round-robin assignment (default: ${DEFAULT_WALLET_POOL_SIZE})` },
  { name: 'start-wallet-index', type: 'string', valueHint: '<N>', description: 'Initial wallet index cursor (default: 0)' },
  { name: 'max-attempts', type: 'string', valueHint: '<N>', description: `apalis.jobs max_attempts (default: ${DEFAULT_MAX_ATTEMPTS})` },
  { name: 'poll-interval-secs', type: 'string', valueHint: '<N>', description: 'Seconds between batch verification polls (default: 5)' },
  { name: 'batch-timeout-secs', type: 'string', valueHint: '<N>', description: 'Max seconds to wait for a batch to settle (default: 300)' },
];

export const REPLAY_MODE_SPECS: Readonly<Record<ReplayCliMode, CliModeSpec<ReplayCliMode>>> = {
  audit: {
    id: 'audit',
    emoji: '🔍',
    title: 'Preflight Audit',
    summary: 'Read-only outage audit, owner quota projection, and on-chain SEAL check',
    description:
      'Runs read-only SQL checks on the failed remember_jobs window, verifies owner storage quotas, and queries Sui GraphQL multiGetObjects to fence rotated/inactive/quarantined SEAL accounts.',
    usage: 'audit [options]',
    envNotes: [
      'TOOLS_REPLAY_DATABASE_URL (inject via secret manager CLI such as op run / doppler run, or masked interactive prompt)',
      'SUI_GRAPHQL_URL (optional override)',
    ],
    interruptNote: 'Read-only; safe to Ctrl-C at any time with zero database writes.',
    optionGroups: [
      { title: 'Window & Filters', options: WINDOW_OPTIONS },
      { title: 'Database & Network', options: DB_AND_NETWORK_OPTIONS },
      { title: 'Output & UX', options: OUTPUT_AND_UX_OPTIONS },
    ],
  },
  run: {
    id: 'run',
    emoji: '🚀',
    title: 'Paced Replay',
    summary: 'Audit -> SEAL check -> paced replay batches (dry-run by default; --execute mutates)',
    description:
      'Runs preflight audit + on-chain SEAL check, then replays eligible jobs in paced batches across the relayer wallet pool. Defaults to dry-run preview; pass --execute to mutate Postgres under a session advisory lock.',
    usage: 'run [options]',
    envNotes: [
      'TOOLS_REPLAY_DATABASE_URL (direct non-pooler URL required for --execute; inject via secret manager CLI or masked prompt)',
      'SUI_GRAPHQL_URL (optional)',
    ],
    interruptNote: 'Ctrl-C stops new batch enqueues, finishes the current poll check, and releases the advisory lock.',
    optionGroups: [
      {
        title: 'Execution & Safety',
        options: [
          { name: 'execute', type: 'boolean', default: false, description: 'Mutate Postgres and enqueue apalis.jobs under a direct session advisory lock (default: dry-run preview)' },
          { name: 'dry-run', type: 'boolean', default: false, description: 'Explicit read-only dry-run preview (default when --execute omitted)' },
        ],
      },
      { title: 'Batching & Tagging', options: BATCH_OPTIONS },
      { title: 'Window & Filters', options: WINDOW_OPTIONS },
      { title: 'Database & Network', options: DB_AND_NETWORK_OPTIONS },
      { title: 'Output & UX', options: OUTPUT_AND_UX_OPTIONS },
    ],
  },
  verify: {
    id: 'verify',
    emoji: '✅',
    title: 'Verify Outcomes',
    summary: 'Verify full outage window outcomes, vector 1:1 parity, zero leaks, and untouched done rows',
    description:
      'Runs read-only verification across the full outage window (and optional explicit --ids batch) checking vector_entries parity, zero duplicate vectors, zero leaked storage_reservations, and untouched pre-replay done rows.',
    usage: 'verify [options]',
    envNotes: ['TOOLS_REPLAY_DATABASE_URL (inject via secret manager CLI such as op run / doppler run, or masked prompt)'],
    interruptNote: 'Read-only; safe to Ctrl-C at any time.',
    optionGroups: [
      {
        title: 'Target Selection',
        options: [
          { name: 'tag', type: 'string', default: DEFAULT_REPLAY_TAG, valueHint: '<tag>', description: `Replay ULID tag for optional batch lookup (default: ${DEFAULT_REPLAY_TAG})` },
          { name: 'ids', type: 'string', multiple: true, valueHint: '<id,...>', description: 'Optional comma-separated remember_job_id list to verify' },
          { name: 'ids-file', type: 'string', valueHint: '<path>', description: 'Optional JSON array or newline-delimited job IDs file' },
        ],
      },
      { title: 'Window & Filters', options: WINDOW_OPTIONS },
      { title: 'Database & Network', options: DB_AND_NETWORK_OPTIONS },
      { title: 'Output & UX', options: OUTPUT_AND_UX_OPTIONS },
    ],
  },
  'emit-sql': {
    id: 'emit-sql',
    emoji: '🧾',
    title: 'Emit SQL',
    summary: 'Print standalone replay/audit/verify SQL offline without connecting to Postgres',
    description:
      'Generates deterministic, safety-fenced SQL statements offline for runbooks and manual inspection without opening any database or network connection.',
    usage: 'emit-sql --kind <audit|seal-inputs|eligible|batch|verify|window-summary> [options]',
    envNotes: ['Offline mode; no TOOLS_REPLAY_DATABASE_URL or network credentials required.'],
    interruptNote: 'Offline pure stdout emitter.',
    optionGroups: [
      {
        title: 'SQL Generator',
        options: [
          { name: 'kind', type: 'string', default: 'audit', valueHint: '<kind>', description: 'SQL kind: audit, seal-inputs, eligible, batch, verify, window-summary' },
          { name: 'dry-run', type: 'boolean', default: false, description: 'Emit read-only dry-run preview SQL for --kind batch' },
          { name: 'as-json', type: 'boolean', default: false, description: 'Wrap final SELECT as json_agg(row_to_json(...))' },
        ],
      },
      { title: 'Batching & Tagging', options: BATCH_OPTIONS.slice(0, 7) },
      { title: 'Window & Filters', options: WINDOW_OPTIONS },
      { title: 'Output & UX', options: OUTPUT_AND_UX_OPTIONS.slice(2) },
    ],
  },
};

export function formatReplayMainUsage(): string {
  return formatMainUsage(REPLAY_BIN_PREFIX, REPLAY_CLI_MODES, REPLAY_MODE_SPECS, {
    modeColumnWidth: 12,
  });
}

export function formatReplayModeUsage(mode: ReplayCliMode): string {
  return formatModeUsage(REPLAY_MODE_SPECS[mode], REPLAY_BIN_PREFIX);
}
