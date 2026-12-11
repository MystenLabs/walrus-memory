import path from 'node:path';
import { parseArgs } from 'node:util';

export type CliMode = 'plan' | 'run' | 'verify' | 'status' | 'e2e' | 'e2e-cleanup' | 'rehearsal-seed';

export const CLI_MODES: readonly CliMode[] = [
  'plan',
  'run',
  'verify',
  'status',
  'e2e',
  'e2e-cleanup',
  'rehearsal-seed',
];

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

export function parseOptionalNonNegInt(raw: string | undefined, label: string): number | null {
  if (raw === undefined) return null;
  const trimmed = raw.trim();
  if (!trimmed || !/^\d+$/.test(trimmed)) {
    throw new Error(`${label} must be a non-negative integer, got ${JSON.stringify(raw)}`);
  }
  const n = Number(trimmed);
  if (!Number.isInteger(n) || n < 0) {
    throw new Error(`${label} must be a non-negative integer, got ${JSON.stringify(raw)}`);
  }
  return n;
}

const SHARED_INTERACTIVE_OPTIONS: readonly CliOptionDef[] = [
  { name: 'interactive', short: 'i', type: 'boolean', default: false, description: 'Launch interactive setup wizard for this mode' },
  { name: 'ci', type: 'boolean', default: false, description: 'Force non-interactive execution using flags, env vars, and defaults' },
  { name: 'help', short: 'h', type: 'boolean', default: false, description: 'Show grouped help for this mode' },
];

const COHORT_OPTIONS: readonly CliOptionDef[] = [
  { name: 'network', type: 'string', default: 'testnet', valueHint: '<testnet|mainnet>', description: 'Target network (default: testnet)' },
  { name: 'mode', type: 'string', default: 'blob', valueHint: '<blob|account>', description: 'Execution unit: blob pipeline or account-by-account (default: blob)' },
  { name: 'count', type: 'string', valueHint: '<N>', description: 'Max unique blobs (blob mode) or eligible accounts (account mode) (default: 100)' },
  { name: 'renewal-epochs', type: 'string', valueHint: '<N>', description: 'Target Walrus storage epochs (default: 15 mainnet, 5 testnet; max 53)' },
  { name: 'max-end-epoch', type: 'string', valueHint: '<N>', description: 'Only renew blobs expiring on or before Walrus epoch N' },
  { name: 'owner', type: 'string', multiple: true, valueHint: '<0x...>', description: 'Repeatable Sui owner address filter (only renew listed owners)' },
  { name: 'owners-file', type: 'string', valueHint: '<path>', description: 'JSON array or newline-delimited list of target Sui owner addresses' },
  { name: 'opt-out-file', type: 'string', valueHint: '<path>', description: 'JSON array or newline-delimited list of opted-out Sui owner addresses' },
];

const WRITER_OPTIONS: readonly CliOptionDef[] = [
  { name: 'writers-file', type: 'string', valueHint: '<path>', description: 'Public writers JSON array of { fundingAlias, fundingPublicKey, fundingAddress? }' },
  { name: 'funding-alias', type: 'string', multiple: true, valueHint: '<alias>', description: 'Repeatable Sui keystore alias paired with --funding-public-key' },
  { name: 'funding-public-key', type: 'string', multiple: true, valueHint: '<b64>', description: 'Repeatable canonical 33-byte flagged Ed25519 public key' },
  { name: 'allow-single-writer', type: 'boolean', default: false, description: 'Allow a single writer wallet (live runs normally require >= 2)' },
];

const FULL_ENDPOINT_OPTIONS: readonly CliOptionDef[] = [
  { name: 'relayer-url', type: 'string', valueHint: '<url>', description: 'Override MemWal relayer base URL (default per --network)' },
  { name: 'sui-grpc-url', type: 'string', valueHint: '<url>', description: 'Override Sui gRPC fullnode URL' },
  { name: 'sui-graphql-url', type: 'string', valueHint: '<url>', description: 'Override Sui archival GraphQL URL' },
  { name: 'walrus-package-id', type: 'string', valueHint: '<0x...>', description: 'Override Walrus Move package ID' },
  { name: 'wal-coin-type', type: 'string', valueHint: '<type>', description: 'Override WAL coin Move type' },
  { name: 'relay-url', type: 'string', valueHint: '<url>', description: 'Override Walrus upload relay URL' },
  { name: 'walrus-aggregator-url', type: 'string', valueHint: '<url>', description: 'Override Walrus aggregator URL' },
];

const VERIFY_ENDPOINT_OPTIONS: readonly CliOptionDef[] = [
  { name: 'sui-grpc-url', type: 'string', valueHint: '<url>', description: 'Override Sui gRPC fullnode URL' },
  { name: 'sui-graphql-url', type: 'string', valueHint: '<url>', description: 'Override Sui archival GraphQL URL' },
  { name: 'walrus-package-id', type: 'string', valueHint: '<0x...>', description: 'Override Walrus Move package ID' },
  { name: 'wal-coin-type', type: 'string', valueHint: '<type>', description: 'Override WAL coin Move type' },
  { name: 'walrus-aggregator-url', type: 'string', valueHint: '<url>', description: 'Override Walrus aggregator URL' },
];

export const CLI_MODE_SPECS: Readonly<Record<CliMode, CliModeSpec>> = {
  plan: {
    id: 'plan',
    emoji: '📋',
    title: 'Plan (read-only)',
    summary: 'Read-only cohort scan, skip breakdown, live Walrus WAL cost, SUI estimate, and ETA',
    description:
      'Performs a read-only dry-run audit of the renewal cohort before spending any WAL or SUI. It scans Postgres vector_entries, excludes tombstones, pending deletes, opted-out owners, and previously renewed items, and resolves authoritative on-chain leases via Sui gRPC and archival GraphQL provenance against the relayer trustedBlobUploaderAddresses.\n\n' +
      '--mode blob caps at --count unique blobs; --mode account caps at --count eligible accounts. Each blob is priced against live Walrus storage cost to estimate WAL, SUI, skips, and ETA without mutating SQLite or Postgres.',
    usage: 'npm --prefix tools/renewal start -- plan [options]',
    envNotes: [
      'DATABASE_URL              Direct Postgres URL (required; never written to disk)',
      'MEMWAL_RENEWAL_STATE_DIR  Local SQLite directory (default: .local/renewal/state)',
      'Logs: .local/renewal/plan-<id>.log (or <state-dir>/plan-<id>.log for custom --state-dir)',
      'MEMWAL_SERVER_URL, SUI_GRPC_URL, SUI_GRAPHQL_URL, WALRUS_AGGREGATOR_URL, WALRUS_RELAY_URL',
    ],
    interruptNote: 'Read-only; safe to interrupt with Ctrl-C anytime (saves partial scan log to .local/renewal/plan-<id>.log).',
    optionGroups: [
      { title: 'Target & Cohort', options: COHORT_OPTIONS },
      { title: 'Writers', options: WRITER_OPTIONS },
      {
        title: 'Concurrency',
        options: [
          { name: 'workers', type: 'string', valueHint: '<1..64>', description: 'Concurrent scan workers (default: 8)' },
          { name: 'chain-concurrency', type: 'string', valueHint: '<1..32>', description: 'Concurrent Sui RPC reads (default: 4)' },
        ],
      },
      {
        title: 'Environment & Safety',
        options: [
          { name: 'state-dir', type: 'string', valueHint: '<dir>', description: 'Local SQLite directory read for prior-renewal dedup (default: .local/renewal/state)' },
          { name: 'env-file', type: 'string', multiple: true, valueHint: '<path>', description: 'Load explicit .env file(s) before resolving env vars (fails closed if missing)' },
          { name: 'no-env-files', type: 'boolean', default: false, description: 'Disable implicit testnet repo .env auto-loading' },
          { name: 'allow-production', type: 'boolean', default: false, description: 'Required for any non-localhost DATABASE_URL host' },
          { name: 'skip-provenance-check', type: 'boolean', default: false, description: 'Skip relayer/GraphQL provenance check (testnet only)' },
        ],
      },
      { title: 'Endpoint Overrides', options: FULL_ENDPOINT_OPTIONS },
      { title: 'Interaction', options: SHARED_INTERACTIVE_OPTIONS },
    ],
  },

  run: {
    id: 'run',
    emoji: '🚀',
    title: 'Run (execute / resume)',
    summary: 'Preflight, reconcile, renew blobs/accounts, verify on-chain + DB, and write report (--execute required)',
    description:
      'Executes or resumes a crash-safe Walrus Blob renewal campaign (--execute required) without re-encrypting user ciphertext. Startup acquires local run.lock and a Postgres session advisory lock, verifies Sui active-env and relayer uploader provenance, and reconciles any pendingPrepared transactions with zero double-spend.\n\n' +
      'Memories migrate blob-by-blob (--mode blob) or account-by-account (--mode account), journaling every checkpoint to SQLite and monotonically advancing vector_entries.end_epoch and expires_at, then automatically auditing Postgres and Sui and writing report.json. Safe to interrupt anytime with Ctrl-C and resume.',
    usage: 'npm --prefix tools/renewal start -- run [options] --execute',
    envNotes: [
      'DATABASE_URL              Direct (non-pooler) Postgres URL (required; never written to disk)',
      'MEMWAL_RENEWAL_STATE_DIR  Local SQLite & scratch directory (default: .local/renewal/state)',
      'Logs: .local/renewal/run-<runId>.log (or <state-dir>/run-<runId>.log for custom --state-dir)',
      'MEMWAL_SERVER_URL, SUI_GRPC_URL, SUI_GRAPHQL_URL, WALRUS_AGGREGATOR_URL, WALRUS_RELAY_URL',
    ],
    interruptNote: 'Safe to interrupt with Ctrl-C anytime; re-run without --new-run (or with --run-id) to resume with zero double-spend.',
    optionGroups: [
      {
        title: 'Execution & Resume',
        options: [
          { name: 'execute', type: 'boolean', default: false, description: 'Required to submit Sui transactions or mutate vector_entries' },
          { name: 'run-id', type: 'string', valueHint: '<id>', description: 'Resume an exact run ID (cannot be combined with --new-run)' },
          { name: 'new-run', type: 'boolean', default: false, description: 'Start a fresh run ID instead of resuming the latest incomplete run' },
          { name: 'allow-production', type: 'boolean', default: false, description: 'Required for any non-localhost DATABASE_URL host' },
          { name: 'no-advisory-lock', type: 'boolean', default: false, description: 'Disable Postgres session advisory lock (default: enabled)' },
          { name: 'skip-provenance-check', type: 'boolean', default: false, description: 'Skip relayer/GraphQL provenance check (testnet only)' },
        ],
      },
      { title: 'Target & Cohort', options: COHORT_OPTIONS },
      { title: 'Writers', options: WRITER_OPTIONS },
      {
        title: 'Performance',
        options: [
          { name: 'workers', type: 'string', valueHint: '<1..64>', description: 'Concurrent memory & staging workers (default: 8)' },
          { name: 'chain-concurrency', type: 'string', valueHint: '<1..32>', description: 'Concurrent Sui transactions (default: 4)' },
          { name: 'metadata-threads', type: 'string', valueHint: '<1..16>', description: 'WASM metadata worker threads (default: 4)' },
          { name: 'verify-concurrency', type: 'string', valueHint: '<1..32>', description: 'Post-run on-chain audit workers (default: min(16, max(4, workers)))' },
          { name: 'max-per-minute', type: 'string', valueHint: '<N>', description: 'Optional rate limit on chain transactions per minute' },
        ],
      },
      {
        title: 'Environment & State',
        options: [
          { name: 'state-dir', type: 'string', valueHint: '<dir>', description: 'Local SQLite & scratch directory (default: .local/renewal/state)' },
          { name: 'env-file', type: 'string', multiple: true, valueHint: '<path>', description: 'Load explicit .env file(s) before resolving env vars (fails closed if missing)' },
          { name: 'no-env-files', type: 'boolean', default: false, description: 'Disable implicit testnet repo .env auto-loading' },
        ],
      },
      { title: 'Endpoint Overrides', options: FULL_ENDPOINT_OPTIONS },
      { title: 'Interaction', options: SHARED_INTERACTIVE_OPTIONS },
    ],
  },

  verify: {
    id: 'verify',
    emoji: '🔍',
    title: 'Verify (audit existing run)',
    summary: 'Re-run live Postgres, Sui on-chain Blob + metadata, and multi-writer cost verification for --run-id',
    description:
      'Re-runs the read-only post-run audit for an existing --run-id in local SQLite without mutating Postgres, submitting transactions, or holding locks. It checks pipelineCompleted, confirms zero pending, failed-after-payment, or incomplete account rows, and validates every migrated memory across Postgres and Sui.\n\n' +
      'It confirms owner and blob_id stayed intact and end_epoch and expires_at updated monotonically in Postgres, batch-audits each minted Walrus Blob object and its metadata attributes on chain, writes refreshed report.json and skips.json, and exits non-zero on failure.',
    usage: 'npm --prefix tools/renewal start -- verify --run-id <RUN_ID> [options]',
    envNotes: [
      'DATABASE_URL              Direct Postgres URL (required)',
      'MEMWAL_RENEWAL_STATE_DIR  Local SQLite directory (default: .local/renewal/state)',
      'Logs: .local/renewal/verify-<runId>.log (or <state-dir>/verify-<runId>.log for custom --state-dir)',
    ],
    interruptNote: 'Read-only audit; safe to interrupt with Ctrl-C anytime (saves log to .local/renewal/verify-<runId>.log).',
    optionGroups: [
      {
        title: 'Run Target',
        options: [
          { name: 'network', type: 'string', default: 'testnet', valueHint: '<testnet|mainnet>', description: 'Target network (default: testnet)' },
          { name: 'run-id', type: 'string', valueHint: '<id>', description: 'Run ID to verify (required)' },
          { name: 'state-dir', type: 'string', valueHint: '<dir>', description: 'Local SQLite directory (default: .local/renewal/state)' },
        ],
      },
      {
        title: 'Audit',
        options: [
          { name: 'verify-concurrency', type: 'string', valueHint: '<1..32>', description: 'Concurrent on-chain audit workers (default: 8)' },
        ],
      },
      {
        title: 'Environment & Safety',
        options: [
          { name: 'allow-production', type: 'boolean', default: false, description: 'Required for any non-localhost DATABASE_URL host' },
          { name: 'env-file', type: 'string', multiple: true, valueHint: '<path>', description: 'Load explicit .env file(s) before resolving env vars (fails closed if missing)' },
          { name: 'no-env-files', type: 'boolean', default: false, description: 'Disable implicit testnet repo .env auto-loading' },
        ],
      },
      { title: 'Endpoint Overrides', options: VERIFY_ENDPOINT_OPTIONS },
      { title: 'Interaction', options: SHARED_INTERACTIVE_OPTIONS },
    ],
  },

  status: {
    id: 'status',
    emoji: '📊',
    title: 'Status (local SQLite)',
    summary: 'Print local SQLite run progress and skip summary without touching Postgres or Sui',
    description:
      'Provides a fast, completely offline view of local renewal progress in renewal.sqlite without touching Postgres, Sui RPC, or Walrus. Because it opens SQLite read-only, you can run it from a second terminal alongside an active run without lock contention.\n\n' +
      'Shows the latest run for --network (or a specific --run-id): mode, status (RUNNING, COMPLETE, or STOPPED MIDWAY), migrated/skipped/pending/failed counts, pendingPrepared TXs, account completion or owners touched, phase timings, skips, and writer SUI/WAL spend.',
    usage: 'npm --prefix tools/renewal start -- status [options]',
    envNotes: [
      'MEMWAL_RENEWAL_STATE_DIR  Local SQLite directory (default: .local/renewal/state)',
    ],
    interruptNote: 'Offline read-only inspection.',
    optionGroups: [
      {
        title: 'Target',
        options: [
          { name: 'network', type: 'string', default: 'testnet', valueHint: '<testnet|mainnet>', description: 'Target network (default: testnet)' },
          { name: 'run-id', type: 'string', valueHint: '<id>', description: 'Specific run ID (defaults to latest run for --network)' },
          { name: 'state-dir', type: 'string', valueHint: '<dir>', description: 'Local SQLite directory (default: .local/renewal/state)' },
          { name: 'env-file', type: 'string', multiple: true, valueHint: '<path>', description: 'Load explicit .env file(s) before resolving env vars (fails closed if missing)' },
          { name: 'no-env-files', type: 'boolean', default: false, description: 'Disable implicit testnet repo .env auto-loading' },
        ],
      },
      { title: 'Interaction', options: SHARED_INTERACTIVE_OPTIONS },
    ],
  },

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
      { title: 'Interaction', options: SHARED_INTERACTIVE_OPTIONS },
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

export function formatMainUsage(): string {
  const modeLines = CLI_MODES.map((id) => {
    const spec = CLI_MODE_SPECS[id];
    return `  ${id.padEnd(16)} ${spec.summary}`;
  });
  return [
    'Usage: npm --prefix tools/renewal start -- [mode] [options]',
    '   or: npm start -- [mode] [options]  (from tools/renewal/)',
    '',
    'Interactive mode:',
    '  Run `npm start` (or `npm --prefix tools/renewal start`) on a TTY to select a mode first,',
    '  read what that mode does, and review/enter only the options relevant to that mode.',
    '',
    'Modes:',
    ...modeLines,
    '',
    'Mode-specific grouped options:',
    '  npm --prefix tools/renewal start -- <mode> --help',
  ].join('\n');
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

export interface EndpointOverrideCommandParams {
  relayerUrl?: string;
  suiGrpcUrl?: string;
  suiGraphqlUrl?: string;
  walrusPackageId?: string;
  walCoinType?: string;
  relayUrl?: string;
  walrusAggregatorUrl?: string;
}

function appendFundingKeyPairArgs(
  parts: string[],
  fundingAliases?: string[],
  fundingPublicKeys?: string[],
): void {
  if (!fundingAliases || !fundingPublicKeys) return;
  const count = Math.min(fundingAliases.length, fundingPublicKeys.length);
  for (let i = 0; i < count; i++) {
    parts.push('--funding-alias', shellQuote(fundingAliases[i]));
    parts.push('--funding-public-key', shellQuote(fundingPublicKeys[i]));
  }
}

function appendEndpointOverrideArgs(parts: string[], params: EndpointOverrideCommandParams): void {
  if (params.relayerUrl) parts.push('--relayer-url', shellQuote(params.relayerUrl));
  if (params.suiGrpcUrl) parts.push('--sui-grpc-url', shellQuote(params.suiGrpcUrl));
  if (params.suiGraphqlUrl) parts.push('--sui-graphql-url', shellQuote(params.suiGraphqlUrl));
  if (params.walrusPackageId) parts.push('--walrus-package-id', shellQuote(params.walrusPackageId));
  if (params.walCoinType) parts.push('--wal-coin-type', shellQuote(params.walCoinType));
  if (params.relayUrl) parts.push('--relay-url', shellQuote(params.relayUrl));
  if (params.walrusAggregatorUrl) {
    parts.push('--walrus-aggregator-url', shellQuote(params.walrusAggregatorUrl));
  }
}

export function buildPlanRetryCommand(params: {
  network: 'mainnet' | 'testnet';
  mode: 'blob' | 'account';
  count: number;
  renewalEpochs: number;
  maxEndEpoch: number | null;
  workers?: number;
  chainConcurrency?: number;
  stateDir?: string;
  defaultStateDir?: string;
  writersFile?: string;
  defaultWritersFile?: string;
  fundingAliases?: string[];
  fundingPublicKeys?: string[];
  owners?: string[];
  ownersFile?: string;
  optOutFile?: string;
  envFiles?: string[];
  noEnvFiles?: boolean;
  allowProduction?: boolean;
  allowSingleWriter?: boolean;
  skipProvenanceCheck?: boolean;
} & EndpointOverrideCommandParams): string {
  const parts = [
    'npm --prefix tools/renewal start -- plan --ci',
    '--network', params.network,
    '--mode', params.mode,
    '--count', String(params.count),
    '--renewal-epochs', String(params.renewalEpochs),
  ];
  if (params.maxEndEpoch !== null) {
    parts.push('--max-end-epoch', String(params.maxEndEpoch));
  }
  if (params.writersFile) {
    if (!isSamePath(params.writersFile, params.defaultWritersFile)) {
      parts.push('--writers-file', shellQuote(params.writersFile));
    }
  } else {
    appendFundingKeyPairArgs(parts, params.fundingAliases, params.fundingPublicKeys);
  }
  for (const owner of params.owners ?? []) {
    parts.push('--owner', shellQuote(owner));
  }
  if (params.ownersFile) {
    parts.push('--owners-file', shellQuote(params.ownersFile));
  }
  if (params.optOutFile) {
    parts.push('--opt-out-file', shellQuote(params.optOutFile));
  }
  if (params.workers !== undefined && params.workers !== 8) {
    parts.push('--workers', String(params.workers));
  }
  if (params.chainConcurrency !== undefined && params.chainConcurrency !== 4) {
    parts.push('--chain-concurrency', String(params.chainConcurrency));
  }
  if (params.stateDir && !isSamePath(params.stateDir, params.defaultStateDir)) {
    parts.push('--state-dir', shellQuote(params.stateDir));
  }
  for (const envFile of params.envFiles ?? []) {
    parts.push('--env-file', shellQuote(envFile));
  }
  if (params.noEnvFiles) {
    parts.push('--no-env-files');
  }
  if (params.allowProduction) {
    parts.push('--allow-production');
  }
  if (params.allowSingleWriter) {
    parts.push('--allow-single-writer');
  }
  if (params.skipProvenanceCheck) {
    parts.push('--skip-provenance-check');
  }
  appendEndpointOverrideArgs(parts, params);
  return parts.join(' ');
}

export function buildVerifyRetryCommand(params: {
  network: 'mainnet' | 'testnet';
  runId: string;
  verifyConcurrency?: number;
  stateDir?: string;
  defaultStateDir?: string;
  envFiles?: string[];
  noEnvFiles?: boolean;
  allowProduction?: boolean;
  suiGrpcUrl?: string;
  suiGraphqlUrl?: string;
  walrusPackageId?: string;
  walCoinType?: string;
  walrusAggregatorUrl?: string;
}): string {
  const parts = [
    'npm --prefix tools/renewal start -- verify --ci',
    '--network', params.network,
    '--run-id', shellQuote(params.runId),
  ];
  if (params.verifyConcurrency !== undefined && params.verifyConcurrency !== 8) {
    parts.push('--verify-concurrency', String(params.verifyConcurrency));
  }
  if (params.stateDir && !isSamePath(params.stateDir, params.defaultStateDir)) {
    parts.push('--state-dir', shellQuote(params.stateDir));
  }
  for (const envFile of params.envFiles ?? []) {
    parts.push('--env-file', shellQuote(envFile));
  }
  if (params.noEnvFiles) {
    parts.push('--no-env-files');
  }
  if (params.allowProduction) {
    parts.push('--allow-production');
  }
  appendEndpointOverrideArgs(parts, params);
  return parts.join(' ');
}

export function buildRenewalResumeCommand(params: {
  network: 'mainnet' | 'testnet';
  mode: 'blob' | 'account';
  count: number;
  renewalEpochs: number;
  maxEndEpoch: number | null;
  runId: string;
  stateDir: string;
  defaultStateDir?: string;
  writersFile?: string;
  defaultWritersFile?: string;
  fundingAliases?: string[];
  fundingPublicKeys?: string[];
  owners?: string[];
  ownersFile?: string;
  optOutFile?: string;
  workers?: number;
  chainConcurrency?: number;
  metadataThreads?: number;
  verifyConcurrency?: number;
  maxPerMinute?: number;
  envFiles?: string[];
  noEnvFiles?: boolean;
  allowProduction?: boolean;
  allowSingleWriter?: boolean;
  useAdvisoryLock?: boolean;
  skipProvenanceCheck?: boolean;
} & EndpointOverrideCommandParams): string {
  const parts = [
    'npm --prefix tools/renewal start -- run --ci',
    '--network', params.network,
    '--mode', params.mode,
    '--count', String(params.count),
    '--renewal-epochs', String(params.renewalEpochs),
  ];
  if (params.maxEndEpoch !== null) {
    parts.push('--max-end-epoch', String(params.maxEndEpoch));
  }
  if (params.writersFile) {
    if (!isSamePath(params.writersFile, params.defaultWritersFile)) {
      parts.push('--writers-file', shellQuote(params.writersFile));
    }
  } else {
    appendFundingKeyPairArgs(parts, params.fundingAliases, params.fundingPublicKeys);
  }
  for (const owner of params.owners ?? []) {
    parts.push('--owner', shellQuote(owner));
  }
  if (params.ownersFile) {
    parts.push('--owners-file', shellQuote(params.ownersFile));
  }
  if (params.optOutFile) {
    parts.push('--opt-out-file', shellQuote(params.optOutFile));
  }
  if (params.workers !== undefined && params.workers !== 8) {
    parts.push('--workers', String(params.workers));
  }
  if (params.chainConcurrency !== undefined && params.chainConcurrency !== 4) {
    parts.push('--chain-concurrency', String(params.chainConcurrency));
  }
  if (params.metadataThreads !== undefined && params.metadataThreads !== 4) {
    parts.push('--metadata-threads', String(params.metadataThreads));
  }
  if (params.verifyConcurrency !== undefined && params.verifyConcurrency !== 8) {
    parts.push('--verify-concurrency', String(params.verifyConcurrency));
  }
  if (params.maxPerMinute !== undefined) {
    parts.push('--max-per-minute', String(params.maxPerMinute));
  }
  if (!isSamePath(params.stateDir, params.defaultStateDir)) {
    parts.push('--state-dir', shellQuote(params.stateDir));
  }
  parts.push('--run-id', shellQuote(params.runId));
  for (const envFile of params.envFiles ?? []) {
    parts.push('--env-file', shellQuote(envFile));
  }
  if (params.noEnvFiles) {
    parts.push('--no-env-files');
  }
  if (params.allowProduction) {
    parts.push('--allow-production');
  }
  if (params.allowSingleWriter) {
    parts.push('--allow-single-writer');
  }
  if (params.useAdvisoryLock === false) {
    parts.push('--no-advisory-lock');
  }
  if (params.skipProvenanceCheck) {
    parts.push('--skip-provenance-check');
  }
  appendEndpointOverrideArgs(parts, params);
  parts.push('--execute');
  return parts.join(' ');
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
  suiGrpcUrl?: string;
  relayUrl?: string;
}): string {
  const parts = [
    'npm --prefix tools/renewal start -- rehearsal-seed --ci',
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
  if (params.suiGrpcUrl) {
    parts.push('--sui-grpc-url', shellQuote(params.suiGrpcUrl));
  }
  if (params.relayUrl) {
    parts.push('--relay-url', shellQuote(params.relayUrl));
  }
  return parts.join(' ');
}
