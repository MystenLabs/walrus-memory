#!/usr/bin/env node
import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir } from 'node:fs/promises';
import path from 'node:path';
import type { Readable, Writable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import * as clack from '@clack/prompts';
import {
  parseOwnerAddresses,
  readRenewalProgress,
  resolveE2eDefaults,
} from '../src/env.js';
import { cleanError } from '../src/retry.js';
import {
  attachStderrInterceptor,
  E2eTerminalUi,
  formatDurationMs,
  renderTable,
  shortIdentifier,
  type E2eSummaryPhaseRow,
} from '../src/ui.js';
import { E2eMemWalClient } from './e2e/client.js';
import { runConcurrencyPhase } from './e2e/concurrency.js';
import {
  e2eNamespaces,
  runCleanupPhase,
  runExpiryVerifyPhase,
  runPreflightPhase,
  runSeedPhase,
  runStopResumePhase,
  type E2eLiveContext,
} from './e2e/phases.js';
import {
  assertSafeTestnetDatabaseUrl,
  assertSafeTestnetServerUrl,
  assertSafeTestnetTarget,
  E2eDb,
  extractDatabasePasswordTokens,
  scrubSecrets,
  validateStopAfterBounds,
} from './e2e/runner.js';

export type Phase = 'all' | 'preflight' | 'seed' | 'stop-resume' | 'concurrency' | 'expiry-verify' | 'cleanup';

const VALID_PHASES: readonly Phase[] = [
  'preflight',
  'all',
  'seed',
  'stop-resume',
  'concurrency',
  'expiry-verify',
  'cleanup',
];

const activeForbiddenTokens: string[] = [];

function parsePosInt(raw: string | undefined, fallback: number, label: string): number {
  if (!raw) return fallback;
  const n = Number(raw.trim());
  if (!Number.isInteger(n) || n < 1) throw new Error(`${label} must be a positive integer`);
  return n;
}

function sanitizeTagSegment(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9_-]/g, '_');
}

function deriveStopAfter(bulkCount: number): number {
  return Math.min(35, Math.max(1, Math.floor(bulkCount * 0.35)));
}

function formatSourceLabel(rawSource: string | undefined, anchorRoot: string | null): string {
  if (!rawSource) return 'missing';
  if (
    rawSource === 'shell env' ||
    rawSource === 'default' ||
    rawSource === 'generated' ||
    rawSource === 'interactive input' ||
    rawSource.startsWith('CLI ')
  ) {
    return rawSource;
  }
  if (anchorRoot) {
    const rel = path.relative(anchorRoot, rawSource);
    if (rel && !rel.startsWith('..')) return rel;
  }
  return rawSource;
}

export function maskDatabaseUrl(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    return u.hostname || '[invalid url]';
  } catch {
    return '[invalid url]';
  }
}

export function renderE2eReviewTable(cfg: ParsedE2eConfig): string {
  const reviewRows: string[][] = [
    ['Phase', cfg.phase, cfg.sources.phase],
    ['Owner(s)', cfg.owners.map((o) => shortIdentifier(o, 10, 6)).join(', '), cfg.sources.owners],
    ['Writers file', formatSourceLabel(cfg.writersFile, cfg.repoRoot), cfg.sources.writersFile],
    ['Run tag', cfg.runTag, cfg.sources.runTag],
    ['Relayer URL', cfg.serverUrl, cfg.sources.serverUrl],
    ['Database URL', maskDatabaseUrl(cfg.databaseUrl), cfg.sources.databaseUrl],
    ['Account ID', shortIdentifier(cfg.accountId, 10, 6), cfg.sources.accountId],
    ['Private Key', '[configured (hidden)]', cfg.sources.delegatePrivateKey],
    ['State Dir', formatSourceLabel(cfg.stateDir, cfg.repoRoot), 'default'],
    ['Log File', formatSourceLabel(cfg.logPath, cfg.repoRoot), 'default'],
  ];
  return renderTable('Review E2E Configuration', ['Parameter', 'Value', 'Source'], reviewRows);
}

function formatPhaseSummary(phase: string, result: Record<string, unknown>): string {
  switch (phase) {
    case 'preflight':
      return `relayer=${String(result.relayerVersion ?? 'ok')} · chain=${String(result.graphqlShortChainId ?? '?')} · writers=${String(result.writerCount ?? 0)} · trusted=${String(result.trustedUploaderCount ?? 0)}`;
    case 'seed': {
      const seeded = result.seeded as Record<string, unknown> | undefined;
      return `seeded bulk=${String(seeded?.bulk ?? 0)}`;
    }
    case 'stop-resume': {
      const mid = result.midCounts as Record<string, unknown> | undefined;
      const cost = result.costAudit as Record<string, unknown> | undefined;
      return `run=${shortIdentifier(String(result.runId ?? ''), 10, 6)} · midMigrated=${String(mid?.migrated ?? '?')} · SUI=${String(cost?.totalSui ?? '?')} · WAL=${String(cost?.totalWal ?? '?')}`;
    }
    case 'concurrency':
      return `recalls=${String(result.recallSamples ?? 0)} SDK / ${String(result.mcpRecallSamples ?? 0)} MCP`;
    case 'expiry-verify':
      return `checked=${String(result.checkedCount ?? 0)} · recalled=${String(result.recalledCount ?? 0)} · sweep=${formatDurationMs(Number(result.sweepWaitMs ?? 0))}`;
    case 'cleanup': {
      const deleted = result.deleted as Record<string, number> | undefined;
      const total = deleted ? Object.values(deleted).reduce((a, b) => a + b, 0) : 0;
      return `deleted=${total} across namespaces`;
    }
    default:
      return 'ok';
  }
}

function printUsage(): void {
  console.log(`Usage: npm --prefix tools/renewal run e2e:live -- [options]

Modes:
  (default)                          Interactive mode: review, enter, or confirm each parameter + source
  --ci                               Non-interactive mode: use CLI flags, env vars, and defaults directly

Options:
  --phase <preflight|all|seed|stop-resume|concurrency|expiry-verify|cleanup>  (default: preflight)
  --owner <0x...>                    E2E owner address (repeatable, max 2; default: E2E_OWNER_ADDRESSES)
  --writers-file <path>              Public writers JSON with >=2 testnet writers (default: .local/e2e-renewal/writers.testnet.json)
  --run-tag <tag>                    Namespace & log tag (reuse across seed -> expiry-verify; default: random 8-char hex)
  --bulk-count <N>                   Stop/resume bulk memory count (default: 100)
  --renewal-epochs <N>               Target testnet epochs (default: 6)
  --concurrency-max-per-minute <N>   Rate cap during concurrency phase (default: 30)
  --expiry-sweep-timeout-sec <N>     Max wait for 5-min relayer expiry sweep in expiry-verify (default: 420)
  --delete-old-blob                  Run walrus delete --object-id on 1 renewed short-lease blob
  --env-file <path>                  Load additional .env file(s) before resolving defaults (repeatable)

Defaults & outputs:
  State directory:  .local/e2e-renewal/state/<runTag>
  Saved log file:   .local/e2e-renewal/output-<runTag>.log (always saved, including errors/crashes)

Required env (auto-loaded from .env / .local/e2e-renewal/e2e-account.env when present):
  DATABASE_URL, MEMWAL_PRIVATE_KEY, MEMWAL_ACCOUNT_ID
Optional env:
  E2E_OWNER_ADDRESSES                Comma-separated owner addresses (max 2) when --owner is omitted
  MEMWAL_SERVER_URL                  Default: https://relayer.dev.memwal.ai
  MEMWAL_OWNER_BEARER_TOKEN
`);
}

export interface E2eParamSources {
  phase: string;
  owners: string;
  writersFile: string;
  runTag: string;
  serverUrl: string;
  databaseUrl: string;
  accountId: string;
  delegatePrivateKey: string;
  bulkCount: string;
  renewalEpochs: string;
  concurrencyMaxPerMinute: string;
  expirySweepTimeoutSec: string;
  deleteOldBlobCli: string;
}

export interface DraftE2eConfig {
  help: boolean;
  ci: boolean;
  phase: Phase;
  owners: string[];
  writersFile?: string;
  runTag: string;
  localE2eDir: string;
  repoRoot: string | null;
  defaultStateBaseDir: string;
  bulkCount: number;
  renewalEpochs: number;
  concurrencyMaxPerMinute: number;
  expirySweepTimeoutSec: number;
  deleteOldBlobCli: boolean;
  databaseUrl?: string;
  delegatePrivateKey?: string;
  accountId?: string;
  serverUrl: string;
  ownerBearerToken: string;
  loadedEnvFiles: string[];
  sources: E2eParamSources;
}

export interface ParsedE2eConfig {
  help: boolean;
  ci: boolean;
  phase: Phase;
  owners: string[];
  owner: string;
  optOutOwner?: string;
  writersFile: string;
  runTag: string;
  repoRoot: string | null;
  stateDir: string;
  logPath: string;
  bulkCount: number;
  stopAfter: number;
  renewalEpochs: number;
  concurrencyMaxPerMinute: number;
  expirySweepTimeoutSec: number;
  deleteOldBlobCli: boolean;
  databaseUrl: string;
  delegatePrivateKey: string;
  accountId: string;
  serverUrl: string;
  ownerBearerToken: string;
  loadedEnvFiles: string[];
  sources: E2eParamSources;
}

export function resolveE2eDraftConfig(
  argv: string[],
  options: { env?: NodeJS.ProcessEnv; startDirs?: string[] } = {},
): DraftE2eConfig {
  const { values } = parseArgs({
    args: argv,
    options: {
      ci: { type: 'boolean', default: false },
      phase: { type: 'string' },
      owner: { type: 'string', multiple: true },
      'writers-file': { type: 'string' },
      'run-tag': { type: 'string' },
      'bulk-count': { type: 'string' },
      'renewal-epochs': { type: 'string' },
      'concurrency-max-per-minute': { type: 'string' },
      'expiry-sweep-timeout-sec': { type: 'string' },
      'delete-old-blob': { type: 'boolean' },
      'env-file': { type: 'string', multiple: true },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });

  if (values.help) {
    return { help: true } as DraftE2eConfig;
  }

  const phase = (values.phase ?? 'preflight') as Phase;
  if (!VALID_PHASES.includes(phase)) {
    throw new Error(`Invalid --phase ${JSON.stringify(phase)}`);
  }

  const env = options.env ?? process.env;
  const defaults = resolveE2eDefaults({
    env,
    startDirs: options.startDirs,
    explicitEnvFiles: values['env-file'] ?? [],
  });
  const anchorRoot = defaults.repoRoot;

  const cliOwners = values.owner ?? [];
  const owners =
    cliOwners.length > 0
      ? parseOwnerAddresses(cliOwners, '--owner', 2)
      : defaults.defaultOwners;
  const ownersSource =
    cliOwners.length > 0
      ? 'CLI --owner'
      : defaults.defaultOwners.length > 0
        ? `env E2E_OWNER_ADDRESSES (${formatSourceLabel(defaults.envSources.E2E_OWNER_ADDRESSES, anchorRoot)})`
        : 'missing';

  const cliWriters = values['writers-file']?.trim();
  const rawWritersFile = cliWriters || defaults.defaultWritersFile;
  const writersSource = cliWriters
    ? 'CLI --writers-file'
    : defaults.defaultWritersFile
      ? formatSourceLabel(defaults.defaultWritersFile, anchorRoot)
      : 'missing';

  const bulkCount = parsePosInt(values['bulk-count'], 100, '--bulk-count');
  const renewalEpochs = parsePosInt(values['renewal-epochs'], 6, '--renewal-epochs');
  const concurrencyMaxPerMinute = parsePosInt(
    values['concurrency-max-per-minute'],
    30,
    '--concurrency-max-per-minute',
  );
  const expirySweepTimeoutSec = parsePosInt(
    values['expiry-sweep-timeout-sec'],
    420,
    '--expiry-sweep-timeout-sec',
  );

  const databaseUrl = env.DATABASE_URL?.trim() || undefined;
  const delegatePrivateKey = env.MEMWAL_PRIVATE_KEY?.trim() || undefined;
  const accountId = env.MEMWAL_ACCOUNT_ID?.trim() || undefined;
  const serverUrl = env.MEMWAL_SERVER_URL?.trim() || 'https://relayer.dev.memwal.ai';
  const cliRunTag = values['run-tag']?.trim();
  const runTag = cliRunTag || randomUUID().replaceAll('-', '').slice(0, 8);

  return {
    help: false,
    ci: Boolean(values.ci),
    phase,
    owners,
    writersFile: rawWritersFile ? path.resolve(rawWritersFile) : undefined,
    runTag,
    localE2eDir: defaults.localE2eDir,
    repoRoot: anchorRoot,
    defaultStateBaseDir: defaults.defaultStateBaseDir,
    bulkCount,
    renewalEpochs,
    concurrencyMaxPerMinute,
    expirySweepTimeoutSec,
    deleteOldBlobCli: Boolean(values['delete-old-blob']),
    databaseUrl,
    delegatePrivateKey,
    accountId,
    serverUrl,
    ownerBearerToken: env.MEMWAL_OWNER_BEARER_TOKEN?.trim() || '',
    loadedEnvFiles: defaults.loadedEnvFiles,
    sources: {
      phase: values.phase !== undefined ? 'CLI --phase' : 'default',
      owners: ownersSource,
      writersFile: writersSource,
      runTag: cliRunTag ? 'CLI --run-tag' : 'generated',
      serverUrl: env.MEMWAL_SERVER_URL?.trim()
        ? `env MEMWAL_SERVER_URL (${formatSourceLabel(defaults.envSources.MEMWAL_SERVER_URL, anchorRoot)})`
        : 'default',
      databaseUrl: databaseUrl
        ? `env DATABASE_URL (${formatSourceLabel(defaults.envSources.DATABASE_URL, anchorRoot)})`
        : 'missing',
      accountId: accountId
        ? `env MEMWAL_ACCOUNT_ID (${formatSourceLabel(defaults.envSources.MEMWAL_ACCOUNT_ID, anchorRoot)})`
        : 'missing',
      delegatePrivateKey: delegatePrivateKey
        ? `env MEMWAL_PRIVATE_KEY (${formatSourceLabel(defaults.envSources.MEMWAL_PRIVATE_KEY, anchorRoot)})`
        : 'missing',
      bulkCount: values['bulk-count'] !== undefined ? 'CLI --bulk-count' : 'default',
      renewalEpochs: values['renewal-epochs'] !== undefined ? 'CLI --renewal-epochs' : 'default',
      concurrencyMaxPerMinute:
        values['concurrency-max-per-minute'] !== undefined ? 'CLI --concurrency-max-per-minute' : 'default',
      expirySweepTimeoutSec:
        values['expiry-sweep-timeout-sec'] !== undefined ? 'CLI --expiry-sweep-timeout-sec' : 'default',
      deleteOldBlobCli: values['delete-old-blob'] !== undefined ? 'CLI --delete-old-blob' : 'default',
    },
  };
}

export function finalizeE2eConfig(draft: DraftE2eConfig): ParsedE2eConfig {
  if (draft.help) {
    return { help: true } as ParsedE2eConfig;
  }
  if (draft.owners.length === 0) {
    throw new Error(
      'At least 1 owner address is required via --owner <0x...> or E2E_OWNER_ADDRESSES',
    );
  }
  if (!draft.writersFile) {
    throw new Error(
      '--writers-file <path> is required (default .local/e2e-renewal/writers.testnet.json not found)',
    );
  }
  const stopAfter = deriveStopAfter(draft.bulkCount);
  validateStopAfterBounds(draft.phase, draft.bulkCount, stopAfter);

  if (!draft.databaseUrl) throw new Error('DATABASE_URL env var is required (set in env or repo .env)');
  if (!draft.delegatePrivateKey) {
    throw new Error(
      'MEMWAL_PRIVATE_KEY env var is required (set in env or .local/e2e-renewal/e2e-account.env)',
    );
  }
  if (!draft.accountId) {
    throw new Error(
      'MEMWAL_ACCOUNT_ID env var is required (set in env or .local/e2e-renewal/e2e-account.env)',
    );
  }

  return {
    help: false,
    ci: draft.ci,
    phase: draft.phase,
    owners: draft.owners,
    owner: draft.owners[0],
    optOutOwner: draft.owners[1],
    writersFile: draft.writersFile,
    runTag: draft.runTag,
    repoRoot: draft.repoRoot,
    stateDir: path.join(draft.defaultStateBaseDir, draft.runTag),
    logPath: path.join(draft.localE2eDir, `output-${sanitizeTagSegment(draft.runTag)}.log`),
    bulkCount: draft.bulkCount,
    stopAfter,
    renewalEpochs: draft.renewalEpochs,
    concurrencyMaxPerMinute: draft.concurrencyMaxPerMinute,
    expirySweepTimeoutSec: draft.expirySweepTimeoutSec,
    deleteOldBlobCli: draft.deleteOldBlobCli,
    databaseUrl: draft.databaseUrl,
    delegatePrivateKey: draft.delegatePrivateKey,
    accountId: draft.accountId,
    serverUrl: draft.serverUrl,
    ownerBearerToken: draft.ownerBearerToken,
    loadedEnvFiles: draft.loadedEnvFiles,
    sources: draft.sources,
  };
}

export function resolveE2eRunConfig(
  argv: string[],
  options: { env?: NodeJS.ProcessEnv; startDirs?: string[] } = {},
): ParsedE2eConfig {
  const draft = resolveE2eDraftConfig(argv, options);
  if (draft.help) return { help: true } as ParsedE2eConfig;
  return finalizeE2eConfig(draft);
}

function unwrapPrompt<T>(value: T, io: { output?: Writable }): Exclude<T, symbol> | null {
  if (clack.isCancel(value)) {
    clack.cancel('🚫 Cancelled by user.', io);
    return null;
  }
  return value as Exclude<T, symbol>;
}

/**
 * Interactive setup wizard (`@clack/prompts`): lets the operator review where each parameter
 * came from and edit/confirm every value before launching the live E2E run.
 */
export async function promptInteractiveE2eConfig(
  draft: DraftE2eConfig,
  io: { input?: Readable; output?: Writable; interceptStderr?: boolean } = {},
): Promise<ParsedE2eConfig | null> {
  if (!io.input && !process.stdin.isTTY) {
    throw new Error('Interactive mode requires a TTY stdin (pass --ci for non-interactive runs)');
  }
  const common = {
    ...(io.input ? { input: io.input } : {}),
    ...(io.output ? { output: io.output } : {}),
  };
  const updated: DraftE2eConfig = {
    ...draft,
    owners: [...draft.owners],
    sources: { ...draft.sources },
  };

  const scrubWizardLine = (line: string): string => {
    const tokens: string[] = [];
    if (updated.delegatePrivateKey) tokens.push(updated.delegatePrivateKey);
    if (updated.databaseUrl) tokens.push(...extractDatabasePasswordTokens(updated.databaseUrl));
    if (updated.ownerBearerToken) tokens.push(updated.ownerBearerToken);
    return scrubSecrets(line, tokens);
  };

  const bufferedStderr: Array<{ kind: 'warning' | 'error'; line: string }> = [];
  let promptActive = false;
  const emitCaptured = (entry: { kind: 'warning' | 'error'; line: string }) => {
    const clean = scrubWizardLine(entry.line);
    if (!clean) return;
    if (entry.kind === 'warning') {
      clack.log.warn(`⚠️ Warning: ${clean}`, { ...common, spacing: 1 });
    } else {
      clack.log.error(`❌ Error: ${clean}`, { ...common, spacing: 1 });
    }
  };
  const flushBufferedStderr = () => {
    while (bufferedStderr.length > 0) {
      emitCaptured(bufferedStderr.shift()!);
    }
  };

  const shouldInterceptStderr = io.interceptStderr ?? !io.output;
  const detachStderr = shouldInterceptStderr
    ? attachStderrInterceptor((kind, line) => {
        if (promptActive) {
          bufferedStderr.push({ kind, line });
        } else {
          emitCaptured({ kind, line });
        }
      })
    : null;

  const runPrompt = async <T>(fn: () => Promise<T>): Promise<Exclude<T, symbol> | null> => {
    flushBufferedStderr();
    promptActive = true;
    let raw: T;
    try {
      raw = await fn();
    } finally {
      promptActive = false;
    }
    const value = unwrapPrompt(raw, common);
    flushBufferedStderr();
    return value;
  };

  try {
    clack.intro('🎛️  MemWal E2E Live — Interactive Mode', common);
    const envNote =
      updated.loadedEnvFiles.length > 0
        ? updated.loadedEnvFiles.map((f) => `• ${formatSourceLabel(f, updated.repoRoot)}`).join('\n')
        : '• (none loaded — enter values manually or pass --env-file)';
    clack.note(`Loaded env files:\n${envNote}`, 'Parameter Sources', common);

    // Let any queued startup nextTick warnings (e.g. Node deprecation notices) flush cleanly
    // above the first interactive menu instead of colliding with @clack/prompts cursor math.
    if (shouldInterceptStderr) {
      await new Promise<void>((resolve) => setImmediate(resolve));
      flushBufferedStderr();
    }

    // 1. Phase
    const phaseChoice = await runPrompt(() =>
      clack.select<Phase>({
        ...common,
        message: `🎯 E2E phase [${updated.sources.phase}]:`,
        initialValue: updated.phase,
        options: [
          { value: 'preflight', label: '🔍 preflight', hint: 'Read-only health, GraphQL, writers, lock check' },
          { value: 'all', label: '🚀 all', hint: 'Full suite: preflight -> seed -> stop-resume -> concurrency' },
          { value: 'seed', label: '🌱 seed', hint: 'Seed bulk test memories' },
          { value: 'stop-resume', label: '🔄 stop-resume', hint: 'Plan, SIGINT interrupt, status & resume' },
          { value: 'concurrency', label: '⚡ concurrency', hint: 'Live SDK/MCP/Read API alongside renewal' },
          { value: 'expiry-verify', label: '⏳ expiry-verify', hint: 'Verify post-expiry sweep write-back & recall' },
          { value: 'cleanup', label: '🧹 cleanup', hint: 'Forget all E2E test namespaces' },
        ],
      }),
    );
    if (phaseChoice === null) return null;
    if (phaseChoice !== updated.phase) updated.sources.phase = 'interactive input';
    updated.phase = phaseChoice;

    // 2. Owner(s) (max 2)
    const initialOwners = updated.owners.join(', ');
    const ownerInput = await runPrompt(() =>
      clack.text({
        ...common,
        message: `👤 Owner address(es, comma-separated, max 2) [${updated.sources.owners}]:`,
        initialValue: initialOwners,
        placeholder: '0x..., 0x... (optional 2nd owner for opt-out check)',
        validate: (val) => {
          try {
            const parsed = parseOwnerAddresses([val ?? ''], 'owners', 2);
            if (parsed.length === 0) return 'Enter at least 1 Sui owner address';
            return undefined;
          } catch (err) {
            return cleanError(err);
          }
        },
      }),
    );
    if (ownerInput === null) return null;
    const parsedOwners = parseOwnerAddresses([ownerInput], 'owners', 2);
    if (parsedOwners.join(',') !== updated.owners.join(',')) {
      updated.sources.owners = 'interactive input';
    }
    updated.owners = parsedOwners;

    // 3. Writers file
    const writersInput = await runPrompt(() =>
      clack.text({
        ...common,
        message: `💳 Public writers file [${updated.sources.writersFile}]:`,
        initialValue: updated.writersFile ?? '',
        placeholder: '.local/e2e-renewal/writers.testnet.json',
        validate: (val) => {
          const trimmed = (val ?? '').trim();
          if (!trimmed) return 'Provide path to writers JSON file';
          if (!existsSync(path.resolve(trimmed))) return `File not found: ${path.resolve(trimmed)}`;
          return undefined;
        },
      }),
    );
    if (writersInput === null) return null;
    const resolvedWriters = path.resolve(writersInput.trim());
    if (resolvedWriters !== updated.writersFile) {
      updated.sources.writersFile = 'interactive input';
    }
    updated.writersFile = resolvedWriters;

    // 4. Run tag
    const runTagInput = await runPrompt(() =>
      clack.text({
        ...common,
        message: `🏷️  Run tag (used for namespaces & output-<tag>.log) [${updated.sources.runTag}]:`,
        initialValue: updated.runTag,
        validate: (val) => (!(val ?? '').trim() ? 'Run tag must not be empty' : undefined),
      }),
    );
    if (runTagInput === null) return null;
    if (runTagInput.trim() !== updated.runTag) {
      updated.sources.runTag = 'interactive input';
    }
    updated.runTag = runTagInput.trim();

    // 5. Relayer URL
    const serverInput = await runPrompt(() =>
      clack.text({
        ...common,
        message: `🌐 MemWal server URL [${updated.sources.serverUrl}]:`,
        initialValue: updated.serverUrl,
        validate: (val) => {
          try {
            assertSafeTestnetServerUrl((val ?? '').trim());
            return undefined;
          } catch (err) {
            return cleanError(err);
          }
        },
      }),
    );
    if (serverInput === null) return null;
    const trimmedServer = serverInput.trim();
    if (trimmedServer !== updated.serverUrl) {
      updated.sources.serverUrl = 'interactive input';
    }
    updated.serverUrl = trimmedServer;

    // 6. Database URL (confirm masked if loaded; prompt if missing or declined)
    let needDbInput = !updated.databaseUrl;
    if (updated.databaseUrl) {
      const keepDb = await runPrompt(() =>
        clack.confirm({
          ...common,
          message: `🗄️  Use Postgres URL ${maskDatabaseUrl(updated.databaseUrl!)} [${updated.sources.databaseUrl}]?`,
          initialValue: true,
        }),
      );
      if (keepDb === null) return null;
      needDbInput = !keepDb;
    }
    if (needDbInput) {
      const dbInput = await runPrompt(() =>
        clack.password({
          ...common,
          message: `🗄️  Enter direct testnet Postgres DATABASE_URL [${updated.sources.databaseUrl}]:`,
          validate: (val) => {
            try {
              assertSafeTestnetDatabaseUrl((val ?? '').trim());
              return undefined;
            } catch (err) {
              return cleanError(err);
            }
          },
        }),
      );
      if (dbInput === null) return null;
      updated.databaseUrl = dbInput.trim();
      updated.sources.databaseUrl = 'interactive input';
    }

    // 7. Account ID
    const accountInput = await runPrompt(() =>
      clack.text({
        ...common,
        message: `🪪 MemWal Account ID (MEMWAL_ACCOUNT_ID) [${updated.sources.accountId}]:`,
        initialValue: updated.accountId ?? '',
        validate: (val) => (!(val ?? '').trim() ? 'MEMWAL_ACCOUNT_ID is required' : undefined),
      }),
    );
    if (accountInput === null) return null;
    if (accountInput.trim() !== updated.accountId) {
      updated.sources.accountId = 'interactive input';
    }
    updated.accountId = accountInput.trim();

    // 8. Delegate private key (confirm hidden if loaded; prompt masked if missing or declined)
    let needKeyInput = !updated.delegatePrivateKey;
    if (updated.delegatePrivateKey) {
      const keepKey = await runPrompt(() =>
        clack.confirm({
          ...common,
          message: `🔑 Use delegate private key [${updated.sources.delegatePrivateKey}]?`,
          initialValue: true,
        }),
      );
      if (keepKey === null) return null;
      needKeyInput = !keepKey;
    }
    if (needKeyInput) {
      const keyInput = await runPrompt(() =>
        clack.password({
          ...common,
          message: `🔑 Enter MEMWAL_PRIVATE_KEY [${updated.sources.delegatePrivateKey}]:`,
          validate: (val) => (!(val ?? '').trim() ? 'MEMWAL_PRIVATE_KEY is required' : undefined),
        }),
      );
      if (keyInput === null) return null;
      updated.delegatePrivateKey = keyInput.trim();
      updated.sources.delegatePrivateKey = 'interactive input';
    }

    // 9. Phase-specific options (only ask when applicable)
    if (updated.phase === 'all' || updated.phase === 'seed' || updated.phase === 'stop-resume') {
      const bulkInput = await runPrompt(() =>
        clack.text({
          ...common,
          message: `📦 Bulk memory count [${updated.sources.bulkCount}]:`,
          initialValue: String(updated.bulkCount),
          validate: (val) => {
            try {
              parsePosInt(val, updated.bulkCount, 'Bulk count');
              return undefined;
            } catch (err) {
              return cleanError(err);
            }
          },
        }),
      );
      if (bulkInput === null) return null;
      const n = parsePosInt(bulkInput, updated.bulkCount, '--bulk-count');
      if (n !== updated.bulkCount) updated.sources.bulkCount = 'interactive input';
      updated.bulkCount = n;
    }

    if (updated.phase === 'all' || updated.phase === 'stop-resume' || updated.phase === 'concurrency') {
      const epochsInput = await runPrompt(() =>
        clack.text({
          ...common,
          message: `⏱️  Renewal epochs [${updated.sources.renewalEpochs}]:`,
          initialValue: String(updated.renewalEpochs),
          validate: (val) => {
            try {
              parsePosInt(val, updated.renewalEpochs, 'Renewal epochs');
              return undefined;
            } catch (err) {
              return cleanError(err);
            }
          },
        }),
      );
      if (epochsInput === null) return null;
      const n = parsePosInt(epochsInput, updated.renewalEpochs, '--renewal-epochs');
      if (n !== updated.renewalEpochs) updated.sources.renewalEpochs = 'interactive input';
      updated.renewalEpochs = n;
    }

    if (updated.phase === 'all' || updated.phase === 'concurrency') {
      const rpmInput = await runPrompt(() =>
        clack.text({
          ...common,
          message: `🚦 Max chain TX/min during concurrency [${updated.sources.concurrencyMaxPerMinute}]:`,
          initialValue: String(updated.concurrencyMaxPerMinute),
          validate: (val) => {
            try {
              parsePosInt(val, updated.concurrencyMaxPerMinute, 'Max per minute');
              return undefined;
            } catch (err) {
              return cleanError(err);
            }
          },
        }),
      );
      if (rpmInput === null) return null;
      const n = parsePosInt(rpmInput, updated.concurrencyMaxPerMinute, '--concurrency-max-per-minute');
      if (n !== updated.concurrencyMaxPerMinute) {
        updated.sources.concurrencyMaxPerMinute = 'interactive input';
      }
      updated.concurrencyMaxPerMinute = n;
    }

    if (updated.phase === 'expiry-verify') {
      const sweepInput = await runPrompt(() =>
        clack.text({
          ...common,
          message: `⏳ Expiry sweep wait timeout (sec) [${updated.sources.expirySweepTimeoutSec}]:`,
          initialValue: String(updated.expirySweepTimeoutSec),
          validate: (val) => {
            try {
              parsePosInt(val, updated.expirySweepTimeoutSec, 'Sweep timeout');
              return undefined;
            } catch (err) {
              return cleanError(err);
            }
          },
        }),
      );
      if (sweepInput === null) return null;
      const n = parsePosInt(sweepInput, updated.expirySweepTimeoutSec, '--expiry-sweep-timeout-sec');
      if (n !== updated.expirySweepTimeoutSec) {
        updated.sources.expirySweepTimeoutSec = 'interactive input';
      }
      updated.expirySweepTimeoutSec = n;
    }

    const finalized = finalizeE2eConfig(updated);

    // 10. Summary table with sources & final Go/No-Go confirmation
    clack.log.message(renderE2eReviewTable(finalized), {
      ...common,
      spacing: 1,
    });

    const confirmed = await runPrompt(() =>
      clack.confirm({
        ...common,
        message: '🚀 Proceed with these parameters?',
        initialValue: true,
      }),
    );
    if (!confirmed) {
      clack.cancel('🚫 Run cancelled by user.', common);
      return null;
    }
    return finalized;
  } finally {
    promptActive = false;
    detachStderr?.();
    flushBufferedStderr();
  }
}

let activeUi: E2eTerminalUi | null = null;

async function main(): Promise<void> {
  const draft = resolveE2eDraftConfig(process.argv.slice(2));
  if (draft.help) {
    printUsage();
    return;
  }

  let cfg: ParsedE2eConfig;
  if (draft.ci) {
    cfg = finalizeE2eConfig(draft);
  } else {
    const interactiveCfg = await promptInteractiveE2eConfig(draft);
    if (!interactiveCfg) {
      process.exitCode = 1;
      return;
    }
    cfg = interactiveCfg;
  }

  const {
    phase,
    owners,
    owner,
    optOutOwner,
    writersFile,
    runTag,
    stateDir,
    logPath,
    bulkCount,
    stopAfter,
    renewalEpochs,
    concurrencyMaxPerMinute,
    expirySweepTimeoutSec,
    deleteOldBlobCli,
    databaseUrl,
    delegatePrivateKey,
    accountId,
    serverUrl,
    ownerBearerToken,
    sources,
  } = cfg;

  activeForbiddenTokens.push(
    delegatePrivateKey,
    ...extractDatabasePasswordTokens(databaseUrl),
    ownerBearerToken,
    `e2e-sentinel-${runTag}`,
  );

  const scrub = (text: string) => scrubSecrets(text, activeForbiddenTokens);
  const ui = new E2eTerminalUi({
    logPath,
    scrub,
    runHeader: `=== e2e:live mode=${cfg.ci ? 'ci' : 'interactive'} phase=${phase} runTag=${runTag} owners=${owners.join(',')} ===`,
  });
  activeUi = ui;
  ui.appendLogLines(
    `SOURCES: phase=${sources.phase} owners=${sources.owners} writers=${sources.writersFile} relayer=${sources.serverUrl} db=${sources.databaseUrl} account=${sources.accountId} key=${sources.delegatePrivateKey}`,
  );

  const client = new E2eMemWalClient({
    serverUrl,
    delegatePrivateKey,
    accountId,
    ownerBearerToken,
  });
  activeForbiddenTokens.push(client.seedHex);

  const db = new E2eDb(databaseUrl);
  const runAbort = new AbortController();
  const startedAtMs = Date.now();
  const phaseRows: E2eSummaryPhaseRow[] = [];
  let activePhaseLabel = 'Testnet safety verification';
  let failureMessage: string | undefined;
  let signalReceived = false;

  const onSignal = (sig: NodeJS.Signals) => {
    if (!signalReceived) {
      signalReceived = true;
      ui.warn(`⏸️ ${sig} received — draining active work and saving summary to ${logPath}...`);
      runAbort.abort(new Error(`Interrupted by ${sig}`));
    }
  };
  const onFatalProcessError = (origin: string, err: unknown) => {
    const raw = err instanceof Error ? err.stack ?? err.message : String(err);
    const scrubbed = scrub(raw);
    ui.appendLogLines(`CRASH (${origin}): ${scrubbed}`);
    ui.failPhase(activePhaseLabel, scrubbed);
    ui.renderSummary({
      runTag,
      phase,
      network: 'testnet',
      serverUrl,
      owners,
      outcome: 'FAILED',
      durationMs: Date.now() - startedAtMs,
      logPath,
      phases: phaseRows,
      errorMessage: `${origin}: ${scrub(cleanError(err))}`,
    });
    process.exit(1);
  };
  const onUncaught = (err: Error) => onFatalProcessError('uncaughtException', err);
  const onUnhandled = (reason: unknown) => onFatalProcessError('unhandledRejection', reason);

  process.on('SIGINT', onSignal);
  process.on('SIGTERM', onSignal);
  process.on('uncaughtException', onUncaught);
  process.on('unhandledRejection', onUnhandled);

  const reviewTable = renderE2eReviewTable(cfg);
  if (!cfg.ci) {
    ui.appendLogLines(reviewTable);
  }
  ui.intro({
    runTag,
    phase,
    owners,
    serverUrl,
    stateDir,
    logPath,
    ...(cfg.ci ? { reviewTable } : {}),
  });

  const sqlitePath = path.join(stateDir, 'renewal-state', 'renewal.sqlite');
  let lastLoggedMilestone = '';
  const ticker = setInterval(() => {
    const snap = readRenewalProgress(sqlitePath);
    if (snap && snap.total > 0) {
      const skipPart = snap.skipped > 0 ? ` · skipped=${snap.skipped}` : '';
      const failPart = snap.failedAfterPayment > 0 ? ` · err=${snap.failedAfterPayment}` : '';
      const detail = `run=${snap.shortId} · migrated=${snap.migrated}/${snap.total} · remaining=${snap.seeded}${skipPart}${failPart}`;
      ui.updateSpinner(detail);
      if (detail !== lastLoggedMilestone) {
        lastLoggedMilestone = detail;
        ui.appendLogLines(`PROGRESS [${activePhaseLabel}]: ${detail}`);
      }
    } else if (snap) {
      ui.updateSpinner(`run=${snap.shortId} · status=${snap.status} · preparing cohort...`);
    }
  }, 1_500);
  ticker.unref?.();

  try {
    ui.startPhase('🛡️', activePhaseLabel, `verifying ${serverUrl} & writers`);
    const guard = await assertSafeTestnetTarget({
      serverUrl,
      databaseUrl,
      writersFile,
      owner,
      statsNamespace: e2eNamespaces(runTag).live,
      client,
      signal: runAbort.signal,
    });
    ui.completePhase(
      '🛡️',
      activePhaseLabel,
      `testnet verified (chain=${guard.graphqlShortChainId}, writers=${guard.writers.length}, trusted=${guard.trustedUploaderCount})`,
    );

    await mkdir(stateDir, { recursive: true, mode: 0o700 });

    const ctx: E2eLiveContext = {
      runTag,
      network: 'testnet',
      owner,
      optOutOwner,
      writersFile,
      stateDir,
      databaseUrl,
      serverUrl: guard.serverBaseUrl,
      client,
      db,
      bulkCount,
      stopAfter,
      renewalEpochs,
      concurrencyMaxPerMinute,
      expirySweepTimeoutSec,
      deleteOldBlobCli,
      signal: runAbort.signal,
      onProgress: (event, data = {}) => {
        switch (event) {
          case 'seed_started':
            ui.updateSpinner(`seeding ${String(data.count ?? 0)} memories into ${String(data.namespace ?? '')}`);
            ui.info(`🌱 Seeding ${String(data.count ?? 0)} memories into ${String(data.namespace ?? '')}...`);
            break;
          case 'stop_resume_step': {
            const step = String(data.step ?? '');
            const status = String(data.status ?? '');
            if (status === 'started') {
              const labelMap: Record<string, string> = {
                plan: '📋 Running read-only plan check...',
                stop: `⏸️ Running renewal (will SIGINT stop after ${String(data.stopAfter ?? stopAfter)} migrations)...`,
                resume: `🔄 Resuming renewal run ${shortIdentifier(String(data.runId ?? ''), 10, 6)}...`,
              };
              const msg = labelMap[step] ?? `Step ${step}`;
              ui.updateSpinner(msg);
              ui.info(msg);
            } else if (status === 'completed' && step === 'status') {
              const counts = data.counts as Record<string, unknown> | undefined;
              ui.info(
                `📊 Mid-run SQLite status: migrated=${String(counts?.migrated ?? '?')} · seeded=${String(counts?.seeded ?? '?')} · skipped=${String(counts?.skipped ?? 0)}`,
              );
            }
            break;
          }
          case 'renewal_event': {
            const childEvent = String(data.childEvent ?? '');
            if (childEvent === 'cohort_scanned') {
              const queued = String(data.totalWork ?? 0);
              ui.updateSpinner(`cohort scanned (${queued} queued)`);
              ui.info(`🔍 Cohort scanned: ${queued} queued (${String(data.resumedPending ?? 0)} resumed)`);
            } else if (childEvent === 'migrated') {
              const blobId = shortIdentifier(String(data.blobId ?? ''), 8, 6);
              ui.updateSpinner(`migrated blob ${blobId} (epoch ${String(data.oldEndEpoch ?? '?')}->${String(data.newEndEpoch ?? '?')})`);
            } else if (childEvent === 'memory_skipped') {
              ui.warn(`⏭️ Skipped blob ${shortIdentifier(String(data.blobId ?? ''))} (${String(data.reason ?? 'unknown')})`);
            } else if (childEvent === 'run_stopped') {
              ui.info(`⏸️ Renewal paused cleanly: ${String(data.reason ?? 'stopped')}`);
            } else if (childEvent === 'run_complete') {
              ui.success(`✅ Renewal finished: migrated=${String(data.migrated ?? 0)} · SUI=${String(data.totalSui ?? '?')} · WAL=${String(data.totalWal ?? '?')}`);
            }
            break;
          }
          case 'concurrency_seed':
            ui.updateSpinner(`seeding ${String(data.count ?? 0)} concurrency test memories`);
            ui.info(`🌱 Seeding ${String(data.count ?? 0)} memories across live/forget/restore/short namespaces...`);
            break;
          case 'concurrency_forget':
            ui.info(`🧹 Triggered concurrent forget on ${String(data.namespace ?? '')}`);
            break;
          case 'concurrency_importance':
            ui.info(`📝 Triggered concurrent DB importance update on ${String(data.rows ?? 0)} row(s)`);
            break;
          case 'concurrency_sample':
            ui.updateSpinner(
              `recall checks: ${String(data.recallSamples ?? 0)} SDK / ${String(data.mcpRecallSamples ?? 0)} MCP`,
            );
            break;
          case 'expiry_poll':
            ui.updateSpinner(
              `waiting for sweep: ${String(data.pending ?? 0)}/${String(data.total ?? 0)} pending (${formatDurationMs(Number(data.elapsedMs ?? 0))})`,
            );
            break;
          case 'cleanup_namespace':
            ui.info(`🧹 Cleaned ${String(data.namespace ?? '')}: deleted=${String(data.deleted ?? 0)}`);
            break;
          default:
            break;
        }
      },
    };

    const runPhase = async (
      emoji: string,
      name: string,
      description: string,
      fn: () => Promise<Record<string, unknown>>,
    ) => {
      activePhaseLabel = `Phase: ${name}`;
      const pStart = Date.now();
      ui.startPhase(emoji, activePhaseLabel, description);
      try {
        const result = await fn();
        const dur = Date.now() - pStart;
        const summary = formatPhaseSummary(name, result);
        phaseRows.push({ phase: name, status: 'passed', durationMs: dur, summary });
        ui.completePhase(emoji, `Phase ${name} passed`, summary);
      } catch (err) {
        const dur = Date.now() - pStart;
        const msg = scrub(cleanError(err));
        phaseRows.push({ phase: name, status: 'failed', durationMs: dur, summary: msg });
        ui.failPhase(`Phase ${name}`, msg);
        throw err;
      }
    };

    if (phase === 'all' || phase === 'preflight') {
      await runPhase('🔍', 'preflight', 'checking relayer health, advisory lock, writer balances', () =>
        runPreflightPhase(ctx, guard),
      );
    }
    if (phase === 'all' || phase === 'seed') {
      await runPhase('🌱', 'seed', `seeding ${bulkCount} bulk memories`, () => runSeedPhase(ctx));
    }
    if (phase === 'all' || phase === 'stop-resume') {
      await runPhase('🔄', 'stop-resume', `plan, SIGINT @ ${stopAfter}, status, resume & verify`, () =>
        runStopResumePhase(ctx, activeForbiddenTokens),
      );
    }
    if (phase === 'all' || phase === 'concurrency') {
      await runPhase('⚡', 'concurrency', 'live recall/remember/forget/MCP alongside renewal', () =>
        runConcurrencyPhase(ctx, guard, activeForbiddenTokens),
      );
    }
    if (phase === 'expiry-verify') {
      await runPhase('⏳', 'expiry-verify', 'verifying post-expiry sweep write-back & recall', () =>
        runExpiryVerifyPhase(ctx),
      );
    }
    if (phase === 'cleanup') {
      await runPhase('🧹', 'cleanup', 'forgetting E2E namespaces', () => runCleanupPhase(ctx));
    }

    ui.renderSummary({
      runTag,
      phase,
      network: 'testnet',
      serverUrl: guard.serverBaseUrl,
      owners,
      outcome: 'PASSED',
      durationMs: Date.now() - startedAtMs,
      logPath,
      phases: phaseRows,
    });
  } catch (error) {
    failureMessage = scrub(cleanError(error));
    const stack = error instanceof Error ? error.stack ?? error.message : String(error);
    ui.appendLogLines(`ERROR: ${scrub(stack)}`);
    const outcome = runAbort.signal.aborted ? 'STOPPED' : 'FAILED';
    if (phaseRows.every((p) => p.status !== 'failed')) {
      ui.failPhase(activePhaseLabel, failureMessage);
    }
    ui.renderSummary({
      runTag,
      phase,
      network: 'testnet',
      serverUrl,
      owners,
      outcome,
      durationMs: Date.now() - startedAtMs,
      logPath,
      phases: phaseRows,
      errorMessage: failureMessage,
    });
    process.exitCode = 1;
  } finally {
    clearInterval(ticker);
    ui.close();
    process.off('SIGINT', onSignal);
    process.off('SIGTERM', onSignal);
    process.off('uncaughtException', onUncaught);
    process.off('unhandledRejection', onUnhandled);
    client.destroy();
    await db.close();
  }
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  main().catch((error) => {
    const scrubbed = scrubSecrets(cleanError(error), activeForbiddenTokens);
    if (activeUi) {
      activeUi.appendLogLines(`FATAL: ${scrubbed}`);
      activeUi.error(scrubbed);
    } else {
      console.error(`❌ ${scrubbed}`);
    }
    process.exit(1);
  });
}
