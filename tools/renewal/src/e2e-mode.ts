import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir } from 'node:fs/promises';
import path from 'node:path';
import type { Readable, Writable } from 'node:stream';
import { parseArgs } from 'node:util';
import * as clack from '@clack/prompts';
import {
  CLI_MODE_SPECS,
  buildE2eCleanupCommand,
  buildE2eRetryCommand,
  buildParseArgsOptions,
  formatModeUsage,
  validateE2eRunTag,
} from './cli-modes.js';
import {
  parseOwnerAddresses,
  readRenewalProgress,
  resolveE2eDefaults,
  resolveRenewalLogPath,
} from './env.js';
import { cleanError } from './retry.js';
import {
  attachStderrInterceptor,
  E2eTerminalUi,
  formatDurationMs,
  renderTable,
  shortIdentifier,
  wrapDisplayText,
  type E2eRunSummary,
  type E2eSummaryPhaseRow,
} from './ui.js';
import { E2eMemWalClient } from '../scripts/e2e/client.js';
import { runConcurrencyPhase } from '../scripts/e2e/concurrency.js';
import {
  e2eNamespaces,
  runExpiryVerifyPhase,
  runPreflightPhase,
  runSeedPhase,
  runStopResumePhase,
  StaleE2eSessionsError,
  type E2eLiveContext,
} from '../scripts/e2e/phases.js';
import {
  assertSafeTestnetDatabaseUrl,
  assertSafeTestnetServerUrl,
  assertSafeTestnetTarget,
  E2eDb,
  extractDatabasePasswordTokens,
  scrubSecrets,
  validateStopAfterBounds,
} from '../scripts/e2e/runner.js';

export type Phase = 'all' | 'preflight' | 'seed' | 'stop-resume' | 'concurrency' | 'expiry-verify';

const VALID_PHASES: readonly Phase[] = [
  'preflight',
  'all',
  'seed',
  'stop-resume',
  'concurrency',
  'expiry-verify',
];

function parsePosInt(raw: string | undefined, fallback: number, label: string): number {
  if (!raw) return fallback;
  const n = Number(raw.trim());
  if (!Number.isInteger(n) || n < 1) throw new Error(`${label} must be a positive integer`);
  return n;
}

function deriveStopAfter(bulkCount: number): number {
  return Math.min(35, Math.max(1, Math.floor(bulkCount * 0.35)));
}

function validateBulkCountForPhase(phase: Phase, bulkCount: number): void {
  if ((phase === 'all' || phase === 'stop-resume') && bulkCount < 2) {
    throw new Error(
      `--bulk-count must be at least 2 for --phase ${phase} so stop/resume can interrupt mid-run (got ${bulkCount})`,
    );
  }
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
  ];
  if (cfg.phase === 'all' || cfg.phase === 'seed' || cfg.phase === 'stop-resume') {
    reviewRows.push(['Bulk count', String(cfg.bulkCount), cfg.sources.bulkCount]);
  }
  if (cfg.phase === 'all' || cfg.phase === 'stop-resume' || cfg.phase === 'concurrency') {
    reviewRows.push(['Renewal epochs', String(cfg.renewalEpochs), cfg.sources.renewalEpochs]);
  }
  if (cfg.phase === 'all' || cfg.phase === 'concurrency') {
    reviewRows.push(['Max TX/min', String(cfg.concurrencyMaxPerMinute), cfg.sources.concurrencyMaxPerMinute]);
  }
  if (cfg.phase === 'expiry-verify') {
    reviewRows.push(['Sweep timeout', `${cfg.expirySweepTimeoutSec}s`, cfg.sources.expirySweepTimeoutSec]);
  }
  reviewRows.push(
    ['State Dir', formatSourceLabel(cfg.stateDir, cfg.repoRoot), 'default'],
    ['Log File', formatSourceLabel(cfg.logPath, cfg.repoRoot), 'default'],
  );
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
    default:
      return 'ok';
  }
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
  defaultOwnersError?: string;
  writersFile?: string;
  defaultWritersFile?: string;
  runTag: string;
  localRenewalDir: string;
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
  explicitEnvFiles: string[];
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
  defaultWritersFile?: string;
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
  explicitEnvFiles: string[];
  loadedEnvFiles: string[];
  sources: E2eParamSources;
}

export function resolveE2eDraftConfig(
  argv: string[],
  options: { env?: NodeJS.ProcessEnv; startDirs?: string[] } = {},
): DraftE2eConfig {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: false,
    options: buildParseArgsOptions('e2e'),
  });
  if (positionals.length > 0) {
    throw new Error(`Unexpected positional argument(s) in e2e mode: ${positionals.join(' ')}`);
  }

  if (values.help) {
    return { help: true } as DraftE2eConfig;
  }

  const phase = ((values.phase as string | undefined) ?? 'preflight') as Phase;
  if (!VALID_PHASES.includes(phase)) {
    throw new Error(`Invalid --phase ${JSON.stringify(phase)}`);
  }

  const env = options.env ?? process.env;
  const explicitEnvFiles = (values['env-file'] as string[] | undefined) ?? [];
  const defaults = resolveE2eDefaults({
    env,
    startDirs: options.startDirs,
    explicitEnvFiles,
  });
  const anchorRoot = defaults.repoRoot;

  const cliOwners = (values.owner as string[] | undefined) ?? [];
  const owners =
    cliOwners.length > 0
      ? parseOwnerAddresses(cliOwners, '--owner', 2)
      : defaults.defaultOwners;
  const defaultOwnersError = cliOwners.length > 0 ? undefined : defaults.defaultOwnersError;
  const ownersSource =
    cliOwners.length > 0
      ? 'CLI --owner'
      : defaults.defaultOwners.length > 0
        ? `env E2E_OWNER_ADDRESSES (${formatSourceLabel(defaults.envSources.E2E_OWNER_ADDRESSES, anchorRoot)})`
        : 'missing';

  const cliWriters = (values['writers-file'] as string | undefined)?.trim();
  const rawWritersFile = cliWriters || defaults.defaultWritersFile;
  const writersSource = cliWriters
    ? 'CLI --writers-file'
    : defaults.defaultWritersFile
      ? formatSourceLabel(defaults.defaultWritersFile, anchorRoot)
      : 'missing';

  const bulkCount = parsePosInt(values['bulk-count'] as string | undefined, 100, '--bulk-count');
  const renewalEpochs = parsePosInt(values['renewal-epochs'] as string | undefined, 6, '--renewal-epochs');
  const concurrencyMaxPerMinute = parsePosInt(
    values['concurrency-max-per-minute'] as string | undefined,
    30,
    '--concurrency-max-per-minute',
  );
  const expirySweepTimeoutSec = parsePosInt(
    values['expiry-sweep-timeout-sec'] as string | undefined,
    420,
    '--expiry-sweep-timeout-sec',
  );

  const databaseUrl = env.DATABASE_URL?.trim() || undefined;
  const delegatePrivateKey = env.MEMWAL_PRIVATE_KEY?.trim() || undefined;
  const accountId = env.MEMWAL_ACCOUNT_ID?.trim() || undefined;
  const serverUrl = env.MEMWAL_SERVER_URL?.trim() || 'https://relayer.dev.memwal.ai';
  const rawCliRunTag = values['run-tag'] as string | undefined;
  const runTag =
    rawCliRunTag !== undefined
      ? validateE2eRunTag(rawCliRunTag, '--run-tag')
      : randomUUID().replaceAll('-', '').slice(0, 8);

  return {
    help: false,
    ci: Boolean(values.ci) && !Boolean(values.interactive),
    phase,
    owners,
    ...(defaultOwnersError ? { defaultOwnersError } : {}),
    writersFile: rawWritersFile ? path.resolve(rawWritersFile) : undefined,
    defaultWritersFile: defaults.defaultWritersFile
      ? path.resolve(defaults.defaultWritersFile)
      : undefined,
    runTag,
    localRenewalDir: defaults.localRenewalDir,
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
    explicitEnvFiles,
    loadedEnvFiles: defaults.loadedEnvFiles,
    sources: {
      phase: values.phase !== undefined ? 'CLI --phase' : 'default',
      owners: ownersSource,
      writersFile: writersSource,
      runTag: rawCliRunTag !== undefined ? 'CLI --run-tag' : 'generated',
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
    if (draft.defaultOwnersError) {
      throw new Error(draft.defaultOwnersError);
    }
    throw new Error(
      'At least 1 owner address is required via --owner <0x...> or E2E_OWNER_ADDRESSES',
    );
  }
  if (!draft.writersFile) {
    throw new Error(
      '--writers-file <path> is required (default .local/renewal/writers.testnet.json not found)',
    );
  }
  const runTag = validateE2eRunTag(draft.runTag, '--run-tag');
  const baseStateDir = path.resolve(draft.defaultStateBaseDir);
  const stateDir = path.resolve(baseStateDir, runTag);
  const relState = path.relative(baseStateDir, stateDir);
  if (
    !relState ||
    relState !== runTag ||
    relState.includes(path.sep) ||
    relState.includes('/') ||
    relState.includes('\\') ||
    relState === '..' ||
    relState.startsWith('..') ||
    path.isAbsolute(relState)
  ) {
    throw new Error(`Resolved E2E stateDir escapes base state directory: ${stateDir}`);
  }
  validateBulkCountForPhase(draft.phase, draft.bulkCount);
  const stopAfter = deriveStopAfter(draft.bulkCount);
  validateStopAfterBounds(draft.phase, draft.bulkCount, stopAfter);

  if (!draft.databaseUrl) throw new Error('DATABASE_URL env var is required (set in env or repo .env)');
  if (!draft.delegatePrivateKey) {
    throw new Error(
      'MEMWAL_PRIVATE_KEY env var is required (set in env or .local/renewal/e2e-account.env)',
    );
  }
  if (!draft.accountId) {
    throw new Error(
      'MEMWAL_ACCOUNT_ID env var is required (set in env or .local/renewal/e2e-account.env)',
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
    defaultWritersFile: draft.defaultWritersFile,
    runTag,
    repoRoot: draft.repoRoot,
    stateDir,
    logPath: resolveRenewalLogPath({
      mode: 'e2e',
      id: runTag,
      localRenewalDir: draft.localRenewalDir,
    }),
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
    explicitEnvFiles: draft.explicitEnvFiles,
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
    clack.cancel('Cancelled by user.', io);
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
  io: { input?: Readable; output?: Writable; interceptStderr?: boolean; skipIntro?: boolean } = {},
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
    if (!io.skipIntro) {
      clack.intro('🧪 MemWal E2E Live — Interactive Mode', common);
    }
    const e2eSpec = CLI_MODE_SPECS.e2e;
    const cols =
      (common.output as { columns?: number } | undefined)?.columns ??
      (common.output ? 80 : process.stdout.columns || 80);
    const noteWrapWidth = Math.min(104, Math.max(40, cols - 10));
    clack.note(
      wrapDisplayText(e2eSpec.description, noteWrapWidth),
      `${e2eSpec.emoji} About ${e2eSpec.title}`,
      common,
    );
    const envNote =
      updated.loadedEnvFiles.length > 0
        ? updated.loadedEnvFiles.map((f) => `• ${formatSourceLabel(f, updated.repoRoot)}`).join('\n')
        : '• (none loaded — enter values manually or pass --env-file)';
    clack.note(`Loaded env files:\n${envNote}`, 'Parameter Sources', common);

    if (shouldInterceptStderr) {
      await new Promise<void>((resolve) => setImmediate(resolve));
      flushBufferedStderr();
    }

    const promptPhase = async (): Promise<boolean> => {
      const phaseChoice = await runPrompt(() =>
        clack.select<Phase>({
          ...common,
          message: `E2E phase [${updated.sources.phase}]:`,
          initialValue: updated.phase,
          options: [
            { value: 'preflight', label: 'preflight', hint: 'Read-only health, GraphQL, writers, lock check' },
            { value: 'all', label: 'all', hint: 'Full suite: preflight -> seed -> stop-resume -> concurrency' },
            { value: 'seed', label: 'seed', hint: 'Seed bulk test memories' },
            { value: 'stop-resume', label: 'stop-resume', hint: 'Plan, SIGINT interrupt, status & resume' },
            { value: 'concurrency', label: 'concurrency', hint: 'Live SDK/MCP/Read API alongside renewal' },
            { value: 'expiry-verify', label: 'expiry-verify', hint: 'Verify post-expiry sweep write-back & recall' },
          ],
        }),
      );
      if (phaseChoice === null) return false;
      if (phaseChoice !== updated.phase) updated.sources.phase = 'interactive input';
      updated.phase = phaseChoice;
      return true;
    };

    const promptOwners = async (): Promise<boolean> => {
      const ownerInput = await runPrompt(() =>
        clack.text({
          ...common,
          message: `Owner address(es, comma-separated, max 2) [${updated.sources.owners}]:`,
          initialValue: updated.owners.join(', '),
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
      if (ownerInput === null) return false;
      const parsedOwners = parseOwnerAddresses([ownerInput], 'owners', 2);
      if (parsedOwners.join(',') !== updated.owners.join(',')) {
        updated.sources.owners = 'interactive input';
      }
      updated.owners = parsedOwners;
      return true;
    };

    const promptWritersFile = async (): Promise<boolean> => {
      const writersInput = await runPrompt(() =>
        clack.text({
          ...common,
          message: `Public writers file [${updated.sources.writersFile}]:`,
          initialValue: updated.writersFile ?? '',
          placeholder: '.local/renewal/writers.testnet.json',
          validate: (val) => {
            const trimmed = (val ?? '').trim();
            if (!trimmed) return 'Provide path to writers JSON file';
            if (!existsSync(path.resolve(trimmed))) return `File not found: ${path.resolve(trimmed)}`;
            return undefined;
          },
        }),
      );
      if (writersInput === null) return false;
      const resolvedWriters = path.resolve(writersInput.trim());
      if (resolvedWriters !== updated.writersFile) {
        updated.sources.writersFile = 'interactive input';
      }
      updated.writersFile = resolvedWriters;
      return true;
    };

    const promptRunTag = async (): Promise<boolean> => {
      const runTagInput = await runPrompt(() =>
        clack.text({
          ...common,
          message: `Run tag (used for namespaces & e2e-<tag>.log) [${updated.sources.runTag}]:`,
          initialValue: updated.runTag,
          validate: (val) => {
            try {
              validateE2eRunTag(val ?? '', 'Run tag');
              return undefined;
            } catch (err) {
              return cleanError(err);
            }
          },
        }),
      );
      if (runTagInput === null) return false;
      const validTag = validateE2eRunTag(runTagInput, 'Run tag');
      if (validTag !== updated.runTag) {
        updated.sources.runTag = 'interactive input';
      }
      updated.runTag = validTag;
      return true;
    };

    const promptServerUrl = async (): Promise<boolean> => {
      const serverInput = await runPrompt(() =>
        clack.text({
          ...common,
          message: `MemWal server URL [${updated.sources.serverUrl}]:`,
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
      if (serverInput === null) return false;
      const trimmedServer = serverInput.trim();
      if (trimmedServer !== updated.serverUrl) {
        updated.sources.serverUrl = 'interactive input';
      }
      updated.serverUrl = trimmedServer;
      return true;
    };

    const promptDatabaseUrl = async (): Promise<boolean> => {
      const dbInput = await runPrompt(() =>
        clack.password({
          ...common,
          message: `Enter direct testnet Postgres DATABASE_URL [${updated.sources.databaseUrl}]:`,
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
      if (dbInput === null) return false;
      updated.databaseUrl = dbInput.trim();
      updated.sources.databaseUrl = 'interactive input';
      return true;
    };

    const promptAccountId = async (): Promise<boolean> => {
      const accountInput = await runPrompt(() =>
        clack.text({
          ...common,
          message: `MemWal Account ID (MEMWAL_ACCOUNT_ID) [${updated.sources.accountId}]:`,
          initialValue: updated.accountId ?? '',
          validate: (val) => (!(val ?? '').trim() ? 'MEMWAL_ACCOUNT_ID is required' : undefined),
        }),
      );
      if (accountInput === null) return false;
      if (accountInput.trim() !== updated.accountId) {
        updated.sources.accountId = 'interactive input';
      }
      updated.accountId = accountInput.trim();
      return true;
    };

    const promptPrivateKey = async (): Promise<boolean> => {
      const keyInput = await runPrompt(() =>
        clack.password({
          ...common,
          message: `Enter MEMWAL_PRIVATE_KEY [${updated.sources.delegatePrivateKey}]:`,
          validate: (val) => (!(val ?? '').trim() ? 'MEMWAL_PRIVATE_KEY is required' : undefined),
        }),
      );
      if (keyInput === null) return false;
      updated.delegatePrivateKey = keyInput.trim();
      updated.sources.delegatePrivateKey = 'interactive input';
      return true;
    };

    const promptBulkCount = async (): Promise<boolean> => {
      const bulkInput = await runPrompt(() =>
        clack.text({
          ...common,
          message: `Bulk memory count [${updated.sources.bulkCount}]:`,
          initialValue: String(updated.bulkCount),
          validate: (val) => {
            try {
              const n = parsePosInt(val, updated.bulkCount, '--bulk-count');
              validateBulkCountForPhase(updated.phase, n);
              return undefined;
            } catch (err) {
              return cleanError(err);
            }
          },
        }),
      );
      if (bulkInput === null) return false;
      const n = parsePosInt(bulkInput, updated.bulkCount, '--bulk-count');
      validateBulkCountForPhase(updated.phase, n);
      if (n !== updated.bulkCount) updated.sources.bulkCount = 'interactive input';
      updated.bulkCount = n;
      return true;
    };

    const promptRenewalEpochs = async (): Promise<boolean> => {
      const epochsInput = await runPrompt(() =>
        clack.text({
          ...common,
          message: `Renewal epochs [${updated.sources.renewalEpochs}]:`,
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
      if (epochsInput === null) return false;
      const n = parsePosInt(epochsInput, updated.renewalEpochs, '--renewal-epochs');
      if (n !== updated.renewalEpochs) updated.sources.renewalEpochs = 'interactive input';
      updated.renewalEpochs = n;
      return true;
    };

    const promptConcurrencyRpm = async (): Promise<boolean> => {
      const rpmInput = await runPrompt(() =>
        clack.text({
          ...common,
          message: `Max chain TX/min during concurrency [${updated.sources.concurrencyMaxPerMinute}]:`,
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
      if (rpmInput === null) return false;
      const n = parsePosInt(rpmInput, updated.concurrencyMaxPerMinute, '--concurrency-max-per-minute');
      if (n !== updated.concurrencyMaxPerMinute) {
        updated.sources.concurrencyMaxPerMinute = 'interactive input';
      }
      updated.concurrencyMaxPerMinute = n;
      return true;
    };

    const promptExpiryTimeout = async (): Promise<boolean> => {
      const sweepInput = await runPrompt(() =>
        clack.text({
          ...common,
          message: `Expiry sweep wait timeout (sec) [${updated.sources.expirySweepTimeoutSec}]:`,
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
      if (sweepInput === null) return false;
      const n = parsePosInt(sweepInput, updated.expirySweepTimeoutSec, '--expiry-sweep-timeout-sec');
      if (n !== updated.expirySweepTimeoutSec) {
        updated.sources.expirySweepTimeoutSec = 'interactive input';
      }
      updated.expirySweepTimeoutSec = n;
      return true;
    };

    // Initial pass: ask phase, then prompt ONLY for missing required values.
    // Values already populated via .env / e2e-account.env / shell env / defaults are shown in the
    // Review E2E Configuration table and deferred for editing if the user selects No.
    if (!(await promptPhase())) return null;
    if ((updated.phase === 'all' || updated.phase === 'stop-resume') && updated.bulkCount < 2) {
      if (!(await promptBulkCount())) return null;
    }
    if (updated.owners.length === 0) {
      if (updated.defaultOwnersError) {
        clack.log.warn(`⚠️ Ignoring invalid E2E_OWNER_ADDRESSES: ${scrubWizardLine(updated.defaultOwnersError)}`, {
          ...common,
          spacing: 1,
        });
      }
      if (!(await promptOwners())) return null;
    }
    if (
      (!updated.writersFile || !existsSync(updated.writersFile)) &&
      !(await promptWritersFile())
    ) {
      return null;
    }
    if (
      updated.phase === 'expiry-verify' &&
      updated.sources.runTag === 'generated' &&
      !(await promptRunTag())
    ) {
      return null;
    }
    if (!updated.databaseUrl && !(await promptDatabaseUrl())) return null;
    if (!updated.accountId && !(await promptAccountId())) return null;
    if (!updated.delegatePrivateKey && !(await promptPrivateKey())) return null;

    type EditField =
      | 'phase'
      | 'owners'
      | 'writersFile'
      | 'runTag'
      | 'serverUrl'
      | 'databaseUrl'
      | 'accountId'
      | 'delegatePrivateKey'
      | 'bulkCount'
      | 'renewalEpochs'
      | 'concurrencyMaxPerMinute'
      | 'expirySweepTimeoutSec'
      | 'all'
      | 'cancel';

    while (true) {
      const finalized = finalizeE2eConfig(updated);

      clack.log.message(renderE2eReviewTable(finalized), {
        ...common,
        spacing: 1,
      });

      const confirmed = await runPrompt(() =>
        clack.confirm({
          ...common,
          message: 'Proceed with these parameters? (select No to edit any value, including .env values)',
          initialValue: true,
        }),
      );
      if (confirmed === null) return null;
      if (confirmed) return finalized;

      const editOptions: Array<{ value: EditField; label: string; hint?: string }> = [
        { value: 'phase', label: 'Phase', hint: `${updated.phase} [${updated.sources.phase}]` },
        {
          value: 'owners',
          label: 'Owner(s)',
          hint: `${updated.owners.map((o) => shortIdentifier(o, 8, 4)).join(', ')} [${updated.sources.owners}]`,
        },
        {
          value: 'writersFile',
          label: 'Writers file',
          hint: `${formatSourceLabel(updated.writersFile, updated.repoRoot)} [${updated.sources.writersFile}]`,
        },
        { value: 'runTag', label: 'Run tag', hint: `${updated.runTag} [${updated.sources.runTag}]` },
        { value: 'serverUrl', label: 'Relayer URL', hint: `${updated.serverUrl} [${updated.sources.serverUrl}]` },
        {
          value: 'databaseUrl',
          label: 'Database URL',
          hint: `${maskDatabaseUrl(updated.databaseUrl!)} [${updated.sources.databaseUrl}]`,
        },
        {
          value: 'accountId',
          label: 'Account ID',
          hint: `${shortIdentifier(updated.accountId!, 8, 4)} [${updated.sources.accountId}]`,
        },
        {
          value: 'delegatePrivateKey',
          label: 'Private Key',
          hint: `[hidden] [${updated.sources.delegatePrivateKey}]`,
        },
      ];
      if (updated.phase === 'all' || updated.phase === 'seed' || updated.phase === 'stop-resume') {
        editOptions.push({
          value: 'bulkCount',
          label: 'Bulk count',
          hint: `${updated.bulkCount} [${updated.sources.bulkCount}]`,
        });
      }
      if (updated.phase === 'all' || updated.phase === 'stop-resume' || updated.phase === 'concurrency') {
        editOptions.push({
          value: 'renewalEpochs',
          label: 'Renewal epochs',
          hint: `${updated.renewalEpochs} [${updated.sources.renewalEpochs}]`,
        });
      }
      if (updated.phase === 'all' || updated.phase === 'concurrency') {
        editOptions.push({
          value: 'concurrencyMaxPerMinute',
          label: 'Max TX/min',
          hint: `${updated.concurrencyMaxPerMinute} [${updated.sources.concurrencyMaxPerMinute}]`,
        });
      }
      if (updated.phase === 'expiry-verify') {
        editOptions.push({
          value: 'expirySweepTimeoutSec',
          label: 'Sweep timeout (sec)',
          hint: `${updated.expirySweepTimeoutSec} [${updated.sources.expirySweepTimeoutSec}]`,
        });
      }
      editOptions.push(
        { value: 'all', label: 'Edit all parameters', hint: 'Walk through every field step-by-step' },
        { value: 'cancel', label: 'Cancel run', hint: 'Exit without running' },
      );

      const field = await runPrompt(() =>
        clack.select<EditField>({
          ...common,
          message: 'Which parameter would you like to edit?',
          options: editOptions,
        }),
      );
      if (field === null || field === 'cancel') {
        clack.cancel('Run cancelled by user.', common);
        return null;
      }

      if (field === 'all') {
        if (!(await promptPhase())) return null;
        if (!(await promptOwners())) return null;
        if (!(await promptWritersFile())) return null;
        if (!(await promptRunTag())) return null;
        if (!(await promptServerUrl())) return null;
        if (!(await promptDatabaseUrl())) return null;
        if (!(await promptAccountId())) return null;
        if (!(await promptPrivateKey())) return null;
        if (
          (updated.phase === 'all' || updated.phase === 'seed' || updated.phase === 'stop-resume') &&
          !(await promptBulkCount())
        ) {
          return null;
        }
        if (
          (updated.phase === 'all' || updated.phase === 'stop-resume' || updated.phase === 'concurrency') &&
          !(await promptRenewalEpochs())
        ) {
          return null;
        }
        if ((updated.phase === 'all' || updated.phase === 'concurrency') && !(await promptConcurrencyRpm())) {
          return null;
        }
        if (updated.phase === 'expiry-verify' && !(await promptExpiryTimeout())) {
          return null;
        }
      } else {
        const handlers: Record<Exclude<EditField, 'all' | 'cancel'>, () => Promise<boolean>> = {
          phase: async () => {
            if (!(await promptPhase())) return false;
            if ((updated.phase === 'all' || updated.phase === 'stop-resume') && updated.bulkCount < 2) {
              if (!(await promptBulkCount())) return false;
            }
            if (updated.phase === 'expiry-verify' && updated.sources.runTag === 'generated') {
              return promptRunTag();
            }
            return true;
          },
          owners: promptOwners,
          writersFile: promptWritersFile,
          runTag: promptRunTag,
          serverUrl: promptServerUrl,
          databaseUrl: promptDatabaseUrl,
          accountId: promptAccountId,
          delegatePrivateKey: promptPrivateKey,
          bulkCount: promptBulkCount,
          renewalEpochs: promptRenewalEpochs,
          concurrencyMaxPerMinute: promptConcurrencyRpm,
          expirySweepTimeoutSec: promptExpiryTimeout,
        };
        if (!(await handlers[field]())) return null;
      }
    }
  } catch (err) {
    throw new Error(scrubWizardLine(cleanError(err)));
  } finally {
    promptActive = false;
    detachStderr?.();
    flushBufferedStderr();
  }
}

export function createE2eFatalErrorHandler(params: {
  runAbort: AbortController;
  getTicker: () => NodeJS.Timeout | null;
  getUi: () => E2eTerminalUi | null;
  getActivePhaseLabel: () => string;
  scrub: (text: string) => string;
  buildSummary: (errorMessage: string) => E2eRunSummary;
  exit?: (code: number) => void;
}): (origin: string, err: unknown) => void {
  let fatalHandled = false;
  const exitFn = params.exit ?? ((code: number) => process.exit(code));
  return (origin: string, err: unknown) => {
    if (fatalHandled) return;
    fatalHandled = true;
    try {
      const t = params.getTicker();
      if (t) clearInterval(t);
    } catch {
      // Ignore timer teardown failures during fatal shutdown.
    }
    try {
      if (!params.runAbort.signal.aborted) {
        params.runAbort.abort(new Error(`Fatal ${origin}: ${params.scrub(cleanError(err))}`));
      }
    } catch {
      // Ignore abort errors during fatal shutdown.
    }
    const ui = params.getUi();
    try {
      const raw = err instanceof Error ? err.stack ?? err.message : String(err);
      const scrubbed = params.scrub(raw);
      ui?.appendLogLines(`CRASH (${origin}): ${scrubbed}`);
      ui?.failPhase(params.getActivePhaseLabel(), scrubbed);
      ui?.renderSummary(params.buildSummary(`${origin}: ${params.scrub(cleanError(err))}`));
    } catch {
      // Never recurse on EPIPE/ENOSPC while reporting a fatal error.
    }
    try {
      ui?.close();
    } catch {
      // Ignore UI close failures during fatal shutdown.
    }
    exitFn(1);
  };
}

export async function runE2eMode(
  argv: string[],
  options: { skipIntro?: boolean } = {},
): Promise<void> {
  const draft = resolveE2eDraftConfig(argv);
  if (draft.help) {
    console.log(formatModeUsage('e2e'));
    return;
  }

  let cfg: ParsedE2eConfig;
  if (draft.ci) {
    cfg = finalizeE2eConfig(draft);
  } else {
    const interactiveCfg = await promptInteractiveE2eConfig(draft, {
      skipIntro: options.skipIntro,
    });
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

  const activeForbiddenTokens: string[] = [
    delegatePrivateKey,
    ...extractDatabasePasswordTokens(databaseUrl),
    ownerBearerToken,
    `e2e-sentinel-${runTag}`,
  ];

  const scrub = (text: string) => scrubSecrets(text, activeForbiddenTokens);
  const explicitOwners =
    sources.owners === 'CLI --owner' || sources.owners === 'interactive input' ? owners : undefined;
  const explicitWritersFile =
    sources.writersFile === 'CLI --writers-file' || sources.writersFile === 'interactive input'
      ? writersFile
      : undefined;
  const retryCommand = buildE2eRetryCommand({
    phase,
    runTag,
    owners: explicitOwners,
    writersFile: explicitWritersFile,
    defaultWritersFile: cfg.defaultWritersFile,
    envFiles: cfg.explicitEnvFiles,
    bulkCount,
    renewalEpochs,
    concurrencyMaxPerMinute,
    expirySweepTimeoutSec,
    deleteOldBlob: deleteOldBlobCli,
  });
  const cleanupCommand = buildE2eCleanupCommand({
    runTags: [runTag],
    owners: explicitOwners,
    envFiles: cfg.explicitEnvFiles,
  });

  const runAbort = new AbortController();
  const startedAtMs = Date.now();
  const phaseRows: E2eSummaryPhaseRow[] = [];
  let activePhaseLabel = 'Testnet safety verification';
  let failureMessage: string | undefined;
  let signalReceived = false;

  let uiRef: E2eTerminalUi | null = null;
  let client: E2eMemWalClient | null = null;
  let db: E2eDb | null = null;
  let ticker: NodeJS.Timeout | null = null;
  let listenersAttached = false;

  const onSignal = (sig: NodeJS.Signals) => {
    if (!signalReceived) {
      signalReceived = true;
      runAbort.abort(new Error(`Interrupted by ${sig}`));
      try {
        uiRef?.warn(`${sig} received — draining active work and saving summary to ${logPath}...`);
      } catch {
        // Never block signal abort on UI write failure.
      }
    }
  };
  const onFatalProcessError = createE2eFatalErrorHandler({
    runAbort,
    getTicker: () => ticker,
    getUi: () => uiRef,
    getActivePhaseLabel: () => activePhaseLabel,
    scrub,
    buildSummary: (errorMessage) => ({
      runTag,
      phase,
      network: 'testnet',
      serverUrl,
      owners,
      outcome: 'FAILED',
      durationMs: Date.now() - startedAtMs,
      logPath,
      phases: phaseRows,
      errorMessage,
      retryCommand,
      cleanupCommand,
    }),
  });
  const onUncaught = (err: Error) => onFatalProcessError('uncaughtException', err);
  const onUnhandled = (reason: unknown) => onFatalProcessError('unhandledRejection', reason);

  const sqlitePath = path.join(stateDir, 'renewal-state', 'renewal.sqlite');
  let activePhaseName = 'preflight-guard';
  let lastLoggedMilestone = '';
  const recentPhaseLines: string[] = [];
  const pushRecentPhaseLine = (line: string) => {
    recentPhaseLines.unshift(line);
    if (recentPhaseLines.length > 4) recentPhaseLines.pop();
  };
  const loggedCreatedJobIds = new Set<string>();
  const ownerSummaryLine = `account ${shortIdentifier(accountId, 8, 6)} · owner ${shortIdentifier(owner, 8, 6)}`;

  try {
    const ui = new E2eTerminalUi({
      logPath,
      scrub,
      runHeader: `=== renewal e2e mode=${cfg.ci ? 'ci' : 'interactive'} phase=${phase} runTag=${runTag} owners=${owners.join(',')} ===`,
    });
    uiRef = ui;
    ui.appendLogLines(
      `SOURCES: phase=${sources.phase} owners=${sources.owners} writers=${sources.writersFile} relayer=${sources.serverUrl} db=${sources.databaseUrl} account=${sources.accountId} key=${sources.delegatePrivateKey}`,
    );

    process.on('SIGINT', onSignal);
    process.on('SIGTERM', onSignal);
    process.on('uncaughtException', onUncaught);
    process.on('unhandledRejection', onUnhandled);
    listenersAttached = true;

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
    ui.renderInterruptBanner({
      message:
        'Press Ctrl-C once at any time to stop cleanly, drain child processes, and save a full scrubbed log.',
      resumeLabel: 'Retry / resume with the same run tag:',
      resumeCommand: retryCommand,
      extraCommands: [{ label: 'Cleanup E2E namespaces later:', command: cleanupCommand }],
    });

    client = new E2eMemWalClient({
      serverUrl,
      delegatePrivateKey,
      accountId,
      ownerBearerToken,
    });
    activeForbiddenTokens.push(client.seedHex);
    db = new E2eDb(databaseUrl);

    const activeUi = ui;
    ticker = setInterval(() => {
      if (activePhaseName !== 'stop-resume' && activePhaseName !== 'concurrency') return;
      const snap = readRenewalProgress(sqlitePath);
      if (!snap || snap.status !== 'running') return;
      if (snap.total > 0) {
        const skipPart = snap.skipped > 0 ? ` · skipped=${snap.skipped}` : '';
        const failPart = snap.failedAfterPayment > 0 ? ` · err=${snap.failedAfterPayment}` : '';
        const detail = `run=${snap.shortId} · migrated=${snap.migrated}/${snap.total} · remaining=${snap.seeded}${skipPart}${failPart}`;
        activeUi.updateSpinner(detail, [ownerSummaryLine, ...recentPhaseLines]);
        if (detail !== lastLoggedMilestone) {
          lastLoggedMilestone = detail;
          activeUi.appendLogLines(`PROGRESS [${activePhaseLabel}]: ${detail}`);
        }
      } else {
        activeUi.updateSpinner(`run=${snap.shortId} · status=${snap.status} · preparing cohort...`, [
          ownerSummaryLine,
          ...recentPhaseLines,
        ]);
      }
    }, 1_500);
    ticker.unref?.();

    ui.startPhase('🛡️', activePhaseLabel, `verifying ${serverUrl} & writers`, [ownerSummaryLine]);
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
      explicitOwners,
      explicitEnvFiles: cfg.explicitEnvFiles,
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
          case 'preflight_step': {
            const detail = String(data.detail ?? '');
            ui.appendLogLines(`PREFLIGHT_STEP: step=${String(data.step ?? '')} ${detail}`);
            ui.updateSpinner(detail, [ownerSummaryLine]);
            break;
          }
          case 'seed_started': {
            const count = String(data.count ?? 0);
            const ns = String(data.namespace ?? '');
            ui.appendLogLines(`SEED_START: accountId=${accountId} owner=${owner} ns=${ns} count=${count}`);
            ui.updateSpinner(`seeding ${count} memories`, [ownerSummaryLine, `namespace: ${ns}`]);
            ui.info(`Seeding ${count} memories into ${ns}...`);
            break;
          }
          case 'seed_batch':
          case 'concurrency_seed_batch': {
            const batchIndex = Number(data.batchIndex ?? 0);
            const totalBatches = Number(data.totalBatches ?? 0);
            const status = String(data.status ?? '');
            const completedCount = Number(data.completedCount ?? 0);
            const totalCount = Number(data.totalCount ?? 0);
            const batchSize = Number(data.batchSize ?? 0);
            const namespaces = Array.isArray(data.namespaces) ? data.namespaces.map(String) : [];
            const nsLabel = namespaces.join(', ');
            if (status === 'submitted') {
              const jobIds = Array.isArray(data.jobIds) ? data.jobIds.map(String) : [];
              ui.appendLogLines(
                `MEMORY_BATCH_SUBMITTED [${event}]: batch=${batchIndex}/${totalBatches} accountId=${accountId} owner=${owner} ns=${nsLabel} jobs=${jobIds.length}`,
              );
              ui.updateSpinner(
                `batch ${batchIndex}/${totalBatches} · ${completedCount}/${totalCount} memories created`,
                [
                  ownerSummaryLine,
                  `in-flight: batch ${batchIndex}/${totalBatches} (${jobIds.length} jobs) -> ${nsLabel}`,
                  ...recentPhaseLines,
                ],
              );
            } else if (status === 'polling') {
              const bDone = Number(data.batchDone ?? 0);
              const bUploaded = Number(data.batchUploaded ?? 0);
              const bRunning = Number(data.batchRunning ?? 0);
              const bPending = Number(data.batchPending ?? 0);
              const bFailed = Number(data.batchFailed ?? 0);
              const newlyCompleted = Array.isArray(data.newlyCompleted)
                ? (data.newlyCompleted as Array<{ jobId?: string; namespace?: string; blobId?: string }>)
                : [];
              for (const m of newlyCompleted) {
                const jid = String(m.jobId ?? '');
                if (jid) loggedCreatedJobIds.add(jid);
                ui.appendLogLines(
                  `MEMORY_CREATED [${event}]: accountId=${accountId} owner=${owner} ns=${String(m.namespace ?? '')} jobId=${jid} blobId=${String(m.blobId ?? '')}`,
                );
                pushRecentPhaseLine(
                  `created: blob ${shortIdentifier(String(m.blobId ?? ''), 8, 6)} · ns ${String(m.namespace ?? '')}`,
                );
              }
              const parts = [`${bDone}/${batchSize} done`];
              if (bUploaded > 0) parts.push(`${bUploaded} uploaded`);
              if (bRunning > 0) parts.push(`${bRunning} running`);
              if (bPending > 0) parts.push(`${bPending} pending`);
              if (bFailed > 0) parts.push(`${bFailed} failed`);
              const batchSummary = parts.join(' · ');
              ui.updateSpinner(
                `batch ${batchIndex}/${totalBatches} · ${completedCount}/${totalCount} memories (${batchSummary})`,
                [
                  ownerSummaryLine,
                  `batch ${batchIndex}/${totalBatches}: ${batchSummary} -> ${nsLabel}`,
                  ...recentPhaseLines,
                ],
              );
            } else if (status === 'completed') {
              const memories = Array.isArray(data.memories)
                ? (data.memories as Array<{ jobId?: string; namespace?: string; blobId?: string }>)
                : [];
              for (const m of memories) {
                const jid = String(m.jobId ?? '');
                if (!jid || !loggedCreatedJobIds.has(jid)) {
                  if (jid) loggedCreatedJobIds.add(jid);
                  ui.appendLogLines(
                    `MEMORY_CREATED [${event}]: accountId=${accountId} owner=${owner} ns=${String(m.namespace ?? '')} jobId=${jid} blobId=${String(m.blobId ?? '')}`,
                  );
                }
              }
              if (recentPhaseLines.length === 0) {
                for (const m of memories.slice(-3)) {
                  pushRecentPhaseLine(
                    `created: blob ${shortIdentifier(String(m.blobId ?? ''), 8, 6)} · ns ${String(m.namespace ?? '')}`,
                  );
                }
              }
              ui.updateSpinner(
                `batch ${batchIndex}/${totalBatches} · ${completedCount}/${totalCount} memories created`,
                [ownerSummaryLine, ...recentPhaseLines],
              );
            }
            break;
          }
          case 'stop_resume_step': {
            const step = String(data.step ?? '');
            const status = String(data.status ?? '');
            if (status === 'started') {
              const labelMap: Record<string, string> = {
                plan: 'Running read-only plan check...',
                stop: `Running renewal (will SIGINT stop after ${String(data.stopAfter ?? stopAfter)} migrations)...`,
                resume: `Resuming renewal run ${shortIdentifier(String(data.runId ?? ''), 10, 6)}...`,
                verify_checksums: 'Verifying exact-once SQLite journal, DB checksums & secret-leak audit...',
              };
              const msg = labelMap[step] ?? `Step ${step}`;
              ui.appendLogLines(`STOP_RESUME_STEP: step=${step} status=started`);
              ui.updateSpinner(msg, [ownerSummaryLine, ...recentPhaseLines]);
              ui.info(msg);
            } else if (status === 'completed' && step === 'plan') {
              const eligible = String(data.eligibleUniqueBlobs ?? '?');
              const estWal = String(data.estimatedWal ?? '?');
              const skips = String(data.skipsTotal ?? 0);
              const line = `Read-only plan complete: eligible=${eligible} blobs · skips=${skips} · est WAL=${estWal}`;
              ui.appendLogLines(`STOP_RESUME_PLAN: ${line}`);
              pushRecentPhaseLine(`plan: ${eligible} eligible blobs · skips=${skips} · est ${estWal} WAL`);
              ui.info(line);
            } else if (status === 'completed' && step === 'status') {
              const counts = data.counts as Record<string, unknown> | undefined;
              const line = `Mid-run SQLite status: migrated=${String(counts?.migrated ?? '?')} · seeded=${String(counts?.seeded ?? '?')} · skipped=${String(counts?.skipped ?? 0)}`;
              ui.info(line);
            }
            break;
          }
          case 'renewal_event': {
            const childEvent = String(data.childEvent ?? '');
            if (childEvent === 'cohort_scanned') {
              const queued = String(data.totalWork ?? 0);
              ui.appendLogLines(
                `COHORT_SCANNED: owner=${owner} queued=${queued} resumed=${String(data.resumedPending ?? 0)}`,
              );
              ui.updateSpinner(`cohort scanned (${queued} queued)`, [ownerSummaryLine, ...recentPhaseLines]);
              ui.info(`Cohort scanned: ${queued} queued (${String(data.resumedPending ?? 0)} resumed)`);
            } else if (childEvent === 'migrated') {
              const fullBlob = String(data.blobId ?? '');
              const fullOwner = String(data.owner ?? owner);
              const nsPart = data.namespace ? ` (${String(data.namespace)})` : '';
              ui.appendLogLines(
                `MEMORY_MIGRATED: owner=${fullOwner} blobId=${fullBlob} ns=${String(data.namespace ?? '')} oldObj=${String(data.oldObjectId ?? '')} newObj=${String(data.newObjectId ?? '')} epoch=${String(data.oldEndEpoch ?? '?')}->${String(data.newEndEpoch ?? '?')} writer=${String(data.writer ?? '')} rows=${String(data.updatedVectorEntries ?? 0)}`,
              );
              const blobId = shortIdentifier(fullBlob, 8, 6);
              pushRecentPhaseLine(
                `migrated: acct ${shortIdentifier(fullOwner, 6, 4)} · blob ${blobId}${nsPart} · epoch ${String(data.oldEndEpoch ?? '?')}->${String(data.newEndEpoch ?? '?')}`,
              );
              ui.updateSpinner(
                `migrated blob ${blobId} (epoch ${String(data.oldEndEpoch ?? '?')}->${String(data.newEndEpoch ?? '?')})`,
                [ownerSummaryLine, ...recentPhaseLines],
              );
            } else if (childEvent === 'memory_skipped') {
              ui.appendLogLines(
                `MEMORY_SKIPPED: owner=${String(data.owner ?? owner)} blobId=${String(data.blobId ?? '')} reason=${String(data.reason ?? 'unknown')}`,
              );
              ui.warn(`Skipped blob ${shortIdentifier(String(data.blobId ?? ''))} (${String(data.reason ?? 'unknown')})`);
            } else if (childEvent === 'run_stopped') {
              ui.info(`Renewal paused cleanly: ${String(data.reason ?? 'stopped')}`);
            } else if (childEvent === 'run_complete') {
              ui.success(`Renewal finished: migrated=${String(data.migrated ?? 0)} · SUI=${String(data.totalSui ?? '?')} · WAL=${String(data.totalWal ?? '?')}`);
            }
            break;
          }
          case 'concurrency_seed': {
            const count = String(data.count ?? 0);
            ui.appendLogLines(`CONCURRENCY_SEED_START: accountId=${accountId} owner=${owner} count=${count}`);
            ui.updateSpinner(`seeding ${count} concurrency test memories`, [
              ownerSummaryLine,
              'namespaces: live, forget, restore, short',
            ]);
            ui.info(`Seeding ${count} memories across live/forget/restore/short namespaces...`);
            break;
          }
          case 'concurrency_memory_created': {
            const source = String(data.source ?? 'sdk').toUpperCase();
            const fullBlob = String(data.blobId ?? '');
            const ns = String(data.namespace ?? '');
            ui.appendLogLines(
              `CONCURRENCY_MEMORY_CREATED: source=${source} accountId=${accountId} owner=${owner} ns=${ns} jobId=${String(data.jobId ?? '')} blobId=${fullBlob}`,
            );
            pushRecentPhaseLine(
              `created (${source}): blob ${shortIdentifier(fullBlob, 8, 6)} · ns ${ns}`,
            );
            ui.updateSpinner(`concurrent ${source} write confirmed`, [ownerSummaryLine, ...recentPhaseLines]);
            break;
          }
          case 'concurrency_forget':
            ui.appendLogLines(`CONCURRENCY_FORGET: owner=${owner} ns=${String(data.namespace ?? '')}`);
            pushRecentPhaseLine(`forgot: ns ${String(data.namespace ?? '')}`);
            ui.info(`Triggered concurrent forget on ${String(data.namespace ?? '')}`);
            break;
          case 'concurrency_importance':
            ui.appendLogLines(`CONCURRENCY_IMPORTANCE: owner=${owner} rows=${String(data.rows ?? 0)}`);
            pushRecentPhaseLine(`updated DB importance on ${String(data.rows ?? 0)} row(s)`);
            ui.info(`Triggered concurrent DB importance update on ${String(data.rows ?? 0)} row(s)`);
            break;
          case 'concurrency_sample': {
            const detail = `recall checks: ${String(data.recallSamples ?? 0)} SDK / ${String(data.mcpRecallSamples ?? 0)} MCP`;
            ui.appendLogLines(`CONCURRENCY_SAMPLE: ${detail}`);
            ui.updateSpinner(detail, [ownerSummaryLine, ...recentPhaseLines]);
            break;
          }
          case 'concurrency_step': {
            const step = String(data.step ?? '');
            const detail = String(data.detail ?? step);
            const quietLog = Boolean(data.quietLog);
            if (!quietLog) {
              ui.appendLogLines(`CONCURRENCY_STEP [${step}]: ${detail}`);
              pushRecentPhaseLine(`step: ${detail}`);
            }
            ui.updateSpinner(detail, [ownerSummaryLine, ...recentPhaseLines]);
            break;
          }
          case 'expiry_step': {
            const ns = String(data.namespace ?? '');
            const detail = String(data.detail ?? '');
            ui.appendLogLines(`EXPIRY_STEP [${String(data.step ?? '')}]: ns=${ns} ${detail}`);
            pushRecentPhaseLine(detail);
            ui.updateSpinner(detail, [ownerSummaryLine, `namespace: ${ns}`, ...recentPhaseLines.slice(0, 2)]);
            break;
          }
          case 'expiry_poll': {
            const ns = String(data.namespace ?? '');
            const total = Number(data.total ?? 0);
            const pending = Number(data.pending ?? 0);
            const syncedCount = Number(data.syncedCount ?? 0);
            const expiresAtCount = Number(data.expiresAtCount ?? 0);
            const epochRange =
              data.minEndEpoch !== null && data.minEndEpoch !== undefined
                ? ` · endEpoch ${String(data.minEndEpoch)}..${String(data.maxEndEpoch ?? data.minEndEpoch)}`
                : '';
            const detail = `waiting for sweep: ${pending}/${total} pending (${formatDurationMs(Number(data.elapsedMs ?? 0))})`;
            const statusLine = `rows: synced=${syncedCount}/${total} · expires_at=${expiresAtCount}/${total}${epochRange}`;
            ui.appendLogLines(`EXPIRY_POLL: owner=${owner} ns=${ns} ${detail} · ${statusLine}`);
            ui.updateSpinner(detail, [ownerSummaryLine, `namespace: ${ns}`, statusLine]);
            break;
          }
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
      activePhaseName = name;
      activePhaseLabel = `Phase: ${name}`;
      recentPhaseLines.length = 0;
      const pStart = Date.now();
      ui.startPhase(emoji, activePhaseLabel, description, [ownerSummaryLine]);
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
      await runPhase('🔍', 'preflight', 'checking relayer health, advisory lock, stale sessions, writer balances', () =>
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
      retryCommand,
      cleanupCommand,
    });
  } catch (error) {
    failureMessage = scrub(cleanError(error));
    const stack = error instanceof Error ? error.stack ?? error.message : String(error);
    uiRef?.appendLogLines(`ERROR: ${scrub(stack)}`);
    const outcome = runAbort.signal.aborted ? 'STOPPED' : 'FAILED';
    if (phaseRows.every((p) => p.status !== 'failed')) {
      uiRef?.failPhase(activePhaseLabel, failureMessage);
    }
    uiRef?.renderSummary({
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
      retryCommand,
      cleanupCommand: error instanceof StaleE2eSessionsError ? error.cleanupCommand : cleanupCommand,
    });
    process.exitCode = 1;
  } finally {
    if (ticker) clearInterval(ticker);
    uiRef?.close();
    if (listenersAttached) {
      process.off('SIGINT', onSignal);
      process.off('SIGTERM', onSignal);
      process.off('uncaughtException', onUncaught);
      process.off('unhandledRejection', onUnhandled);
    }
    client?.destroy();
    if (db) await db.close();
  }
}
