import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { lstat, readdir, realpath, rm, stat } from 'node:fs/promises';
import path from 'node:path';
import type { Readable, Writable } from 'node:stream';
import { parseArgs } from 'node:util';
import * as clack from '@clack/prompts';
import {
  CLI_MODE_SPECS,
  E2E_RUN_TAG_RE,
  buildE2eCleanupCommand,
  buildParseArgsOptions,
  formatModeUsage,
  validateE2eRunTag,
} from './cli-modes.js';
import { maskDatabaseUrl } from './e2e-mode.js';
import {
  parseOwnerAddresses,
  resolveE2eDefaults,
  resolveRenewalLogPath,
  sanitizeLogId,
} from './env.js';
import { cleanError } from './retry.js';
import {
  attachStderrInterceptor,
  E2eTerminalUi,
  renderTable,
  shortIdentifier,
  wrapDisplayText,
  type E2eSummaryPhaseRow,
} from './ui.js';
import { E2eMemWalClient } from '../scripts/e2e/client.js';
import { e2eNamespaces, parseE2eNamespace, runCleanupPhase } from '../scripts/e2e/phases.js';
import {
  assertSafeTestnetCleanupTarget,
  assertSafeTestnetDatabaseUrl,
  assertSafeTestnetServerUrl,
  E2eDb,
  extractDatabasePasswordTokens,
  scrubSecrets,
  type E2eDbNamespaceRow,
} from '../scripts/e2e/runner.js';

const LOCAL_E2E_LOG_FILE_RE = /^(?:e2e|output)-(.+)\.log$/;

export interface E2eLocalSessionEntry {
  runTag: string;
  hasLocalState: boolean;
  localStateDir: string;
  hasLogFile: boolean;
  mtimeMs: number | null;
}

export interface E2eSessionInfo {
  runTag: string;
  dbRowCount: number;
  namespaces: Array<{ suffix: string; namespace: string; rows: number }>;
  hasLocalState: boolean;
  localStateDir: string;
  hasLogFile: boolean;
  lastActivityAt: string | null;
  sources: Array<'db' | 'local-state' | 'local-log'>;
}

export interface E2eCleanupParamSources {
  runTags: string;
  owners: string;
  serverUrl: string;
  databaseUrl: string;
  accountId: string;
  delegatePrivateKey: string;
  removeLocalState: string;
}

export interface DraftE2eCleanupConfig {
  help: boolean;
  ci: boolean;
  all: boolean;
  runTags: string[];
  owners: string[];
  defaultOwnersError?: string;
  removeLocalState: boolean;
  localRenewalDir: string;
  repoRoot: string | null;
  defaultStateBaseDir: string;
  databaseUrl?: string;
  delegatePrivateKey?: string;
  accountId?: string;
  serverUrl: string;
  ownerBearerToken: string;
  explicitEnvFiles: string[];
  loadedEnvFiles: string[];
  sources: E2eCleanupParamSources;
}

export interface ParsedE2eCleanupConfig {
  help: boolean;
  ci: boolean;
  all: boolean;
  runTags: string[];
  owners: string[];
  owner: string;
  removeLocalState: boolean;
  localRenewalDir: string;
  repoRoot: string | null;
  defaultStateBaseDir: string;
  logPath: string;
  databaseUrl: string;
  delegatePrivateKey: string;
  accountId: string;
  serverUrl: string;
  ownerBearerToken: string;
  explicitEnvFiles: string[];
  loadedEnvFiles: string[];
  sources: E2eCleanupParamSources;
}

function formatSourceLabel(rawSource: string | undefined, anchorRoot: string | null): string {
  if (!rawSource) return 'missing';
  if (
    rawSource === 'shell env' ||
    rawSource === 'default' ||
    rawSource === 'interactive input' ||
    rawSource === 'session picker' ||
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

export function parseRunTagList(rawValues: string[], label = '--run-tag'): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of rawValues) {
    for (const part of raw.split(',')) {
      const trimmed = part.trim();
      if (!trimmed) continue;
      const valid = validateE2eRunTag(trimmed, label);
      if (seen.has(valid)) continue;
      seen.add(valid);
      out.push(valid);
    }
  }
  return out;
}

export function selectActionableCleanupSessions(
  sessions: E2eSessionInfo[],
  removeLocalState: boolean,
): E2eSessionInfo[] {
  return sessions.filter((s) => s.dbRowCount > 0 || (removeLocalState && s.hasLocalState));
}

export const parseRunTagFromNamespace = parseE2eNamespace;

export async function discoverLocalE2eSessions(
  localRenewalDir: string,
  defaultStateBaseDir: string,
): Promise<E2eLocalSessionEntry[]> {
  const byTag = new Map<string, E2eLocalSessionEntry>();
  const ensure = (runTag: string): E2eLocalSessionEntry => {
    let entry = byTag.get(runTag);
    if (!entry) {
      entry = {
        runTag,
        hasLocalState: false,
        localStateDir: path.join(defaultStateBaseDir, runTag),
        hasLogFile: false,
        mtimeMs: null,
      };
      byTag.set(runTag, entry);
    }
    return entry;
  };

  if (existsSync(defaultStateBaseDir)) {
    const entries = await readdir(defaultStateBaseDir, { withFileTypes: true }).catch(() => []);
    for (const ent of entries) {
      if (!ent.isDirectory() || ent.name.startsWith('.')) continue;
      if (!E2E_RUN_TAG_RE.test(ent.name) || ent.name.includes('..')) continue;
      const item = ensure(ent.name);
      item.hasLocalState = true;
      const st = await stat(path.join(defaultStateBaseDir, ent.name)).catch(() => null);
      if (st && (item.mtimeMs === null || st.mtimeMs > item.mtimeMs)) {
        item.mtimeMs = st.mtimeMs;
      }
    }
  }

  if (existsSync(localRenewalDir)) {
    const entries = await readdir(localRenewalDir, { withFileTypes: true }).catch(() => []);
    for (const ent of entries) {
      if (!ent.isFile()) continue;
      if (ent.name.startsWith('e2e-cleanup-') || ent.name.startsWith('output-cleanup-')) continue;
      const m = LOCAL_E2E_LOG_FILE_RE.exec(ent.name);
      if (!m) continue;
      const tag = m[1];
      if (!tag || !E2E_RUN_TAG_RE.test(tag) || tag.includes('..')) continue;
      const item = ensure(tag);
      item.hasLogFile = true;
      const st = await stat(path.join(localRenewalDir, ent.name)).catch(() => null);
      if (st && (item.mtimeMs === null || st.mtimeMs > item.mtimeMs)) {
        item.mtimeMs = st.mtimeMs;
      }
    }
  }

  return [...byTag.values()];
}

export function mergeE2eSessions(params: {
  dbRows: E2eDbNamespaceRow[];
  localSessions: E2eLocalSessionEntry[];
  defaultStateBaseDir: string;
}): E2eSessionInfo[] {
  interface MutableSession {
    runTag: string;
    dbRowCount: number;
    namespaces: Array<{ suffix: string; namespace: string; rows: number }>;
    hasLocalState: boolean;
    localStateDir: string;
    hasLogFile: boolean;
    lastActivityMs: number | null;
    sources: Set<'db' | 'local-state' | 'local-log'>;
  }

  const byTag = new Map<string, MutableSession>();
  const ensure = (runTag: string): MutableSession => {
    let entry = byTag.get(runTag);
    if (!entry) {
      entry = {
        runTag,
        dbRowCount: 0,
        namespaces: [],
        hasLocalState: false,
        localStateDir: path.join(params.defaultStateBaseDir, runTag),
        hasLogFile: false,
        lastActivityMs: null,
        sources: new Set(),
      };
      byTag.set(runTag, entry);
    }
    return entry;
  };

  for (const row of params.dbRows) {
    const parsed = parseRunTagFromNamespace(row.namespace);
    if (!parsed) continue;
    const entry = ensure(parsed.runTag);
    entry.dbRowCount += row.rowCount;
    entry.namespaces.push({ suffix: parsed.suffix, namespace: row.namespace, rows: row.rowCount });
    entry.sources.add('db');
    if (row.lastUpdatedAt) {
      const ms = Date.parse(row.lastUpdatedAt);
      if (Number.isFinite(ms) && (entry.lastActivityMs === null || ms > entry.lastActivityMs)) {
        entry.lastActivityMs = ms;
      }
    }
  }

  for (const local of params.localSessions) {
    const entry = ensure(local.runTag);
    if (local.hasLocalState) {
      entry.hasLocalState = true;
      entry.localStateDir = local.localStateDir;
      entry.sources.add('local-state');
    }
    if (local.hasLogFile) {
      entry.hasLogFile = true;
      entry.sources.add('local-log');
    }
    if (local.mtimeMs !== null && (entry.lastActivityMs === null || local.mtimeMs > entry.lastActivityMs)) {
      entry.lastActivityMs = local.mtimeMs;
    }
  }

  const sessions: E2eSessionInfo[] = [...byTag.values()].map((s) => ({
    runTag: s.runTag,
    dbRowCount: s.dbRowCount,
    namespaces: s.namespaces.sort((a, b) => a.suffix.localeCompare(b.suffix)),
    hasLocalState: s.hasLocalState,
    localStateDir: s.localStateDir,
    hasLogFile: s.hasLogFile,
    lastActivityAt: s.lastActivityMs !== null ? new Date(s.lastActivityMs).toISOString() : null,
    sources: [...s.sources],
  }));

  sessions.sort((a, b) => {
    const aMs = a.lastActivityAt ? Date.parse(a.lastActivityAt) : -1;
    const bMs = b.lastActivityAt ? Date.parse(b.lastActivityAt) : -1;
    if (aMs !== bMs) return bMs - aMs;
    if (a.dbRowCount !== b.dbRowCount) return b.dbRowCount - a.dbRowCount;
    return a.runTag.localeCompare(b.runTag);
  });

  return sessions;
}

export async function discoverE2eSessions(params: {
  db: Pick<E2eDb, 'listE2eNamespaces'>;
  owner: string;
  localRenewalDir: string;
  defaultStateBaseDir: string;
}): Promise<E2eSessionInfo[]> {
  const [dbRows, localSessions] = await Promise.all([
    params.db.listE2eNamespaces(params.owner),
    discoverLocalE2eSessions(params.localRenewalDir, params.defaultStateBaseDir),
  ]);
  return mergeE2eSessions({
    dbRows,
    localSessions,
    defaultStateBaseDir: params.defaultStateBaseDir,
  });
}

function formatCompactTimestamp(iso: string | null): string {
  if (!iso) return '-';
  return iso.replace('T', ' ').slice(0, 16) + ' UTC';
}

export function renderE2eSessionsTable(sessions: E2eSessionInfo[]): string {
  const rows = sessions.map((s) => {
    const nsSummary =
      s.namespaces.length > 0
        ? s.namespaces.map((n) => `${n.suffix}(${n.rows})`).join(', ')
        : '(no DB rows)';
    const localSummary =
      s.hasLocalState && s.hasLogFile
        ? 'state + log'
        : s.hasLocalState
          ? 'state dir'
          : s.hasLogFile
            ? 'log only'
            : '-';
    return [
      s.runTag,
      String(s.dbRowCount),
      nsSummary,
      localSummary,
      formatCompactTimestamp(s.lastActivityAt),
    ];
  });
  return renderTable(
    `Discovered E2E Sessions (${sessions.length})`,
    ['Run Tag', 'DB Rows', 'Namespaces', 'Local', 'Last Activity'],
    rows,
  );
}

export function renderE2eCleanupReviewTable(
  cfg: ParsedE2eCleanupConfig,
  sessionsByTag: ReadonlyMap<string, E2eSessionInfo> = new Map(),
): string {
  const tagDetails = cfg.runTags.map((tag) => {
    const info = sessionsByTag.get(tag);
    if (!info) return tag;
    return `${tag} (${info.dbRowCount} DB rows)`;
  });
  const rows: string[][] = [
    ['Run tag(s)', tagDetails.join(', '), cfg.sources.runTags],
    ['Remove local state', cfg.removeLocalState ? 'YES (delete state/e2e/<tag>)' : 'NO (remote namespaces only)', cfg.sources.removeLocalState],
    ['Owner', shortIdentifier(cfg.owner, 10, 6), cfg.sources.owners],
    ['Relayer URL', cfg.serverUrl, cfg.sources.serverUrl],
    ['Database URL', maskDatabaseUrl(cfg.databaseUrl), cfg.sources.databaseUrl],
    ['Account ID', shortIdentifier(cfg.accountId, 10, 6), cfg.sources.accountId],
    ['Private Key', '[configured (hidden)]', cfg.sources.delegatePrivateKey],
    ['Log File', formatSourceLabel(cfg.logPath, cfg.repoRoot), 'default'],
  ];
  return renderTable('Review E2E Cleanup Configuration', ['Parameter', 'Value', 'Source'], rows);
}

export function resolveE2eCleanupDraftConfig(
  argv: string[],
  options: { env?: NodeJS.ProcessEnv; startDirs?: string[] } = {},
): DraftE2eCleanupConfig {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: false,
    options: buildParseArgsOptions('e2e-cleanup'),
  });
  if (positionals.length > 0) {
    throw new Error(`Unexpected positional argument(s) in e2e-cleanup mode: ${positionals.join(' ')}`);
  }

  if (values.help) {
    return { help: true } as DraftE2eCleanupConfig;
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

  const rawCliRunTags = (values['run-tag'] as string[] | undefined) ?? [];
  const cliRunTags = parseRunTagList(rawCliRunTags, '--run-tag');
  if (rawCliRunTags.length > 0 && cliRunTags.length === 0) {
    throw new Error('--run-tag must be a non-empty run tag');
  }
  const all = Boolean(values.all);
  const removeLocalState = Boolean(values['remove-local-state']);

  const databaseUrl = env.DATABASE_URL?.trim() || undefined;
  const delegatePrivateKey = env.MEMWAL_PRIVATE_KEY?.trim() || undefined;
  const accountId = env.MEMWAL_ACCOUNT_ID?.trim() || undefined;
  const serverUrl = env.MEMWAL_SERVER_URL?.trim() || 'https://relayer.dev.memwal.ai';

  return {
    help: false,
    ci: Boolean(values.ci) && !Boolean(values.interactive),
    all,
    runTags: cliRunTags,
    owners,
    ...(defaultOwnersError ? { defaultOwnersError } : {}),
    removeLocalState,
    localRenewalDir: defaults.localRenewalDir,
    repoRoot: anchorRoot,
    defaultStateBaseDir: defaults.defaultStateBaseDir,
    databaseUrl,
    delegatePrivateKey,
    accountId,
    serverUrl,
    ownerBearerToken: env.MEMWAL_OWNER_BEARER_TOKEN?.trim() || '',
    explicitEnvFiles,
    loadedEnvFiles: defaults.loadedEnvFiles,
    sources: {
      runTags: all ? 'CLI --all' : cliRunTags.length > 0 ? 'CLI --run-tag' : 'pending',
      owners: ownersSource,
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
      removeLocalState: values['remove-local-state'] ? 'CLI --remove-local-state' : 'default',
    },
  };
}

export function finalizeE2eCleanupConfig(
  draft: DraftE2eCleanupConfig,
  options: { allowEmptyForAll?: boolean } = {},
): ParsedE2eCleanupConfig {
  if (draft.help) {
    return { help: true } as ParsedE2eCleanupConfig;
  }
  if (draft.owners.length === 0) {
    if (draft.defaultOwnersError) {
      throw new Error(draft.defaultOwnersError);
    }
    throw new Error(
      'At least 1 owner address is required via --owner <0x...> or E2E_OWNER_ADDRESSES',
    );
  }
  if (!draft.databaseUrl) throw new Error('DATABASE_URL env var is required (set in env or repo .env)');
  assertSafeTestnetDatabaseUrl(draft.databaseUrl);
  assertSafeTestnetServerUrl(draft.serverUrl);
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
  const runTags = parseRunTagList(draft.runTags, '--run-tag');
  if (runTags.length === 0 && !(draft.all && options.allowEmptyForAll)) {
    throw new Error('At least 1 E2E run tag is required via --run-tag <tag> or --all');
  }

  const logSuffix =
    runTags.length === 1
      ? sanitizeLogId(runTags[0])
      : `${runTags.length}tags-${randomUUID().replaceAll('-', '').slice(0, 6)}`;

  return {
    help: false,
    ci: draft.ci,
    all: draft.all,
    runTags,
    owners: draft.owners,
    owner: draft.owners[0],
    removeLocalState: draft.removeLocalState,
    localRenewalDir: draft.localRenewalDir,
    repoRoot: draft.repoRoot,
    defaultStateBaseDir: draft.defaultStateBaseDir,
    logPath: resolveRenewalLogPath({
      mode: 'e2e-cleanup',
      id: logSuffix,
      localRenewalDir: draft.localRenewalDir,
    }),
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

function unwrapPrompt<T>(value: T, io: { output?: Writable }): Exclude<T, symbol> | null {
  if (clack.isCancel(value)) {
    clack.cancel('Cleanup cancelled by user.', io);
    return null;
  }
  return value as Exclude<T, symbol>;
}

async function defaultDiscoverSessions(draft: DraftE2eCleanupConfig): Promise<E2eSessionInfo[]> {
  if (!draft.databaseUrl || draft.owners.length === 0) {
    return mergeE2eSessions({
      dbRows: [],
      localSessions: await discoverLocalE2eSessions(draft.localRenewalDir, draft.defaultStateBaseDir),
      defaultStateBaseDir: draft.defaultStateBaseDir,
    });
  }
  assertSafeTestnetDatabaseUrl(draft.databaseUrl);
  const db = new E2eDb(draft.databaseUrl);
  try {
    await db.assertTestnetChainId();
    return await discoverE2eSessions({
      db,
      owner: draft.owners[0],
      localRenewalDir: draft.localRenewalDir,
      defaultStateBaseDir: draft.defaultStateBaseDir,
    });
  } finally {
    await db.close();
  }
}

export async function promptInteractiveE2eCleanup(
  draft: DraftE2eCleanupConfig,
  io: {
    input?: Readable;
    output?: Writable;
    interceptStderr?: boolean;
    skipIntro?: boolean;
    discoverSessions?: (draft: DraftE2eCleanupConfig) => Promise<E2eSessionInfo[]>;
  } = {},
): Promise<{ config: ParsedE2eCleanupConfig; sessions: E2eSessionInfo[] } | null> {
  if (!io.input && !process.stdin.isTTY) {
    throw new Error('Interactive mode requires a TTY stdin (pass --ci with --run-tag or --all)');
  }
  const common = {
    ...(io.input ? { input: io.input } : {}),
    ...(io.output ? { output: io.output } : {}),
  };
  const updated: DraftE2eCleanupConfig = {
    ...draft,
    owners: [...draft.owners],
    runTags: [...draft.runTags],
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
        if (promptActive) bufferedStderr.push({ kind, line });
        else emitCaptured({ kind, line });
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
      clack.intro('🧹 MemWal E2E Cleanup — Interactive Mode', common);
    }
    const spec = CLI_MODE_SPECS['e2e-cleanup'];
    const cols =
      (common.output as { columns?: number } | undefined)?.columns ??
      (common.output ? 80 : process.stdout.columns || 80);
    const noteWrapWidth = Math.min(104, Math.max(40, cols - 10));
    clack.note(
      wrapDisplayText(spec.description, noteWrapWidth),
      `${spec.emoji} About ${spec.title}`,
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

    const promptOwners = async (): Promise<boolean> => {
      const ownerInput = await runPrompt(() =>
        clack.text({
          ...common,
          message: `Owner address(es, comma-separated, max 2) [${updated.sources.owners}]:`,
          initialValue: updated.owners.join(', '),
          placeholder: '0x...',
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
      const trimmed = serverInput.trim();
      if (trimmed !== updated.serverUrl) updated.sources.serverUrl = 'interactive input';
      updated.serverUrl = trimmed;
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

    const promptManualRunTags = async (): Promise<boolean> => {
      const entered = await runPrompt(() =>
        clack.text({
          ...common,
          message: 'Enter E2E run tag(s) to clean up (comma-separated):',
          initialValue: updated.runTags.join(', '),
          placeholder: 'e.g. 33a584ee, 91bc04f2',
          validate: (val) => {
            try {
              const parsed = parseRunTagList([val ?? ''], 'Run tag');
              return parsed.length === 0 ? 'Enter at least 1 run tag' : undefined;
            } catch (err) {
              return cleanError(err);
            }
          },
        }),
      );
      if (entered === null) return false;
      updated.runTags = parseRunTagList([entered], 'Run tag');
      updated.all = false;
      updated.sources.runTags = 'interactive input';
      return true;
    };

    const promptRemoveLocalState = async (): Promise<boolean> => {
      const choice = await runPrompt(() =>
        clack.confirm({
          ...common,
          message: 'Also delete local .local/renewal/state/e2e/<tag> directories after forgetting remote namespaces?',
          initialValue: updated.removeLocalState,
        }),
      );
      if (choice === null) return false;
      if (choice !== updated.removeLocalState) updated.sources.removeLocalState = 'interactive input';
      updated.removeLocalState = choice;
      return true;
    };

    // Initial pass: prompt ONLY for missing required values (skip values already loaded from .env).
    if (updated.owners.length === 0) {
      if (updated.defaultOwnersError) {
        clack.log.warn(`⚠️ Ignoring invalid E2E_OWNER_ADDRESSES: ${scrubWizardLine(updated.defaultOwnersError)}`, {
          ...common,
          spacing: 1,
        });
      }
      if (!(await promptOwners())) return null;
    }
    if (!updated.databaseUrl && !(await promptDatabaseUrl())) return null;
    if (!updated.accountId && !(await promptAccountId())) return null;
    if (!updated.delegatePrivateKey && !(await promptPrivateKey())) return null;

    const isSafeTestnetDbConfigured = (): boolean => {
      if (!updated.databaseUrl) return false;
      try {
        assertSafeTestnetDatabaseUrl(updated.databaseUrl);
        return true;
      } catch {
        return false;
      }
    };
    const isSafeTestnetServerConfigured = (): boolean => {
      try {
        assertSafeTestnetServerUrl(updated.serverUrl);
        return true;
      } catch {
        return false;
      }
    };

    const discoverFn = io.discoverSessions ?? defaultDiscoverSessions;
    let sessions: E2eSessionInfo[] = [];
    let lastDiscoveryError: string | null = null;
    const refreshSessions = async (): Promise<void> => {
      clack.log.info('Scanning Postgres and local .local/renewal/ for E2E run-tag sessions...', {
        ...common,
        spacing: 0,
      });
      lastDiscoveryError = null;
      try {
        sessions = await discoverFn(updated);
      } catch (err) {
        sessions = [];
        lastDiscoveryError = scrubWizardLine(cleanError(err));
        clack.log.warn(`⚠️ Could not discover Postgres E2E sessions: ${lastDiscoveryError}`, {
          ...common,
          spacing: 1,
        });
        return;
      }
      if (sessions.length > 0) {
        clack.log.message(renderE2eSessionsTable(sessions), { ...common, spacing: 1 });
      } else {
        clack.log.warn('⚠️ No E2E sessions found in Postgres or local .local/renewal/.', {
          ...common,
          spacing: 1,
        });
      }
    };

    const promptSessionPicker = async (): Promise<boolean> => {
      if (sessions.length === 0) {
        return promptManualRunTags();
      }
      const optionList = sessions.map((s) => {
        const nsHint =
          s.namespaces.length > 0
            ? `${s.dbRowCount} rows (${s.namespaces.map((n) => n.suffix).join(', ')})`
            : '0 DB rows';
        const localHint = s.hasLocalState ? 'local state' : s.hasLogFile ? 'log only' : 'remote only';
        const timeHint = s.lastActivityAt ? ` · ${formatCompactTimestamp(s.lastActivityAt)}` : '';
        return {
          value: s.runTag,
          label: `${s.runTag} — ${nsHint}`,
          hint: `${localHint}${timeHint}`,
        };
      });
      // Preserve any CLI-provided run tags not discovered in DB/local state.
      for (const cliTag of updated.runTags) {
        if (!optionList.some((o) => o.value === cliTag)) {
          optionList.push({
            value: cliTag,
            label: `${cliTag} — custom run tag`,
            hint: 'not currently listed in DB or local state',
          });
        }
      }

      const actionableTags = new Set(
        selectActionableCleanupSessions(sessions, updated.removeLocalState).map((s) => s.runTag),
      );
      const initialSelected = updated.all
        ? optionList
            .filter((o) => actionableTags.has(o.value) || updated.runTags.includes(o.value))
            .map((o) => o.value)
        : updated.runTags.filter((t) => optionList.some((o) => o.value === t));

      const picked = await runPrompt(() =>
        clack.multiselect<string>({
          ...common,
          message: 'Select one or more E2E sessions to clean up:',
          options: optionList,
          initialValues: initialSelected,
          required: true,
        }),
      );
      if (picked === null) return false;
      updated.runTags = parseRunTagList(picked, 'Run tag');
      updated.all = false;
      updated.sources.runTags = 'session picker';
      return true;
    };

    await refreshSessions();

    while (true) {
      if (sessions.length > 0) {
        if (!(await promptSessionPicker())) return null;
        break;
      }
      if (!lastDiscoveryError && updated.runTags.length > 0 && isSafeTestnetDbConfigured()) {
        break;
      }
      const dbSafe = isSafeTestnetDbConfigured();
      const emptyOptions: Array<{ value: 'manual' | 'edit' | 'cancel'; label: string; hint: string }> = [];
      if (lastDiscoveryError) {
        emptyOptions.push({
          value: 'edit',
          label: 'Edit database URL or owner',
          hint: 'Fix .env DATABASE_URL / owner and re-scan',
        });
      }
      if (dbSafe) {
        emptyOptions.push({
          value: 'manual',
          label: 'Enter run tag(s) manually',
          hint: 'Forget namespaces for specific tag(s)',
        });
      }
      if (!lastDiscoveryError) {
        emptyOptions.push({
          value: 'edit',
          label: 'Edit owner or database URL',
          hint: 'Re-scan with different .env parameters',
        });
      }
      emptyOptions.push({
        value: 'cancel',
        label: 'Exit',
        hint: 'Nothing to clean up',
      });
      const emptyAction = await runPrompt(() =>
        clack.select<'manual' | 'edit' | 'cancel'>({
          ...common,
          message: lastDiscoveryError
            ? 'Database discovery failed. How would you like to proceed?'
            : 'No E2E sessions discovered. How would you like to proceed?',
          options: emptyOptions,
        }),
      );
      if (emptyAction === null || emptyAction === 'cancel') {
        clack.cancel('Nothing to clean up.', common);
        return null;
      }
      if (emptyAction === 'manual') {
        if (!(await promptManualRunTags())) return null;
        break;
      }
      if (!(await promptOwners())) return null;
      if (!(await promptDatabaseUrl())) return null;
      await refreshSessions();
    }

    type CleanupEditField =
      | 'sessions'
      | 'manualRunTags'
      | 'removeLocalState'
      | 'owners'
      | 'serverUrl'
      | 'databaseUrl'
      | 'accountId'
      | 'delegatePrivateKey'
      | 'cancel';

    while (true) {
      if (!isSafeTestnetDbConfigured()) {
        clack.log.warn('⚠️ DATABASE_URL must be a direct non-production testnet Postgres URL.', {
          ...common,
          spacing: 1,
        });
        if (!(await promptDatabaseUrl())) return null;
      }
      if (!isSafeTestnetServerConfigured()) {
        clack.log.warn('⚠️ MEMWAL_SERVER_URL must be a non-production testnet relayer URL.', {
          ...common,
          spacing: 1,
        });
        if (!(await promptServerUrl())) return null;
      }
      const finalized = finalizeE2eCleanupConfig(updated);
      const sessionMap = new Map(sessions.map((s) => [s.runTag, s]));

      clack.log.message(renderE2eCleanupReviewTable(finalized, sessionMap), {
        ...common,
        spacing: 1,
      });

      const confirmed = await runPrompt(() =>
        clack.confirm({
          ...common,
          message: `Proceed with cleaning up ${finalized.runTags.length} E2E session(s)? (select No to edit any value, including .env values)`,
          initialValue: true,
        }),
      );
      if (confirmed === null) return null;
      if (confirmed) return { config: finalized, sessions };

      const editOptions: Array<{ value: CleanupEditField; label: string; hint?: string }> = [];
      if (sessions.length > 0) {
        editOptions.push({
          value: 'sessions',
          label: 'Sessions (pick from discovered run tags)',
          hint: updated.runTags.join(', '),
        });
      }
      editOptions.push(
        { value: 'manualRunTags', label: 'Run tag(s) (manual entry)', hint: updated.runTags.join(', ') },
        {
          value: 'removeLocalState',
          label: 'Remove local state directories',
          hint: `${updated.removeLocalState ? 'YES' : 'NO'} [${updated.sources.removeLocalState}]`,
        },
        {
          value: 'owners',
          label: 'Owner(s)',
          hint: `${updated.owners.map((o) => shortIdentifier(o, 8, 4)).join(', ')} [${updated.sources.owners}]`,
        },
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
        { value: 'cancel', label: 'Cancel cleanup', hint: 'Exit without deleting anything' },
      );

      const field = await runPrompt(() =>
        clack.select<CleanupEditField>({
          ...common,
          message: 'Which parameter would you like to edit?',
          options: editOptions,
        }),
      );
      if (field === null || field === 'cancel') {
        clack.cancel('Cleanup cancelled by user.', common);
        return null;
      }

      const handlers: Record<Exclude<CleanupEditField, 'cancel'>, () => Promise<boolean>> = {
        sessions: promptSessionPicker,
        manualRunTags: promptManualRunTags,
        removeLocalState: promptRemoveLocalState,
        owners: async () => {
          if (!(await promptOwners())) return false;
          await refreshSessions();
          return true;
        },
        serverUrl: promptServerUrl,
        databaseUrl: async () => {
          if (!(await promptDatabaseUrl())) return false;
          await refreshSessions();
          return true;
        },
        accountId: promptAccountId,
        delegatePrivateKey: promptPrivateKey,
      };
      if (!(await handlers[field]())) return null;
    }
  } catch (err) {
    throw new Error(scrubWizardLine(cleanError(err)));
  } finally {
    promptActive = false;
    detachStderr?.();
    flushBufferedStderr();
  }
}

/**
 * Verify that `runTag` resolves to a real, non-symlink direct child directory inside `baseDir`
 * before recursive removal. Returns `null` if the directory does not exist, or throws fail-closed
 * on path traversal, nested separators, symlinks, or escaped realpaths.
 */
export async function resolveSafeLocalStateDirForRemoval(
  baseDir: string,
  runTag: string,
): Promise<string | null> {
  const validTag = validateE2eRunTag(runTag, '--run-tag');
  const resolvedBase = path.resolve(baseDir);
  const targetPath = path.resolve(resolvedBase, validTag);
  if (path.dirname(targetPath) !== resolvedBase || path.basename(targetPath) !== validTag) {
    throw new Error(`Refusing to remove E2E state path outside base directory: ${targetPath}`);
  }
  let baseStat;
  try {
    baseStat = await lstat(resolvedBase);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
      return null;
    }
    throw err;
  }
  if (baseStat.isSymbolicLink()) {
    throw new Error(`Refusing to remove E2E state inside symlinked base directory: ${resolvedBase}`);
  }
  if (!baseStat.isDirectory()) {
    throw new Error(`Refusing to remove E2E state inside non-directory base path: ${resolvedBase}`);
  }
  const realBase = await realpath(resolvedBase);
  let targetStat;
  try {
    targetStat = await lstat(targetPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
      return null;
    }
    throw err;
  }
  if (targetStat.isSymbolicLink()) {
    throw new Error(`Refusing to remove symlinked E2E state path: ${targetPath}`);
  }
  if (!targetStat.isDirectory()) {
    throw new Error(`Refusing to remove non-directory E2E state path: ${targetPath}`);
  }
  const realTarget = await realpath(targetPath);
  const rel = path.relative(realBase, realTarget);
  if (
    rel !== validTag ||
    path.dirname(realTarget) !== realBase ||
    path.basename(realTarget) !== validTag ||
    rel.startsWith('..') ||
    path.isAbsolute(rel)
  ) {
    throw new Error(`Refusing to remove E2E state path escaping base directory: ${targetPath}`);
  }
  return realTarget;
}

export async function runE2eCleanupMode(
  argv: string[],
  options: { skipIntro?: boolean } = {},
): Promise<void> {
  const draft = resolveE2eCleanupDraftConfig(argv);
  if (draft.help) {
    console.log(formatModeUsage('e2e-cleanup'));
    return;
  }

  let cfg: ParsedE2eCleanupConfig;
  let discoveredSessions: E2eSessionInfo[] = [];
  if (draft.ci) {
    cfg = finalizeE2eCleanupConfig(draft, { allowEmptyForAll: true });
  } else {
    const res = await promptInteractiveE2eCleanup(draft, { skipIntro: options.skipIntro });
    if (!res) {
      process.exitCode = 1;
      return;
    }
    cfg = res.config;
    discoveredSessions = res.sessions;
  }

  const activeForbiddenTokens: string[] = [
    cfg.delegatePrivateKey,
    ...extractDatabasePasswordTokens(cfg.databaseUrl),
    cfg.ownerBearerToken,
  ];
  const scrub = (text: string) => scrubSecrets(text, activeForbiddenTokens);

  const runAbort = new AbortController();
  const startedAtMs = Date.now();
  const phaseRows: E2eSummaryPhaseRow[] = [];
  let activePhaseLabel = 'Testnet safety verification';
  let signalReceived = false;

  let ui: E2eTerminalUi | null = null;
  let client: E2eMemWalClient | null = null;
  let db: E2eDb | null = null;
  let listenersAttached = false;

  const onSignal = (sig: NodeJS.Signals) => {
    if (!signalReceived) {
      signalReceived = true;
      runAbort.abort(new Error(`Interrupted by ${sig}`));
      try {
        ui?.warn(`${sig} received — stopping after current request and saving summary to ${cfg.logPath}...`);
      } catch {
        // Never block signal abort on UI write failure.
      }
    }
  };

  let targetTags = [...cfg.runTags];
  const completedTags = new Set<string>();
  const explicitOwners =
    cfg.sources.owners === 'CLI --owner' || cfg.sources.owners === 'interactive input'
      ? cfg.owners
      : undefined;
  const getRetryCommand = () => {
    const remaining = targetTags.filter((t) => !completedTags.has(t));
    return buildE2eCleanupCommand({
      runTags: remaining.length > 0 ? remaining : targetTags,
      all: remaining.length === 0 && cfg.all,
      owners: explicitOwners,
      envFiles: cfg.explicitEnvFiles,
      removeLocalState: cfg.removeLocalState,
    });
  };

  try {
    ui = new E2eTerminalUi({
      logPath: cfg.logPath,
      scrub,
      runHeader: `=== renewal e2e-cleanup mode=${cfg.ci ? 'ci' : 'interactive'} tags=${cfg.all ? 'all' : cfg.runTags.join(',')} owner=${cfg.owner} ===`,
    });
    const activeUi = ui;

    process.on('SIGINT', onSignal);
    process.on('SIGTERM', onSignal);
    listenersAttached = true;

    const reviewTable = renderE2eCleanupReviewTable(
      cfg,
      new Map(discoveredSessions.map((s) => [s.runTag, s])),
    );
    if (!cfg.ci) {
      activeUi.appendLogLines(reviewTable);
    }
    activeUi.intro({
      title: `🧹 MemWal E2E Cleanup · ${cfg.all && targetTags.length === 0 ? 'all sessions' : `${targetTags.length} session(s)`}`,
      runTag: targetTags.join(', ') || 'all',
      phase: 'e2e-cleanup',
      owners: [cfg.owner],
      serverUrl: cfg.serverUrl,
      stateDir: cfg.defaultStateBaseDir,
      logPath: cfg.logPath,
      ...(cfg.ci ? { reviewTable } : {}),
    });

    client = new E2eMemWalClient({
      serverUrl: cfg.serverUrl,
      delegatePrivateKey: cfg.delegatePrivateKey,
      accountId: cfg.accountId,
      ownerBearerToken: cfg.ownerBearerToken,
    });
    activeForbiddenTokens.push(client.seedHex);
    db = new E2eDb(cfg.databaseUrl);

    activeUi.startPhase('🛡️', activePhaseLabel, `verifying ${cfg.serverUrl}`);
    const probeTag = targetTags[0] ?? 'cleanup';
    const guard = await assertSafeTestnetCleanupTarget({
      serverUrl: cfg.serverUrl,
      databaseUrl: cfg.databaseUrl,
      db,
      owner: cfg.owner,
      statsNamespace: e2eNamespaces(probeTag).live,
      client,
      signal: runAbort.signal,
    });
    activeUi.completePhase(
      '🛡️',
      activePhaseLabel,
      `testnet verified (relayer=${guard.serverBaseUrl}, network=${guard.relayerConfig.network})`,
    );

    if (cfg.ci && cfg.all) {
      activePhaseLabel = 'Discover E2E sessions';
      activeUi.startPhase('🔍', activePhaseLabel, 'scanning Postgres vector_entries & local .local/renewal/ state', [
        `owner ${shortIdentifier(cfg.owner, 8, 6)} · state ${cfg.defaultStateBaseDir}`,
      ]);
      discoveredSessions = await discoverE2eSessions({
        db,
        owner: cfg.owner,
        localRenewalDir: cfg.localRenewalDir,
        defaultStateBaseDir: cfg.defaultStateBaseDir,
      });
      const actionableSessions = selectActionableCleanupSessions(discoveredSessions, cfg.removeLocalState);
      targetTags = actionableSessions.map((s) => s.runTag);
      const totalRows = actionableSessions.reduce((acc, s) => acc + s.dbRowCount, 0);
      const actionableSet = new Set(actionableSessions);
      const skippedSessions = discoveredSessions.filter((s) => !actionableSet.has(s));
      const skippedLocalOnly = skippedSessions.filter((s) => s.hasLocalState).length;
      const skippedLogOnly = skippedSessions.length - skippedLocalOnly;
      const skipParts: string[] = [];
      if (skippedLocalOnly > 0) skipParts.push(`${skippedLocalOnly} local-only`);
      if (skippedLogOnly > 0) skipParts.push(`${skippedLogOnly} log-only`);
      const skipNote = skipParts.length > 0 ? `, ${skipParts.join(' & ')} skipped` : '';
      activeUi.completePhase(
        '🔍',
        activePhaseLabel,
        `${targetTags.length} actionable session(s) discovered (${totalRows} active Postgres rows${skipNote})`,
      );
      if (targetTags.length === 0) {
        activeUi.info('No actionable E2E sessions found to clean up.');
        activeUi.renderSummary({
          title: 'E2E CLEANUP SUMMARY',
          runTag: '(none)',
          phase: 'e2e-cleanup',
          network: 'testnet',
          serverUrl: guard.serverBaseUrl,
          owners: [cfg.owner],
          outcome: 'PASSED',
          durationMs: Date.now() - startedAtMs,
          logPath: cfg.logPath,
          phases: phaseRows,
        });
        return;
      }
    }

    activeUi.renderInterruptBanner({
      message:
        'Press Ctrl-C once at any time to stop cleanly. Already-forgotten namespaces are idempotent.',
      resumeLabel: 'Retry / resume remaining sessions:',
      resumeCommand: getRetryCommand(),
    });

    const ownerLine = `account ${shortIdentifier(cfg.accountId, 8, 6)} · owner ${shortIdentifier(cfg.owner, 8, 6)}`;
    for (let i = 0; i < targetTags.length; i++) {
      if (runAbort.signal.aborted) {
        throw new Error('Cleanup interrupted by signal');
      }
      const tag = targetTags[i];
      activePhaseLabel = `Session [${i + 1}/${targetTags.length}]: ${tag}`;
      const pStart = Date.now();
      const recentForgot: string[] = [];
      activeUi.startPhase('🧹', activePhaseLabel, `forgetting renew-e2e-${tag}-* namespaces`, [ownerLine]);
      try {
        const res = await runCleanupPhase({
          runTag: tag,
          client,
          signal: runAbort.signal,
          onProgress: (event, data = {}) => {
            const ns = String(data.namespace ?? '');
            const idx = Number(data.index ?? 0);
            const total = Number(data.total ?? 5);
            const totalDeleted = Number(data.totalDeleted ?? 0);
            if (event === 'cleanup_namespace_start') {
              activeUi.updateSpinner(`namespace ${idx}/${total} · deleted=${totalDeleted}`, [
                ownerLine,
                `forgetting: ${ns}`,
                ...recentForgot.slice(0, 3),
              ]);
            } else if (event === 'cleanup_namespace') {
              const del = Number(data.deleted ?? 0);
              activeUi.appendLogLines(
                `CLEANUP_NAMESPACE: tag=${tag} owner=${cfg.owner} accountId=${cfg.accountId} ns=${ns} deleted=${del}`,
              );
              recentForgot.unshift(`forgot: ${ns} (deleted=${del})`);
              activeUi.updateSpinner(`namespace ${idx}/${total} · deleted=${totalDeleted}`, [
                ownerLine,
                ...recentForgot.slice(0, 4),
              ]);
              activeUi.info(`Forgot ${ns}: deleted=${del}`);
            }
          },
        });
        let localNote = '';
        if (cfg.removeLocalState) {
          const safeTargetDir = await resolveSafeLocalStateDirForRemoval(cfg.defaultStateBaseDir, tag);
          if (safeTargetDir) {
            activeUi.updateSpinner(`removing local state for ${tag}...`, [
              ownerLine,
              `rm: ${safeTargetDir}`,
              ...recentForgot.slice(0, 3),
            ]);
            await rm(safeTargetDir, { recursive: true, force: true });
            activeUi.appendLogLines(`CLEANUP_LOCAL_STATE: tag=${tag} removed=${safeTargetDir}`);
            localNote = ' · local state removed';
          }
        }
        const dur = Date.now() - pStart;
        const summary = `deleted=${res.totalDeleted} memories${localNote}`;
        completedTags.add(tag);
        phaseRows.push({ phase: tag, status: 'passed', durationMs: dur, summary });
        activeUi.completePhase('🧹', `Session ${tag} cleaned`, summary);
      } catch (err) {
        const dur = Date.now() - pStart;
        const msg = scrub(cleanError(err));
        phaseRows.push({ phase: tag, status: 'failed', durationMs: dur, summary: msg });
        activeUi.failPhase(`Session ${tag}`, msg);
        throw err;
      }
    }

    activeUi.renderSummary({
      title: 'E2E CLEANUP SUMMARY',
      runTag: targetTags.join(', '),
      phase: 'e2e-cleanup',
      network: 'testnet',
      serverUrl: guard.serverBaseUrl,
      owners: [cfg.owner],
      outcome: 'PASSED',
      durationMs: Date.now() - startedAtMs,
      logPath: cfg.logPath,
      phases: phaseRows,
    });
  } catch (error) {
    const failureMessage = scrub(cleanError(error));
    const stack = error instanceof Error ? error.stack ?? error.message : String(error);
    ui?.appendLogLines(`ERROR: ${scrub(stack)}`);
    const outcome = runAbort.signal.aborted ? 'STOPPED' : 'FAILED';
    if (phaseRows.every((p) => p.status !== 'failed')) {
      ui?.failPhase(activePhaseLabel, failureMessage);
    }
    ui?.renderSummary({
      title: 'E2E CLEANUP SUMMARY',
      runTag: targetTags.join(', ') || '(none)',
      phase: 'e2e-cleanup',
      network: 'testnet',
      serverUrl: cfg.serverUrl,
      owners: [cfg.owner],
      outcome,
      durationMs: Date.now() - startedAtMs,
      logPath: cfg.logPath,
      phases: phaseRows,
      errorMessage: failureMessage,
      retryCommand: getRetryCommand(),
    });
    process.exitCode = 1;
  } finally {
    ui?.close();
    if (listenersAttached) {
      process.off('SIGINT', onSignal);
      process.off('SIGTERM', onSignal);
    }
    client?.destroy();
    if (db) await db.close();
  }
}
