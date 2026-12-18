import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import {
  buildParseArgsOptions,
  parseOptionalNonNegInt,
  parsePositiveInt,
} from '@memwal/tools-shared/cli';
import type { OutputFormat } from '@memwal/tools-shared/format';
import type { NetworkName } from '@memwal/tools-shared/network';
import { hasUrlCredentials } from '@memwal/tools-shared/scrub';
import {
  buildReplayResumeCommand,
  buildReplayVerifyIdsCommand,
  persistTargetIdsFile,
  type BuildResumeCommandOptions,
} from './cli-resume.js';
import {
  EMIT_SQL_KINDS,
  REPLAY_BIN_PREFIX,
  REPLAY_CLI_MODES,
  REPLAY_MODE_SPECS,
  formatReplayMainUsage,
  formatReplayModeUsage,
} from './cli-specs.js';
import { assertErrorSubstring, assertJobId, assertSafeTag, assertSuiAddr } from './sql-validate.js';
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

export {
  EMIT_SQL_KINDS,
  REPLAY_BIN_PREFIX,
  REPLAY_CLI_MODES,
  REPLAY_MODE_SPECS,
  buildReplayResumeCommand,
  buildReplayVerifyIdsCommand,
  formatReplayMainUsage,
  formatReplayModeUsage,
  persistTargetIdsFile,
  type BuildResumeCommandOptions,
};

export interface ParsedReplayArgs {
  mode: ReplayCliMode | null;
  help: boolean;
  interactive: boolean;
  ci: boolean;
  network: NetworkName;
  suiGraphqlUrl?: string;
  expectedDbIdentity?: string;
  /** Internal-only DB URL populated by interactive masked prompt; never parsed from CLI argv. */
  interactiveDatabaseUrl?: string;
  allowProduction: boolean;
  envFiles: string[];
  noEnvFiles: boolean;
  format: OutputFormat;
  stateDir?: string;
  createdFrom: string;
  createdTo: string;
  killedFrom: string;
  killedTo: string;
  errorSubstring: string;
  excludeIds: string[];
  excludeOwners: string[];
  excludeAccounts: string[];
  tag: string;
  ids: string[];
  idsFile?: string;
  hasInlineIds: boolean;
  explicitIdsProvided: boolean;
  canary: number;
  batchSize: number;
  walletPoolSize: number;
  startWalletIndex: number;
  maxAttempts: number;
  pollIntervalSecs: number;
  batchTimeoutSecs: number;
  execute: boolean;
  dryRun: boolean;
  emitKind: EmitSqlKind;
  asJson: boolean;
}

function splitCsvValues(values: readonly string[] | undefined): string[] {
  if (!values) return [];
  return values.flatMap((entry) => entry.split(',').map((s) => s.trim()).filter(Boolean));
}

function readIdsFile(filePath: string): string[] {
  const raw = readFileSync(filePath, 'utf8').trim();
  if (!raw) return [];
  if (raw.startsWith('[')) {
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) throw new Error(`Expected JSON array in --ids-file: ${filePath}`);
    return parsed.map((v) => String(v).trim()).filter(Boolean);
  }
  return raw.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
}

export function defaultParsedReplayArgs(mode: ReplayCliMode | null = null): ParsedReplayArgs {
  return {
    mode,
    help: false,
    interactive: false,
    ci: false,
    network: 'mainnet',
    allowProduction: false,
    envFiles: [],
    noEnvFiles: false,
    format: 'auto',
    createdFrom: DEFAULT_CREATED_FROM,
    createdTo: DEFAULT_CREATED_TO,
    killedFrom: DEFAULT_KILLED_FROM,
    killedTo: DEFAULT_KILLED_TO,
    errorSubstring: DEFAULT_ERROR_SUBSTRING,
    excludeIds: [],
    excludeOwners: [],
    excludeAccounts: [],
    tag: DEFAULT_REPLAY_TAG,
    ids: [],
    hasInlineIds: false,
    explicitIdsProvided: false,
    canary: 0,
    batchSize: 10,
    walletPoolSize: DEFAULT_WALLET_POOL_SIZE,
    startWalletIndex: 0,
    maxAttempts: DEFAULT_MAX_ATTEMPTS,
    pollIntervalSecs: 5,
    batchTimeoutSecs: 300,
    execute: false,
    dryRun: false,
    emitKind: 'audit',
    asJson: false,
  };
}

export function parseReplayArgs(rawArgv: readonly string[]): ParsedReplayArgs {
  let start = 0;
  while (start < rawArgv.length && rawArgv[start] === '--') start += 1;
  const argv = rawArgv.slice(start);
  const first = argv[0];
  const hasMode = Boolean(first && !first.startsWith('-'));
  if (!hasMode) {
    const bare = parseArgs({
      args: [...argv],
      allowPositionals: false,
      options: {
        help: { type: 'boolean', short: 'h', default: false },
        interactive: { type: 'boolean', short: 'i', default: false },
        ci: { type: 'boolean', default: false },
      },
    });
    return {
      ...defaultParsedReplayArgs(null),
      help: Boolean(bare.values.help),
      interactive: Boolean(bare.values.interactive),
      ci: Boolean(bare.values.ci),
    };
  }

  if (!REPLAY_CLI_MODES.includes(first as ReplayCliMode)) {
    throw new Error(
      `Unknown mode ${JSON.stringify(first)}; expected one of ${REPLAY_CLI_MODES.join(', ')}`,
    );
  }
  const mode = first as ReplayCliMode;
  const spec = REPLAY_MODE_SPECS[mode];
  const parsed = parseArgs({
    args: argv.slice(1),
    allowPositionals: false,
    options: buildParseArgsOptions(spec),
  });
  const v = parsed.values as Record<string, string | boolean | string[] | undefined>;
  const networkRaw = String(v.network ?? 'mainnet');
  if (networkRaw !== 'mainnet' && networkRaw !== 'testnet') {
    throw new Error(`Unsupported --network ${JSON.stringify(networkRaw)}; expected mainnet or testnet`);
  }
  const formatRaw = String(v.format ?? 'auto');
  if (formatRaw !== 'auto' && formatRaw !== 'pretty' && formatRaw !== 'json') {
    throw new Error(`Unsupported --format ${JSON.stringify(formatRaw)}; expected auto, pretty, or json`);
  }
  const emitKindRaw = String(v.kind ?? 'audit') as EmitSqlKind;
  if (!EMIT_SQL_KINDS.includes(emitKindRaw)) {
    throw new Error(`Unsupported --kind ${JSON.stringify(emitKindRaw)}; expected ${EMIT_SQL_KINDS.join(', ')}`);
  }

  const hasInlineIds = v.ids !== undefined;
  const rawIdsFile = typeof v['ids-file'] === 'string' ? v['ids-file'].trim() : undefined;
  const hasIdsFile = v['ids-file'] !== undefined;
  const explicitIdsProvided = hasInlineIds || hasIdsFile;
  const rawIds: string[] = [];
  if (hasInlineIds) {
    const inline = splitCsvValues(v.ids as string[] | undefined);
    if (inline.length === 0) {
      throw new Error('--ids resolved to 0 job IDs; refusing to broaden target scope');
    }
    rawIds.push(...inline);
  }
  if (hasIdsFile) {
    if (!rawIdsFile) {
      throw new Error('--ids-file path must be non-empty');
    }
    const fromFile = readIdsFile(rawIdsFile);
    if (fromFile.length === 0) {
      throw new Error(`--ids-file (${rawIdsFile}) resolved to 0 job IDs; refusing to broaden target scope`);
    }
    rawIds.push(...fromFile);
  }
  const ids = [...new Set(rawIds.map((id) => assertJobId(id)))];

  const canary = parseOptionalNonNegInt(v.canary as string | undefined, '--canary') ?? 0;
  if (explicitIdsProvided && canary > 0) {
    throw new Error('Pass either --canary or explicit --ids/--ids-file, not both');
  }
  const execute = Boolean(v.execute);
  const dryRun = Boolean(v['dry-run']);
  if (execute && dryRun) {
    throw new Error('Pass either --dry-run or --execute, not both');
  }
  const tag = assertSafeTag(String(v.tag ?? DEFAULT_REPLAY_TAG));
  const errorSubstring = assertErrorSubstring(
    v['error-substring'] !== undefined ? v['error-substring'] : DEFAULT_ERROR_SUBSTRING,
  );
  const suiGraphqlUrl = typeof v['sui-graphql-url'] === 'string' ? v['sui-graphql-url'] : undefined;
  if (suiGraphqlUrl && hasUrlCredentials(suiGraphqlUrl)) {
    throw new Error(
      'Do not pass credentials or API keys in --sui-graphql-url; set SUI_GRAPHQL_URL in the environment instead',
    );
  }
  const expectedDbIdentity =
    typeof v['expected-db-identity'] === 'string' && v['expected-db-identity'].trim()
      ? v['expected-db-identity'].trim()
      : undefined;

  return {
    ...defaultParsedReplayArgs(mode),
    help: Boolean(v.help),
    interactive: Boolean(v.interactive),
    ci: Boolean(v.ci),
    network: networkRaw,
    suiGraphqlUrl,
    expectedDbIdentity,
    allowProduction: Boolean(v['allow-production']),
    envFiles: (v['env-file'] as string[] | undefined) ?? [],
    noEnvFiles: Boolean(v['no-env-files']),
    format: formatRaw,
    stateDir: typeof v['state-dir'] === 'string' ? v['state-dir'] : undefined,
    createdFrom: String(v['created-from'] ?? DEFAULT_CREATED_FROM),
    createdTo: String(v['created-to'] ?? DEFAULT_CREATED_TO),
    killedFrom: String(v['killed-from'] ?? DEFAULT_KILLED_FROM),
    killedTo: String(v['killed-to'] ?? DEFAULT_KILLED_TO),
    errorSubstring,
    excludeIds: [...new Set(splitCsvValues(v['exclude-ids'] as string[] | undefined).map((id) => assertJobId(id)))],
    excludeOwners: [
      ...new Set(splitCsvValues(v['exclude-owners'] as string[] | undefined).map((addr) => assertSuiAddr(addr, '--exclude-owners'))),
    ],
    excludeAccounts: [
      ...new Set(splitCsvValues(v['exclude-accounts'] as string[] | undefined).map((addr) => assertSuiAddr(addr, '--exclude-accounts'))),
    ],
    tag,
    ids,
    idsFile: rawIdsFile || undefined,
    hasInlineIds,
    explicitIdsProvided,
    canary,
    batchSize: parsePositiveInt(v['batch-size'] as string | undefined, 10, '--batch-size', 500),
    walletPoolSize: parsePositiveInt(v['wallet-pool-size'] as string | undefined, DEFAULT_WALLET_POOL_SIZE, '--wallet-pool-size', 256),
    startWalletIndex: parseOptionalNonNegInt(v['start-wallet-index'] as string | undefined, '--start-wallet-index') ?? 0,
    maxAttempts: parsePositiveInt(v['max-attempts'] as string | undefined, DEFAULT_MAX_ATTEMPTS, '--max-attempts', 50),
    pollIntervalSecs: parsePositiveInt(v['poll-interval-secs'] as string | undefined, 5, '--poll-interval-secs', 300),
    batchTimeoutSecs: parsePositiveInt(v['batch-timeout-secs'] as string | undefined, 300, '--batch-timeout-secs', 3600),
    execute,
    dryRun,
    emitKind: emitKindRaw,
    asJson: Boolean(v['as-json']),
  };
}
