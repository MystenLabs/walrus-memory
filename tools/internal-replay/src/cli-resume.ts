import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { shellQuote } from '@memwal/tools-shared/cli';
import { hasUrlCredentials } from '@memwal/tools-shared/scrub';
import { REPLAY_BIN_PREFIX } from './cli-specs.js';
import type { ParsedReplayArgs } from './cli-modes.js';
import {
  DEFAULT_CREATED_FROM,
  DEFAULT_CREATED_TO,
  DEFAULT_ERROR_SUBSTRING,
  DEFAULT_KILLED_FROM,
  DEFAULT_KILLED_TO,
  DEFAULT_MAX_ATTEMPTS,
  DEFAULT_WALLET_POOL_SIZE,
} from './types.js';

export interface BuildResumeCommandOptions {
  persistedIdsFile?: string;
  hasInteractiveDbOverride?: boolean;
  databaseIdentity?: string;
}

function appendCommonScopeFlags(
  parts: string[],
  args: ParsedReplayArgs,
  includeGraphql: boolean,
): void {
  if (args.allowProduction) parts.push('--allow-production');
  if (includeGraphql && args.suiGraphqlUrl) {
    parts.push('--sui-graphql-url', shellQuote(args.suiGraphqlUrl));
  }
  if (args.stateDir) parts.push('--state-dir', shellQuote(args.stateDir));
  for (const envFile of args.envFiles) parts.push('--env-file', shellQuote(envFile));
  if (args.noEnvFiles) parts.push('--no-env-files');
  if (args.createdFrom !== DEFAULT_CREATED_FROM) parts.push('--created-from', shellQuote(args.createdFrom));
  if (args.createdTo !== DEFAULT_CREATED_TO) parts.push('--created-to', shellQuote(args.createdTo));
  if (args.killedFrom !== DEFAULT_KILLED_FROM) parts.push('--killed-from', shellQuote(args.killedFrom));
  if (args.killedTo !== DEFAULT_KILLED_TO) parts.push('--killed-to', shellQuote(args.killedTo));
  if (args.errorSubstring !== DEFAULT_ERROR_SUBSTRING) {
    parts.push('--error-substring', shellQuote(args.errorSubstring));
  }
  if (args.excludeIds.length > 0) parts.push('--exclude-ids', shellQuote(args.excludeIds.join(',')));
  if (args.excludeOwners.length > 0) {
    parts.push('--exclude-owners', shellQuote(args.excludeOwners.join(',')));
  }
  if (args.excludeAccounts.length > 0) {
    parts.push('--exclude-accounts', shellQuote(args.excludeAccounts.join(',')));
  }
}

/**
 * Reconstruct an exact-scope replay resume command. Suppresses runnable resume (`undefined`)
 * whenever:
 * - `--sui-graphql-url` embeds credentials,
 * - a live `--execute` run uses `--canary` (would pick a second canary on resume),
 * - a live `--execute` run overrode `TOOLS_REPLAY_DATABASE_URL` interactively,
 * - a live `--execute` run loaded IDs from a mutable `--ids-file` without a pinned snapshot, or
 * - an explicit target list (>5 inline IDs) has no backing snapshot file.
 */
export function buildReplayResumeCommand(
  args: ParsedReplayArgs,
  options: BuildResumeCommandOptions = {},
): string | undefined {
  if (args.suiGraphqlUrl && hasUrlCredentials(args.suiGraphqlUrl)) return undefined;
  const mode = args.mode ?? 'run';
  if (mode === 'run' && args.execute) {
    if (args.canary > 0) return undefined;
    if (options.hasInteractiveDbOverride) return undefined;
  }

  const parts = [REPLAY_BIN_PREFIX, '--', mode, '--network', args.network];
  if (mode === 'run') {
    parts.push(args.execute ? '--execute' : '--dry-run');
    parts.push('--tag', shellQuote(args.tag));
    if (args.canary > 0) parts.push('--canary', String(args.canary));
    else parts.push('--batch-size', String(args.batchSize));
    if (args.walletPoolSize !== DEFAULT_WALLET_POOL_SIZE) {
      parts.push('--wallet-pool-size', String(args.walletPoolSize));
    }
    if (args.startWalletIndex !== 0) {
      parts.push('--start-wallet-index', String(args.startWalletIndex));
    }
    if (args.maxAttempts !== DEFAULT_MAX_ATTEMPTS) {
      parts.push('--max-attempts', String(args.maxAttempts));
    }
    if (args.pollIntervalSecs !== 5) {
      parts.push('--poll-interval-secs', String(args.pollIntervalSecs));
    }
    if (args.batchTimeoutSecs !== 300) {
      parts.push('--batch-timeout-secs', String(args.batchTimeoutSecs));
    }
  } else if (mode === 'verify') {
    parts.push('--tag', shellQuote(args.tag));
  }

  const expectedId = options.databaseIdentity ?? args.expectedDbIdentity;
  if (mode === 'run' && args.execute && expectedId) {
    parts.push('--expected-db-identity', shellQuote(expectedId));
  }
  appendCommonScopeFlags(parts, args, mode !== 'verify');

  const isLiveExecute = mode === 'run' && args.execute;
  if (args.ids.length > 0) {
    if (options.persistedIdsFile) {
      parts.push('--ids-file', shellQuote(options.persistedIdsFile));
    } else if (!isLiveExecute && args.idsFile && !args.hasInlineIds) {
      parts.push('--ids-file', shellQuote(args.idsFile));
    } else if (!(isLiveExecute && args.idsFile) && args.ids.length <= 5) {
      parts.push('--ids', shellQuote(args.ids.join(',')));
    } else {
      return undefined;
    }
  }
  return parts.join(' ');
}

/** Build a read-only `verify --ids-file` command for inspecting a persisted canary cohort. */
export function buildReplayVerifyIdsCommand(
  args: ParsedReplayArgs,
  idsFilePath: string,
  options: Pick<BuildResumeCommandOptions, 'databaseIdentity' | 'hasInteractiveDbOverride'> = {},
): string | undefined {
  if (options.hasInteractiveDbOverride) return undefined;
  const parts = [REPLAY_BIN_PREFIX, '--', 'verify', '--network', args.network, '--tag', shellQuote(args.tag)];
  const expectedId = options.databaseIdentity ?? args.expectedDbIdentity;
  if (expectedId) parts.push('--expected-db-identity', shellQuote(expectedId));
  appendCommonScopeFlags(parts, args, false);
  parts.push('--ids-file', shellQuote(idsFilePath));
  return parts.join(' ');
}

export function persistTargetIdsFile(
  logDir: string,
  fileName: string,
  ids: readonly string[],
): string {
  mkdirSync(logDir, { recursive: true, mode: 0o700 });
  const filePath = path.join(logDir, fileName);
  writeFileSync(filePath, `${JSON.stringify(ids, null, 2)}\n`, { mode: 0o600 });
  return filePath;
}
