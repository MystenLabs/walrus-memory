import { shellQuote } from '@memwal/tools-shared/cli';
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
}

/**
 * Reconstruct an exact-scope replay resume command. Preserves custom window bounds,
 * exclusions, tuning flags, and target selectors; returns `undefined` (suppressing
 * live resume) whenever an explicit target list (>5 inline IDs) has no backing file.
 */
export function buildReplayResumeCommand(
  args: ParsedReplayArgs,
  options: BuildResumeCommandOptions = {},
): string | undefined {
  const mode = args.mode ?? 'run';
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
  if (args.allowProduction) parts.push('--allow-production');
  if (args.suiGraphqlUrl) parts.push('--sui-graphql-url', shellQuote(args.suiGraphqlUrl));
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

  if (args.ids.length > 0) {
    if (options.persistedIdsFile) {
      parts.push('--ids-file', shellQuote(options.persistedIdsFile));
    } else if (args.idsFile && !args.hasInlineIds) {
      parts.push('--ids-file', shellQuote(args.idsFile));
    } else if (args.ids.length <= 5) {
      parts.push('--ids', shellQuote(args.ids.join(',')));
    } else {
      return undefined;
    }
  }
  return parts.join(' ');
}
