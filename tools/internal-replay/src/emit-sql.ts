import type { ParsedReplayArgs } from './cli-modes.js';
import {
  buildAuditSummarySql,
  buildEligibleJobsSql,
  buildSealCheckInputsSql,
} from './sql-audit.js';
import {
  buildReplayBatchSql,
  buildVerifyBatchSql,
  buildWindowOutcomeSummarySql,
} from './sql-batch.js';

export function emitReplaySql(args: ParsedReplayArgs): string {
  const windowOpts = {
    createdFrom: args.createdFrom,
    createdTo: args.createdTo,
    killedFrom: args.killedFrom,
    killedTo: args.killedTo,
    errorSubstring: args.errorSubstring,
    excludeIds: args.excludeIds,
    excludeOwners: args.excludeOwners,
    excludeAccounts: args.excludeAccounts,
    asJson: args.asJson,
  };
  switch (args.emitKind) {
    case 'audit':
      return buildAuditSummarySql(windowOpts);
    case 'seal-inputs':
      return buildSealCheckInputsSql(windowOpts);
    case 'eligible':
      return buildEligibleJobsSql(windowOpts);
    case 'batch':
      return buildReplayBatchSql({
        ...windowOpts,
        batchIds: args.ids,
        tag: args.tag,
        walletPoolSize: args.walletPoolSize,
        startWalletIndex: args.startWalletIndex,
        maxAttempts: args.maxAttempts,
        dryRun: args.dryRun,
      });
    case 'verify':
      return buildVerifyBatchSql(args.ids, args.tag, { asJson: args.asJson });
    case 'window-summary':
      return buildWindowOutcomeSummarySql(windowOpts);
  }
}
