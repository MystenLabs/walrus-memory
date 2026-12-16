import { resolveNetworkConfig } from '@memwal/tools-shared/network';
import { sleepWithSignal } from '@memwal/tools-shared/retry';
import { REPLAY_ADVISORY_LOCK_KEY, type AdvisoryLockHandle } from './db.js';
import {
  chunkArray,
  runAudit,
  runVerify,
  selectTargetIds,
  selectTargetRows,
  summarizeBatchVerification,
  type AuditResult,
  type ReplayEvent,
  type ReplayRunResult,
  type ReplayRunnerDeps,
  type RunAuditParams,
  type RunVerifyParams,
  type VerifyResult,
} from './runner-helpers.js';
import { buildReplayBatchSql, buildVerifyBatchSql } from './sql-batch.js';
import type {
  BatchVerificationSummary,
  DryRunBatchReceiptRow,
  ExecutedBatchReceiptRow,
  ReplayRunConfig,
  ReplayWindowOptions,
  VerifyBatchRow,
} from './types.js';

export {
  chunkArray,
  runAudit,
  runVerify,
  selectTargetIds,
  selectTargetRows,
  summarizeBatchVerification,
  type AuditResult,
  type ReplayEvent,
  type ReplayRunResult,
  type ReplayRunnerDeps,
  type RunAuditParams,
  type RunVerifyParams,
  type VerifyResult,
};

export async function runReplay(
  config: ReplayRunConfig,
  deps: ReplayRunnerDeps,
): Promise<ReplayRunResult> {
  if (config.dryRun && config.execute) {
    throw new Error('Pass either --dry-run or --execute, not both');
  }
  const execute = Boolean(config.execute);
  const networkConfig = resolveNetworkConfig(config.network, {
    suiGraphqlUrl: config.suiGraphqlUrl,
  });
  const sleep = deps.sleep ?? sleepWithSignal;
  const now = deps.now ?? Date.now;

  let lockLostReason: string | null = null;
  const lockAbort = new AbortController();
  const assertLockHealthy = () => {
    if (lockLostReason) throw new Error(lockLostReason);
  };

  let advisoryLock: AdvisoryLockHandle | null = null;
  try {
    if (execute) {
      if (!deps.createAdvisoryLock) {
        throw new Error('Cannot execute replay without a direct Postgres session advisory lock');
      }
      const shortChainId = await deps.db.assertChainWatermark(
        networkConfig.network,
        'execute replay',
      );
      deps.onEvent?.({
        stage: 'watermark_verified',
        network: networkConfig.network,
        shortChainId,
      });
      advisoryLock = deps.createAdvisoryLock((reason) => {
        if (!lockLostReason) {
          lockLostReason = reason;
          lockAbort.abort(new Error(reason));
        }
      });
      await advisoryLock.acquire();
      deps.onEvent?.({ stage: 'advisory_lock_acquired', lockKey: REPLAY_ADVISORY_LOCK_KEY });
    }

    const auditSignal = deps.signal
      ? AbortSignal.any([deps.signal, lockAbort.signal])
      : lockAbort.signal;
    const auditRes = await runAudit(
      {
        ...config,
        network: networkConfig.network,
        suiGraphqlUrl: networkConfig.suiGraphqlUrl,
      },
      { ...deps, signal: auditSignal },
    );
    assertLockHealthy();

    if (Number(auditRes.audit.owners_over_quota ?? 0) > 0) {
      throw new Error(
        `Aborting: ${auditRes.audit.owners_over_quota} owner(s) would exceed storage quota`,
      );
    }

    const effectiveOpts: ReplayWindowOptions = {
      createdFrom: config.createdFrom,
      createdTo: config.createdTo,
      killedFrom: config.killedFrom,
      killedTo: config.killedTo,
      errorSubstring: config.errorSubstring,
      excludeIds: [...new Set([...(config.excludeIds ?? []), ...auditRes.seal.excludedJobIds])],
      excludeOwners: config.excludeOwners,
      excludeAccounts: config.excludeAccounts,
    };
    const targetRows = selectTargetRows(auditRes.eligibleRows, {
      ids: config.ids,
      canary: config.canary,
      explicitIdsProvided: config.explicitIdsProvided,
    });
    if (targetRows.length > 0 && auditRes.seal.checked === 0) {
      throw new Error('Aborting: zero SEAL accounts were verified for a non-empty target batch');
    }
    const targetIds = targetRows.map((r) => r.remember_job_id);
    const effectiveBatchSize = config.canary > 0 ? config.canary : config.batchSize;
    const batches = chunkArray(targetRows, effectiveBatchSize);
    deps.onEvent?.({
      stage: 'plan',
      execute,
      dryRun: !execute,
      eligibleTotal: auditRes.eligibleRows.length,
      targetTotal: targetIds.length,
      targetIds,
      batchCount: batches.length,
      batchSize: effectiveBatchSize,
      canary: config.canary,
    });

    let walletCursor = config.startWalletIndex;
    let completedBatches = 0;
    let enqueuedTotal = 0;
    let settledDoneTotal = 0;
    let lastBatchSummary: BatchVerificationSummary | null = null;
    let interrupted = false;
    let interruptReason: string | undefined;

    for (let idx = 0; idx < batches.length; idx += 1) {
      assertLockHealthy();
      if (deps.signal?.aborted) {
        interrupted = true;
        interruptReason = String(deps.signal.reason ?? 'Interrupted by signal');
        deps.onEvent?.({
          stage: 'interrupted',
          reason: interruptReason,
          completedBatches,
          totalBatches: batches.length,
        });
        break;
      }

      const batchRows = batches[idx];
      const batchIds = batchRows.map((r) => r.remember_job_id);
      const batchSql = buildReplayBatchSql({
        ...effectiveOpts,
        batchTargets: batchRows.map((r) => ({ rememberJobId: r.remember_job_id, sourceApalisId: r.source_apalis_id })),
        tag: config.tag,
        walletPoolSize: config.walletPoolSize,
        startWalletIndex: walletCursor,
        maxAttempts: config.maxAttempts,
        dryRun: !execute,
        asJson: true,
      });
      walletCursor = (walletCursor + batchIds.length) % config.walletPoolSize;

      if (!execute) {
        const rows = await deps.db.queryJson<DryRunBatchReceiptRow>(batchSql);
        completedBatches += 1;
        deps.onEvent?.({
          stage: 'dry_run_batch',
          batch: idx + 1,
          totalBatches: batches.length,
          rows,
        });
        continue;
      }

      const enqueuedRows = await deps.db.queryJson<ExecutedBatchReceiptRow>(batchSql);
      assertLockHealthy();
      enqueuedTotal += enqueuedRows.length;
      deps.onEvent?.({
        stage: 'enqueued_batch',
        batch: idx + 1,
        totalBatches: batches.length,
        rows: enqueuedRows,
      });

      const deadline = now() + config.batchTimeoutSecs * 1000;
      let summary: BatchVerificationSummary | null = null;
      let lastRows: VerifyBatchRow[] = [];
      const pollSleepSignal = deps.signal
        ? AbortSignal.any([deps.signal, lockAbort.signal])
        : lockAbort.signal;

      while (now() < deadline) {
        assertLockHealthy();
        let sleepInterrupted = false;
        try {
          await sleep(config.pollIntervalSecs * 1000, pollSleepSignal);
        } catch (err) {
          assertLockHealthy();
          if (deps.signal?.aborted) sleepInterrupted = true;
          else throw err;
        }
        assertLockHealthy();
        lastRows = await deps.db.queryJson<VerifyBatchRow>(
          buildVerifyBatchSql(batchIds, config.tag, { asJson: true }),
        );
        assertLockHealthy();
        summary = summarizeBatchVerification(lastRows);
        lastBatchSummary = summary;
        deps.onEvent?.({
          stage: 'batch_poll',
          batch: idx + 1,
          totalBatches: batches.length,
          summary,
        });

        if (summary.inFlight === 0) {
          completedBatches += 1;
          settledDoneTotal += summary.done;
          deps.onEvent?.({
            stage: 'batch_settled',
            batch: idx + 1,
            totalBatches: batches.length,
            summary,
            rows: lastRows,
          });
          if (
            summary.total !== batchIds.length ||
            summary.done !== batchIds.length ||
            summary.failed > 0 ||
            summary.duplicateVectors > 0 ||
            summary.leakedReservations > 0 ||
            summary.vectorOk !== batchIds.length
          ) {
            throw new Error(`Batch ${idx + 1} failed verification: ${JSON.stringify(summary)}`);
          }
          break;
        }

        if (sleepInterrupted || deps.signal?.aborted) {
          interrupted = true;
          interruptReason = String(deps.signal?.reason ?? 'Interrupted by signal');
          deps.onEvent?.({
            stage: 'interrupted',
            reason: interruptReason,
            completedBatches,
            totalBatches: batches.length,
          });
          break;
        }
      }

      if (interrupted) break;
      if (!summary || summary.inFlight > 0) {
        throw new Error(
          `Batch ${idx + 1} timed out with ${summary?.inFlight ?? batchIds.length} in-flight`,
        );
      }
    }

    return {
      network: networkConfig.network,
      databaseIdentity: deps.db.identity,
      execute,
      interrupted,
      ...(interruptReason ? { interruptReason } : {}),
      audit: auditRes.audit,
      seal: auditRes.seal,
      eligibleTotal: auditRes.eligibleRows.length,
      targetIds,
      totalBatches: batches.length,
      completedBatches,
      enqueuedTotal,
      settledDoneTotal,
      lastBatchSummary,
    };
  } finally {
    if (advisoryLock) {
      await advisoryLock.release();
    }
  }
}
