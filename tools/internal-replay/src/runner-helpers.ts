import { createGuardedFetch, resolveNetworkConfig } from '@memwal/tools-shared/network';
import type {
  AuditResult,
  ReplayEvent,
  ReplayRunResult,
  ReplayRunnerDeps,
  RunAuditParams,
  RunVerifyParams,
  VerifyResult,
} from './runner-types.js';
import { checkOnChainSealAccounts } from './seal.js';
import {
  buildAuditSummarySql,
  buildEligibleJobsSql,
  buildSealCheckInputsSql,
} from './sql-audit.js';
import { buildVerifyBatchSql, buildWindowOutcomeSummarySql } from './sql-batch.js';
import type {
  AuditSummaryRow,
  BatchVerificationSummary,
  EligibleJobRow,
  ReplayWindowOptions,
  SealCheckInputRow,
  VerifyBatchRow,
  WindowOutcomeSummaryRow,
} from './types.js';

export type {
  AuditResult,
  ReplayEvent,
  ReplayRunResult,
  ReplayRunnerDeps,
  RunAuditParams,
  RunVerifyParams,
  VerifyResult,
};

export function chunkArray<T>(items: readonly T[], size: number): T[][] {
  if (!Number.isInteger(size) || size < 1) throw new Error('batchSize must be >= 1');
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += size) {
    out.push(items.slice(i, i + size));
  }
  return out;
}

/**
 * Pick target job IDs: honors explicit `--ids` (filtered to eligible), or selects
 * a diverse `--canary N` mix covering both claim-token and tokenless `/api/analyze`
 * jobs when both are present.
 */
export function selectTargetIds(
  eligibleRows: readonly Pick<EligibleJobRow, 'remember_job_id' | 'has_claim_token'>[],
  opts: { ids?: readonly string[]; canary?: number } = {},
): string[] {
  const ids = opts.ids ?? [];
  const canary = opts.canary ?? 0;
  const eligibleSet = new Set(eligibleRows.map((r) => r.remember_job_id));
  if (ids.length > 0) return ids.filter((id) => eligibleSet.has(id));
  if (canary > 0) {
    const withToken = eligibleRows.filter((r) => r.has_claim_token).map((r) => r.remember_job_id);
    const withoutToken = eligibleRows
      .filter((r) => !r.has_claim_token)
      .map((r) => r.remember_job_id);
    if (canary >= 2 && withToken.length > 0 && withoutToken.length > 0) {
      const picked = [...withToken.slice(0, canary - 1), withoutToken[0]];
      const pickedSet = new Set(picked);
      for (const r of eligibleRows) {
        if (picked.length >= canary) break;
        if (!pickedSet.has(r.remember_job_id)) picked.push(r.remember_job_id);
      }
      return picked;
    }
    return eligibleRows.slice(0, canary).map((r) => r.remember_job_id);
  }
  return eligibleRows.map((r) => r.remember_job_id);
}

export function summarizeBatchVerification(
  rows: readonly Pick<
    VerifyBatchRow,
    'remember_status' | 'blob_id' | 'vector_rows' | 'active_reservations'
  >[],
): BatchVerificationSummary {
  const counts: BatchVerificationSummary = {
    total: rows.length,
    done: 0,
    inFlight: 0,
    failed: 0,
    vectorOk: 0,
    duplicateVectors: 0,
    leakedReservations: 0,
  };
  for (const r of rows) {
    if (r.remember_status === 'done' && r.blob_id) counts.done += 1;
    else if (r.remember_status === 'failed') counts.failed += 1;
    else counts.inFlight += 1;
    if (r.remember_status === 'done' && Number(r.vector_rows) === 1) counts.vectorOk += 1;
    if (Number(r.vector_rows) > 1) counts.duplicateVectors += 1;
    if (Number(r.active_reservations) > 0) counts.leakedReservations += 1;
  }
  return counts;
}

const EMPTY_AUDIT: AuditSummaryRow = {
  window_failed_total: 0,
  eligible_total: 0,
  eligible_owners: 0,
  eligible_accounts: 0,
  eligible_with_claim_token: 0,
  eligible_analyze_no_token: 0,
  excluded_tombstoned: 0,
  excluded_in_vectors: 0,
  excluded_deactivated: 0,
  max_projected_owner_bytes: 0,
  owners_over_quota: 0,
};

const EMPTY_WINDOW: WindowOutcomeSummaryRow = {
  window_total: 0,
  done_count: 0,
  done_with_blob_count: 0,
  done_with_vector_count: 0,
  done_missing_vector_count: 0,
  failed_count: 0,
  running_count: 0,
  pending_count: 0,
  uploaded_count: 0,
  duplicate_vector_jobs: 0,
  leaked_reservations: 0,
  active_reservations: 0,
  pre_replay_done_untouched: 0,
  pre_replay_done_replayed: 0,
  replayed_done_count: 0,
  duplicate_apalis_done_jobs: 0,
};

export async function runAudit(params: RunAuditParams, deps: ReplayRunnerDeps): Promise<AuditResult> {
  const networkConfig = resolveNetworkConfig(params.network, { suiGraphqlUrl: params.suiGraphqlUrl });
  const guardedFetch = createGuardedFetch(deps.fetchImpl ?? globalThis.fetch, networkConfig.network);
  const windowOpts: ReplayWindowOptions = {
    createdFrom: params.createdFrom,
    createdTo: params.createdTo,
    killedFrom: params.killedFrom,
    killedTo: params.killedTo,
    errorSubstring: params.errorSubstring,
    excludeIds: params.excludeIds,
    excludeOwners: params.excludeOwners,
    excludeAccounts: params.excludeAccounts,
    maxStorageBytes: params.maxStorageBytes,
  };
  const [auditRow] = await deps.db.queryJson<AuditSummaryRow>(
    buildAuditSummarySql({ ...windowOpts, asJson: true }),
  );
  const audit = auditRow ?? { ...EMPTY_AUDIT };
  deps.onEvent?.({ stage: 'audit', databaseIdentity: deps.db.identity, audit });

  const sealInputs = await deps.db.queryJson<SealCheckInputRow>(
    buildSealCheckInputsSql({ ...windowOpts, asJson: true }),
  );
  const seal = await checkOnChainSealAccounts(sealInputs, {
    network: networkConfig.network,
    suiGraphqlUrl: networkConfig.suiGraphqlUrl,
    fetchImpl: guardedFetch,
    signal: deps.signal,
    sleep: deps.sleep ? (ms) => deps.sleep!(ms, deps.signal) : undefined,
  });
  deps.onEvent?.({
    stage: 'seal_check',
    checked: seal.checked,
    passedCount: seal.passedCount,
    excludedCount: seal.excludedCount,
    excluded: seal.excluded,
  });

  const effectiveOpts: ReplayWindowOptions = {
    ...windowOpts,
    excludeIds: [...new Set([...(params.excludeIds ?? []), ...seal.excludedJobIds])],
  };
  const eligibleRows = await deps.db.queryJson<EligibleJobRow>(
    buildEligibleJobsSql({ ...effectiveOpts, asJson: true }),
  );
  return { network: networkConfig.network, databaseIdentity: deps.db.identity, audit, seal, eligibleRows };
}

export async function runVerify(params: RunVerifyParams, deps: ReplayRunnerDeps): Promise<VerifyResult> {
  const networkConfig = resolveNetworkConfig(params.network);
  const [windowRow] = await deps.db.queryJson<WindowOutcomeSummaryRow>(
    buildWindowOutcomeSummarySql({
      createdFrom: params.createdFrom,
      createdTo: params.createdTo,
      killedFrom: params.killedFrom,
      killedTo: params.killedTo,
      asJson: true,
    }),
  );
  const windowSummary = windowRow ?? { ...EMPTY_WINDOW };
  deps.onEvent?.({ stage: 'verify_window', summary: windowSummary });

  const ids = params.ids ?? [];
  let batchRows: VerifyBatchRow[] = [];
  let batchSummary: BatchVerificationSummary | null = null;
  if (ids.length > 0) {
    batchRows = await deps.db.queryJson<VerifyBatchRow>(
      buildVerifyBatchSql(ids, params.tag, { asJson: true }),
    );
    batchSummary = summarizeBatchVerification(batchRows);
    deps.onEvent?.({ stage: 'verify_batch', summary: batchSummary, rows: batchRows });
  }
  const windowOk =
    Number(windowSummary.duplicate_vector_jobs) === 0 &&
    Number(windowSummary.leaked_reservations) === 0 &&
    Number(windowSummary.pre_replay_done_replayed) === 0 &&
    Number(windowSummary.duplicate_apalis_done_jobs) === 0 &&
    Number(windowSummary.done_missing_vector_count) === 0;
  const batchOk =
    !batchSummary ||
    (batchSummary.failed === 0 &&
      batchSummary.inFlight === 0 &&
      batchSummary.duplicateVectors === 0 &&
      batchSummary.leakedReservations === 0 &&
      batchSummary.vectorOk === batchSummary.done);
  return {
    network: networkConfig.network,
    databaseIdentity: deps.db.identity,
    windowSummary,
    batchSummary,
    batchRows,
    ok: windowOk && batchOk,
  };
}
