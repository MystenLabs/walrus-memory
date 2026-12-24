import { createGuardedFetch, resolveNetworkConfig } from '@memwal/tools-shared/network';
import {
  EMPTY_AUDIT,
  EMPTY_SEAL,
  EMPTY_WINDOW,
  type AuditResult,
  type ReplayEvent,
  type ReplayRunResult,
  type ReplayRunnerDeps,
  type RunAuditParams,
  type RunVerifyParams,
  type VerifyResult,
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
 * Pick target eligible rows (preserving exact `source_apalis_id` bindings):
 * rejects explicitly empty selectors and `--canary` combined with explicit `--ids`,
 * honors deduplicated explicit IDs intersected with eligible rows, or selects a
 * diverse `--canary N` mix covering claim-token and tokenless `/api/analyze` rows.
 */
export function selectTargetRows<T extends Pick<EligibleJobRow, 'remember_job_id' | 'has_claim_token'>>(
  eligibleRows: readonly T[],
  opts: { ids?: readonly string[]; canary?: number; explicitIdsProvided?: boolean } = {},
): T[] {
  const ids = opts.ids ? [...new Set(opts.ids)] : [];
  const canary = opts.canary ?? 0;
  if (opts.explicitIdsProvided && ids.length === 0) {
    throw new Error('Explicit --ids/--ids-file resolved to 0 job IDs; refusing to broaden target scope');
  }
  if ((opts.explicitIdsProvided || ids.length > 0) && canary > 0) {
    throw new Error('Pass either --canary or explicit --ids/--ids-file, not both');
  }
  if (ids.length > 0) {
    const byId = new Map(eligibleRows.map((r) => [r.remember_job_id, r]));
    return ids.map((id) => byId.get(id)).filter((r): r is T => r !== undefined);
  }
  if (canary > 0) {
    const withToken = eligibleRows.filter((r) => r.has_claim_token);
    const withoutToken = eligibleRows.filter((r) => !r.has_claim_token);
    if (canary >= 2 && withToken.length > 0 && withoutToken.length > 0) {
      const picked = [...withToken.slice(0, canary - 1), withoutToken[0]];
      const pickedSet = new Set(picked.map((r) => r.remember_job_id));
      for (const r of eligibleRows) {
        if (picked.length >= canary) break;
        if (!pickedSet.has(r.remember_job_id)) {
          picked.push(r);
          pickedSet.add(r.remember_job_id);
        }
      }
      return picked;
    }
    return eligibleRows.slice(0, canary);
  }
  return [...eligibleRows];
}

export function selectTargetIds(
  eligibleRows: readonly Pick<EligibleJobRow, 'remember_job_id' | 'has_claim_token'>[],
  opts: { ids?: readonly string[]; canary?: number; explicitIdsProvided?: boolean } = {},
): string[] {
  return selectTargetRows(eligibleRows, opts).map((r) => r.remember_job_id);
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

  const candidateRows = await deps.db.queryJson<EligibleJobRow>(
    buildEligibleJobsSql({ ...windowOpts, asJson: true }),
  );
  if (candidateRows.length === 0) {
    deps.onEvent?.({
      stage: 'seal_check',
      checked: 0,
      passedCount: 0,
      excludedCount: 0,
      excluded: [],
    });
    return {
      network: networkConfig.network,
      databaseIdentity: deps.db.identity,
      audit,
      seal: { ...EMPTY_SEAL },
      eligibleRows: [],
    };
  }

  const candidateTargets = candidateRows.map((r) => ({
    rememberJobId: r.remember_job_id,
    sourceApalisId: r.source_apalis_id,
  }));
  const sealInputs = await deps.db.queryJson<SealCheckInputRow>(
    buildSealCheckInputsSql({ ...windowOpts, candidateTargets, asJson: true }),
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

  const passedSet = new Set(seal.passedJobIds);
  const checkedSet = new Set([...seal.passedJobIds, ...seal.excludedJobIds]);
  const unchecked = candidateRows.filter((r) => !checkedSet.has(r.remember_job_id));
  if (unchecked.length > 0) {
    throw new Error(
      `Aborting on candidate drift: ${unchecked.length} eligible job(s) were not covered by SEAL check inputs`,
    );
  }
  const eligibleRows = candidateRows.filter((r) => passedSet.has(r.remember_job_id));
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
      errorSubstring: params.errorSubstring,
      excludeIds: params.excludeIds,
      excludeOwners: params.excludeOwners,
      excludeAccounts: params.excludeAccounts,
      asJson: true,
    }),
  );
  const windowSummary = windowRow ?? { ...EMPTY_WINDOW };
  deps.onEvent?.({ stage: 'verify_window', summary: windowSummary });

  const ids = params.ids ? [...new Set(params.ids)] : [];
  let batchRows: VerifyBatchRow[] = [];
  let batchSummary: BatchVerificationSummary | null = null;
  if (ids.length > 0) {
    batchRows = await deps.db.queryJson<VerifyBatchRow>(
      buildVerifyBatchSql(ids, params.tag, { asJson: true }),
    );
    batchSummary = summarizeBatchVerification(batchRows);
    deps.onEvent?.({ stage: 'verify_batch', summary: batchSummary, rows: batchRows });
  }

  const safetyOk =
    Number(windowSummary.duplicate_vector_jobs) === 0 &&
    Number(windowSummary.leaked_reservations) === 0 &&
    Number(windowSummary.pre_replay_done_replayed) === 0 &&
    Number(windowSummary.duplicate_apalis_done_jobs) === 0 &&
    Number(windowSummary.done_missing_vector_count) === 0 &&
    Number(windowSummary.done_missing_blob_count) === 0;
  const expectedDone = Number(windowSummary.expected_done_count);
  const windowCompleteOk =
    ids.length > 0 ||
    (expectedDone > 0 &&
      Number(windowSummary.failed_count) === 0 &&
      Number(windowSummary.running_count) === 0 &&
      Number(windowSummary.pending_count) === 0 &&
      Number(windowSummary.uploaded_count) === 0 &&
      Number(windowSummary.done_count) === expectedDone &&
      Number(windowSummary.done_with_blob_count) === expectedDone &&
      Number(windowSummary.done_with_vector_count) === expectedDone);
  const batchOk =
    ids.length === 0 ||
    (batchSummary !== null &&
      batchSummary.total === ids.length &&
      batchSummary.done === ids.length &&
      batchSummary.vectorOk === ids.length &&
      batchSummary.failed === 0 &&
      batchSummary.inFlight === 0 &&
      batchSummary.duplicateVectors === 0 &&
      batchSummary.leakedReservations === 0);
  return {
    network: networkConfig.network,
    databaseIdentity: deps.db.identity,
    windowSummary,
    batchSummary,
    batchRows,
    ok: safetyOk && windowCompleteOk && batchOk,
  };
}
