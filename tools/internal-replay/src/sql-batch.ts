import {
  assertApalisId,
  assertJobId,
  assertPositiveInt,
  assertSafeTag,
  buildEligibilityPredicates,
  buildMatchedSourceJoin,
  deterministicReplayUlid,
  finalizeRowsSelect,
  sqlLiteral,
} from './sql-audit.js';
import { buildVerifyBatchSql, buildWindowOutcomeSummarySql } from './sql-verify.js';
import {
  DEFAULT_MAX_ATTEMPTS,
  DEFAULT_WALLET_POOL_SIZE,
  FORGOTTEN_IN_FLIGHT_JOB_ERROR,
  type ReplayBatchOptions,
} from './types.js';

export { buildVerifyBatchSql, buildWindowOutcomeSummarySql };

export function buildReplayBatchSql(opts: ReplayBatchOptions): string {
  const {
    batchIds,
    batchTargets,
    tag,
    walletPoolSize = DEFAULT_WALLET_POOL_SIZE,
    startWalletIndex = 0,
    maxAttempts = DEFAULT_MAX_ATTEMPTS,
    dryRun = false,
    asJson = false,
  } = opts;

  const hasTargets = Array.isArray(batchTargets) && batchTargets.length > 0;
  const hasIds = Array.isArray(batchIds) && batchIds.length > 0;
  if (!hasTargets && !hasIds) {
    throw new Error('batchIds or batchTargets must be a non-empty array');
  }
  assertSafeTag(tag);
  assertPositiveInt(walletPoolSize, 'walletPoolSize');
  assertPositiveInt(maxAttempts, 'maxAttempts');
  if (!Number.isInteger(startWalletIndex) || startWalletIndex < 0) {
    throw new Error('startWalletIndex must be a non-negative integer');
  }

  const seen = new Set<string>();
  const tuples = hasTargets
    ? batchTargets.map((target, idx) => {
        const id = assertJobId(target.rememberJobId);
        const sourceId = assertApalisId(target.sourceApalisId);
        if (seen.has(id)) throw new Error(`Duplicate remember_job_id in batch: ${id}`);
        seen.add(id);
        const taskId = deterministicReplayUlid(tag, id);
        const walletIdx = (startWalletIndex + idx) % walletPoolSize;
        return `(${sqlLiteral(id)}, ${sqlLiteral(sourceId)}, ${sqlLiteral(taskId)}, ${walletIdx})`;
      })
    : batchIds!.map((rawId, idx) => {
        const id = assertJobId(rawId);
        if (seen.has(id)) throw new Error(`Duplicate remember_job_id in batch: ${id}`);
        seen.add(id);
        const taskId = deterministicReplayUlid(tag, id);
        const walletIdx = (startWalletIndex + idx) % walletPoolSize;
        return `(${sqlLiteral(id)}, ${sqlLiteral(taskId)}, ${walletIdx})`;
      });

  const extraPredicates = [
    'NOT EXISTS (SELECT 1 FROM apalis.jobs existing WHERE existing.id = req.apalis_task_id)',
    ...(hasTargets ? ['aj.id = req.source_apalis_id'] : []),
  ];
  const predicates = buildEligibilityPredicates(opts, extraPredicates);

  const rebuiltJobExpr = `jsonb_set(
        jsonb_set(
            jsonb_set(c.source_job, '{congestion_requeues}', '0'::jsonb, true),
            '{wallet_index}', to_jsonb(c.wallet_index), true
        ),
        '{operation,rate_limit_charge}', 'null'::jsonb, true
    )`;

  const requestedHeader = hasTargets
    ? 'WITH requested(remember_job_id, source_apalis_id, apalis_task_id, wallet_index) AS ('
    : 'WITH requested(remember_job_id, apalis_task_id, wallet_index) AS (';

  const candidatesCte = `${requestedHeader}
    VALUES
        ${tuples.join(',\n        ')}
),
candidates AS (
    SELECT DISTINCT ON (r.id)
        r.id AS remember_job_id,
        req.apalis_task_id,
        req.wallet_index,
        r.owner,
        r.namespace,
        (r.prepare_claim_token IS NOT NULL) AS has_claim_token,
        aj.id AS source_apalis_id,
        aj.job AS source_job
    FROM requested req
    JOIN remember_jobs r ON r.id = req.remember_job_id
    ${buildMatchedSourceJoin(opts)}
    WHERE ${predicates.join('\n      AND ')}
    ORDER BY r.id, aj.run_at DESC
)`;

  if (dryRun) {
    return `${candidatesCte},
preview AS (
    SELECT
        c.remember_job_id,
        c.apalis_task_id,
        c.wallet_index,
        c.owner,
        c.namespace,
        c.has_claim_token,
        c.source_apalis_id,
        ${rebuiltJobExpr} AS rebuilt_job
    FROM candidates c
),
receipt AS (
    SELECT
        req.remember_job_id,
        req.apalis_task_id,
        req.wallet_index,
        (p.remember_job_id IS NOT NULL) AS eligible,
        p.owner,
        p.namespace,
        p.has_claim_token,
        p.source_apalis_id,
        (p.rebuilt_job->>'congestion_requeues')::int AS rebuilt_congestion_requeues,
        (p.rebuilt_job->>'wallet_index')::int AS rebuilt_wallet_index,
        (p.rebuilt_job->'operation'->'rate_limit_charge' = 'null'::jsonb) AS rate_limit_charge_cleared
    FROM requested req
    LEFT JOIN preview p ON p.remember_job_id = req.remember_job_id
    ORDER BY req.remember_job_id
)
${finalizeRowsSelect('receipt', Boolean(asJson))}`;
  }

  return `${candidatesCte},
reset_remember AS (
    UPDATE remember_jobs r
    SET status = 'running',
        error_msg = NULL,
        upload_wallet_index = NULL,
        upload_wallet_address = NULL,
        upload_execution_identity = NULL,
        upload_resume_step = NULL,
        upload_register_transaction = NULL,
        prepare_claimed_at = NULL,
        updated_at = NOW()
    FROM candidates c
    WHERE r.id = c.remember_job_id
      AND r.status = 'failed'
      AND r.blob_id IS NULL
      AND r.blob_object_id IS NULL
      AND r.upload_register_transaction IS NULL
      AND COALESCE(r.error_msg, '') <> ${sqlLiteral(FORGOTTEN_IN_FLIGHT_JOB_ERROR)}
      AND NOT EXISTS (SELECT 1 FROM memory_tombstones mt WHERE mt.memory_id = r.id::text)
    RETURNING r.id AS remember_job_id, r.owner, r.namespace, r.status, (r.prepare_claim_token IS NOT NULL) AS has_claim_token
),
inserted_jobs AS (
    INSERT INTO apalis.jobs (
        job, id, job_type, status, attempts, max_attempts, run_at,
        last_error, lock_at, lock_by, done_at, priority
    )
    SELECT
        ${rebuiltJobExpr},
        c.apalis_task_id,
        'wallet_jobs',
        'Pending',
        0,
        ${maxAttempts},
        NOW(),
        NULL,
        NULL,
        NULL,
        NULL,
        0
    FROM reset_remember rr
    JOIN candidates c ON c.remember_job_id = rr.remember_job_id
    ON CONFLICT (id) DO NOTHING
    RETURNING id AS apalis_job_id, job->'operation'->>'remember_job_id' AS remember_job_id, (job->>'wallet_index')::int AS wallet_index
),
receipt AS (
    SELECT
        ij.remember_job_id,
        ij.apalis_job_id,
        ij.wallet_index,
        rr.owner,
        rr.namespace,
        rr.status AS remember_status,
        rr.has_claim_token
    FROM inserted_jobs ij
    JOIN reset_remember rr ON rr.remember_job_id = ij.remember_job_id
    ORDER BY ij.remember_job_id
)
${finalizeRowsSelect('receipt', Boolean(asJson))}`;
}
