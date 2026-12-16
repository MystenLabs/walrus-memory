import {
  assertJobId,
  assertPositiveInt,
  assertSafeTag,
  buildEligibilityPredicates,
  buildMatchedSourceJoin,
  deterministicReplayUlid,
  finalizeRowsSelect,
  sqlLiteral,
  validateWindow,
} from './sql-audit.js';
import {
  DEFAULT_MAX_ATTEMPTS,
  DEFAULT_WALLET_POOL_SIZE,
  FORGOTTEN_IN_FLIGHT_JOB_ERROR,
  type ReplayBatchOptions,
  type ReplayWindowOptions,
} from './types.js';

export function buildReplayBatchSql(opts: ReplayBatchOptions): string {
  const {
    batchIds,
    tag,
    walletPoolSize = DEFAULT_WALLET_POOL_SIZE,
    startWalletIndex = 0,
    maxAttempts = DEFAULT_MAX_ATTEMPTS,
    dryRun = false,
    asJson = false,
  } = opts;
  if (!Array.isArray(batchIds) || batchIds.length === 0) {
    throw new Error('batchIds must be a non-empty array');
  }
  assertSafeTag(tag);
  assertPositiveInt(walletPoolSize, 'walletPoolSize');
  assertPositiveInt(maxAttempts, 'maxAttempts');
  if (!Number.isInteger(startWalletIndex) || startWalletIndex < 0) {
    throw new Error('startWalletIndex must be a non-negative integer');
  }

  const seen = new Set<string>();
  const tuples = batchIds.map((rawId, idx) => {
    const id = assertJobId(rawId);
    if (seen.has(id)) throw new Error(`Duplicate remember_job_id in batch: ${id}`);
    seen.add(id);
    const taskId = deterministicReplayUlid(tag, id);
    const walletIdx = (startWalletIndex + idx) % walletPoolSize;
    return `(${sqlLiteral(id)}, ${sqlLiteral(taskId)}, ${walletIdx})`;
  });

  const predicates = buildEligibilityPredicates(opts, [
    'NOT EXISTS (SELECT 1 FROM apalis.jobs existing WHERE existing.id = req.apalis_task_id)',
  ]);

  const rebuiltJobExpr = `jsonb_set(
        jsonb_set(
            jsonb_set(c.source_job, '{congestion_requeues}', '0'::jsonb, true),
            '{wallet_index}', to_jsonb(c.wallet_index), true
        ),
        '{operation,rate_limit_charge}', 'null'::jsonb, true
    )`;

  const candidatesCte = `WITH requested(remember_job_id, apalis_task_id, wallet_index) AS (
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

export function buildVerifyBatchSql(
  jobIds: readonly string[],
  tag: string,
  opts: { asJson?: boolean } = {},
): string {
  if (!Array.isArray(jobIds) || jobIds.length === 0) {
    throw new Error('jobIds must be a non-empty array');
  }
  assertSafeTag(tag);
  const tuples = jobIds.map((rawId) => {
    const id = assertJobId(rawId);
    return `(${sqlLiteral(id)}, ${sqlLiteral(deterministicReplayUlid(tag, id))})`;
  });
  return `WITH tracked(remember_job_id, apalis_task_id) AS (
    VALUES
        ${tuples.join(',\n        ')}
),
report AS (
    SELECT
        t.remember_job_id,
        r.status AS remember_status,
        r.blob_id,
        r.error_msg,
        aj.status AS apalis_status,
        aj.attempts AS apalis_attempts,
        (SELECT COUNT(*)::int FROM vector_entries ve WHERE ve.id = t.remember_job_id) AS vector_rows,
        (SELECT COUNT(*)::int FROM storage_reservations sr WHERE sr.id = t.remember_job_id) AS active_reservations
    FROM tracked t
    LEFT JOIN remember_jobs r ON r.id = t.remember_job_id
    LEFT JOIN apalis.jobs aj ON aj.id = t.apalis_task_id
    ORDER BY t.remember_job_id
)
${finalizeRowsSelect('report', Boolean(opts.asJson))}`;
}

/**
 * Full outage-window outcome verifier: checks status counts, vector_entries 1:1 presence
 * and zero duplicates, zero leaked storage_reservations, and confirms jobs that were already
 * `done` in the outage window were never touched or replayed.
 */
export function buildWindowOutcomeSummarySql(opts: ReplayWindowOptions): string {
  const { createdFrom, createdTo, killedTo } = validateWindow(opts);
  return `WITH window_jobs AS (
    SELECT r.id, r.owner, r.namespace, r.status, r.blob_id, r.created_at, r.updated_at
    FROM remember_jobs r
    WHERE r.created_at >= ${sqlLiteral(createdFrom)}::timestamptz
      AND r.created_at <= ${sqlLiteral(createdTo)}::timestamptz
),
job_metrics AS (
    SELECT
        wj.id,
        wj.status,
        wj.blob_id,
        wj.updated_at,
        (SELECT COUNT(*)::int FROM vector_entries ve WHERE ve.id = wj.id) AS vector_rows,
        (SELECT COUNT(*)::int FROM storage_reservations sr WHERE sr.id = wj.id) AS reservation_rows,
        (SELECT COUNT(*)::int FROM storage_reservations sr WHERE sr.id = wj.id AND sr.expires_at > NOW()) AS active_reservation_rows,
        (SELECT COUNT(*)::int FROM apalis.jobs aj
          WHERE aj.job_type = 'wallet_jobs'
            AND aj.job->'operation'->>'op' = 'upload_and_transfer'
            AND aj.job->'operation'->>'remember_job_id' = wj.id
            AND aj.status = 'Done') AS apalis_done_rows,
        EXISTS (
            SELECT 1 FROM apalis.jobs aj
            WHERE aj.job_type = 'wallet_jobs'
              AND aj.job->'operation'->>'op' = 'upload_and_transfer'
              AND aj.job->'operation'->>'remember_job_id' = wj.id
              AND aj.status = 'Done'
              AND aj.run_at <= ${sqlLiteral(killedTo)}::timestamptz
        ) AS had_pre_replay_done_apalis,
        EXISTS (
            SELECT 1 FROM apalis.jobs aj
            WHERE aj.job_type = 'wallet_jobs'
              AND aj.job->'operation'->>'op' = 'upload_and_transfer'
              AND aj.job->'operation'->>'remember_job_id' = wj.id
              AND aj.run_at > ${sqlLiteral(killedTo)}::timestamptz
        ) AS has_post_window_apalis
    FROM window_jobs wj
),
summary AS (
    SELECT
        COUNT(*)::int AS window_total,
        COUNT(*) FILTER (WHERE status = 'done')::int AS done_count,
        COUNT(*) FILTER (WHERE status = 'done' AND blob_id IS NOT NULL)::int AS done_with_blob_count,
        COUNT(*) FILTER (WHERE status = 'done' AND vector_rows = 1)::int AS done_with_vector_count,
        COUNT(*) FILTER (WHERE status = 'done' AND vector_rows = 0)::int AS done_missing_vector_count,
        COUNT(*) FILTER (WHERE status = 'failed')::int AS failed_count,
        COUNT(*) FILTER (WHERE status = 'running')::int AS running_count,
        COUNT(*) FILTER (WHERE status = 'pending')::int AS pending_count,
        COUNT(*) FILTER (WHERE status = 'uploaded')::int AS uploaded_count,
        COUNT(*) FILTER (WHERE vector_rows > 1)::int AS duplicate_vector_jobs,
        COALESCE(SUM(reservation_rows), 0)::int AS leaked_reservations,
        COALESCE(SUM(active_reservation_rows), 0)::int AS active_reservations,
        COUNT(*) FILTER (WHERE status = 'done' AND updated_at <= ${sqlLiteral(killedTo)}::timestamptz AND NOT has_post_window_apalis)::int AS pre_replay_done_untouched,
        COUNT(*) FILTER (WHERE had_pre_replay_done_apalis AND has_post_window_apalis)::int AS pre_replay_done_replayed,
        COUNT(*) FILTER (WHERE status = 'done' AND updated_at > ${sqlLiteral(killedTo)}::timestamptz)::int AS replayed_done_count,
        COUNT(*) FILTER (WHERE apalis_done_rows > 1)::int AS duplicate_apalis_done_jobs
    FROM job_metrics
)
${finalizeRowsSelect('summary', Boolean(opts.asJson))}`;
}
