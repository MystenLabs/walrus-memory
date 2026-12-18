import {
  assertErrorSubstring,
  assertJobId,
  assertSafeTag,
  assertSuiAddr,
  deterministicReplayUlid,
  finalizeRowsSelect,
  sqlLiteral,
  sqlNormalizeSuiAddr,
  sqlTextArray,
  validateWindow,
} from './sql-audit.js';
import { FORGOTTEN_IN_FLIGHT_JOB_ERROR, type ReplayWindowOptions } from './types.js';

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
 * Full outage-window outcome verifier: accounts for explicit/non-replayable
 * exclusions, proves completion of every expected job (`done` + `blob_id` +
 * exact 1 `vector_entries`), checks zero leaked reservations and untouched
 * pre-replay `done` rows, and distinguishes valid post-window congestion
 * requeues (`congestion_requeues` 0 -> 1 -> ...) from duplicate-effect tasks.
 */
export function buildWindowOutcomeSummarySql(opts: ReplayWindowOptions): string {
  const { createdFrom, createdTo, killedFrom, killedTo } = validateWindow(opts);
  const exclusionReasons: string[] = [];
  const excludeIdsArr = sqlTextArray(opts.excludeIds, (v) => assertJobId(v), 'excludeIds');
  if (excludeIdsArr) exclusionReasons.push(`wj.id = ANY(${excludeIdsArr})`);
  const excludeOwnersArr = sqlTextArray(opts.excludeOwners, assertSuiAddr, 'excludeOwners');
  if (excludeOwnersArr) exclusionReasons.push(`(${sqlNormalizeSuiAddr('wj.owner')}) = ANY(${excludeOwnersArr})`);
  const excludeAccountsArr = sqlTextArray(opts.excludeAccounts, assertSuiAddr, 'excludeAccounts');
  if (excludeAccountsArr) {
    exclusionReasons.push(`(
                (${sqlNormalizeSuiAddr('wj.preparation_account_id')}) = ANY(${excludeAccountsArr})
                OR EXISTS (
                    SELECT 1 FROM apalis.jobs aj
                    WHERE aj.job_type = 'wallet_jobs'
                      AND aj.job->'operation'->>'op' = 'upload_and_transfer'
                      AND aj.job->'operation'->>'remember_job_id' = wj.id
                      AND (${sqlNormalizeSuiAddr("aj.job->'operation'->>'account_id'")}) = ANY(${excludeAccountsArr})
                )
            )`);
  }

  const nonReplayableFailedPreds: string[] = [
    `COALESCE(wj.error_msg, '') = ${sqlLiteral(FORGOTTEN_IN_FLIGHT_JOB_ERROR)}`,
    'EXISTS (SELECT 1 FROM memory_tombstones mt WHERE mt.memory_id = wj.id::text)',
    `EXISTS (
                SELECT 1 FROM memory_tombstones mt
                WHERE mt.owner = wj.owner
                  AND mt.namespace = wj.namespace
                  AND mt.deleted_at >= wj.created_at
            )`,
    'EXISTS (SELECT 1 FROM account_owner_deactivations aod WHERE aod.owner = wj.owner)',
    'EXISTS (SELECT 1 FROM deletion_batches db WHERE db.owner = wj.owner)',
    'EXISTS (SELECT 1 FROM delete_blobs_tracking dbt WHERE dbt.owner = wj.owner)',
    `(
                wj.request_fingerprint IS NOT NULL
                AND EXISTS (
                    SELECT 1 FROM remember_jobs r2
                    WHERE r2.owner = wj.owner
                      AND r2.namespace = wj.namespace
                      AND r2.request_fingerprint = wj.request_fingerprint
                      AND r2.id <> wj.id
                      AND r2.status IN ('done', 'uploaded', 'running', 'pending')
                )
            )`,
    `(
                wj.idempotency_key IS NOT NULL
                AND EXISTS (
                    SELECT 1 FROM remember_jobs r2
                    WHERE r2.owner = wj.owner
                      AND r2.namespace = wj.namespace
                      AND r2.idempotency_key = wj.idempotency_key
                      AND r2.id <> wj.id
                      AND r2.status IN ('done', 'uploaded', 'running', 'pending')
                )
            )`,
  ];
  if (opts.errorSubstring !== undefined) {
    const literalNeedle = assertErrorSubstring(opts.errorSubstring);
    nonReplayableFailedPreds.push(`strpos(COALESCE(wj.error_msg, ''), ${sqlLiteral(literalNeedle)}) = 0`);
  }
  nonReplayableFailedPreds.push(`NOT EXISTS (
                SELECT 1 FROM apalis.jobs aj
                WHERE aj.job_type = 'wallet_jobs'
                  AND aj.status = 'Killed'
                  AND aj.run_at >= ${sqlLiteral(killedFrom)}::timestamptz
                  AND aj.run_at <= ${sqlLiteral(killedTo)}::timestamptz
                  AND aj.job->'operation'->>'op' = 'upload_and_transfer'
                  AND aj.job->'operation'->>'remember_job_id' = wj.id
            )`);
  // Never exclude a failed job that already had a post-window replay attempt:
  // workers overwrite `remember_jobs.error_msg` on terminal failure, so attempted
  // replays must remain in scope unless explicitly excluded by ID/owner/account.
  exclusionReasons.push(
    `(wj.status = 'failed' AND COALESCE(pwa.total_rows, 0) = 0 AND (${nonReplayableFailedPreds.join('\n            OR ')}))`,
  );

  return `WITH window_jobs AS (
    SELECT
        r.id,
        r.owner,
        r.namespace,
        r.status,
        r.blob_id,
        r.error_msg,
        r.request_fingerprint,
        r.idempotency_key,
        r.preparation_account_id,
        r.created_at,
        r.updated_at
    FROM remember_jobs r
    WHERE r.created_at >= ${sqlLiteral(createdFrom)}::timestamptz
      AND r.created_at <= ${sqlLiteral(createdTo)}::timestamptz
),
post_window_apalis AS (
    SELECT
        aj.job->'operation'->>'remember_job_id' AS remember_job_id,
        COUNT(*)::int AS total_rows,
        COUNT(*) FILTER (WHERE COALESCE((aj.job->>'congestion_requeues')::int, 0) = 0)::int AS root_enqueues,
        COUNT(*) FILTER (WHERE aj.status = 'Done')::int AS done_rows,
        COUNT(DISTINCT COALESCE((aj.job->>'congestion_requeues')::int, 0)) FILTER (WHERE aj.status = 'Done')::int AS done_distinct_requeue_steps
    FROM apalis.jobs aj
    WHERE aj.job_type = 'wallet_jobs'
      AND aj.job->'operation'->>'op' = 'upload_and_transfer'
      AND aj.run_at > ${sqlLiteral(killedTo)}::timestamptz
    GROUP BY 1
),
job_metrics AS (
    SELECT
        wj.id,
        wj.status,
        wj.blob_id,
        wj.updated_at,
        (${exclusionReasons.join('\n            OR ')}) AS is_excluded,
        (SELECT COUNT(*)::int FROM vector_entries ve WHERE ve.id = wj.id) AS vector_rows,
        EXISTS (
            SELECT 1 FROM vector_entries ve
            WHERE ve.id = wj.id
              AND ve.created_at <= ${sqlLiteral(killedTo)}::timestamptz
        ) AS had_pre_replay_vector,
        (SELECT COUNT(*)::int FROM storage_reservations sr WHERE sr.id = wj.id) AS reservation_rows,
        (SELECT COUNT(*)::int FROM storage_reservations sr WHERE sr.id = wj.id AND sr.expires_at > NOW()) AS active_reservation_rows,
        COALESCE(pwa.total_rows, 0) > 0 AS has_post_window_apalis,
        COALESCE(pwa.root_enqueues, 0) AS post_window_root_enqueues,
        COALESCE(pwa.done_rows, 0) AS post_window_done_rows,
        COALESCE(pwa.done_distinct_requeue_steps, 0) AS post_window_done_distinct_requeue_steps
    FROM window_jobs wj
    LEFT JOIN post_window_apalis pwa ON pwa.remember_job_id = wj.id
),
summary AS (
    SELECT
        COUNT(*)::int AS window_total,
        COUNT(*) FILTER (WHERE is_excluded)::int AS excluded_count,
        COUNT(*) FILTER (WHERE NOT is_excluded)::int AS expected_done_count,
        COUNT(*) FILTER (WHERE NOT is_excluded AND status = 'done')::int AS done_count,
        COUNT(*) FILTER (WHERE NOT is_excluded AND status = 'done' AND blob_id IS NOT NULL)::int AS done_with_blob_count,
        COUNT(*) FILTER (WHERE NOT is_excluded AND status = 'done' AND vector_rows = 1)::int AS done_with_vector_count,
        COUNT(*) FILTER (WHERE status = 'done' AND vector_rows = 0)::int AS done_missing_vector_count,
        COUNT(*) FILTER (WHERE status = 'done' AND blob_id IS NULL)::int AS done_missing_blob_count,
        COUNT(*) FILTER (WHERE NOT is_excluded AND status = 'failed')::int AS failed_count,
        COUNT(*) FILTER (WHERE NOT is_excluded AND status = 'running')::int AS running_count,
        COUNT(*) FILTER (WHERE NOT is_excluded AND status = 'pending')::int AS pending_count,
        COUNT(*) FILTER (WHERE NOT is_excluded AND status = 'uploaded')::int AS uploaded_count,
        COUNT(*) FILTER (WHERE vector_rows > 1)::int AS duplicate_vector_jobs,
        COALESCE(SUM(reservation_rows), 0)::int AS leaked_reservations,
        COALESCE(SUM(active_reservation_rows), 0)::int AS active_reservations,
        COUNT(*) FILTER (WHERE status = 'done' AND updated_at <= ${sqlLiteral(killedTo)}::timestamptz AND NOT has_post_window_apalis)::int AS pre_replay_done_untouched,
        COUNT(*) FILTER (WHERE (had_pre_replay_vector OR (status = 'done' AND updated_at <= ${sqlLiteral(killedTo)}::timestamptz)) AND has_post_window_apalis)::int AS pre_replay_done_replayed,
        COUNT(*) FILTER (WHERE NOT is_excluded AND status = 'done' AND updated_at > ${sqlLiteral(killedTo)}::timestamptz)::int AS replayed_done_count,
        COUNT(*) FILTER (WHERE post_window_done_rows > 1 AND post_window_done_rows = post_window_done_distinct_requeue_steps AND post_window_root_enqueues = 1)::int AS requeued_apalis_jobs,
        COUNT(*) FILTER (WHERE post_window_root_enqueues > 1 OR post_window_done_rows > post_window_done_distinct_requeue_steps)::int AS duplicate_apalis_done_jobs
    FROM job_metrics
)
${finalizeRowsSelect('summary', Boolean(opts.asJson))}`;
}
