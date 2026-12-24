import {
  assertApalisId,
  assertErrorSubstring,
  assertIsoTimestamp,
  assertJobId,
  assertPositiveInt,
  assertSafeTag,
  assertSuiAddr,
  deterministicReplayUlid,
  sqlLiteral,
  sqlNormalizeSuiAddr,
  sqlTextArray,
  validateWindow,
} from './sql-validate.js';
import {
  DEFAULT_MAX_STORAGE_BYTES,
  FORGOTTEN_IN_FLIGHT_JOB_ERROR,
  type BatchTargetTuple,
  type ReplayWindowOptions,
} from './types.js';

export {
  FORGOTTEN_IN_FLIGHT_JOB_ERROR,
  assertApalisId,
  assertErrorSubstring,
  assertIsoTimestamp,
  assertJobId,
  assertPositiveInt,
  assertSafeTag,
  assertSuiAddr,
  deterministicReplayUlid,
  sqlLiteral,
  sqlNormalizeSuiAddr,
  sqlTextArray,
  validateWindow,
};

function sealCounterSql(rawExpr: string): string {
  return `(
        get_byte(${rawExpr}, 66)::bigint
        + (get_byte(${rawExpr}, 67)::bigint << 8)
        + (get_byte(${rawExpr}, 68)::bigint << 16)
        + (get_byte(${rawExpr}, 69)::bigint << 24)
        + (get_byte(${rawExpr}, 70)::bigint << 32)
        + (get_byte(${rawExpr}, 71)::bigint << 40)
        + (get_byte(${rawExpr}, 72)::bigint << 48)
        + (get_byte(${rawExpr}, 73)::bigint << 56)
    )`;
}

export function buildEligibilityPredicates(
  opts: ReplayWindowOptions,
  extraClauses: readonly string[] = [],
): string[] {
  const { createdFrom, createdTo } = validateWindow(opts);
  const clauses: string[] = [
    "r.status = 'failed'",
    'r.blob_id IS NULL',
    'r.blob_object_id IS NULL',
    'r.upload_register_transaction IS NULL',
    `r.created_at >= ${sqlLiteral(createdFrom)}::timestamptz`,
    `r.created_at <= ${sqlLiteral(createdTo)}::timestamptz`,
    `COALESCE(r.error_msg, '') <> ${sqlLiteral(FORGOTTEN_IN_FLIGHT_JOB_ERROR)}`,
    'NOT EXISTS (SELECT 1 FROM memory_tombstones mt WHERE mt.memory_id = r.id::text)',
    `NOT EXISTS (
            SELECT 1 FROM memory_tombstones mt
            WHERE mt.owner = r.owner
              AND mt.namespace = r.namespace
              AND mt.deleted_at >= r.created_at
        )`,
    'NOT EXISTS (SELECT 1 FROM vector_entries ve WHERE ve.id = r.id)',
    'NOT EXISTS (SELECT 1 FROM account_owner_deactivations aod WHERE aod.owner = r.owner)',
    'NOT EXISTS (SELECT 1 FROM deletion_batches db WHERE db.owner = r.owner)',
    'NOT EXISTS (SELECT 1 FROM delete_blobs_tracking dbt WHERE dbt.owner = r.owner)',
    `(
            r.request_fingerprint IS NULL
            OR NOT EXISTS (
                SELECT 1 FROM remember_jobs r2
                WHERE r2.owner = r.owner
                  AND r2.namespace = r.namespace
                  AND r2.request_fingerprint = r.request_fingerprint
                  AND r2.id <> r.id
                  AND r2.status IN ('done', 'uploaded', 'running', 'pending')
            )
        )`,
    `(
            r.idempotency_key IS NULL
            OR NOT EXISTS (
                SELECT 1 FROM remember_jobs r2
                WHERE r2.owner = r.owner
                  AND r2.namespace = r.namespace
                  AND r2.idempotency_key = r.idempotency_key
                  AND r2.id <> r.id
                  AND r2.status IN ('done', 'uploaded', 'running', 'pending')
            )
        )`,
  ];
  if (opts.errorSubstring !== undefined) {
    const literalNeedle = assertErrorSubstring(opts.errorSubstring);
    clauses.push(`strpos(COALESCE(r.error_msg, ''), ${sqlLiteral(literalNeedle)}) > 0`);
  }
  const excludeIdsArr = sqlTextArray(opts.excludeIds, (v) => assertJobId(v), 'excludeIds');
  if (excludeIdsArr) clauses.push(`NOT (r.id = ANY(${excludeIdsArr}))`);
  const excludeOwnersArr = sqlTextArray(opts.excludeOwners, assertSuiAddr, 'excludeOwners');
  if (excludeOwnersArr) clauses.push(`NOT ((${sqlNormalizeSuiAddr('r.owner')}) = ANY(${excludeOwnersArr}))`);
  const excludeAccountsArr = sqlTextArray(opts.excludeAccounts, assertSuiAddr, 'excludeAccounts');
  if (excludeAccountsArr) {
    clauses.push(`NOT ((${sqlNormalizeSuiAddr("aj.job->'operation'->>'account_id'")}) = ANY(${excludeAccountsArr}))`);
  }
  return clauses.concat(extraClauses);
}

export function buildMatchedSourceJoin(opts: ReplayWindowOptions): string {
  const { killedFrom, killedTo } = validateWindow(opts);
  return `JOIN apalis.jobs aj
      ON aj.job_type = 'wallet_jobs'
     AND aj.status = 'Killed'
     AND aj.run_at >= ${sqlLiteral(killedFrom)}::timestamptz
     AND aj.run_at <= ${sqlLiteral(killedTo)}::timestamptz
     AND aj.job->'operation'->>'op' = 'upload_and_transfer'
     AND aj.job->'operation'->>'remember_job_id' = r.id
     AND (aj.job->'operation'->>'prepare_claim_token') IS NOT DISTINCT FROM r.prepare_claim_token`;
}

export function finalizeRowsSelect(cteName: string, asJson = false): string {
  return asJson
    ? `SELECT COALESCE(json_agg(row_to_json(${cteName})), '[]'::json)::text AS rows_json FROM ${cteName};`
    : `SELECT * FROM ${cteName};`;
}

export function buildAuditSummarySql(opts: ReplayWindowOptions): string {
  const { createdFrom, createdTo } = validateWindow(opts);
  const predicates = buildEligibilityPredicates(opts);
  const maxStorageBytes = assertPositiveInt(
    opts.maxStorageBytes ?? DEFAULT_MAX_STORAGE_BYTES,
    'maxStorageBytes',
  );
  return `WITH window_failed AS (
    SELECT r.*
    FROM remember_jobs r
    WHERE r.created_at >= ${sqlLiteral(createdFrom)}::timestamptz
      AND r.created_at <= ${sqlLiteral(createdTo)}::timestamptz
      AND r.status = 'failed'
),
eligible AS (
    SELECT DISTINCT ON (r.id)
        r.id,
        r.owner,
        r.namespace,
        r.prepare_claim_token IS NOT NULL AS has_claim_token,
        aj.job->'operation'->>'account_id' AS account_id,
        (length(aj.job->'operation'->>'encrypted_b64') * 3 / 4)::bigint AS approx_bytes
    FROM remember_jobs r
    ${buildMatchedSourceJoin(opts)}
    WHERE ${predicates.join('\n      AND ')}
    ORDER BY r.id, aj.run_at DESC
),
owner_quota AS (
    SELECT
        e.owner,
        SUM(e.approx_bytes)
            + COALESCE((SELECT SUM(ve.blob_size_bytes) FROM vector_entries ve WHERE ve.owner = e.owner), 0)
            + COALESCE((SELECT SUM(sr.bytes) FROM storage_reservations sr WHERE sr.owner = e.owner AND sr.expires_at > NOW()), 0)
            AS projected_bytes
    FROM eligible e
    GROUP BY e.owner
),
summary AS (
    SELECT
        (SELECT COUNT(*)::int FROM window_failed) AS window_failed_total,
        (SELECT COUNT(*)::int FROM eligible) AS eligible_total,
        (SELECT COUNT(DISTINCT owner)::int FROM eligible) AS eligible_owners,
        (SELECT COUNT(DISTINCT account_id)::int FROM eligible) AS eligible_accounts,
        (SELECT COUNT(*)::int FROM eligible WHERE has_claim_token) AS eligible_with_claim_token,
        (SELECT COUNT(*)::int FROM eligible WHERE NOT has_claim_token) AS eligible_analyze_no_token,
        (SELECT COUNT(*)::int FROM window_failed wf WHERE EXISTS (SELECT 1 FROM memory_tombstones mt WHERE mt.memory_id = wf.id::text)) AS excluded_tombstoned,
        (SELECT COUNT(*)::int FROM window_failed wf WHERE EXISTS (SELECT 1 FROM vector_entries ve WHERE ve.id = wf.id)) AS excluded_in_vectors,
        (SELECT COUNT(*)::int FROM window_failed wf WHERE EXISTS (SELECT 1 FROM account_owner_deactivations aod WHERE aod.owner = wf.owner)) AS excluded_deactivated,
        (SELECT COALESCE(MAX(projected_bytes), 0) FROM owner_quota) AS max_projected_owner_bytes,
        (SELECT COUNT(*)::int FROM owner_quota WHERE projected_bytes > ${maxStorageBytes}::bigint) AS owners_over_quota
)
${finalizeRowsSelect('summary', Boolean(opts.asJson))}`;
}

export function buildSealCheckInputsSql(
  opts: ReplayWindowOptions & { candidateTargets?: readonly BatchTargetTuple[] },
): string {
  const targets = opts.candidateTargets;
  const targetTuples =
    targets && targets.length > 0
      ? targets.map(
          (t) =>
            `(${sqlLiteral(assertJobId(t.rememberJobId))}, ${sqlLiteral(assertApalisId(t.sourceApalisId))})`,
        )
      : null;
  const predicates = buildEligibilityPredicates(
    opts,
    targetTuples ? ['aj.id = ct.source_apalis_id'] : [],
  );
  const candidateCte = targetTuples
    ? `candidate_targets(remember_job_id, source_apalis_id) AS (
    VALUES
        ${targetTuples.join(',\n        ')}
),
`
    : '';
  const fromClause = targetTuples
    ? `FROM candidate_targets ct
    JOIN remember_jobs r ON r.id = ct.remember_job_id`
    : 'FROM remember_jobs r';
  return `WITH ${candidateCte}eligible AS (
    SELECT DISTINCT ON (r.id)
        r.id,
        r.owner,
        aj.job->'operation'->>'account_id' AS account_id,
        aj.job->'operation'->>'package_id' AS package_id,
        decode(aj.job->'operation'->>'encrypted_b64', 'base64') AS raw_ct
    ${fromClause}
    ${buildMatchedSourceJoin(opts)}
    WHERE ${predicates.join('\n      AND ')}
    ORDER BY r.id, aj.run_at DESC
),
parsed AS (
    SELECT
        id,
        owner,
        account_id,
        package_id,
        (
            octet_length(raw_ct) >= 74
            AND get_byte(raw_ct, 0) = 0
            AND get_byte(raw_ct, 33) = 40
            AND ('0x' || encode(substring(raw_ct from 35 for 32), 'hex')) = lower(owner)
        ) AS valid_header,
        CASE WHEN octet_length(raw_ct) >= 74 THEN ${sealCounterSql('raw_ct')} ELSE NULL END AS ct_counter
    FROM eligible
),
grouped AS (
    SELECT
        account_id,
        owner,
        package_id,
        bool_and(valid_header) AS all_headers_valid,
        MIN(ct_counter)::text AS min_ct_counter,
        MAX(ct_counter)::text AS max_ct_counter,
        COUNT(*)::int AS job_count,
        json_agg(id ORDER BY id) AS job_ids
    FROM parsed
    GROUP BY account_id, owner, package_id
    ORDER BY account_id
)
${finalizeRowsSelect('grouped', Boolean(opts.asJson))}`;
}

export function buildEligibleJobsSql(opts: ReplayWindowOptions): string {
  const predicates = buildEligibilityPredicates(opts);
  return `WITH eligible AS (
    SELECT DISTINCT ON (r.id)
        r.id AS remember_job_id,
        r.owner,
        r.namespace,
        r.created_at,
        (r.prepare_claim_token IS NOT NULL) AS has_claim_token,
        aj.id AS source_apalis_id,
        aj.job->'operation'->>'account_id' AS account_id
    FROM remember_jobs r
    ${buildMatchedSourceJoin(opts)}
    WHERE ${predicates.join('\n      AND ')}
    ORDER BY r.id, aj.run_at DESC
),
ordered AS (
    SELECT * FROM eligible ORDER BY created_at ASC, remember_job_id ASC
)
${finalizeRowsSelect('ordered', Boolean(opts.asJson))}`;
}
