import assert from 'node:assert/strict';
import test from 'node:test';
import {
  FORGOTTEN_IN_FLIGHT_JOB_ERROR,
  buildAuditSummarySql,
  buildEligibleJobsSql,
  buildReplayBatchSql,
  buildSealCheckInputsSql,
  buildVerifyBatchSql,
  buildWindowOutcomeSummarySql,
  checkOnChainSealAccounts,
  deterministicReplayUlid,
  evaluateOnChainSealAccount,
  normalizeSuiAddress,
  parseSealCiphertextHeader,
  type SealCheckInputRow,
  type SuiGraphqlMoveObject,
} from '../src/index.js';

const PKG = `0x${'ab'.repeat(32)}`;
const OWNER = `0x${'cd'.repeat(32)}`;
const ACCOUNT = `0x${'ef'.repeat(32)}`;
const WINDOW = {
  createdFrom: '2026-12-14T16:25:00Z',
  createdTo: '2026-12-15T01:45:00Z',
  killedFrom: '2026-12-14T16:20:00Z',
  killedTo: '2026-12-15T03:00:00Z',
  errorSubstring: 'NO_SIDE_EFFECT',
};

function makeSealCiphertextB64(packageId: string, owner: string, counter: bigint | number): string {
  const buf = Buffer.alloc(96);
  buf[0] = 0;
  Buffer.from(normalizeSuiAddress(packageId).slice(2), 'hex').copy(buf, 1);
  buf[33] = 40;
  Buffer.from(normalizeSuiAddress(owner).slice(2), 'hex').copy(buf, 34);
  buf.writeBigUInt64LE(BigInt(counter), 66);
  return buf.toString('base64');
}

function makeAccountGqlObj(opts: {
  packageId?: string;
  owner?: string;
  active?: boolean;
  adminQuarantined?: boolean;
  counter?: string;
} = {}): SuiGraphqlMoveObject {
  return {
    address: ACCOUNT,
    asMoveObject: {
      contents: {
        type: { repr: `${opts.packageId ?? PKG}::account::MemWalAccount` },
        json: {
          owner: opts.owner ?? OWNER,
          active: opts.active ?? true,
          admin_quarantined: opts.adminQuarantined ?? false,
          access_counter_version: opts.counter ?? '2',
        },
      },
    },
  };
}

function makeJsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

test('deterministicReplayUlid produces stable 26-char Crockford Base32 ULIDs', () => {
  const a = deterministicReplayUlid('walm-1141-v1', '6426bcf3-9245-49e0-bb24-b1246c8f7a0d');
  const b = deterministicReplayUlid('walm-1141-v1', '6426bcf3-9245-49e0-bb24-b1246c8f7a0d');
  const c = deterministicReplayUlid('walm-1141-v2', '6426bcf3-9245-49e0-bb24-b1246c8f7a0d');
  const d = deterministicReplayUlid('walm-1141-v1', 'e1a71644-4956-4786-8d3d-45e499c44bd2');

  assert.equal(a, b);
  assert.notEqual(a, c);
  assert.notEqual(a, d);
  assert.match(a, /^[0-7][0-9A-HJKMNP-TV-Z]{25}$/);
  assert.match(c, /^[0-7][0-9A-HJKMNP-TV-Z]{25}$/);
});

test('parseSealCiphertextHeader decodes v0 header and rejects malformed payloads', () => {
  const b64 = makeSealCiphertextB64(PKG, OWNER, 0x0102030405n);
  const parsed = parseSealCiphertextHeader(b64);
  assert.equal(parsed.version, 0);
  assert.equal(parsed.packageId, PKG);
  assert.equal(parsed.owner, OWNER);
  assert.equal(parsed.accessCounterVersion, 0x0102030405n);

  assert.throws(() => parseSealCiphertextHeader(Buffer.alloc(20).toString('base64')), /too short/);
  const badVer = Buffer.from(b64, 'base64');
  badVer[0] = 1;
  assert.throws(() => parseSealCiphertextHeader(badVer.toString('base64')), /Unsupported SEAL/);
  const badLen = Buffer.from(b64, 'base64');
  badLen[33] = 32;
  assert.throws(() => parseSealCiphertextHeader(badLen.toString('base64')), /Unexpected SEAL id length/);
});

test('evaluateOnChainSealAccount passes active account and fences rotated/inactive/quarantined/mismatched', () => {
  const expected: SealCheckInputRow = {
    account_id: ACCOUNT,
    owner: OWNER,
    package_id: PKG,
    all_headers_valid: true,
    min_ct_counter: '2',
    max_ct_counter: '2',
    job_count: 3,
    job_ids: ['6426bcf3-9245-49e0-bb24-b1246c8f7a0d'],
  };

  assert.deepEqual(evaluateOnChainSealAccount(expected, makeAccountGqlObj({ counter: '2' })), {
    ok: true,
    onChainCounter: '2',
  });
  const rotated = evaluateOnChainSealAccount(expected, makeAccountGqlObj({ counter: '3' }));
  assert.equal(rotated.ok, false);
  assert.match(rotated.reason ?? '', /seal_counter_rotated:ciphertext=2,onchain=3/);
  assert.equal(evaluateOnChainSealAccount(expected, makeAccountGqlObj({ active: false })).reason, 'account_inactive');
  assert.equal(evaluateOnChainSealAccount(expected, makeAccountGqlObj({ adminQuarantined: true })).reason, 'admin_quarantined');
  assert.equal(evaluateOnChainSealAccount(expected, makeAccountGqlObj({ owner: `0x${'11'.repeat(32)}` })).reason, 'owner_mismatch');
  assert.equal(evaluateOnChainSealAccount(expected, null).reason, 'account_unavailable:missing_object');
  assert.equal(
    evaluateOnChainSealAccount({ ...expected, min_ct_counter: '1', max_ct_counter: '2' }, makeAccountGqlObj()).reason,
    'mixed_ciphertext_counters:1..2',
  );
  assert.equal(
    evaluateOnChainSealAccount({ ...expected, all_headers_valid: false, min_ct_counter: null, max_ct_counter: null }, makeAccountGqlObj()).reason,
    'ciphertext_header_invalid',
  );
});

test('checkOnChainSealAccounts chunks >50 keys, retries transient 503, fails closed on GraphQL errors, and guards network', async () => {
  const records: SealCheckInputRow[] = Array.from({ length: 52 }, (_, idx) => ({
    account_id: `0x${(idx + 1).toString(16).padStart(64, '0')}`,
    owner: OWNER,
    package_id: PKG,
    all_headers_valid: true,
    min_ct_counter: '0',
    max_ct_counter: '0',
    job_count: 1,
    job_ids: [`00000000-0000-4000-8000-${idx.toString(16).padStart(12, '0')}`],
  }));

  const gqlBatches: number[] = [];
  let calls = 0;
  const fetchImpl = (async (_input: unknown, init?: RequestInit) => {
    calls += 1;
    if (calls === 1) return new Response('transient outage', { status: 503 });
    const body = JSON.parse(String(init?.body)) as { variables: { keys: Array<{ address: string }> } };
    gqlBatches.push(body.variables.keys.length);
    const multiGetObjects = body.variables.keys.map((k) =>
      k.address.endsWith('0034') ? makeAccountGqlObj({ counter: '1' }) : makeAccountGqlObj({ counter: '0' }),
    );
    return makeJsonResponse({ data: { multiGetObjects } });
  }) as typeof fetch;

  const verdict = await checkOnChainSealAccounts(records, {
    network: 'mainnet',
    fetchImpl,
    sleep: async () => {},
  });
  assert.deepEqual(gqlBatches, [50, 2]);
  assert.equal(verdict.checked, 52);
  assert.equal(verdict.passedCount, 51);
  assert.equal(verdict.excludedCount, 1);
  assert.deepEqual(verdict.excludedJobIds, ['00000000-0000-4000-8000-000000000033']);

  await assert.rejects(
    () =>
      checkOnChainSealAccounts(records.slice(0, 1), {
        network: 'mainnet',
        fetchImpl: (async () => makeJsonResponse({ errors: [{ message: 'schema invalid' }] })) as typeof fetch,
        sleep: async () => {},
      }),
    /Sui GraphQL error/,
  );

  await assert.rejects(
    () =>
      checkOnChainSealAccounts(records.slice(0, 1), {
        network: 'mainnet',
        suiGraphqlUrl: 'https://graphql.testnet.sui.io/graphql',
        fetchImpl,
      }),
    /Forbidden service or cross-network request blocked/,
  );
});

test('SQL builders enforce safety fences, preserve prepare_claim_token, and build window outcome verifier', () => {
  const auditSql = buildAuditSummarySql(WINDOW);
  for (const pat of [
    /r\.status = 'failed'/,
    /r\.blob_id IS NULL/,
    /r\.upload_register_transaction IS NULL/,
    /memory_tombstones/,
    /vector_entries/,
    /account_owner_deactivations/,
    /deletion_batches/,
    /delete_blobs_tracking/,
    /request_fingerprint/,
    /idempotency_key/,
    /prepare_claim_token.*IS NOT DISTINCT FROM r\.prepare_claim_token/,
  ]) {
    assert.match(auditSql, pat);
  }
  assert.ok(auditSql.includes(FORGOTTEN_IN_FLIGHT_JOB_ERROR));
  assert.match(buildSealCheckInputsSql(WINDOW), /octet_length\(raw_ct\) >= 74/);
  assert.match(buildEligibleJobsSql(WINDOW), /DISTINCT ON \(r\.id\)/);

  const ids = ['6426bcf3-9245-49e0-bb24-b1246c8f7a0d', 'e1a71644-4956-4786-8d3d-45e499c44bd2'];
  const drySql = buildReplayBatchSql({ ...WINDOW, batchIds: ids, tag: 'walm-1141-v1', dryRun: true });
  assert.doesNotMatch(drySql, /\bUPDATE\b|\bINSERT INTO\b/);
  assert.match(drySql, /rebuilt_congestion_requeues/);
  assert.match(drySql, /rate_limit_charge_cleared/);

  const execSql = buildReplayBatchSql({ ...WINDOW, batchIds: ids, tag: 'walm-1141-v1', dryRun: false, asJson: true });
  assert.ok(execSql.startsWith('WITH '), 'data-modifying CTE must remain top-level');
  const updateIdx = execSql.indexOf('UPDATE remember_jobs');
  const insertIdx = execSql.indexOf('INSERT INTO apalis.jobs');
  assert.ok(updateIdx > 0 && insertIdx > updateIdx, 'remember_jobs reset must precede apalis.jobs insert');
  assert.doesNotMatch(execSql, /prepare_claim_token\s*=\s*NULL/);
  assert.match(execSql, /'\{congestion_requeues\}', '0'::jsonb/);
  assert.match(execSql, /'\{operation,rate_limit_charge\}', 'null'::jsonb/);
  assert.match(execSql, /ON CONFLICT \(id\) DO NOTHING/);
  assert.match(execSql, /json_agg\(row_to_json\(receipt\)\)/);

  const verifySql = buildVerifyBatchSql(ids, 'walm-1141-v1');
  assert.match(verifySql, /storage_reservations/);
  assert.match(verifySql, /vector_entries/);

  const windowSql = buildWindowOutcomeSummarySql({ ...WINDOW, asJson: true });
  for (const col of [
    'duplicate_vector_jobs',
    'leaked_reservations',
    'pre_replay_done_untouched',
    'pre_replay_done_replayed',
    'duplicate_apalis_done_jobs',
  ]) {
    assert.ok(windowSql.includes(col), `expected ${col} in window outcome SQL`);
  }
});

test('input validators reject unsafe timestamps, tags, and duplicate job IDs', () => {
  const id = '6426bcf3-9245-49e0-bb24-b1246c8f7a0d';
  assert.throws(() => buildReplayBatchSql({ ...WINDOW, batchIds: [], tag: 'walm-1141-v1' }), /non-empty/);
  assert.throws(() => buildReplayBatchSql({ ...WINDOW, batchIds: [id, id], tag: 'walm-1141-v1' }), /Duplicate/);
  assert.throws(
    () => buildAuditSummarySql({ ...WINDOW, createdFrom: '2026-12-14; DROP TABLE remember_jobs;' }),
    /Invalid ISO-8601/,
  );
  assert.throws(() => deterministicReplayUlid('bad tag!', id), /Invalid replay tag/);
});
