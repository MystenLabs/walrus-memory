import type { OutputStreamLike } from '@memwal/tools-shared/format';
import {
  DEFAULT_CREATED_FROM,
  DEFAULT_CREATED_TO,
  DEFAULT_KILLED_FROM,
  DEFAULT_KILLED_TO,
  type AuditSummaryRow,
  type EligibleJobRow,
  type ReplayDb,
  type ReplayRunConfig,
  type SealCheckInputRow,
  type VerifyBatchRow,
  type WindowOutcomeSummaryRow,
} from '../src/index.js';

export const PKG = `0x${'ab'.repeat(32)}`;
export const OWNER = `0x${'cd'.repeat(32)}`;
export const ACCOUNT = `0x${'ef'.repeat(32)}`;
export const ID1 = '6426bcf3-9245-49e0-bb24-b1246c8f7a0d';
export const ID2 = 'e1a71644-4956-4786-8d3d-45e499c44bd2';
export const ID3 = 'a1b2c3d4-1111-4000-8000-000000000003';

export function makeBufferStream(isTTY = false): { stream: OutputStreamLike; output: () => string } {
  let buf = '';
  return {
    stream: {
      isTTY,
      columns: 100,
      write(chunk: string) {
        buf += chunk;
        return true;
      },
    },
    output: () => buf,
  };
}

export function makeBaseConfig(overrides: Partial<ReplayRunConfig> = {}): ReplayRunConfig {
  return {
    network: 'mainnet',
    createdFrom: DEFAULT_CREATED_FROM,
    createdTo: DEFAULT_CREATED_TO,
    killedFrom: DEFAULT_KILLED_FROM,
    killedTo: DEFAULT_KILLED_TO,
    errorSubstring: 'NO_SIDE_EFFECT',
    tag: 'walm-1141-v1',
    walletPoolSize: 16,
    startWalletIndex: 0,
    maxAttempts: 5,
    batchSize: 2,
    canary: 0,
    pollIntervalSecs: 1,
    batchTimeoutSecs: 30,
    ids: [],
    dryRun: false,
    execute: false,
    ...overrides,
  };
}

export function makeSealFetch(counter = '0'): typeof fetch {
  return (async () =>
    new Response(
      JSON.stringify({
        data: {
          multiGetObjects: [
            {
              address: ACCOUNT,
              asMoveObject: {
                contents: {
                  type: { repr: `${PKG}::account::MemWalAccount` },
                  json: {
                    owner: OWNER,
                    active: true,
                    admin_quarantined: false,
                    access_counter_version: counter,
                  },
                },
              },
            },
          ],
        },
      }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    )) as typeof fetch;
}

export function makeStubDb(opts: {
  audit?: Partial<AuditSummaryRow>;
  sealInputs?: SealCheckInputRow[];
  eligible?: EligibleJobRow[];
  verifyPolls?: VerifyBatchRow[][];
  windowOutcome?: Partial<WindowOutcomeSummaryRow>;
  watermarkError?: Error;
} = {}): { db: ReplayDb; queries: string[] } {
  const queries: string[] = [];
  let pollIdx = 0;
  const sealInputs: SealCheckInputRow[] = opts.sealInputs ?? [
    {
      account_id: ACCOUNT,
      owner: OWNER,
      package_id: PKG,
      all_headers_valid: true,
      min_ct_counter: '0',
      max_ct_counter: '0',
      job_count: 3,
      job_ids: [ID1, ID2, ID3],
    },
  ];
  const eligible: EligibleJobRow[] = opts.eligible ?? [
    { remember_job_id: ID1, owner: OWNER, namespace: 'default', created_at: DEFAULT_CREATED_FROM, has_claim_token: true, source_apalis_id: '01J0000000000000000000001A', account_id: ACCOUNT },
    { remember_job_id: ID2, owner: OWNER, namespace: 'default', created_at: DEFAULT_CREATED_FROM, has_claim_token: true, source_apalis_id: '01J0000000000000000000001B', account_id: ACCOUNT },
    { remember_job_id: ID3, owner: OWNER, namespace: 'default', created_at: DEFAULT_CREATED_FROM, has_claim_token: false, source_apalis_id: '01J0000000000000000000001C', account_id: ACCOUNT },
  ];

  const db: ReplayDb = {
    identity: 'postgresql://localhost:5432/memwal',
    async queryJson<T>(sqlQuery: string): Promise<T[]> {
      queries.push(sqlQuery);
      if (sqlQuery.includes('window_failed_total')) {
        return [{
          window_failed_total: 3,
          eligible_total: 3,
          eligible_owners: 1,
          eligible_accounts: 1,
          eligible_with_claim_token: 2,
          eligible_analyze_no_token: 1,
          excluded_tombstoned: 0,
          excluded_in_vectors: 0,
          excluded_deactivated: 0,
          max_projected_owner_bytes: 1024,
          owners_over_quota: 0,
          ...opts.audit,
        }] as T[];
      }
      if (sqlQuery.includes('all_headers_valid')) return sealInputs as T[];
      if (sqlQuery.includes('AS source_apalis_id') && !sqlQuery.includes('WITH requested(') && !sqlQuery.includes('candidate_targets(')) return eligible as T[];
      if (sqlQuery.includes('rebuilt_congestion_requeues')) {
        return [{ remember_job_id: ID1, apalis_task_id: '01R1', wallet_index: 0, eligible: true }] as T[];
      }
      if (sqlQuery.includes('INSERT INTO apalis.jobs')) {
        return [{ remember_job_id: ID1, apalis_job_id: '01R1', wallet_index: 0, owner: OWNER, namespace: 'default', remember_status: 'running', has_claim_token: true }] as T[];
      }
      if (sqlQuery.includes('WITH tracked(remember_job_id')) {
        const list = opts.verifyPolls ?? [[{
          remember_job_id: ID1,
          remember_status: 'done',
          blob_id: 'blob1',
          error_msg: null,
          apalis_status: 'Done',
          apalis_attempts: 1,
          vector_rows: 1,
          active_reservations: 0,
        }]];
        const rows = list[Math.min(pollIdx, list.length - 1)];
        pollIdx += 1;
        return rows as T[];
      }
      if (sqlQuery.includes('pre_replay_done_untouched')) {
        return [{
          window_total: 210,
          excluded_count: 0,
          expected_done_count: 210,
          done_count: 210,
          done_with_blob_count: 210,
          done_with_vector_count: 210,
          done_missing_vector_count: 0,
          done_missing_blob_count: 0,
          failed_count: 0,
          running_count: 0,
          pending_count: 0,
          uploaded_count: 0,
          duplicate_vector_jobs: 0,
          leaked_reservations: 0,
          active_reservations: 0,
          pre_replay_done_untouched: 2,
          pre_replay_done_replayed: 0,
          replayed_done_count: 208,
          requeued_apalis_jobs: 0,
          duplicate_apalis_done_jobs: 0,
          ...opts.windowOutcome,
        }] as T[];
      }
      return [];
    },
    async assertChainWatermark() {
      if (opts.watermarkError) throw opts.watermarkError;
      return '35834a8a';
    },
    async close() {},
  };
  return { db, queries };
}
