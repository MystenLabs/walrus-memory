import type { NetworkName } from '@memwal/tools-shared/network';

export const FORGOTTEN_IN_FLIGHT_JOB_ERROR =
  'namespace forgotten while remember job was in flight';
export const DEFAULT_WALLET_POOL_SIZE = 16;
export const DEFAULT_MAX_ATTEMPTS = 5;
export const DEFAULT_MAX_STORAGE_BYTES = 1_073_741_824;
export const DEFAULT_CREATED_FROM = '2026-12-14T16:25:00Z';
export const DEFAULT_CREATED_TO = '2026-12-15T01:45:00Z';
export const DEFAULT_KILLED_FROM = '2026-12-14T16:20:00Z';
export const DEFAULT_KILLED_TO = '2026-12-15T03:00:00Z';
export const DEFAULT_ERROR_SUBSTRING = 'NO_SIDE_EFFECT';
export const DEFAULT_REPLAY_TAG = 'walm-1141-v1';

export type ReplayCliMode = 'audit' | 'run' | 'verify' | 'emit-sql';

export type EmitSqlKind =
  | 'audit'
  | 'seal-inputs'
  | 'eligible'
  | 'batch'
  | 'verify'
  | 'window-summary';

export interface ReplayWindowOptions {
  createdFrom: string;
  createdTo: string;
  killedFrom?: string;
  killedTo?: string;
  errorSubstring?: string;
  excludeIds?: readonly string[];
  excludeOwners?: readonly string[];
  excludeAccounts?: readonly string[];
  maxStorageBytes?: number;
  asJson?: boolean;
}

export interface ValidatedWindow {
  createdFrom: string;
  createdTo: string;
  killedFrom: string;
  killedTo: string;
}

export interface AuditSummaryRow {
  window_failed_total: number;
  eligible_total: number;
  eligible_owners: number;
  eligible_accounts: number;
  eligible_with_claim_token: number;
  eligible_analyze_no_token: number;
  excluded_tombstoned: number;
  excluded_in_vectors: number;
  excluded_deactivated: number;
  max_projected_owner_bytes: number | string;
  owners_over_quota: number;
}

export interface SealCheckInputRow {
  account_id: string;
  owner: string;
  package_id: string;
  all_headers_valid: boolean;
  min_ct_counter: string | null;
  max_ct_counter: string | null;
  job_count: number;
  job_ids: string[];
}

export interface EligibleJobRow {
  remember_job_id: string;
  owner: string;
  namespace: string;
  created_at: string;
  has_claim_token: boolean;
  source_apalis_id: string;
  account_id: string;
}

export interface BatchTargetTuple {
  rememberJobId: string;
  sourceApalisId: string;
}

export interface ReplayBatchOptions extends ReplayWindowOptions {
  batchIds?: readonly string[];
  batchTargets?: readonly BatchTargetTuple[];
  tag: string;
  walletPoolSize?: number;
  startWalletIndex?: number;
  maxAttempts?: number;
  dryRun?: boolean;
}

export interface DryRunBatchReceiptRow {
  remember_job_id: string;
  apalis_task_id: string;
  wallet_index: number;
  eligible: boolean;
  owner: string | null;
  namespace: string | null;
  has_claim_token: boolean | null;
  source_apalis_id: string | null;
  rebuilt_congestion_requeues: number | null;
  rebuilt_wallet_index: number | null;
  rate_limit_charge_cleared: boolean | null;
}

export interface ExecutedBatchReceiptRow {
  remember_job_id: string;
  apalis_job_id: string;
  wallet_index: number;
  owner: string;
  namespace: string;
  remember_status: string;
  has_claim_token: boolean;
}

export interface VerifyBatchRow {
  remember_job_id: string;
  remember_status: string | null;
  blob_id: string | null;
  error_msg: string | null;
  apalis_status: string | null;
  apalis_attempts: number | null;
  vector_rows: number;
  active_reservations: number;
}

export interface WindowOutcomeSummaryRow {
  window_total: number;
  excluded_count: number;
  expected_done_count: number;
  done_count: number;
  done_with_blob_count: number;
  done_with_vector_count: number;
  done_missing_vector_count: number;
  done_missing_blob_count: number;
  failed_count: number;
  running_count: number;
  pending_count: number;
  uploaded_count: number;
  duplicate_vector_jobs: number;
  leaked_reservations: number;
  active_reservations: number;
  pre_replay_done_untouched: number;
  pre_replay_done_replayed: number;
  replayed_done_count: number;
  requeued_apalis_jobs: number;
  duplicate_apalis_done_jobs: number;
}

export interface SealHeader {
  version: number;
  packageId: string;
  owner: string;
  accessCounterVersion: bigint;
}

export interface SealAccountVerdict {
  ok: boolean;
  reason?: string;
  onChainCounter?: string;
}

export interface SealPassedAccount {
  account_id: string;
  owner: string;
  job_count: number;
  on_chain_counter: string;
  job_ids: string[];
}

export interface SealExcludedAccount {
  account_id: string;
  owner: string;
  job_count: number;
  reason: string;
  job_ids: string[];
}

export interface SealCheckSummary {
  checked: number;
  passedCount: number;
  excludedCount: number;
  passedJobIds: string[];
  excludedJobIds: string[];
  passed: SealPassedAccount[];
  excluded: SealExcludedAccount[];
}

export interface BatchVerificationSummary {
  total: number;
  done: number;
  inFlight: number;
  failed: number;
  vectorOk: number;
  duplicateVectors: number;
  leakedReservations: number;
}

export interface ReplayRunConfig extends ReplayWindowOptions {
  network: NetworkName;
  suiGraphqlUrl?: string;
  tag: string;
  walletPoolSize: number;
  startWalletIndex: number;
  maxAttempts: number;
  batchSize: number;
  canary: number;
  pollIntervalSecs: number;
  batchTimeoutSecs: number;
  ids: readonly string[];
  explicitIdsProvided?: boolean;
  dryRun: boolean;
  execute: boolean;
}
