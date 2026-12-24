import type { NetworkName } from '@memwal/tools-shared/network';
import type { AdvisoryLockHandle, ReplayDb } from './db.js';
import type {
  AuditSummaryRow,
  BatchVerificationSummary,
  DryRunBatchReceiptRow,
  EligibleJobRow,
  ExecutedBatchReceiptRow,
  ReplayWindowOptions,
  SealCheckSummary,
  SealExcludedAccount,
  VerifyBatchRow,
  WindowOutcomeSummaryRow,
} from './types.js';

export type ReplayEvent =
  | { stage: 'watermark_verified'; network: NetworkName; shortChainId: string | null }
  | { stage: 'advisory_lock_acquired'; lockKey: string }
  | { stage: 'audit'; databaseIdentity: string; audit: AuditSummaryRow }
  | {
      stage: 'seal_check';
      checked: number;
      passedCount: number;
      excludedCount: number;
      excluded: SealExcludedAccount[];
    }
  | {
      stage: 'plan';
      execute: boolean;
      dryRun: boolean;
      eligibleTotal: number;
      targetTotal: number;
      targetIds: string[];
      batchCount: number;
      batchSize: number;
      canary: number;
    }
  | { stage: 'dry_run_batch'; batch: number; totalBatches: number; rows: DryRunBatchReceiptRow[] }
  | { stage: 'enqueued_batch'; batch: number; totalBatches: number; rows: ExecutedBatchReceiptRow[] }
  | { stage: 'batch_poll'; batch: number; totalBatches: number; summary: BatchVerificationSummary }
  | {
      stage: 'batch_settled';
      batch: number;
      totalBatches: number;
      summary: BatchVerificationSummary;
      rows: VerifyBatchRow[];
    }
  | { stage: 'verify_window'; summary: WindowOutcomeSummaryRow }
  | { stage: 'verify_batch'; summary: BatchVerificationSummary; rows: VerifyBatchRow[] }
  | { stage: 'interrupted'; reason: string; completedBatches: number; totalBatches: number };

export interface ReplayRunnerDeps {
  db: ReplayDb;
  fetchImpl?: typeof fetch;
  createAdvisoryLock?: (onLoss: (reason: string) => void) => AdvisoryLockHandle;
  sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
  now?: () => number;
  signal?: AbortSignal;
  onEvent?: (event: ReplayEvent) => void;
}

export interface RunAuditParams extends ReplayWindowOptions {
  network: NetworkName;
  suiGraphqlUrl?: string;
}

export interface AuditResult {
  network: NetworkName;
  databaseIdentity: string;
  audit: AuditSummaryRow;
  seal: SealCheckSummary;
  eligibleRows: EligibleJobRow[];
}

export interface ReplayRunResult {
  network: NetworkName;
  databaseIdentity: string;
  execute: boolean;
  interrupted: boolean;
  interruptReason?: string;
  audit: AuditSummaryRow;
  seal: SealCheckSummary;
  eligibleTotal: number;
  targetIds: string[];
  totalBatches: number;
  completedBatches: number;
  enqueuedTotal: number;
  settledDoneTotal: number;
  lastBatchSummary: BatchVerificationSummary | null;
}

export interface RunVerifyParams extends ReplayWindowOptions {
  network: NetworkName;
  tag: string;
  ids?: readonly string[];
}

export interface VerifyResult {
  network: NetworkName;
  databaseIdentity: string;
  windowSummary: WindowOutcomeSummaryRow;
  batchSummary: BatchVerificationSummary | null;
  batchRows: VerifyBatchRow[];
  ok: boolean;
}

export const EMPTY_AUDIT: AuditSummaryRow = {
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

export const EMPTY_SEAL: SealCheckSummary = {
  checked: 0,
  passedCount: 0,
  excludedCount: 0,
  passedJobIds: [],
  excludedJobIds: [],
  passed: [],
  excluded: [],
};

export const EMPTY_WINDOW: WindowOutcomeSummaryRow = {
  window_total: 0,
  excluded_count: 0,
  expected_done_count: 0,
  done_count: 0,
  done_with_blob_count: 0,
  done_with_vector_count: 0,
  done_missing_vector_count: 0,
  done_missing_blob_count: 0,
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
  requeued_apalis_jobs: 0,
  duplicate_apalis_done_jobs: 0,
};
