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
