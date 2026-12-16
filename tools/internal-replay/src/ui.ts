import { formatByteSize, type OutputFormat, type OutputStreamLike } from '@memwal/tools-shared/format';
import { DEFAULT_NON_SECRET_JSON_KEYS, type SecretTracker } from '@memwal/tools-shared/scrub';
import { TerminalUi } from '@memwal/tools-shared/terminal';
import type {
  AuditResult,
  ReplayEvent,
  ReplayRunResult,
  VerifyResult,
} from './runner-helpers.js';

export const REPLAY_NON_SECRET_JSON_KEYS: ReadonlySet<string> = new Set([
  ...DEFAULT_NON_SECRET_JSON_KEYS,
  'stage',
  'mode',
  'tag',
  'remember_job_id',
  'apalis_job_id',
  'apalis_task_id',
  'source_apalis_id',
  'account_id',
  'remember_status',
  'apalis_status',
  'databaseIdentity',
  'logPath',
  'lockKey',
  'shortChainId',
  'reason',
]);

export interface CreateReplayUiOptions {
  format: OutputFormat;
  stream?: OutputStreamLike;
  secrets: Pick<SecretTracker, 'scrub'>;
  logPath?: string;
  runHeader?: string;
  animate?: boolean;
  color?: boolean;
  interceptStderr?: boolean;
}

export function createReplayUi(options: CreateReplayUiOptions): TerminalUi {
  return new TerminalUi({
    title: 'MemWal Failed Remember-Job Replay',
    format: options.format,
    stream: options.stream,
    animate: options.animate,
    color: options.color,
    logPath: options.logPath,
    runHeader: options.runHeader,
    scrub: (text) => options.secrets.scrub(text),
    nonSecretJsonKeys: REPLAY_NON_SECRET_JSON_KEYS,
    interceptStderr: options.interceptStderr,
  });
}

export function handleReplayEvent(ui: TerminalUi, event: ReplayEvent): void {
  if (ui.format === 'json') {
    ui.writeJsonLine({ at: new Date().toISOString(), ...event });
    ui.appendLogLines(`EVENT ${event.stage}`);
    return;
  }

  switch (event.stage) {
    case 'watermark_verified':
      ui.completeStep(
        'Chain watermark verified',
        `${event.network}${event.shortChainId ? ` (${event.shortChainId})` : ''}`,
      );
      break;
    case 'advisory_lock_acquired':
      ui.completeStep('Advisory lock acquired', `key=${event.lockKey}`);
      break;
    case 'audit':
      ui.completeStep(
        'Preflight audit',
        `${event.audit.eligible_total} eligible / ${event.audit.window_failed_total} failed (${event.databaseIdentity})`,
      );
      break;
    case 'seal_check':
      ui.completeStep(
        'On-chain SEAL check',
        `${event.passedCount}/${event.checked} passed, ${event.excludedCount} excluded`,
      );
      break;
    case 'plan':
      ui.info(
        `Plan (${event.execute ? 'EXECUTE' : 'DRY-RUN'}): ${event.targetTotal} target / ${event.eligibleTotal} eligible in ${event.batchCount} batch(es) of ${event.batchSize}`,
      );
      break;
    case 'dry_run_batch': {
      const eligible = event.rows.filter((r) => r.eligible).length;
      ui.completeStep(
        `Dry-run batch ${event.batch}/${event.totalBatches}`,
        `${eligible}/${event.rows.length} eligible`,
      );
      break;
    }
    case 'enqueued_batch':
      ui.startStep(
        `Batch ${event.batch}/${event.totalBatches}`,
        `enqueued ${event.rows.length}, polling settlement`,
      );
      break;
    case 'batch_poll':
      ui.updateStep(
        `done=${event.summary.done}/${event.summary.total} inFlight=${event.summary.inFlight} failed=${event.summary.failed}`,
      );
      break;
    case 'batch_settled':
      ui.completeStep(
        `Batch ${event.batch}/${event.totalBatches}`,
        `done=${event.summary.done}/${event.summary.total} vectors=${event.summary.vectorOk} leaked=${event.summary.leakedReservations}`,
      );
      break;
    case 'verify_window':
      ui.completeStep(
        'Outage window verified',
        `done=${event.summary.done_count}/${event.summary.window_total} dupVectors=${event.summary.duplicate_vector_jobs} leaked=${event.summary.leaked_reservations}`,
      );
      break;
    case 'verify_batch':
      ui.completeStep(
        'Batch verified',
        `done=${event.summary.done}/${event.summary.total} vectors=${event.summary.vectorOk} failed=${event.summary.failed}`,
      );
      break;
    case 'interrupted':
      ui.warn(
        `Interrupted (${event.reason}) after ${event.completedBatches}/${event.totalBatches} batch(es)`,
      );
      break;
  }
}

export function renderAuditSummary(ui: TerminalUi, result: AuditResult): void {
  const a = result.audit;
  if (ui.format === 'json') {
    ui.writeJsonLine({
      at: new Date().toISOString(),
      event: 'run_summary',
      mode: 'audit',
      network: result.network,
      databaseIdentity: result.databaseIdentity,
      eligibleTotal: result.eligibleRows.length,
      audit: a,
      seal: {
        checked: result.seal.checked,
        passedCount: result.seal.passedCount,
        excludedCount: result.seal.excludedCount,
        excludedJobIds: result.seal.excludedJobIds,
      },
      ...(ui.activeLogPath ? { logPath: ui.activeLogPath } : {}),
    });
    return;
  }

  ui.table('Audit Summary', ['Metric', 'Value'], [
    ['Network', result.network],
    ['Database', result.databaseIdentity],
    ['Window failed total', String(a.window_failed_total)],
    ['Eligible (pre-SEAL)', String(a.eligible_total)],
    ['Eligible (post-SEAL)', String(result.eligibleRows.length)],
    ['With claim token / Analyze', `${a.eligible_with_claim_token} / ${a.eligible_analyze_no_token}`],
    ['Excluded (tombstone/vector/deact)', `${a.excluded_tombstoned} / ${a.excluded_in_vectors} / ${a.excluded_deactivated}`],
    ['Max projected owner bytes', formatByteSize(Number(a.max_projected_owner_bytes ?? 0))],
    ['Owners over quota', String(a.owners_over_quota)],
    ['SEAL accounts passed / excluded', `${result.seal.passedCount} / ${result.seal.excludedCount}`],
  ]);
  if (result.seal.excluded.length > 0) {
    ui.table(
      'Excluded SEAL Accounts',
      ['Account', 'Jobs', 'Reason'],
      result.seal.excluded.map((e) => [e.account_id, String(e.job_count), e.reason]),
    );
  }
  ui.renderLogArtifactNote();
  ui.outro('Preflight audit complete.');
}

export function renderReplaySummary(
  ui: TerminalUi,
  result: ReplayRunResult,
  resumeCommand?: string,
): void {
  if (ui.format === 'json') {
    ui.writeJsonLine({
      at: new Date().toISOString(),
      event: 'run_summary',
      mode: 'run',
      network: result.network,
      databaseIdentity: result.databaseIdentity,
      execute: result.execute,
      interrupted: result.interrupted,
      ...(result.interruptReason ? { interruptReason: result.interruptReason } : {}),
      eligibleTotal: result.eligibleTotal,
      targetTotal: result.targetIds.length,
      totalBatches: result.totalBatches,
      completedBatches: result.completedBatches,
      enqueuedTotal: result.enqueuedTotal,
      settledDoneTotal: result.settledDoneTotal,
      lastBatchSummary: result.lastBatchSummary,
      ...(ui.activeLogPath ? { logPath: ui.activeLogPath } : {}),
    });
    return;
  }

  const rows: string[][] = [
    ['Mode', result.execute ? 'EXECUTE (live Postgres mutation)' : 'DRY-RUN (read-only preview)'],
    ['Network', result.network],
    ['Database', result.databaseIdentity],
    ['Eligible / Targeted', `${result.eligibleTotal} / ${result.targetIds.length}`],
    ['Batches completed', `${result.completedBatches} / ${result.totalBatches}`],
    ['Enqueued / Settled done', `${result.enqueuedTotal} / ${result.settledDoneTotal}`],
    ['SEAL excluded jobs', String(result.seal.excludedJobIds.length)],
  ];
  ui.table('Replay Summary', ['Metric', 'Value'], rows);
  if (result.interrupted) {
    ui.renderCancelled({
      title: 'Replay interrupted cleanly',
      reason: result.interruptReason ?? 'Interrupted by signal',
      summaryLines: [
        `Completed ${result.completedBatches}/${result.totalBatches} batch(es); advisory lock released.`,
      ],
      ...(resumeCommand ? { retryLabel: 'Resume / re-run command:', retryCommand: resumeCommand } : {}),
    });
    return;
  }
  ui.renderLogArtifactNote();
  ui.outro(result.execute ? 'Paced replay complete.' : 'Dry-run preview complete (no DB mutations).');
}

export function renderVerifySummary(ui: TerminalUi, result: VerifyResult): void {
  const w = result.windowSummary;
  if (ui.format === 'json') {
    ui.writeJsonLine({
      at: new Date().toISOString(),
      event: 'run_summary',
      mode: 'verify',
      ok: result.ok,
      network: result.network,
      databaseIdentity: result.databaseIdentity,
      windowSummary: w,
      batchSummary: result.batchSummary,
      ...(ui.activeLogPath ? { logPath: ui.activeLogPath } : {}),
    });
    return;
  }

  ui.table('Outage Window Outcomes', ['Metric', 'Value'], [
    ['Overall status', result.ok ? 'PASS' : 'FAIL'],
    ['Window total / Excluded / Expected', `${w.window_total} / ${w.excluded_count} / ${w.expected_done_count}`],
    ['Done (with blob / with vector)', `${w.done_count} (${w.done_with_blob_count} / ${w.done_with_vector_count})`],
    ['Done missing vector / blob', `${w.done_missing_vector_count} / ${w.done_missing_blob_count}`],
    ['Failed / Running / Pending / Uploaded', `${w.failed_count} / ${w.running_count} / ${w.pending_count} / ${w.uploaded_count}`],
    ['Duplicate vector jobs', String(w.duplicate_vector_jobs)],
    ['Leaked / Active reservations', `${w.leaked_reservations} / ${w.active_reservations}`],
    ['Pre-replay done untouched', String(w.pre_replay_done_untouched)],
    ['Pre-replay done replayed (must be 0)', String(w.pre_replay_done_replayed)],
    ['Replayed done count', String(w.replayed_done_count)],
    ['Congestion-requeued apalis jobs', String(w.requeued_apalis_jobs)],
    ['Duplicate-effect apalis jobs (must be 0)', String(w.duplicate_apalis_done_jobs)],
  ]);
  if (result.batchSummary) {
    const b = result.batchSummary;
    ui.table('Explicit Batch Verification', ['Metric', 'Value'], [
      ['Total / Done / In-flight / Failed', `${b.total} / ${b.done} / ${b.inFlight} / ${b.failed}`],
      ['Vector 1:1 OK / Duplicates', `${b.vectorOk} / ${b.duplicateVectors}`],
      ['Leaked reservations', String(b.leakedReservations)],
    ]);
  }
  ui.renderLogArtifactNote();
  ui.outro(result.ok ? 'Verification passed.' : 'Verification detected anomalies.');
}
