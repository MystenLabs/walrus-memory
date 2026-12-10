import type { PlanSummary } from './cohort.js';
import type { BlobStepName } from './renew.js';
import { jsonStable } from './store.js';
import type { RunSummarySnapshot } from './verify.js';

export type OutputFormat = 'auto' | 'pretty' | 'json';
export type ResolvedOutputFormat = 'pretty' | 'json';

export interface OutputStreamLike {
  write(chunk: string): boolean | void;
  isTTY?: boolean;
  columns?: number;
}

const SPINNER_FRAMES = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'] as const;
const STEP_LABELS: Readonly<Record<BlobStepName, string>> = {
  fetch: 'fetch',
  verify_source: 'source',
  encode: 'encode',
  register: 'register',
  upload: 'upload',
  certify: 'certify',
  verify_db: 'verify+db',
};
const STEP_ORDER: readonly BlobStepName[] = [
  'fetch',
  'verify_source',
  'encode',
  'register',
  'upload',
  'certify',
  'verify_db',
];

export function resolveOutputFormat(
  requested: OutputFormat,
  isTTY = Boolean(process.stdout.isTTY),
): ResolvedOutputFormat {
  if (requested === 'pretty') return 'pretty';
  if (requested === 'json') return 'json';
  return isTTY ? 'pretty' : 'json';
}

export function formatDurationMs(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return '0ms';
  if (ms < 1_000) return `${Math.round(ms)}ms`;
  const secs = ms / 1_000;
  if (secs < 60) return `${secs.toFixed(secs < 10 ? 2 : 1)}s`;
  const mins = Math.floor(secs / 60);
  const remSecs = Math.round(secs % 60);
  if (mins < 60) return `${mins}m ${remSecs}s`;
  const hrs = Math.floor(mins / 60);
  const remMins = mins % 60;
  return `${hrs}h ${remMins}m`;
}

export function shortIdentifier(value: string, head = 8, tail = 6): string {
  if (!value || value.length <= head + tail + 2) return value;
  return `${value.slice(0, head)}..${value.slice(-tail)}`;
}

export function formatFrostOrMist(raw: string): string {
  try {
    return (Number(BigInt(raw)) / 1e9).toFixed(6);
  } catch {
    return raw;
  }
}

export function renderTable(title: string, headers: string[], rows: string[][]): string {
  const widths = headers.map((h, col) => {
    let w = h.length;
    for (const r of rows) {
      const cell = r[col] ?? '';
      if (cell.length > w) w = cell.length;
    }
    return w;
  });

  const border = (left: string, mid: string, right: string) =>
    `${left}${widths.map((w) => '─'.repeat(w + 2)).join(mid)}${right}`;
  const rowLine = (cells: string[]) =>
    `│${cells.map((c, i) => ` ${(c ?? '').padEnd(widths[i])} `).join('│')}│`;

  const lines = [
    title,
    border('┌', '┬', '┐'),
    rowLine(headers),
    border('├', '┼', '┤'),
    ...rows.map(rowLine),
    border('└', '┴', '┘'),
  ];
  return lines.join('\n');
}

interface ActiveBlobTracker {
  key: string;
  seq: number;
  owner: string;
  blobId: string;
  index: number;
  total: number;
  currentStep?: BlobStepName;
  steps: Partial<Record<BlobStepName, { status: 'started' | 'completed' | 'skipped' | 'failed'; durationMs?: number }>>;
}

export class RenewalUi {
  readonly format: ResolvedOutputFormat;
  private readonly stream: OutputStreamLike;
  private readonly animateSpinner: boolean;
  private readonly width: number;
  private spinnerTimer: NodeJS.Timeout | null = null;
  private spinnerFrame = 0;
  private spinnerLineVisible = false;
  private activeStep: { label: string; startedAtMs: number } | null = null;
  private readonly activeBlobs = new Map<string, ActiveBlobTracker>();
  private runMigrated = 0;
  private runSkipped = 0;
  private runFailed = 0;
  private runTarget = 0;
  private currentAccountLabel: string | null = null;

  constructor(options: { format?: OutputFormat; stream?: OutputStreamLike; animate?: boolean } = {}) {
    this.stream = options.stream ?? process.stdout;
    this.format = resolveOutputFormat(options.format ?? 'auto', Boolean(this.stream.isTTY));
    this.animateSpinner = options.animate ?? (this.format === 'pretty' && Boolean(this.stream.isTTY));
    this.width = Math.max(60, Math.min(96, this.stream.columns ?? 78));
  }

  private clearSpinnerLine(): void {
    if (this.animateSpinner && this.spinnerLineVisible) {
      this.stream.write('\r\x1b[2K');
      this.spinnerLineVisible = false;
    }
  }

  private writePretty(line: string): void {
    if (this.format !== 'pretty') return;
    this.clearSpinnerLine();
    this.stream.write(`${line}\n`);
    this.redrawSpinner();
  }

  private heavyRule(title?: string): string {
    if (!title) return '═'.repeat(this.width);
    const prefix = `══ ${title} `;
    return `${prefix}${'═'.repeat(Math.max(4, this.width - prefix.length))}`;
  }

  private lightRule(title?: string): string {
    if (!title) return '─'.repeat(this.width);
    const prefix = `── ${title} `;
    return `${prefix}${'─'.repeat(Math.max(4, this.width - prefix.length))}`;
  }

  private accountRule(title?: string): string {
    if (!title) return '━'.repeat(this.width);
    const prefix = `━━ ${title} `;
    return `${prefix}${'━'.repeat(Math.max(4, this.width - prefix.length))}`;
  }

  private ensureSpinnerTimer(): void {
    if (!this.animateSpinner || this.spinnerTimer) return;
    this.spinnerTimer = setInterval(() => {
      this.spinnerFrame = (this.spinnerFrame + 1) % SPINNER_FRAMES.length;
      this.redrawSpinner();
    }, 90);
    this.spinnerTimer.unref?.();
    this.redrawSpinner();
  }

  private maybeStopSpinnerTimer(): void {
    if (this.activeStep || this.activeBlobs.size > 0) return;
    if (this.spinnerTimer) {
      clearInterval(this.spinnerTimer);
      this.spinnerTimer = null;
    }
    this.clearSpinnerLine();
  }

  private redrawSpinner(): void {
    if (!this.animateSpinner) return;
    const frame = SPINNER_FRAMES[this.spinnerFrame];
    let text = '';
    if (this.activeBlobs.size > 0) {
      const items = [...this.activeBlobs.values()]
        .slice(0, 3)
        .map((b) => `#${b.index}:${b.currentStep ? STEP_LABELS[b.currentStep] : 'init'}`);
      const more = this.activeBlobs.size > 3 ? ` +${this.activeBlobs.size - 3}` : '';
      const prefix = this.currentAccountLabel ? `${this.currentAccountLabel} · ` : '';
      text = `${frame} ${prefix}[${this.runMigrated} ok · ${this.runSkipped} skip · ${this.runFailed} err / ${this.runTarget || '?'}] ${items.join(' | ')}${more}`;
    } else if (this.activeStep) {
      const elapsed = formatDurationMs(Date.now() - this.activeStep.startedAtMs);
      text = `${frame} ${this.activeStep.label} (${elapsed})`;
    }
    if (!text) return;
    const clipped = text.length > this.width - 1 ? `${text.slice(0, this.width - 4)}...` : text;
    this.stream.write(`\r\x1b[2K${clipped}`);
    this.spinnerLineVisible = true;
  }

  close(): void {
    if (this.spinnerTimer) {
      clearInterval(this.spinnerTimer);
      this.spinnerTimer = null;
    }
    this.clearSpinnerLine();
  }

  section(stepLabel: string): void {
    if (this.format !== 'pretty') return;
    this.writePretty(`\n${this.heavyRule(stepLabel)}`);
  }

  stepSeparator(): void {
    if (this.format !== 'pretty') return;
    this.writePretty(this.lightRule());
  }

  startStep(label: string): void {
    this.activeStep = { label, startedAtMs: Date.now() };
    if (this.format !== 'pretty') return;
    if (this.animateSpinner) {
      this.ensureSpinnerTimer();
    } else {
      this.writePretty(`  [..] ${label}`);
    }
  }

  completeStep(label: string, detail?: string): void {
    const elapsedMs =
      this.activeStep && this.activeStep.label === label
        ? Date.now() - this.activeStep.startedAtMs
        : undefined;
    if (this.activeStep?.label === label) {
      this.activeStep = null;
    }
    this.maybeStopSpinnerTimer();
    if (this.format !== 'pretty') return;
    const parts = [`  [OK] ${label}`];
    if (detail) parts.push(`— ${detail}`);
    if (elapsedMs !== undefined) parts.push(`(${formatDurationMs(elapsedMs)})`);
    this.writePretty(parts.join(' '));
  }

  failStep(label: string, error: string): void {
    const elapsedMs =
      this.activeStep && this.activeStep.label === label
        ? Date.now() - this.activeStep.startedAtMs
        : undefined;
    if (this.activeStep?.label === label) {
      this.activeStep = null;
    }
    this.maybeStopSpinnerTimer();
    if (this.format !== 'pretty') return;
    const timing = elapsedMs !== undefined ? ` (${formatDurationMs(elapsedMs)})` : '';
    this.writePretty(`  [ERR] ${label}${timing}: ${error}`);
  }

  /**
   * Handle engine / CLI events for BOTH `--output json` (JSONL events) and
   * `--output pretty` (step spinners, separators, per-blob / per-account updates).
   */
  emitEvent(event: string, data: Record<string, unknown> = {}): void {
    if (this.format === 'json') {
      // Suppress high-volume per-step telemetry from stdout JSONL so 10k-scale logs stay compact.
      if (event === 'blob_step') return;
      this.stream.write(`${jsonStable({ at: new Date().toISOString(), event, ...data })}\n`);
      return;
    }

    switch (event) {
      case 'cohort_scanned': {
        this.runTarget = Number(data.totalWork ?? 0) + Number(data.alreadyMigrated ?? 0);
        this.runMigrated = Number(data.alreadyMigrated ?? 0);
        this.writePretty(
          `  [OK] Cohort scan (${String(data.mode ?? 'blob')} mode) — ` +
            `${String(data.totalWork ?? 0)} queued (${String(data.resumedPending ?? 0)} resumed, ${String(data.newlyEligible ?? 0)} new) in ${formatDurationMs(Number(data.durationMs ?? 0))}`,
        );
        this.writePretty(this.lightRule());
        break;
      }

      case 'account_started': {
        const idx = Number(data.accountIndex ?? 1);
        const total = Number(data.accountTotal ?? 1);
        const owner = String(data.owner ?? '');
        const eligibleBlobs = Number(data.eligibleBlobs ?? 0);
        this.currentAccountLabel = `Acct ${idx}/${total} ${shortIdentifier(owner, 6, 4)}`;
        this.runTarget = eligibleBlobs;
        this.runMigrated = 0;
        this.runSkipped = 0;
        this.runFailed = 0;
        this.writePretty(
          `\n${this.accountRule(`Account [${idx}/${total}] ${owner} (${eligibleBlobs} blobs)`)}`,
        );
        break;
      }

      case 'account_completed': {
        this.activeBlobs.clear();
        this.maybeStopSpinnerTimer();
        const idx = Number(data.accountIndex ?? 1);
        const total = Number(data.accountTotal ?? 1);
        const owner = shortIdentifier(String(data.owner ?? ''));
        const ok = Boolean(data.completed);
        const badge = ok ? '[OK]' : '[PARTIAL]';
        this.writePretty(
          `  ${badge} Account [${idx}/${total}] ${owner}: ` +
            `migrated=${String(data.migrated ?? 0)}, skipped=${String(data.skipped ?? 0)}, failed=${String(data.failedAfterPayment ?? 0)} ` +
            `(${formatDurationMs(Number(data.durationMs ?? 0))})`,
        );
        this.writePretty(this.lightRule());
        this.currentAccountLabel = null;
        break;
      }

      case 'blob_step': {
        const owner = String(data.owner ?? '');
        const blobId = String(data.blobId ?? '');
        const key = `${owner}\0${blobId}`;
        const step = data.step as BlobStepName;
        const status = data.status as 'started' | 'completed' | 'skipped' | 'failed';
        let tracker = this.activeBlobs.get(key);
        if (!tracker) {
          tracker = {
            key,
            seq: Number(data.seq ?? -1),
            owner,
            blobId,
            index: Number(data.index ?? 0),
            total: Number(data.total ?? 0),
            steps: {},
          };
          this.activeBlobs.set(key, tracker);
        }
        if (Number(data.seq ?? -1) >= 0) tracker.seq = Number(data.seq);
        tracker.currentStep = step;
        tracker.steps[step] = {
          status,
          durationMs: typeof data.durationMs === 'number' ? data.durationMs : undefined,
        };
        if (status === 'started') {
          this.ensureSpinnerTimer();
          if (!this.animateSpinner) {
            this.writePretty(
              `  [..] Blob [${tracker.index}/${tracker.total}] ${shortIdentifier(blobId)} · ${STEP_LABELS[step]}...`,
            );
          }
        }
        break;
      }

      case 'migrated': {
        const owner = String(data.owner ?? '');
        const blobId = String(data.blobId ?? '');
        const key = `${owner}\0${blobId}`;
        const tracker = this.activeBlobs.get(key);
        this.activeBlobs.delete(key);
        this.runMigrated += 1;
        this.maybeStopSpinnerTimer();

        const indexLabel = tracker
          ? `${tracker.index}/${tracker.total}`
          : data.index && data.total
            ? `${String(data.index)}/${String(data.total)}`
            : String(this.runMigrated);
        const stepSummary = tracker ? this.formatBlobSteps(tracker) : '';
        this.writePretty(
          this.lightRule(`Blob [${indexLabel}] ${shortIdentifier(blobId)} · owner ${shortIdentifier(owner, 6, 4)}`),
        );
        if (stepSummary) this.writePretty(`  Steps: ${stepSummary}`);
        this.writePretty(
          `  [OK] Migrated ${shortIdentifier(String(data.oldObjectId ?? ''))} -> ${shortIdentifier(String(data.newObjectId ?? ''))} ` +
            `epoch ${String(data.oldEndEpoch ?? '?')}->${String(data.newEndEpoch ?? '?')} ` +
            `writer=${shortIdentifier(String(data.writer ?? ''), 6, 4)} rows=${String(data.updatedVectorEntries ?? 0)}`,
        );
        break;
      }

      case 'memory_skipped': {
        const owner = String(data.owner ?? '');
        const blobId = String(data.blobId ?? '');
        const key = `${owner}\0${blobId}`;
        const tracker = this.activeBlobs.get(key);
        this.activeBlobs.delete(key);
        this.runSkipped += 1;
        this.maybeStopSpinnerTimer();

        const indexLabel = tracker ? `${tracker.index}/${tracker.total}` : String(this.runSkipped);
        this.writePretty(
          this.lightRule(`Blob [${indexLabel}] ${shortIdentifier(blobId)} · owner ${shortIdentifier(owner, 6, 4)}`),
        );
        this.writePretty(
          `  [-] Skipped (${String(data.reason ?? 'unknown')}): ${String(data.error ?? '')}`,
        );
        break;
      }

      case 'memory_failed_after_payment':
      case 'systemic_stop': {
        const owner = String(data.owner ?? '');
        const blobId = String(data.blobId ?? '');
        const key = `${owner}\0${blobId}`;
        const tracker = this.activeBlobs.get(key);
        this.activeBlobs.delete(key);
        this.runFailed += 1;
        this.maybeStopSpinnerTimer();

        const indexLabel = tracker ? `${tracker.index}/${tracker.total}` : shortIdentifier(blobId);
        this.writePretty(
          this.lightRule(`Blob [${indexLabel}] ${shortIdentifier(blobId)} · owner ${shortIdentifier(owner, 6, 4)}`),
        );
        this.writePretty(`  [ERR] ${event}: ${String(data.error ?? '')}`);
        break;
      }

      case 'reconciled': {
        this.writePretty(
          `  [OK] Reconciled ${String(data.phase ?? '')} tx ${shortIdentifier(String(data.digest ?? ''))}`,
        );
        break;
      }

      case 'shutdown_signal_received': {
        this.writePretty(
          `\n  [!] ${String(data.signal ?? 'SIGNAL')} received — draining in-flight transactions and printing summary...`,
        );
        break;
      }

      default:
        break;
    }
  }

  private formatBlobSteps(tracker: ActiveBlobTracker): string {
    const parts: string[] = [];
    for (const step of STEP_ORDER) {
      const entry = tracker.steps[step];
      if (!entry) continue;
      const mark =
        entry.status === 'completed'
          ? '✓'
          : entry.status === 'skipped'
            ? '-'
            : entry.status === 'failed'
              ? '✗'
              : '..';
      const dur = entry.durationMs !== undefined ? ` ${formatDurationMs(entry.durationMs)}` : '';
      parts.push(`${STEP_LABELS[step]} ${mark}${dur}`);
    }
    return parts.join(' | ');
  }

  renderPlanSummary(plan: PlanSummary): void {
    if (this.format === 'json') {
      this.stream.write(`${jsonStable(plan)}\n`);
      return;
    }

    this.close();
    this.stream.write(`\n${this.heavyRule('RENEWAL PLAN SUMMARY')}\n`);
    this.stream.write(
      `${renderTable(
        'Cohort & Cost Estimate',
        ['Metric', 'Value'],
        [
          ['Mode', plan.mode],
          ['Network', `${plan.network} (epoch ${plan.currentEpoch})`],
          ['Renewal Epochs', `${plan.renewalEpochs}${plan.maxEndEpoch !== null ? ` (maxEndEpoch <= ${plan.maxEndEpoch})` : ''}`],
          ['Target Count', `${plan.targetCount} ${plan.mode === 'account' ? 'accounts' : 'blobs'}`],
          ['Scanned DB Rows', String(plan.scannedRows)],
          ['Eligible Accounts', String(plan.eligibleAccounts)],
          ['Eligible Unique Blobs', String(plan.eligibleUniqueBlobs)],
          ['Eligible Vector Rows', String(plan.eligibleVectorEntries)],
          ['Ciphertext Total / Avg', `${plan.totalCiphertextBytes} B / ${plan.avgCiphertextBytes} B`],
          ['Estimated WAL', `${plan.estimatedWal} WAL`],
          ['Estimated SUI', `${plan.estimatedSui} SUI (${plan.writerCount} writers)`],
          ['Estimated ETA', `${plan.estimatedMinutes} min`],
        ],
      )}\n`,
    );
    const skipEntries = Object.entries(plan.skipsByReason);
    if (skipEntries.length > 0) {
      this.stream.write(
        `\n${renderTable(
          `Skips (${plan.skipsTotal} total)`,
          ['Reason', 'Count'],
          skipEntries.map(([reason, count]) => [reason, String(count)]),
        )}\n`,
      );
    }
    this.stream.write(`${this.heavyRule()}\n`);
  }

  renderRunSummary(
    snapshot: RunSummarySnapshot,
    options: { reportPath?: string; stoppedMidway?: boolean } = {},
  ): void {
    this.close();
    if (this.format === 'json') {
      this.stream.write(`${jsonStable({ at: new Date().toISOString(), event: 'run_summary', ...snapshot })}\n`);
      return;
    }

    const outcome = options.stoppedMidway
      ? 'STOPPED MIDWAY'
      : snapshot.status === 'complete' && (snapshot.audit?.passed ?? true)
        ? 'COMPLETE'
        : snapshot.status.toUpperCase();

    const overviewRows: string[][] = [
      ['Run ID', snapshot.runId],
      ['Mode / Network', `${snapshot.runMode} / ${snapshot.network}`],
      ['Outcome', outcome],
      ['Target', `${snapshot.targetCount} ${snapshot.runMode === 'account' ? 'accounts' : 'blobs'}`],
      [
        'Memories',
        `migrated=${snapshot.counts.migrated} · skipped=${snapshot.counts.skipped} · pending=${snapshot.counts.pendingSeeded} · failedAfterPay=${snapshot.counts.failedAfterPayment}`,
      ],
      ['Pending Prepared TXs', String(snapshot.counts.pendingPrepared)],
    ];
    if (snapshot.runMode === 'account' || snapshot.accounts.total > 0) {
      overviewRows.push([
        'Accounts',
        `${snapshot.accounts.completed}/${snapshot.accounts.total} complete (${snapshot.accounts.running} in-progress)`,
      ]);
    }
    if (snapshot.lastError) {
      overviewRows.push([
        'Stop Reason',
        snapshot.lastError.replace(/\s+/g, ' ').slice(0, 120),
      ]);
    }

    this.stream.write(`\n${this.heavyRule(`RUN SUMMARY (${outcome})`)}\n`);
    this.stream.write(`${renderTable('Run Overview', ['Metric', 'Value'], overviewRows)}\n`);

    const phaseRows: string[][] = snapshot.performance.segments.map((seg) => [
      seg.phase,
      String(seg.itemsProcessed),
      formatDurationMs(seg.durationMs),
    ]);
    phaseRows.push([
      'total_active',
      String(snapshot.counts.migrated),
      formatDurationMs(snapshot.performance.phaseDurationsMs.totalActive),
    ]);
    this.stream.write(
      `\n${renderTable('Phase Timings', ['Phase', 'Items', 'Duration'], phaseRows)}\n`,
    );

    const skipEntries = Object.entries(snapshot.skipsByReason);
    if (skipEntries.length > 0) {
      this.stream.write(
        `\n${renderTable(
          'Skips by Reason',
          ['Reason', 'Count'],
          skipEntries.map(([reason, count]) => [reason, String(count)]),
        )}\n`,
      );
    }

    const writerRows = snapshot.costAudit.writers.map((w) => [
      shortIdentifier(w.writerAddress, 8, 6),
      String(w.registerTxCount),
      String(w.certifyTxCount),
      String(w.failedTxCount),
      formatFrostOrMist(w.totalSuiMist),
      formatFrostOrMist(w.walFrost),
    ]);
    writerRows.push([
      'TOTAL',
      String(snapshot.costAudit.writers.reduce((a, w) => a + w.registerTxCount, 0)),
      String(snapshot.costAudit.writers.reduce((a, w) => a + w.certifyTxCount, 0)),
      String(snapshot.costAudit.writers.reduce((a, w) => a + w.failedTxCount, 0)),
      snapshot.costAudit.totalSui,
      snapshot.costAudit.totalWal,
    ]);
    this.stream.write(
      `\n${renderTable('Writer Cost Summary', ['Writer', 'Reg', 'Cert', 'Fail', 'SUI', 'WAL'], writerRows)}\n`,
    );

    if (snapshot.audit) {
      this.stream.write(
        `\n${renderTable(
          'Verification Audit',
          ['Check', 'Result'],
          [
            ['Passed', snapshot.audit.passed ? 'YES' : 'NO'],
            ['Postgres Rows Audited', `${snapshot.audit.dbChecked} (${snapshot.audit.dbFailures} failures)`],
            ['On-Chain Blobs Audited', `${snapshot.audit.chainChecked} (${snapshot.audit.chainFailures} failures, ${snapshot.audit.deletedTolerated} concurrent deletes tolerated)`],
          ],
        )}\n`,
      );
    }

    if (options.reportPath) {
      this.stream.write(`  Report: ${options.reportPath}\n`);
    }
    if (options.stoppedMidway) {
      this.stream.write(
        `  Resume: re-run with --run-id ${snapshot.runId} (without --new-run) to finish remaining items cleanly.\n`,
      );
    }
    this.stream.write(`${this.heavyRule()}\n`);
  }
}
