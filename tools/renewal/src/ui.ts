import { appendFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { Writable } from 'node:stream';
import { stripVTControlCharacters, styleText } from 'node:util';
import * as clack from '@clack/prompts';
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

const NODE_TRACE_HINT_RE = /^\(Use `node --trace-/i;
const WARNING_LINE_RE = /(DeprecationWarning|ExperimentalWarning|MaxListenersExceededWarning|Warning:|\[DEP\d+\])/i;

export function classifyStderrLine(rawLine: string): 'ignore' | 'warning' | 'error' {
  const line = stripVTControlCharacters(rawLine).trim();
  if (!line) return 'ignore';
  if (NODE_TRACE_HINT_RE.test(line)) return 'ignore';
  if (WARNING_LINE_RE.test(line)) return 'warning';
  return 'error';
}

export function attachStderrInterceptor(onLine: (kind: 'warning' | 'error', line: string) => void): () => void {
  const savedWrite = process.stderr.write;
  const originalWrite = savedWrite.bind(process.stderr);
  let buffer = '';
  let reentrant = false;

  const flushLines = (flushRemainder: boolean) => {
    while (true) {
      const nl = buffer.indexOf('\n');
      if (nl === -1) break;
      const line = buffer.slice(0, nl);
      buffer = buffer.slice(nl + 1);
      const kind = classifyStderrLine(line);
      if (kind !== 'ignore') onLine(kind, stripVTControlCharacters(line).trim());
    }
    if (flushRemainder && buffer.trim()) {
      const line = buffer;
      buffer = '';
      const kind = classifyStderrLine(line);
      if (kind !== 'ignore') onLine(kind, stripVTControlCharacters(line).trim());
    }
  };

  process.stderr.write = ((
    chunk: Uint8Array | string,
    encodingOrCb?: BufferEncoding | ((err?: Error | null) => void),
    cb?: (err?: Error | null) => void,
  ): boolean => {
    const callback = typeof encodingOrCb === 'function' ? encodingOrCb : cb;
    const encoding = typeof encodingOrCb === 'string' ? encodingOrCb : 'utf8';
    const text = typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString(encoding);

    if (reentrant) {
      return originalWrite(chunk as any, encodingOrCb as any, cb);
    }
    reentrant = true;
    try {
      buffer += text;
      flushLines(false);
    } finally {
      reentrant = false;
    }
    callback?.(null);
    return true;
  }) as typeof process.stderr.write;

  return () => {
    if (buffer.length > 0 && !reentrant) {
      reentrant = true;
      try {
        flushLines(true);
      } finally {
        reentrant = false;
      }
    }
    process.stderr.write = savedWrite;
  };
}

function toClackWritable(stream: OutputStreamLike): Writable {
  if (stream instanceof Writable) return stream;
  const writable = new Writable({
    write(chunk, _encoding, callback) {
      stream.write(typeof chunk === 'string' ? chunk : chunk.toString('utf8'));
      callback();
    },
  });
  Object.defineProperty(writable, 'isTTY', { get: () => Boolean(stream.isTTY) });
  Object.defineProperty(writable, 'columns', { get: () => stream.columns });
  return writable;
}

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
  index: number;
  total: number;
  currentStep?: BlobStepName;
  steps: Partial<Record<BlobStepName, { status: 'started' | 'completed' | 'skipped' | 'failed'; durationMs?: number }>>;
}

function formatClippedSpinnerLine(
  rawFrame: string,
  body: string,
  maxCols: number,
  paintFrame: (frame: string) => string,
): string {
  const limit = Math.max(1, maxCols);
  // Plain prefix is `${clack.S_BAR}  ${rawFrame} ` = 5 visible columns.
  const plainPrefixLen = 5;
  if (limit <= plainPrefixLen) {
    const plain = `${clack.S_BAR}  ${rawFrame} ${body}`;
    return plain.slice(0, limit);
  }
  const avail = limit - plainPrefixLen;
  const clippedBody =
    body.length > avail
      ? avail >= 4
        ? `${body.slice(0, avail - 3)}...`
        : body.slice(0, avail)
      : body;
  return `${clack.S_BAR}  ${paintFrame(rawFrame)} ${clippedBody}`;
}

export class RenewalUi {
  readonly format: ResolvedOutputFormat;
  private readonly stream: OutputStreamLike;
  private readonly clackOutput: Writable;
  private readonly animateSpinner: boolean;
  private readonly useColor: boolean;
  private spinnerTimer: NodeJS.Timeout | null = null;
  private spinnerFrame = 0;
  private spinnerLineVisible = false;
  private introShown = false;
  private activeStep: { label: string; startedAtMs: number } | null = null;
  private readonly activeBlobs = new Map<string, ActiveBlobTracker>();
  private runMigrated = 0;
  private runSkipped = 0;
  private runFailed = 0;
  private runTarget = 0;
  private currentAccountLabel: string | null = null;
  private readonly warnings: string[] = [];
  private readonly errors: string[] = [];
  private detachStderr: (() => void) | null = null;

  constructor(options: {
    format?: OutputFormat;
    stream?: OutputStreamLike;
    animate?: boolean;
    color?: boolean;
  } = {}) {
    this.stream = options.stream ?? process.stdout;
    this.clackOutput = toClackWritable(this.stream);
    this.format = resolveOutputFormat(options.format ?? 'auto', Boolean(this.stream.isTTY));
    this.animateSpinner =
      options.animate ??
      (this.format === 'pretty' && Boolean(this.stream.isTTY) && process.env.TERM !== 'dumb');
    this.useColor =
      options.color ??
      (this.format === 'pretty' &&
        !options.stream &&
        Boolean(this.stream.isTTY) &&
        process.env.NO_COLOR === undefined &&
        process.env.TERM !== 'dumb');
    if (this.format === 'pretty' && !options.stream) {
      this.detachStderr = attachStderrInterceptor((kind, line) => {
        this.ensureIntro();
        if (kind === 'warning') {
          this.warnings.push(line);
          this.withPausedSpinner(() => {
            clack.log.warn(this.paint('yellow', `⚠️ Warning: ${line}`), {
              output: this.clackOutput,
              spacing: 1,
            });
          });
        } else {
          this.errors.push(line);
          this.withPausedSpinner(() => {
            clack.log.error(this.paint('red', `❌ Error: ${line}`), {
              output: this.clackOutput,
              spacing: 1,
            });
          });
        }
      });
    }
  }

  private get width(): number {
    return Math.max(20, Math.min(96, (this.stream.columns ?? process.stdout.columns ?? 78) - 6));
  }

  private get spinnerMaxColumns(): number {
    return Math.max(1, (this.stream.columns ?? process.stdout.columns ?? 78) - 1);
  }

  private paint(format: Parameters<typeof styleText>[0], text: string): string {
    return this.useColor ? styleText(format, text) : text;
  }

  private clearSpinnerLine(): void {
    if (this.animateSpinner && this.spinnerLineVisible) {
      this.stream.write('\r\x1b[2K');
      this.spinnerLineVisible = false;
    }
  }

  private clearActiveWork(): void {
    this.activeBlobs.clear();
    this.currentAccountLabel = null;
    this.maybeStopSpinnerTimer();
  }

  private withPausedSpinner(fn: () => void): void {
    if (this.format !== 'pretty') return;
    this.clearSpinnerLine();
    fn();
    this.redrawSpinner();
  }

  private rule(char: '═' | '─' | '━', title?: string): string {
    if (!title) return char.repeat(this.width);
    const prefix = `${char}${char} ${title} `;
    return `${prefix}${char.repeat(Math.max(4, this.width - prefix.length))}`;
  }

  private ensureIntro(): void {
    if (this.introShown || this.format !== 'pretty') return;
    this.introShown = true;
    clack.intro(this.paint(['bold', 'cyan'], '🚀 MemWal Storage Renewal'), {
      output: this.clackOutput,
    });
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
    const rawFrame = SPINNER_FRAMES[this.spinnerFrame];
    let body = '';
    if (this.activeBlobs.size > 0) {
      const items = [...this.activeBlobs.values()]
        .slice(0, 3)
        .map((b) => `#${b.index}:${b.currentStep ? STEP_LABELS[b.currentStep] : 'init'}`);
      const more = this.activeBlobs.size > 3 ? ` +${this.activeBlobs.size - 3}` : '';
      const prefix = this.currentAccountLabel ? `${this.currentAccountLabel} · ` : '';
      body = `${prefix}[${this.runMigrated} ok · ${this.runSkipped} skip · ${this.runFailed} err / ${this.runTarget || '?'}] ${items.join(' | ')}${more}`;
    } else if (this.activeStep) {
      const elapsed = formatDurationMs(Date.now() - this.activeStep.startedAtMs);
      body = `${this.activeStep.label} (${elapsed})`;
    }
    if (!body) return;
    const clipped = formatClippedSpinnerLine(
      rawFrame,
      body,
      this.spinnerMaxColumns,
      (f) => this.paint('magenta', f),
    );
    this.stream.write(`\r\x1b[2K${clipped}`);
    this.spinnerLineVisible = true;
  }

  close(): void {
    this.detachStderr?.();
    this.detachStderr = null;
    this.activeStep = null;
    this.activeBlobs.clear();
    this.currentAccountLabel = null;
    if (this.spinnerTimer) {
      clearInterval(this.spinnerTimer);
      this.spinnerTimer = null;
    }
    this.clearSpinnerLine();
  }

  section(stepLabel: string): void {
    this.clearActiveWork();
    if (this.format !== 'pretty') return;
    this.ensureIntro();
    this.withPausedSpinner(() => {
      clack.log.step(this.paint(['bold', 'cyan'], this.rule('═', stepLabel)), {
        output: this.clackOutput,
        spacing: 1,
      });
    });
  }

  stepSeparator(): void {
    this.clearActiveWork();
    if (this.format !== 'pretty') return;
    this.withPausedSpinner(() => {
      clack.log.message(this.paint('dim', this.rule('─')), {
        output: this.clackOutput,
        spacing: 0,
      });
    });
  }

  startStep(label: string): void {
    this.activeStep = { label, startedAtMs: Date.now() };
    if (this.format !== 'pretty') return;
    this.ensureIntro();
    if (this.animateSpinner) {
      this.ensureSpinnerTimer();
    } else {
      clack.log.info(`⏳ [..] ${label}`, { output: this.clackOutput, spacing: 0 });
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
    const parts = [this.paint('green', `✅ [OK] ${label}`)];
    if (detail) parts.push(`— ${detail}`);
    if (elapsedMs !== undefined) parts.push(this.paint('dim', `(${formatDurationMs(elapsedMs)})`));
    this.withPausedSpinner(() => {
      clack.log.success(parts.join(' '), { output: this.clackOutput, spacing: 0 });
    });
  }

  failStep(label: string, error: string): void {
    const elapsedMs = this.activeStep ? Date.now() - this.activeStep.startedAtMs : undefined;
    this.activeStep = null;
    this.clearActiveWork();
    if (this.format !== 'pretty') return;
    const timing = elapsedMs !== undefined ? ` (${formatDurationMs(elapsedMs)})` : '';
    this.withPausedSpinner(() => {
      clack.log.error(this.paint('red', `❌ [ERR] ${label}${timing}: ${error}`), {
        output: this.clackOutput,
        spacing: 0,
      });
    });
  }

  private consumeBlobTracker(
    data: Record<string, unknown>,
    fallbackIndex: string,
  ): { owner: string; blobId: string; tracker: ActiveBlobTracker | undefined; indexLabel: string } {
    const owner = String(data.owner ?? '');
    const blobId = String(data.blobId ?? '');
    const key = `${owner}\0${blobId}`;
    const tracker = this.activeBlobs.get(key);
    this.activeBlobs.delete(key);
    const indexLabel = tracker
      ? `${tracker.index}/${tracker.total}`
      : data.index && data.total
        ? `${String(data.index)}/${String(data.total)}`
        : fallbackIndex;
    return { owner, blobId, tracker, indexLabel };
  }

  emitEvent(event: string, data: Record<string, unknown> = {}): void {
    if (this.format === 'json') {
      if (event === 'blob_step') return;
      this.stream.write(`${jsonStable({ at: new Date().toISOString(), event, ...data })}\n`);
      return;
    }

    this.ensureIntro();
    switch (event) {
      case 'cohort_scanned': {
        this.runTarget = Number(data.totalWork ?? 0) + Number(data.alreadyMigrated ?? 0);
        this.runMigrated = Number(data.alreadyMigrated ?? 0);
        this.withPausedSpinner(() => {
          clack.log.success(
            `🔍 [OK] Cohort scan (${String(data.mode ?? 'blob')} mode) — ` +
              `${String(data.totalWork ?? 0)} queued (${String(data.resumedPending ?? 0)} resumed, ${String(data.newlyEligible ?? 0)} new) in ${formatDurationMs(Number(data.durationMs ?? 0))}`,
            { output: this.clackOutput, spacing: 0 },
          );
          clack.log.message(this.paint('dim', this.rule('─')), {
            output: this.clackOutput,
            spacing: 0,
          });
        });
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
        this.withPausedSpinner(() => {
          clack.log.step(
            this.paint(
              ['bold', 'magenta'],
              `👤 ${this.rule('━', `Account [${idx}/${total}] ${owner} (${eligibleBlobs} blobs)`)}`,
            ),
            { output: this.clackOutput, spacing: 1 },
          );
        });
        break;
      }

      case 'account_completed': {
        this.clearActiveWork();
        const idx = Number(data.accountIndex ?? 1);
        const total = Number(data.accountTotal ?? 1);
        const owner = shortIdentifier(String(data.owner ?? ''));
        const ok = Boolean(data.completed);
        const badge = ok ? '✅ [OK]' : '⚠️ [PARTIAL]';
        const line =
          `${badge} Account [${idx}/${total}] ${owner}: ` +
          `migrated=${String(data.migrated ?? 0)}, skipped=${String(data.skipped ?? 0)}, failed=${String(data.failedAfterPayment ?? 0)} ` +
          `(${formatDurationMs(Number(data.durationMs ?? 0))})`;
        this.withPausedSpinner(() => {
          if (ok) {
            clack.log.success(line, { output: this.clackOutput, spacing: 0 });
          } else {
            clack.log.warn(line, { output: this.clackOutput, spacing: 0 });
          }
          clack.log.message(this.paint('dim', this.rule('─')), {
            output: this.clackOutput,
            spacing: 0,
          });
        });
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
          if (status !== 'started') break;
          tracker = {
            index: Number(data.index ?? 0),
            total: Number(data.total ?? 0),
            steps: {},
          };
          this.activeBlobs.set(key, tracker);
        }
        tracker.currentStep = step;
        tracker.steps[step] = {
          status,
          durationMs: typeof data.durationMs === 'number' ? data.durationMs : undefined,
        };
        if (status === 'started') {
          this.ensureSpinnerTimer();
          if (!this.animateSpinner) {
            clack.log.info(
              `⏳ [..] Blob [${tracker.index}/${tracker.total}] ${shortIdentifier(blobId)} · ${STEP_LABELS[step]}...`,
              { output: this.clackOutput, spacing: 0 },
            );
          }
        }
        break;
      }

      case 'migrated': {
        this.runMigrated += 1;
        const { owner, blobId, tracker, indexLabel } = this.consumeBlobTracker(
          data,
          String(this.runMigrated),
        );
        this.maybeStopSpinnerTimer();

        const stepSummary = tracker ? this.formatBlobSteps(tracker) : '';
        this.withPausedSpinner(() => {
          clack.log.message(
            this.paint(
              'dim',
              this.rule('─', `Blob [${indexLabel}] ${shortIdentifier(blobId)} · owner ${shortIdentifier(owner, 6, 4)}`),
            ),
            { output: this.clackOutput, spacing: 0 },
          );
          if (stepSummary) {
            clack.log.info(`Steps: ${stepSummary}`, { output: this.clackOutput, spacing: 0 });
          }
          clack.log.success(
            `📦 [OK] Migrated ${shortIdentifier(String(data.oldObjectId ?? ''))} -> ${shortIdentifier(String(data.newObjectId ?? ''))} ` +
              `epoch ${String(data.oldEndEpoch ?? '?')}->${String(data.newEndEpoch ?? '?')} ` +
              `writer=${shortIdentifier(String(data.writer ?? ''), 6, 4)} rows=${String(data.updatedVectorEntries ?? 0)}`,
            { output: this.clackOutput, spacing: 0 },
          );
        });
        break;
      }

      case 'memory_skipped': {
        this.runSkipped += 1;
        const { owner, blobId, indexLabel } = this.consumeBlobTracker(
          data,
          String(this.runSkipped),
        );
        this.maybeStopSpinnerTimer();

        this.withPausedSpinner(() => {
          clack.log.message(
            this.paint(
              'dim',
              this.rule('─', `Blob [${indexLabel}] ${shortIdentifier(blobId)} · owner ${shortIdentifier(owner, 6, 4)}`),
            ),
            { output: this.clackOutput, spacing: 0 },
          );
          clack.log.warn(
            `⏭️ [-] Skipped (${String(data.reason ?? 'unknown')}): ${String(data.error ?? '')}`,
            { output: this.clackOutput, spacing: 0 },
          );
        });
        break;
      }

      case 'memory_failed_after_payment':
      case 'systemic_stop': {
        this.runFailed += 1;
        const { owner, blobId, indexLabel } = this.consumeBlobTracker(
          data,
          shortIdentifier(String(data.blobId ?? '')),
        );
        this.maybeStopSpinnerTimer();

        this.withPausedSpinner(() => {
          clack.log.message(
            this.paint(
              'dim',
              this.rule('─', `Blob [${indexLabel}] ${shortIdentifier(blobId)} · owner ${shortIdentifier(owner, 6, 4)}`),
            ),
            { output: this.clackOutput, spacing: 0 },
          );
          clack.log.error(`❌ [ERR] ${event}: ${String(data.error ?? '')}`, {
            output: this.clackOutput,
            spacing: 0,
          });
        });
        break;
      }

      case 'reconciled': {
        this.withPausedSpinner(() => {
          clack.log.success(
            `🔄 [OK] Reconciled ${String(data.phase ?? '')} tx ${shortIdentifier(String(data.digest ?? ''))}`,
            { output: this.clackOutput, spacing: 0 },
          );
        });
        break;
      }

      case 'shutdown_signal_received': {
        this.withPausedSpinner(() => {
          clack.log.warn(
            `⏸️ [!] ${String(data.signal ?? 'SIGNAL')} received — draining in-flight transactions and printing summary...`,
            { output: this.clackOutput, spacing: 1 },
          );
        });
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
    this.ensureIntro();
    clack.log.step(this.paint(['bold', 'cyan'], `📊 ${this.rule('═', 'RENEWAL PLAN SUMMARY')}`), {
      output: this.clackOutput,
      spacing: 1,
    });
    clack.log.message(
      renderTable(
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
      ),
      { output: this.clackOutput, spacing: 1 },
    );

    const skipEntries = Object.entries(plan.skipsByReason);
    if (skipEntries.length > 0) {
      clack.log.message(
        renderTable(
          `Skips (${plan.skipsTotal} total)`,
          ['Reason', 'Count'],
          skipEntries.map(([reason, count]) => [reason, String(count)]),
        ),
        { output: this.clackOutput, spacing: 1 },
      );
    }
    clack.outro(this.paint('green', '✅ Read-only plan complete'), { output: this.clackOutput });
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

    this.ensureIntro();
    const auditFailed = snapshot.audit ? !snapshot.audit.passed : false;
    const outcome = options.stoppedMidway
      ? 'STOPPED MIDWAY'
      : auditFailed
        ? 'FAILED'
        : snapshot.status === 'complete'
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
    if (snapshot.runMode === 'account' && snapshot.accounts) {
      overviewRows.push([
        'Accounts',
        `${snapshot.accounts.completed}/${snapshot.accounts.total} complete (${snapshot.accounts.running} in-progress)`,
      ]);
    } else if (snapshot.ownersTouched > 0) {
      overviewRows.push(['Owners Touched', String(snapshot.ownersTouched)]);
    }
    if (snapshot.lastError) {
      overviewRows.push([
        'Stop Reason',
        snapshot.lastError.replace(/\s+/g, ' ').slice(0, 120),
      ]);
    }

    const headerStyle: Parameters<typeof styleText>[0] = options.stoppedMidway
      ? ['bold', 'yellow']
      : outcome === 'FAILED'
        ? ['bold', 'red']
        : outcome === 'RUNNING'
          ? ['bold', 'cyan']
          : ['bold', 'green'];
    const headerIcon = options.stoppedMidway
      ? '⚠️'
      : outcome === 'FAILED'
        ? '❌'
        : outcome === 'RUNNING'
          ? '⏳'
          : '📊';

    clack.log.step(
      this.paint(headerStyle, `${headerIcon} ${this.rule('═', `RUN SUMMARY (${outcome})`)}`),
      { output: this.clackOutput, spacing: 1 },
    );
    clack.log.message(renderTable('Run Overview', ['Metric', 'Value'], overviewRows), {
      output: this.clackOutput,
      spacing: 1,
    });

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
    clack.log.message(renderTable('Phase Timings', ['Phase', 'Items', 'Duration'], phaseRows), {
      output: this.clackOutput,
      spacing: 1,
    });

    const skipEntries = Object.entries(snapshot.skipsByReason);
    if (skipEntries.length > 0) {
      clack.log.message(
        renderTable(
          'Skips by Reason',
          ['Reason', 'Count'],
          skipEntries.map(([reason, count]) => [reason, String(count)]),
        ),
        { output: this.clackOutput, spacing: 1 },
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
    clack.log.message(
      renderTable('Writer Cost Summary', ['Writer', 'Reg', 'Cert', 'Fail', 'SUI', 'WAL'], writerRows),
      { output: this.clackOutput, spacing: 1 },
    );

    if (snapshot.audit) {
      clack.log.message(
        renderTable(
          'Verification Audit',
          ['Check', 'Result'],
          [
            ['Passed', snapshot.audit.passed ? 'YES' : 'NO'],
            ['Postgres Rows Audited', `${snapshot.audit.dbChecked} (${snapshot.audit.dbFailures} failures)`],
            ['On-Chain Blobs Audited', `${snapshot.audit.chainChecked} (${snapshot.audit.chainFailures} failures, ${snapshot.audit.deletedTolerated} concurrent deletes tolerated)`],
          ],
        ),
        { output: this.clackOutput, spacing: 1 },
      );
    }

    const notes: string[] = [];
    if (options.reportPath) {
      notes.push(`📄 Report: ${options.reportPath}`);
    }
    if (options.stoppedMidway) {
      notes.push(`🔁 Resume: re-run with --run-id ${snapshot.runId} (without --new-run) to finish remaining items cleanly.`);
    }
    if (notes.length > 0) {
      clack.note(notes.join('\n'), options.stoppedMidway ? 'Next Steps' : 'Artifacts', {
        output: this.clackOutput,
      });
    }

    if (options.stoppedMidway) {
      clack.cancel(`🛑 Run stopped (${outcome})`, { output: this.clackOutput });
    } else if (outcome === 'FAILED') {
      clack.cancel(`❌ Run failed (${outcome})`, { output: this.clackOutput });
    } else if (outcome === 'RUNNING') {
      clack.outro(this.paint('cyan', `⏳ Run in progress (${outcome})`), { output: this.clackOutput });
    } else {
      clack.outro(this.paint('green', `✅ Run finished (${outcome})`), { output: this.clackOutput });
    }
  }
}

export interface E2eSummaryPhaseRow {
  phase: string;
  status: 'passed' | 'failed' | 'skipped';
  durationMs: number;
  summary: string;
}

export interface E2eRunSummary {
  runTag: string;
  phase: string;
  network: string;
  serverUrl: string;
  owners: string[];
  outcome: 'PASSED' | 'FAILED' | 'STOPPED';
  durationMs: number;
  logPath: string;
  phases: E2eSummaryPhaseRow[];
  errorMessage?: string;
}

/**
 * Interactive & non-interactive pretty-print terminal presenter for `e2e:live` backed by
 * `@clack/prompts`. Every message is simultaneously scrubbed and appended to `output-<runTag>.log`.
 */
export class E2eTerminalUi {
  private readonly stream: OutputStreamLike;
  private readonly clackOutput: Writable;
  private readonly animateSpinner: boolean;
  private readonly useColor: boolean;
  private readonly logPath: string;
  private readonly scrub: (text: string) => string;
  private spinnerTimer: NodeJS.Timeout | null = null;
  private spinnerFrame = 0;
  private spinnerLineVisible = false;
  private activeSpinner: { label: string; detail: string; startedAtMs: number } | null = null;
  private summaryRendered = false;
  private readonly warnings: string[] = [];
  private readonly errors: string[] = [];
  private detachStderr: (() => void) | null = null;

  constructor(options: {
    logPath: string;
    scrub: (text: string) => string;
    stream?: OutputStreamLike;
    animate?: boolean;
    color?: boolean;
    runHeader?: string;
  }) {
    this.logPath = options.logPath;
    this.scrub = options.scrub;
    this.stream = options.stream ?? process.stdout;
    this.animateSpinner =
      options.animate ?? (Boolean(this.stream.isTTY) && process.env.TERM !== 'dumb');
    this.useColor =
      options.color ??
      (!options.stream &&
        Boolean(this.stream.isTTY) &&
        process.env.NO_COLOR === undefined &&
        process.env.TERM !== 'dumb');

    mkdirSync(path.dirname(this.logPath), { recursive: true, mode: 0o700 });
    const header = options.runHeader ?? `MemWal E2E Live run started at ${new Date().toISOString()}`;
    this.appendLogLines(header);

    const teeStream: OutputStreamLike = {
      isTTY: this.stream.isTTY,
      columns: this.stream.columns,
      write: (chunk: string) => {
        this.stream.write(chunk);
        this.appendLogRaw(chunk);
        return true;
      },
    };
    this.clackOutput = toClackWritable(teeStream);

    if (!options.stream) {
      this.detachStderr = attachStderrInterceptor((kind, line) => {
        this.handleCapturedStderrLine(kind, line);
      });
    }
  }

  /** Route captured stderr lines cleanly (separated from active spinner, classified into Warning vs Error). */
  handleCapturedStderrLine(kind: 'warning' | 'error', rawLine: string): void {
    const clean = this.scrub(stripVTControlCharacters(rawLine).trim());
    if (!clean) return;
    if (kind === 'warning') {
      this.warn(`Warning: ${clean}`);
    } else {
      this.error(`Error: ${clean}`);
    }
  }

  ingestStderrChunk(chunk: string): void {
    for (const line of chunk.split(/\r?\n/)) {
      const kind = classifyStderrLine(line);
      if (kind !== 'ignore') {
        this.handleCapturedStderrLine(kind, line);
      }
    }
  }

  private get width(): number {
    return Math.max(20, Math.min(96, (this.stream.columns ?? process.stdout.columns ?? 80) - 6));
  }

  private get spinnerMaxColumns(): number {
    return Math.max(1, (this.stream.columns ?? process.stdout.columns ?? 78) - 1);
  }

  private paint(format: Parameters<typeof styleText>[0], text: string): string {
    return this.useColor ? styleText(format, text) : text;
  }

  private appendLogRaw(raw: string): void {
    const clean = this.scrub(stripVTControlCharacters(raw));
    const lines = clean.split('\n');
    const stamped = lines
      .map((line, i) => {
        if (i === lines.length - 1 && line === '') return '';
        const trimmed = line.replace(/\r/g, '');
        return `[${new Date().toISOString()}] ${trimmed}`;
      })
      .filter((line, i, arr) => !(i === arr.length - 1 && line === ''))
      .join('\n');
    if (stamped.length > 0) {
      appendFileSync(this.logPath, `${stamped}\n`, { mode: 0o600 });
    }
  }

  appendLogLines(text: string): void {
    const clean = this.scrub(stripVTControlCharacters(text));
    const stamped = clean
      .split('\n')
      .map((line) => `[${new Date().toISOString()}] ${line}`)
      .join('\n');
    appendFileSync(this.logPath, `${stamped}\n`, { mode: 0o600 });
  }

  private clearSpinnerLine(): void {
    if (this.animateSpinner && this.spinnerLineVisible) {
      this.stream.write('\r\x1b[2K');
      this.spinnerLineVisible = false;
    }
  }

  private withPausedSpinner(fn: () => void): void {
    this.clearSpinnerLine();
    fn();
    this.redrawSpinner();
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

  private redrawSpinner(): void {
    if (!this.animateSpinner || !this.activeSpinner) return;
    const rawFrame = SPINNER_FRAMES[this.spinnerFrame];
    const elapsed = formatDurationMs(Date.now() - this.activeSpinner.startedAtMs);
    const detail = this.activeSpinner.detail ? ` — ${this.activeSpinner.detail}` : '';
    const body = `${this.activeSpinner.label}${detail} (${elapsed})`;
    const clipped = formatClippedSpinnerLine(
      rawFrame,
      body,
      this.spinnerMaxColumns,
      (f) => this.paint('magenta', f),
    );
    this.stream.write(`\r\x1b[2K${clipped}`);
    this.spinnerLineVisible = true;
  }

  private stopSpinner(): void {
    this.activeSpinner = null;
    if (this.spinnerTimer) {
      clearInterval(this.spinnerTimer);
      this.spinnerTimer = null;
    }
    this.clearSpinnerLine();
  }

  close(): void {
    this.detachStderr?.();
    this.detachStderr = null;
    this.stopSpinner();
  }

  intro(params: {
    runTag: string;
    phase: string;
    owners: string[];
    serverUrl: string;
    stateDir: string;
    logPath: string;
    reviewTable?: string;
  }): void {
    clack.intro(this.paint(['bold', 'cyan'], `🚀 MemWal E2E Live · phase=${params.phase} · tag=${params.runTag}`), {
      output: this.clackOutput,
    });
    if (params.reviewTable) {
      clack.log.message(this.scrub(params.reviewTable), {
        output: this.clackOutput,
        spacing: 1,
      });
      return;
    }
    const meta = [
      `🌐 Relayer:   ${params.serverUrl}`,
      `👤 Owner(s):  ${params.owners.map((o) => shortIdentifier(o, 10, 6)).join(', ')}`,
      `📁 State:     ${params.stateDir}`,
      `📝 Log file:  ${params.logPath}`,
    ].join('\n');
    clack.note(meta, 'Run Configuration', { output: this.clackOutput });
  }

  startPhase(emoji: string, label: string, detail = ''): void {
    this.stopSpinner();
    clack.log.step(this.paint(['bold', 'cyan'], `${emoji} ${label}`), {
      output: this.clackOutput,
      spacing: 1,
    });
    this.activeSpinner = { label, detail, startedAtMs: Date.now() };
    if (this.animateSpinner) {
      this.ensureSpinnerTimer();
    } else {
      const suffix = detail ? ` — ${detail}` : '';
      clack.log.info(`⏳ ${label}${suffix}`, { output: this.clackOutput, spacing: 0 });
    }
  }

  updateSpinner(detail: string): void {
    if (!this.activeSpinner) return;
    this.activeSpinner.detail = detail;
    if (this.animateSpinner) {
      this.redrawSpinner();
    }
  }

  info(message: string): void {
    this.withPausedSpinner(() => {
      clack.log.info(this.scrub(message), { output: this.clackOutput, spacing: 0 });
    });
  }

  success(message: string): void {
    this.withPausedSpinner(() => {
      clack.log.success(this.paint('green', this.scrub(message)), {
        output: this.clackOutput,
        spacing: 0,
      });
    });
  }

  warn(message: string): void {
    const clean = this.scrub(message);
    this.warnings.push(clean);
    const display = clean.startsWith('⚠️') ? clean : `⚠️ ${clean}`;
    this.withPausedSpinner(() => {
      clack.log.warn(this.paint('yellow', display), {
        output: this.clackOutput,
        spacing: 1,
      });
    });
  }

  error(message: string): void {
    const clean = this.scrub(message);
    this.errors.push(clean);
    const display = clean.startsWith('❌') ? clean : `❌ ${clean}`;
    this.withPausedSpinner(() => {
      clack.log.error(this.paint('red', display), {
        output: this.clackOutput,
        spacing: 1,
      });
    });
  }

  completePhase(emoji: string, label: string, detail?: string): void {
    const elapsedMs = this.activeSpinner ? Date.now() - this.activeSpinner.startedAtMs : undefined;
    this.stopSpinner();
    const parts = [this.paint('green', `${emoji} ${label}`)];
    if (detail) parts.push(`— ${this.scrub(detail)}`);
    if (elapsedMs !== undefined) parts.push(this.paint('dim', `(${formatDurationMs(elapsedMs)})`));
    clack.log.success(parts.join(' '), { output: this.clackOutput, spacing: 0 });
  }

  failPhase(label: string, errorMessage: string): void {
    const elapsedMs = this.activeSpinner ? Date.now() - this.activeSpinner.startedAtMs : undefined;
    this.stopSpinner();
    const cleanErr = this.scrub(errorMessage);
    this.errors.push(`${label}: ${cleanErr}`);
    const timing = elapsedMs !== undefined ? ` (${formatDurationMs(elapsedMs)})` : '';
    clack.log.error(this.paint('red', `❌ ${label} failed${timing}: ${cleanErr}`), {
      output: this.clackOutput,
      spacing: 1,
    });
  }

  renderSummary(summary: E2eRunSummary): void {
    if (this.summaryRendered) return;
    this.summaryRendered = true;
    this.detachStderr?.();
    this.detachStderr = null;
    this.stopSpinner();

    const badge =
      summary.outcome === 'PASSED'
        ? '✅ PASSED'
        : summary.outcome === 'STOPPED'
          ? '⚠️ STOPPED'
          : '❌ FAILED';
    const titleColor =
      summary.outcome === 'PASSED'
        ? (['bold', 'green'] as const)
        : summary.outcome === 'STOPPED'
          ? (['bold', 'yellow'] as const)
          : (['bold', 'red'] as const);

    const ruleTitle = `══ E2E SUMMARY (${summary.outcome}) `;
    const header = `${ruleTitle}${'═'.repeat(Math.max(4, this.width - ruleTitle.length))}`;
    clack.log.step(this.paint([...titleColor], `${summary.outcome === 'PASSED' ? '📊' : '🛑'} ${header}`), {
      output: this.clackOutput,
      spacing: 1,
    });

    const overviewRows: string[][] = [
      ['Outcome', badge],
      ['Run Tag / Phase', `${summary.runTag} / ${summary.phase}`],
      ['Network / Relayer', `${summary.network} · ${summary.serverUrl}`],
      ['Owner(s)', summary.owners.map((o) => shortIdentifier(o, 10, 6)).join(', ')],
      ['Total Duration', formatDurationMs(summary.durationMs)],
      ['Warnings / Errors', `${this.warnings.length} warning(s) · ${this.errors.length} error(s)`],
      ['Saved Log', summary.logPath],
    ];
    if (summary.errorMessage) {
      overviewRows.push(['Failure Reason', this.scrub(summary.errorMessage).replace(/\s+/g, ' ').slice(0, 120)]);
    }

    clack.log.message(renderTable('Run Overview', ['Metric', 'Value'], overviewRows), {
      output: this.clackOutput,
      spacing: 1,
    });

    if (summary.phases.length > 0) {
      const phaseRows = summary.phases.map((p) => [
        p.status === 'passed' ? `✅ ${p.phase}` : p.status === 'failed' ? `❌ ${p.phase}` : `⏭️ ${p.phase}`,
        p.status.toUpperCase(),
        formatDurationMs(p.durationMs),
        this.scrub(p.summary),
      ]);
      clack.log.message(renderTable('Phase Results', ['Phase', 'Status', 'Duration', 'Details'], phaseRows), {
        output: this.clackOutput,
        spacing: 1,
      });
    }

    if (this.warnings.length > 0) {
      clack.log.message(
        renderTable(
          `⚠️ Warnings (${this.warnings.length})`,
          ['#', 'Warning'],
          this.warnings.map((w, i) => [String(i + 1), w.replace(/\s+/g, ' ').slice(0, 120)]),
        ),
        { output: this.clackOutput, spacing: 1 },
      );
    }

    if (this.errors.length > 0) {
      clack.log.message(
        renderTable(
          `❌ Errors (${this.errors.length})`,
          ['#', 'Error'],
          this.errors.map((e, i) => [String(i + 1), e.replace(/\s+/g, ' ').slice(0, 120)]),
        ),
        { output: this.clackOutput, spacing: 1 },
      );
    }

    clack.note(`📝 Full log saved to: ${summary.logPath}`, 'Log Artifact', {
      output: this.clackOutput,
    });

    if (summary.outcome === 'PASSED') {
      clack.outro(this.paint('green', `🎉 All checks passed in ${formatDurationMs(summary.durationMs)}`), {
        output: this.clackOutput,
      });
    } else {
      clack.cancel(
        `💥 E2E ${summary.outcome.toLowerCase()} after ${formatDurationMs(summary.durationMs)} — inspect ${summary.logPath}`,
        { output: this.clackOutput },
      );
    }
  }
}
