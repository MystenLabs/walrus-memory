import { formatDurationMs, type OutputStreamLike } from './format.js';
import {
  SPINNER_FRAMES,
  formatClippedDetailLine,
  formatClippedSpinnerLine,
  formatSpinnerClearSequence,
} from './stderr-logger.js';

export interface CopyableCommand {
  label: string;
  command: string;
}

export interface InterruptBannerOptions {
  title?: string;
  message: string;
  resumeLabel?: string;
  resumeCommand?: string;
  extraHints?: string[];
  extraCommands?: CopyableCommand[];
}

export interface CancelledSummaryOptions {
  title: string;
  reason: string;
  summaryLines?: string[];
  retryLabel?: string;
  retryCommand?: string;
}

const MAX_SPINNER_DETAIL_ROWS = 6;

export function formatInterruptBannerBody(options: InterruptBannerOptions): string {
  const lines = [options.message];
  for (const hint of options.extraHints ?? []) {
    if (hint) lines.push('', hint);
  }
  return lines.join('\n');
}

export function collectInterruptCommands(options: InterruptBannerOptions): CopyableCommand[] {
  const commands: CopyableCommand[] = [];
  if (options.resumeCommand) {
    commands.push({
      label: options.resumeLabel ?? 'Resume / retry:',
      command: options.resumeCommand,
    });
  }
  for (const extra of options.extraCommands ?? []) {
    if (extra.command.trim()) commands.push(extra);
  }
  return commands;
}

export interface ActiveStepState {
  label: string;
  detail: string;
  detailLines: string[];
  startedAtMs: number;
}

export interface MultiRowSpinnerHost {
  readonly stream: OutputStreamLike;
  readonly enabled: boolean;
  getMaxColumns(): number;
  scrub(text: string): string;
  paintFrame(frame: string): string;
  paintDetail(text: string): string;
}

export class MultiRowSpinner {
  private timer: NodeJS.Timeout | null = null;
  private frame = 0;
  private renderedLines = 0;
  private step: ActiveStepState | null = null;

  constructor(private readonly host: MultiRowSpinnerHost) {}

  get activeStep(): ActiveStepState | null {
    return this.step;
  }

  start(label: string, detail = '', detailLines: string[] = []): void {
    this.step = { label, detail, detailLines: [...detailLines], startedAtMs: Date.now() };
    if (this.host.enabled && !this.timer) {
      this.timer = setInterval(() => {
        this.frame = (this.frame + 1) % SPINNER_FRAMES.length;
        this.redraw();
      }, 90);
      this.timer.unref?.();
      this.redraw();
    }
  }

  update(detail: string, detailLines?: string[]): void {
    if (!this.step) return;
    this.step.detail = detail;
    if (detailLines !== undefined) this.step.detailLines = [...detailLines];
    if (this.host.enabled) this.redraw();
  }

  clearLine(): void {
    if (!this.host.enabled || this.renderedLines <= 0) return;
    const count = this.renderedLines;
    this.renderedLines = 0;
    this.host.stream.write(formatSpinnerClearSequence(count));
  }

  redraw(): void {
    if (!this.host.enabled || !this.step) return;
    const elapsed = formatDurationMs(Date.now() - this.step.startedAtMs);
    const detailPart = this.step.detail ? ` — ${this.step.detail}` : '';
    const headline = `${this.step.label}${detailPart} (${elapsed})`;
    const maxCols = this.host.getMaxColumns();
    const rendered = [
      formatClippedSpinnerLine(
        SPINNER_FRAMES[this.frame],
        this.host.scrub(headline),
        maxCols,
        (f) => this.host.paintFrame(f),
      ),
      ...this.step.detailLines
        .filter((l) => l.trim().length > 0)
        .slice(0, MAX_SPINNER_DETAIL_ROWS)
        .map((l) =>
          formatClippedDetailLine(this.host.scrub(l), maxCols, (t) => this.host.paintDetail(t)),
        ),
    ];
    const clearSeq =
      this.renderedLines > 0 ? formatSpinnerClearSequence(this.renderedLines) : '\r\x1b[2K';
    this.host.stream.write(`${clearSeq}${rendered.join('\n')}`);
    this.renderedLines = rendered.length;
  }

  stop(): void {
    this.step = null;
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    this.clearLine();
  }
}
