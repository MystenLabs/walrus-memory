import type { Writable } from 'node:stream';
import { styleText } from 'node:util';
import * as clack from '@clack/prompts';
import {
  DEFAULT_TABLE_MAX_WIDTH,
  formatDurationMs,
  renderTable,
  resolveOutputFormat,
  type OutputFormat,
  type OutputStreamLike,
  type ResolvedOutputFormat,
} from './format.js';
import { DEFAULT_NON_SECRET_JSON_KEYS, jsonStableScrubbed, scrubCredentials } from './scrub.js';
import {
  ScrubbedFileLogger,
  attachStderrInterceptor,
  toClackWritable,
} from './stderr-logger.js';
import {
  MultiRowSpinner,
  collectInterruptCommands,
  formatInterruptBannerBody,
  type CancelledSummaryOptions,
  type CopyableCommand,
  type InterruptBannerOptions,
} from './terminal-spinner.js';

export * from './stderr-logger.js';
export * from './terminal-spinner.js';

export interface TerminalUiOptions {
  title?: string;
  format?: OutputFormat;
  stream?: OutputStreamLike;
  animate?: boolean;
  color?: boolean;
  logPath?: string;
  runHeader?: string;
  scrub?: (text: string) => string;
  nonSecretJsonKeys?: ReadonlySet<string>;
  defaultColumns?: number;
  interceptStderr?: boolean;
  onStderrLine?: (kind: 'warning' | 'error', line: string) => void;
}

function normalizePositiveColumns(columns: number | undefined): number | undefined {
  return typeof columns === 'number' && Number.isFinite(columns) && columns > 0
    ? Math.floor(columns)
    : undefined;
}

export class TerminalUi {
  readonly format: ResolvedOutputFormat;
  protected readonly stream: OutputStreamLike;
  protected readonly clackOutput: Writable;
  protected readonly animateSpinner: boolean;
  protected readonly useColor: boolean;
  protected readonly scrub: (text: string) => string;
  protected readonly hasCustomScrub: boolean;
  protected readonly nonSecretJsonKeys: ReadonlySet<string>;
  protected readonly logger: ScrubbedFileLogger;
  protected readonly spinner: MultiRowSpinner;
  private readonly defaultTitle: string;
  private readonly defaultColumns: number;
  private introShown = false;
  private detachStderr: (() => void) | null = null;

  constructor(options: TerminalUiOptions = {}) {
    this.defaultTitle = options.title ?? 'MemWal CLI';
    this.defaultColumns = options.defaultColumns ?? 78;
    this.stream = options.stream ?? process.stdout;
    this.hasCustomScrub = Boolean(options.scrub);
    this.scrub = options.scrub ?? scrubCredentials;
    this.nonSecretJsonKeys = options.nonSecretJsonKeys ?? DEFAULT_NON_SECRET_JSON_KEYS;
    this.format = resolveOutputFormat(options.format ?? 'auto', Boolean(this.stream.isTTY));
    this.animateSpinner = this.format === 'pretty' && (options.animate ?? (Boolean(this.stream.isTTY) && process.env.TERM !== 'dumb'));
    this.useColor = options.color ?? (this.format === 'pretty' && !options.stream && Boolean(this.stream.isTTY) && process.env.NO_COLOR === undefined && process.env.TERM !== 'dumb');
    this.spinner = new MultiRowSpinner({
      stream: this.stream,
      enabled: this.format === 'pretty' && this.animateSpinner,
      getMaxColumns: () => this.spinnerMaxColumns,
      scrub: (text) => this.scrub(text),
      paintFrame: (frame) => this.paint('magenta', frame),
      paintDetail: (text) => this.paint('dim', text),
    });
    this.logger = new ScrubbedFileLogger({
      scrub: this.scrub,
      onWriteError: (targetPath, error) => this.handleLogWriteError(targetPath, error),
    });
    const backing = this.stream;
    this.clackOutput = toClackWritable({
      get isTTY() { return backing.isTTY; },
      get columns() { return normalizePositiveColumns(backing.columns); },
      write: (chunk: string) => { this.writeOutput(chunk); return true; },
    });
    if (options.logPath) this.setLogPath(options.logPath, options.runHeader);
    const shouldIntercept =
      options.interceptStderr ?? (this.format === 'pretty' && !options.stream && Boolean(process.stderr.isTTY));
    if (shouldIntercept) {
      this.detachStderr = attachStderrInterceptor((kind, line) => {
        if (options.onStderrLine) { options.onStderrLine(kind, line); return; }
        const clean = this.scrub(line);
        this.ensureIntro();
        if (kind === 'warning') this.warn(`Warning: ${clean}`);
        else this.error(`Error: ${clean}`);
      });
    }
  }

  private handleLogWriteError(targetPath: string, error: unknown): void {
    try {
      const msg = this.scrub(`Log file disabled (${targetPath}): ${error instanceof Error ? error.message : String(error)}`);
      if (this.format === 'pretty') { this.spinner.clearLine(); this.stream.write(`\n⚠️ Warning: ${msg}\n`); }
      else { process.stderr.write(`⚠️ Warning: ${msg}\n`); }
    } catch { /* Ignore broken output stream while warning about log-file write failure. */ }
  }

  get activeLogPath(): string | null { return this.logger.activeLogPath; }
  get activeStepLabel(): string | null { return this.spinner.activeStep?.label ?? null; }
  setLogPath(logPath: string, runHeader?: string): void { this.logger.setLogPath(logPath, runHeader); }
  appendLogLines(text: string): void { this.logger.appendLines(text); }

  protected get terminalColumns(): number { return normalizePositiveColumns(this.stream.columns) ?? this.defaultColumns; }
  protected get width(): number { return Math.max(20, Math.min(96, this.terminalColumns - 6)); }
  protected get spinnerMaxColumns(): number { return Math.max(1, this.terminalColumns - 1); }
  protected get tableMaxWidth(): number { return Math.min(DEFAULT_TABLE_MAX_WIDTH, Math.max(20, this.terminalColumns - 4)); }
  protected paint(format: Parameters<typeof styleText>[0], text: string): string { return this.useColor ? styleText(format, text) : text; }
  protected rule(char: '═' | '─' | '━', title?: string): string {
    if (!title) return char.repeat(this.width);
    const prefix = `${char}${char} ${title} `;
    return `${prefix}${char.repeat(Math.max(4, this.width - prefix.length))}`;
  }
  protected writeOutput(chunk: string): void {
    const clean = this.scrub(chunk);
    this.stream.write(clean);
    this.logger.appendRaw(clean);
  }
  protected serializeScrubbedJson(payload: unknown): string {
    return this.hasCustomScrub
      ? jsonStableScrubbed(payload, this.scrub, scrubCredentials, this.nonSecretJsonKeys)
      : jsonStableScrubbed(payload, this.scrub, this.scrub, this.nonSecretJsonKeys);
  }
  writeJsonLine(payload: unknown): void { this.stream.write(`${this.serializeScrubbedJson(payload)}\n`); }

  protected withPausedSpinner(fn: () => void): void {
    if (this.format !== 'pretty') return;
    this.spinner.clearLine();
    fn();
    this.spinner.redraw();
  }
  protected ensureIntro(title?: string): void {
    if (this.introShown || this.format !== 'pretty') return;
    this.introShown = true;
    clack.intro(this.paint(['bold', 'cyan'], this.scrub(title ?? this.defaultTitle)), { output: this.clackOutput });
  }
  protected writeCopyableCommands(commands: CopyableCommand[]): void {
    const items = commands.filter((c) => c.command.trim().length > 0);
    if (items.length === 0) return;
    this.writeOutput(items.map((c) => `\n${this.paint('dim', this.scrub(c.label))}\n${this.scrub(c.command.trim())}\n`).join(''));
  }

  intro(title?: string): void { this.ensureIntro(title); }
  section(label: string): void {
    this.spinner.stop();
    if (this.format !== 'pretty') return;
    this.ensureIntro();
    this.withPausedSpinner(() => clack.log.step(this.paint(['bold', 'cyan'], this.rule('═', this.scrub(label))), { output: this.clackOutput, spacing: 1 }));
  }
  stepSeparator(): void {
    this.spinner.stop();
    if (this.format !== 'pretty') return;
    this.withPausedSpinner(() => clack.log.message(this.paint('dim', this.rule('─')), { output: this.clackOutput, spacing: 0 }));
  }
  startStep(label: string, detail = '', detailLines: string[] = []): void {
    this.appendLogLines(`STEP_START: ${label}${detail ? ` — ${detail}` : ''}`);
    if (this.format !== 'pretty') {
      this.spinner.start(label, detail, detailLines);
      return;
    }
    this.ensureIntro();
    this.spinner.start(label, detail, detailLines);
    if (!this.animateSpinner) {
      clack.log.info(this.scrub(`[..] ${label}${detail ? ` — ${detail}` : ''}`), { output: this.clackOutput, spacing: 0 });
    }
  }
  updateStep(detail: string, detailLines?: string[]): void { this.spinner.update(detail, detailLines); }
  completeStep(label: string, detail?: string): void {
    const step = this.spinner.activeStep;
    const elapsedMs = step?.label === label ? Date.now() - step.startedAtMs : undefined;
    if (step?.label === label) this.spinner.stop();
    const suffix = detail ? ` — ${detail}` : '';
    const timing = elapsedMs !== undefined ? ` (${formatDurationMs(elapsedMs)})` : '';
    if (this.format !== 'pretty') { this.appendLogLines(`STEP_OK: ${label}${suffix}${timing}`); return; }
    const parts = [this.paint('green', this.scrub(`[OK] ${label}`))];
    if (detail) parts.push(`— ${this.scrub(detail)}`);
    if (elapsedMs !== undefined) parts.push(this.paint('dim', `(${formatDurationMs(elapsedMs)})`));
    this.withPausedSpinner(() => clack.log.success(parts.join(' '), { output: this.clackOutput, spacing: 0 }));
  }
  failStep(label: string, error: string): void {
    const step = this.spinner.activeStep;
    const elapsedMs = step ? Date.now() - step.startedAtMs : undefined;
    this.spinner.stop();
    const timing = elapsedMs !== undefined ? ` (${formatDurationMs(elapsedMs)})` : '';
    if (this.format !== 'pretty') { this.appendLogLines(`STEP_ERR: ${label}${timing}: ${error}`); return; }
    this.withPausedSpinner(() => clack.log.error(this.paint('red', `❌ [ERR] ${this.scrub(label)}${timing}: ${this.scrub(error)}`), { output: this.clackOutput, spacing: 0 }));
  }
  info(message: string): void {
    if (this.format !== 'pretty') { this.appendLogLines(`INFO: ${message}`); return; }
    this.ensureIntro();
    this.withPausedSpinner(() => clack.log.info(this.scrub(message), { output: this.clackOutput, spacing: 0 }));
  }
  success(message: string): void {
    if (this.format !== 'pretty') { this.appendLogLines(`OK: ${message}`); return; }
    this.ensureIntro();
    this.withPausedSpinner(() => clack.log.success(this.paint('green', this.scrub(message)), { output: this.clackOutput, spacing: 0 }));
  }
  warn(message: string): void {
    const clean = this.scrub(message);
    if (this.format !== 'pretty') { this.appendLogLines(`WARN: ${clean}`); return; }
    this.ensureIntro();
    this.withPausedSpinner(() => clack.log.warn(this.paint('yellow', clean.startsWith('⚠️') ? clean : `⚠️ ${clean}`), { output: this.clackOutput, spacing: 1 }));
  }
  error(message: string): void {
    const clean = this.scrub(message);
    if (this.format !== 'pretty') { this.appendLogLines(`ERROR: ${clean}`); return; }
    this.ensureIntro();
    this.withPausedSpinner(() => clack.log.error(this.paint('red', clean.startsWith('❌') ? clean : `❌ ${clean}`), { output: this.clackOutput, spacing: 1 }));
  }
  note(body: string, title?: string): void {
    if (this.format !== 'pretty') return;
    this.ensureIntro();
    this.withPausedSpinner(() => clack.note(this.scrub(body), title ? this.scrub(title) : undefined, { output: this.clackOutput }));
  }
  table(title: string, headers: string[], rows: string[][]): void {
    if (this.format !== 'pretty') return;
    this.ensureIntro();
    const rendered = renderTable(this.scrub(title), headers.map((h) => this.scrub(h)), rows.map((r) => r.map((c) => this.scrub(c))), this.tableMaxWidth);
    this.withPausedSpinner(() => clack.log.message(rendered, { output: this.clackOutput, spacing: 1 }));
  }
  outro(message: string): void {
    if (this.format !== 'pretty') return;
    this.ensureIntro();
    this.withPausedSpinner(() => clack.outro(this.paint('green', this.scrub(message)), { output: this.clackOutput }));
  }
  renderInterruptBanner(options: InterruptBannerOptions): void {
    if (this.format !== 'pretty') return;
    this.ensureIntro();
    const commands = collectInterruptCommands(options);
    this.withPausedSpinner(() => {
      clack.note(this.scrub(formatInterruptBannerBody(options)), this.scrub(options.title ?? '🛡️ Safe to Interrupt Anytime'), { output: this.clackOutput });
      this.writeCopyableCommands(commands);
    });
  }
  renderLogArtifactNote(title = 'Log Artifact'): void {
    if (this.format !== 'pretty' || !this.activeLogPath) return;
    try {
      this.ensureIntro();
      this.withPausedSpinner(() => {
        if (!this.activeLogPath) return;
        clack.note(`Full log saved to: ${this.scrub(this.activeLogPath)}`, this.scrub(title), { output: this.clackOutput });
      });
    } catch { /* Ignore broken output stream on best-effort log note. */ }
  }
  renderCancelled(options: CancelledSummaryOptions): void {
    const lines = (options.summaryLines ?? []).filter((l) => l.trim().length > 0);
    this.appendLogLines(`CANCELLED [${options.title}]: ${options.reason}${lines.length > 0 ? ` · ${lines.join(' · ')}` : ''}`);
    try { this.close(); } catch { /* Ignore broken output stream on teardown. */ }
    try {
      if (this.format === 'json') {
        const logPath = this.activeLogPath;
        this.writeJsonLine({ at: new Date().toISOString(), event: 'cancelled', title: options.title, reason: options.reason, ...(logPath ? { logPath } : {}) });
        return;
      }
      this.ensureIntro();
      const noteLines = lines.map((l) => this.scrub(l));
      if (this.activeLogPath) noteLines.push(`Full log saved to: ${this.scrub(this.activeLogPath)}`);
      if (noteLines.length > 0) clack.note(noteLines.join('\n'), 'Cancelled Summary', { output: this.clackOutput });
      clack.cancel(`⚠️ ${this.scrub(options.title)}`, { output: this.clackOutput });
      if (options.retryCommand) this.writeCopyableCommands([{ label: options.retryLabel ?? 'Retry command:', command: options.retryCommand }]);
    } catch { /* Preserve caller control flow on EPIPE. */ }
  }
  close(): void {
    const detach = this.detachStderr;
    this.detachStderr = null;
    try { detach?.(); } catch { /* Ignore broken output stream on stderr flush. */ }
    finally {
      try { this.spinner.stop(); } catch { /* Ignore broken output stream on spinner clear. */ }
    }
  }
}
