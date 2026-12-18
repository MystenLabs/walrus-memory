import { appendFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { Writable } from 'node:stream';
import { stripVTControlCharacters } from 'node:util';
import * as clack from '@clack/prompts';
import { clipDisplayText, type OutputStreamLike } from './format.js';
import { scrubCredentials } from './scrub.js';

export type StderrLineKind = 'ignore' | 'warning' | 'error';

export const SPINNER_FRAMES = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'] as const;

const NODE_TRACE_HINT_RE = /^\(Use `node --trace-/i;
const WARNING_LINE_RE =
  /(DeprecationWarning|ExperimentalWarning|MaxListenersExceededWarning|Warning:|\[DEP\d+\])/i;

export function classifyStderrLine(rawLine: string): StderrLineKind {
  const line = stripVTControlCharacters(rawLine).trim();
  if (!line || NODE_TRACE_HINT_RE.test(line)) return 'ignore';
  if (WARNING_LINE_RE.test(line)) return 'warning';
  return 'error';
}

export function attachStderrInterceptor(
  onLine: (kind: 'warning' | 'error', line: string) => void,
): () => void {
  const savedWrite = process.stderr.write;
  const originalWrite = savedWrite.bind(process.stderr);
  let buffer = '';
  let reentrant = false;
  let detached = false;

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

  const wrapped = ((
    chunk: Uint8Array | string,
    encodingOrCb?: BufferEncoding | ((err?: Error | null) => void),
    cb?: (err?: Error | null) => void,
  ): boolean => {
    if (detached || reentrant) {
      return originalWrite(chunk as string, encodingOrCb as BufferEncoding, cb);
    }
    const callback = typeof encodingOrCb === 'function' ? encodingOrCb : cb;
    const encoding = typeof encodingOrCb === 'string' ? encodingOrCb : 'utf8';
    const text = typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString(encoding);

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

  process.stderr.write = wrapped;

  return () => {
    if (detached) return;
    detached = true;
    try {
      if (buffer.length > 0 && !reentrant) {
        reentrant = true;
        try {
          flushLines(true);
        } finally {
          reentrant = false;
        }
      }
    } finally {
      if (process.stderr.write === wrapped) {
        process.stderr.write = savedWrite;
      }
    }
  };
}

export function toClackWritable(stream: OutputStreamLike): Writable {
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

export function formatClippedSpinnerLine(
  rawFrame: string,
  body: string,
  maxCols: number,
  paintFrame: (frame: string) => string,
): string {
  const limit = Math.max(1, maxCols);
  if (limit <= 5) return clipDisplayText(`${clack.S_BAR}  ${rawFrame} ${body}`, limit);
  return `${clack.S_BAR}  ${paintFrame(rawFrame)} ${clipDisplayText(body, limit - 5)}`;
}

export function formatClippedDetailLine(
  body: string,
  maxCols: number,
  paintDim: (text: string) => string,
): string {
  const limit = Math.max(1, maxCols);
  if (limit <= 5) return clipDisplayText(`${clack.S_BAR}    ${body}`, limit);
  return `${clack.S_BAR}    ${paintDim(clipDisplayText(body, limit - 5))}`;
}

export function formatSpinnerClearSequence(renderedLines: number): string {
  if (renderedLines <= 0) return '';
  if (renderedLines === 1) return '\r\x1b[2K';
  return `\x1b[${renderedLines - 1}A\r\x1b[J`;
}

export interface ScrubbedFileLoggerOptions {
  scrub?: (text: string) => string;
  onWriteError?: (targetPath: string, error: unknown) => void;
}

export class ScrubbedFileLogger {
  private logPath: string | null = null;
  private disabled = false;
  private warningEmitted = false;
  private readonly scrub: (text: string) => string;
  private readonly onWriteError?: (targetPath: string, error: unknown) => void;

  constructor(options: ScrubbedFileLoggerOptions = {}) {
    this.scrub = options.scrub ?? scrubCredentials;
    this.onWriteError = options.onWriteError;
  }

  get activeLogPath(): string | null {
    return this.logPath && !this.disabled ? this.logPath : null;
  }

  private handleWriteError(targetPath: string, error: unknown): void {
    this.disabled = true;
    this.logPath = null;
    if (this.warningEmitted) return;
    this.warningEmitted = true;
    this.onWriteError?.(targetPath, error);
  }

  setLogPath(logPath: string, runHeader?: string): void {
    try {
      mkdirSync(path.dirname(logPath), { recursive: true, mode: 0o700 });
      const header = runHeader ?? `MemWal CLI log started at ${new Date().toISOString()}`;
      const clean = this.scrub(stripVTControlCharacters(header));
      const stamped = clean
        .split('\n')
        .map((line) => `[${new Date().toISOString()}] ${line}`)
        .join('\n');
      appendFileSync(logPath, `${stamped}\n`, { mode: 0o600 });
      this.logPath = logPath;
      this.disabled = false;
    } catch (error) {
      this.handleWriteError(logPath, error);
    }
  }

  appendRaw(raw: string): void {
    if (!this.logPath || this.disabled) return;
    const clean = this.scrub(stripVTControlCharacters(raw));
    const lines = clean.split('\n');
    const stamped = lines
      .map((line, i) => {
        if (i === lines.length - 1 && line === '') return '';
        return `[${new Date().toISOString()}] ${line.replace(/\r/g, '')}`;
      })
      .filter((line, i, arr) => !(i === arr.length - 1 && line === ''))
      .join('\n');
    if (stamped.length > 0) {
      try {
        appendFileSync(this.logPath, `${stamped}\n`, { mode: 0o600 });
      } catch (error) {
        this.handleWriteError(this.logPath, error);
      }
    }
  }

  appendLines(text: string): void {
    if (!this.logPath || this.disabled) return;
    const clean = this.scrub(stripVTControlCharacters(text));
    const stamped = clean
      .split('\n')
      .map((line) => `[${new Date().toISOString()}] ${line}`)
      .join('\n');
    try {
      appendFileSync(this.logPath, `${stamped}\n`, { mode: 0o600 });
    } catch (error) {
      this.handleWriteError(this.logPath, error);
    }
  }
}
