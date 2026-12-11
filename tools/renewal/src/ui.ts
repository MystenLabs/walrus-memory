import { appendFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { Writable } from 'node:stream';
import { stripVTControlCharacters, styleText } from 'node:util';
import * as clack from '@clack/prompts';
import type { PlanSummary, ScanProgressUpdate } from './cohort.js';
import type { BlobStepName, ReconcileProgressUpdate } from './renew.js';
import type { RunMode } from './store.js';
import type { RunSummarySnapshot, VerifyProgressUpdate } from './verify.js';

export type OutputFormat = 'auto' | 'pretty' | 'json';
export type ResolvedOutputFormat = 'pretty' | 'json';

export interface OutputStreamLike {
  write(chunk: string): boolean | void;
  isTTY?: boolean;
  columns?: number;
}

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

function formatInterruptBannerBody(options: InterruptBannerOptions): string {
  const lines = [options.message];
  for (const hint of options.extraHints ?? []) {
    if (hint) lines.push('', hint);
  }
  return lines.join('\n');
}

function collectInterruptCommands(options: InterruptBannerOptions): CopyableCommand[] {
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

const COMMON_DEV_PASSWORDS = new Set([
  'postgres',
  'postgresql',
  'memwal',
  'password',
  'passw0rd',
  'testnet',
  'mainnet',
  'localhost',
  'database',
  'renewal',
  'walrus',
  'development',
  'changeme',
  'admin123',
  '12345678',
]);

const NON_SECRET_JSON_KEYS = new Set([
  'at',
  'event',
  'runId',
  'network',
  'runMode',
  'status',
  'owner',
  'blobId',
  'oldObjectId',
  'newObjectId',
  'writer',
  'writerAddress',
  'registerDigest',
  'certifyDigest',
  'reportPath',
  'relayerUrl',
  'stateDir',
  'namespace',
  'phase',
]);

function isHighEntropyLiteralSecret(token: string, excludedLower: ReadonlySet<string>): boolean {
  if (token.length < 8) return false;
  const lower = token.toLowerCase();
  if (COMMON_DEV_PASSWORDS.has(lower) || excludedLower.has(lower)) return false;
  if (/^\d+$/.test(token)) return false;
  if (new Set(token).size < 3) return false;
  return true;
}

export function maskDatabaseUrl(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    return u.hostname || '[invalid url]';
  } catch {
    return '[invalid url]';
  }
}

/**
 * Extract high-entropy raw and URL-decoded password tokens from a Postgres connection URL
 * (supporting both userinfo passwords and `?password=` query params) while excluding short
 * or common dev literals so structured output/paths/URLs are never corrupted.
 */
export function extractDatabaseSecretTokens(databaseUrl?: string): string[] {
  const trimmed = databaseUrl?.trim();
  if (!trimmed) return [];
  const tokens = new Set<string>();
  try {
    const parsed = new URL(trimmed);
    const excludedLower = new Set<string>();
    const addExcluded = (raw: string | undefined | null) => {
      if (!raw) return;
      excludedLower.add(raw.toLowerCase());
      try {
        excludedLower.add(decodeURIComponent(raw).toLowerCase());
      } catch {
        // Ignore malformed percent-encoding.
      }
    };
    addExcluded(parsed.username);
    addExcluded(parsed.hostname);
    for (const seg of parsed.pathname.split('/')) {
      addExcluded(seg);
    }

    const addCandidate = (raw: string | undefined | null) => {
      if (!raw) return;
      if (isHighEntropyLiteralSecret(raw, excludedLower)) {
        tokens.add(raw);
      }
      try {
        const decoded = decodeURIComponent(raw);
        if (decoded && isHighEntropyLiteralSecret(decoded, excludedLower)) {
          tokens.add(decoded);
        }
      } catch {
        // Keep raw password token if malformed percent-encoding.
      }
    };

    if (parsed.password) {
      addCandidate(parsed.password);
    }
    for (const [key, val] of parsed.searchParams) {
      if (key.toLowerCase() === 'password') addCandidate(val);
    }
    for (const match of parsed.search.matchAll(/[?&]password=([^&#]+)/gi)) {
      if (match[1]) addCandidate(match[1]);
    }
  } catch {
    // Fall back to pattern scrubbing only.
  }
  return [...tokens];
}

/** Redact common secret patterns (Postgres credentials, query passwords, Bearer tokens, Sui private keys) and literal tokens. */
export function scrubCredentials(text: string, extraSecrets: readonly string[] = []): string {
  let out = text
    .replace(/suiprivkey1[a-z0-9]+/gi, '[REDACTED]')
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, '[REDACTED]')
    .replace(/(postgres(?:ql)?:\/\/)[^/\s:@?#"'`]*:[^\s/?#"'`]+@/gi, '$1[REDACTED]@')
    .replace(/([?&]password=)[^&\s#"'`]+/gi, '$1[REDACTED]');
  if (extraSecrets.length > 0) {
    const sorted = [...new Set(extraSecrets.filter((s) => s.length >= 8))].sort(
      (a, b) => b.length - a.length,
    );
    for (const secret of sorted) {
      out = out.split(secret).join('[REDACTED]');
    }
  }
  return out;
}

/** Serialize JSONL/JSON payloads while scrubbing string values before JSON escaping without corrupting structured non-secret keys. */
export function jsonStableScrubbed(
  value: unknown,
  scrub: (text: string) => string,
  structuralScrub?: (text: string) => string,
): string {
  const safeKeyScrub = structuralScrub ?? scrubCredentials;
  return JSON.stringify(value, (k, v) => {
    if (typeof v === 'bigint') return v.toString();
    if (typeof v === 'string') {
      return NON_SECRET_JSON_KEYS.has(k) ? safeKeyScrub(v) : scrub(v);
    }
    return v;
  });
}

/** Determine whether a run still has unfinished migration/reconcile work that can be resumed. */
export function hasIncompleteRunWork(
  source: {
    pipelineCompleted?: boolean | null;
    counts: {
      pendingSeeded: number;
      pendingPrepared: number;
      failedAfterPayment: number;
      incompleteAccounts: number;
    };
  },
  stoppedBySystemicError?: string | null,
): boolean {
  return (
    Boolean(stoppedBySystemicError) ||
    source.pipelineCompleted === false ||
    source.counts.pendingSeeded > 0 ||
    source.counts.pendingPrepared > 0 ||
    source.counts.failedAfterPayment > 0 ||
    source.counts.incompleteAccounts > 0
  );
}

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
      return originalWrite(chunk as any, encodingOrCb as any, cb);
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

function normalizePositiveColumns(columns: number | undefined): number | undefined {
  return typeof columns === 'number' && Number.isFinite(columns) && columns > 0
    ? Math.floor(columns)
    : undefined;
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
  const roundedMs = Math.round(ms);
  if (roundedMs < 1_000) return `${roundedMs}ms`;

  const centis = Math.round(ms / 10);
  if (centis < 1_000) return `${(centis / 100).toFixed(2)}s`;

  const decis = Math.round(ms / 100);
  if (decis < 600) return `${(decis / 10).toFixed(1)}s`;

  const totalSecs = Math.round(ms / 1_000);
  if (totalSecs < 3_600) {
    const mins = Math.floor(totalSecs / 60);
    const remSecs = totalSecs % 60;
    return `${mins}m ${remSecs}s`;
  }

  const totalMins = Math.floor(totalSecs / 60);
  const hrs = Math.floor(totalMins / 60);
  const remMins = totalMins % 60;
  return `${hrs}h ${remMins}m`;
}

export function shortIdentifier(value: string, head = 8, tail = 6): string {
  if (!value || value.length <= head + tail + 2) return value;
  return `${value.slice(0, head)}..${value.slice(-tail)}`;
}

export function formatFrostOrMist(raw: string): string {
  const trimmed = raw.trim();
  if (!/^[+-]?\d+$/.test(trimmed)) return raw;
  const value = BigInt(trimmed);
  const negative = value < 0n;
  const abs = negative ? -value : value;
  const roundedMicros = (abs + 500n) / 1_000n;
  const whole = roundedMicros / 1_000_000n;
  const frac = (roundedMicros % 1_000_000n).toString().padStart(6, '0');
  const sign = negative && roundedMicros > 0n ? '-' : '';
  return `${sign}${whole}.${frac}`;
}

export const DEFAULT_TABLE_MAX_WIDTH = 120;

const GRAPHEME_SEGMENTER = new Intl.Segmenter('en', { granularity: 'grapheme' });
const ZERO_WIDTH_CLUSTER_RE = /^[\p{Cc}\p{Cf}\p{Mn}\p{Me}\p{Default_Ignorable_Code_Point}]+$/u;
const EMOJI_PRESENTATION_RE = /\p{Emoji_Presentation}/u;
const REGIONAL_INDICATOR_RE = /\p{Regional_Indicator}/u;

function isWideCodePoint(cp: number): boolean {
  return (
    (cp >= 0x1100 && cp <= 0x115f) ||
    cp === 0x2329 ||
    cp === 0x232a ||
    (cp >= 0x2e80 && cp <= 0xa4cf && cp !== 0x303f) ||
    (cp >= 0xac00 && cp <= 0xd7a3) ||
    (cp >= 0xf900 && cp <= 0xfaff) ||
    (cp >= 0xfe10 && cp <= 0xfe6f) ||
    (cp >= 0xff00 && cp <= 0xff60) ||
    (cp >= 0xffe0 && cp <= 0xffe6) ||
    (cp >= 0x20000 && cp <= 0x3fffd)
  );
}

function graphemeWidth(cluster: string): number {
  if (ZERO_WIDTH_CLUSTER_RE.test(cluster)) return 0;
  if (
    cluster.includes('\uFE0F') ||
    (EMOJI_PRESENTATION_RE.test(cluster) && !cluster.includes('\uFE0E')) ||
    REGIONAL_INDICATOR_RE.test(cluster) ||
    isWideCodePoint(cluster.codePointAt(0) ?? 0)
  ) {
    return 2;
  }
  return 1;
}

function splitGraphemeClusters(text: string): Array<{ cluster: string; width: number }> {
  const clean = stripVTControlCharacters(text);
  const out: Array<{ cluster: string; width: number }> = [];
  for (const { segment } of GRAPHEME_SEGMENTER.segment(clean)) {
    out.push({ cluster: segment, width: graphemeWidth(segment) });
  }
  return out;
}

export function displayWidth(text: string): number {
  let total = 0;
  for (const item of splitGraphemeClusters(text)) {
    total += item.width;
  }
  return total;
}

function padDisplayEnd(text: string, targetWidth: number): string {
  const pad = Math.max(0, targetWidth - displayWidth(text));
  return `${text}${' '.repeat(pad)}`;
}

const SOFT_BREAK_CHARS = new Set([' ', '/', ',', '·', '-']);

function wrapSingleLine(line: string, maxWidth: number): string[] {
  const limit = Math.max(1, maxWidth);
  const clusters = splitGraphemeClusters(line);
  if (clusters.length === 0) return [''];
  let total = 0;
  for (const c of clusters) total += c.width;
  if (total <= limit) return [line];

  const wrapped: string[] = [];
  let start = 0;
  while (start < clusters.length) {
    let width = 0;
    let end = start;
    let lastBreakEnd = -1;
    while (end < clusters.length) {
      const nextW = clusters[end].width;
      if (width + nextW > limit) break;
      width += nextW;
      end += 1;
      if (SOFT_BREAK_CHARS.has(clusters[end - 1].cluster) && width >= Math.ceil(limit * 0.4)) {
        lastBreakEnd = end;
      }
    }
    if (end === start) {
      // Single wide glyph exceeds limit=1; still advance by 1 cluster to prevent infinite loop.
      end = start + 1;
    } else if (end < clusters.length && lastBreakEnd > start) {
      end = lastBreakEnd;
    }
    const segment = clusters
      .slice(start, end)
      .map((c) => c.cluster)
      .join('')
      .trimEnd();
    wrapped.push(segment);
    start = end;
    while (start < clusters.length && clusters[start].cluster === ' ') {
      start += 1;
    }
  }
  return wrapped.length > 0 ? wrapped : [''];
}

export function clipDisplayText(text: string, maxWidth: number): string {
  const limit = Math.max(1, maxWidth);
  const clean = stripVTControlCharacters(text).replace(/\s+/g, ' ').trim();
  if (displayWidth(clean) <= limit) return clean;
  if (limit <= 3) {
    let out = '';
    let w = 0;
    for (const c of splitGraphemeClusters(clean)) {
      if (w + c.width > limit) break;
      out += c.cluster;
      w += c.width;
    }
    return out;
  }
  const budget = limit - 3;
  let out = '';
  let w = 0;
  for (const c of splitGraphemeClusters(clean)) {
    if (w + c.width > budget) break;
    out += c.cluster;
    w += c.width;
  }
  return `${out.trimEnd()}...`;
}

export function wrapDisplayText(text: string, maxWidth: number): string {
  return text
    .split('\n')
    .flatMap((line) => (line === '' ? [''] : wrapSingleLine(line, maxWidth)))
    .join('\n');
}

function normalizeTableText(text: string): string {
  return text.replace(/\r\n/g, '\n').replace(/\r/g, '\n').replace(/\t/g, '  ');
}

export function renderTable(
  title: string,
  headers: string[],
  rows: string[][],
  maxWidth = DEFAULT_TABLE_MAX_WIDTH,
): string {
  const cols = headers.length;
  const overhead = 1 + cols * 3;
  const effectiveMaxWidth = Math.max(overhead + cols, maxWidth);
  const contentBudget = effectiveMaxWidth - overhead;

  const normalizedHeaders = headers.map(normalizeTableText);
  const normalizedRows = rows.map((row) =>
    normalizedHeaders.map((_, col) => normalizeTableText(row[col] ?? '')),
  );

  const widths = normalizedHeaders.map((h, col) => {
    let w = Math.max(1, ...h.split('\n').map((l) => displayWidth(l)));
    for (const r of normalizedRows) {
      const cell = r[col] ?? '';
      for (const line of cell.split('\n')) {
        const lw = displayWidth(line);
        if (lw > w) w = lw;
      }
    }
    return w;
  });

  // Water-fill shrink only the widest columns so total line width stays strictly <= maxWidth.
  let totalContentWidth = widths.reduce((a, b) => a + b, 0);
  while (totalContentWidth > contentBudget) {
    const maxColWidth = Math.max(...widths);
    if (maxColWidth <= 1) break;
    for (let i = 0; i < widths.length && totalContentWidth > contentBudget; i++) {
      if (widths[i] === maxColWidth) {
        widths[i] -= 1;
        totalContentWidth -= 1;
      }
    }
  }

  const border = (left: string, mid: string, right: string) =>
    `${left}${widths.map((w) => '─'.repeat(w + 2)).join(mid)}${right}`;
  const renderRowLines = (cells: string[]): string[] => {
    const wrapped = widths.map((w, i) =>
      (cells[i] ?? '').split('\n').flatMap((l) => wrapSingleLine(l, w)),
    );
    const height = Math.max(1, ...wrapped.map((lines) => lines.length));
    const out: string[] = [];
    for (let lineIdx = 0; lineIdx < height; lineIdx++) {
      out.push(
        `│${widths.map((w, col) => ` ${padDisplayEnd(wrapped[col][lineIdx] ?? '', w)} `).join('│')}│`,
      );
    }
    return out;
  };

  const titleLines = normalizeTableText(title)
    .split('\n')
    .flatMap((line) => wrapSingleLine(line, effectiveMaxWidth));
  const lines = [
    ...titleLines,
    border('┌', '┬', '┐'),
    ...renderRowLines(normalizedHeaders),
    border('├', '┼', '┤'),
    ...normalizedRows.flatMap(renderRowLines),
    border('└', '┴', '┘'),
  ];
  return lines.join('\n');
}

export function formatByteSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${Math.round(bytes)} B`;
}

interface ActiveBlobTracker {
  owner: string;
  blobId: string;
  namespace?: string;
  bytes?: number;
  index: number;
  total: number;
  currentStep?: BlobStepName;
  currentDetail?: string;
  stepStartedAtMs?: number;
  steps: Partial<
    Record<
      BlobStepName,
      {
        status: 'started' | 'completed' | 'skipped' | 'failed';
        durationMs?: number;
        reusedCheckpoint?: boolean;
      }
    >
  >;
}

const MAX_SPINNER_DETAIL_ROWS = 6;

export interface FormattedScanProgress {
  detail: string;
  detailLines: string[];
  logLine?: string;
}

/**
 * Stateful formatter translating `ScanProgressUpdate` events from `scanEligibleCohort` /
 * `scanEligibleAccounts` / `buildLivePlan` into a live headline + multi-row detail lines
 * (showing active Sui gRPC / GraphQL lease lookups, skip counts, and recent matches).
 */
export function createScanProgressFormatter(
  mode: RunMode,
  defaultTargetCount?: number,
): (update: ScanProgressUpdate) => FormattedScanProgress {
  const inFlightOwners = new Map<string, string>();
  const lastLoggedLeaseProgress = new Map<string, { pages: number; prov: number }>();
  const recentLines: string[] = [];
  const pushRecent = (line: string) => {
    recentLines.unshift(line);
    if (recentLines.length > 3) recentLines.pop();
  };
  let lastLoggedKey = '';

  return (u: ScanProgressUpdate): FormattedScanProgress => {
    const target = u.targetCount ?? defaultTargetCount;
    const targetLabel =
      mode === 'account'
        ? `${u.eligibleAccounts ?? 0}${target ? `/${target}` : ''} accts (${u.eligibleBlobs} blobs)`
        : `${u.eligibleBlobs}${target ? `/${target}` : ''} blobs`;
    const epochPart = u.currentEpoch !== undefined ? `epoch ${u.currentEpoch} · ` : '';
    const skipPart = u.skipsTotal > 0 ? ` · skips ${u.skipsTotal}` : '';
    const targetBlobsSuffix =
      u.ownerTargetBlobs !== undefined
        ? ` (${u.ownerTargetBlobs} db ${u.ownerTargetBlobs === 1 ? 'blob' : 'blobs'})`
        : '';

    if (u.stage === 'owner_leases_start' && u.owner) {
      lastLoggedLeaseProgress.delete(u.owner);
      inFlightOwners.set(
        u.owner,
        `acct ${shortIdentifier(u.owner, 6, 4)}${targetBlobsSuffix} · querying Sui gRPC & GraphQL leases...`,
      );
    } else if (u.stage === 'owner_leases_progress' && u.owner) {
      const parts = [`acct ${shortIdentifier(u.owner, 6, 4)}${targetBlobsSuffix}`];
      if ((u.leasePages ?? 0) > 0 || (u.leaseObjectsSeen ?? 0) > 0) {
        parts.push(`gRPC p${u.leasePages ?? 0} (${u.leaseObjectsSeen ?? 0} objs)`);
      }
      if ((u.provenanceChecked ?? 0) > 0) {
        parts.push(`GraphQL provenance ${u.provenanceChecked}`);
      }
      inFlightOwners.set(u.owner, parts.join(' · '));
    } else if (u.stage === 'owner_leases_done' && u.owner) {
      inFlightOwners.delete(u.owner);
      lastLoggedLeaseProgress.delete(u.owner);
      const extraParts: string[] = [];
      if ((u.leaseObjectsSeen ?? 0) > 0) extraParts.push(`${u.leaseObjectsSeen} objs`);
      if ((u.provenanceChecked ?? 0) > 0) extraParts.push(`${u.provenanceChecked} prov`);
      const extra = extraParts.length > 0 ? ` (${extraParts.join(', ')})` : '';
      pushRecent(
        `leases:  acct ${shortIdentifier(u.owner, 6, 4)} -> ${u.leasesFound ?? 0} trusted lease(s)${extra}`,
      );
    } else if (u.stage === 'page_done' && u.latestBlobId) {
      const nsPart = u.latestNamespace ? ` (${u.latestNamespace})` : '';
      const epPart = u.latestEndEpoch !== undefined ? ` · endEpoch ${u.latestEndEpoch}` : '';
      pushRecent(`matched: blob ${shortIdentifier(u.latestBlobId, 8, 6)}${nsPart}${epPart}`);
    } else if (u.stage === 'account_done' && u.owner) {
      inFlightOwners.delete(u.owner);
      lastLoggedLeaseProgress.delete(u.owner);
      pushRecent(
        `account: ${shortIdentifier(u.owner, 6, 4)} done · total ${u.eligibleAccounts ?? 0} acct(s), ${u.eligibleBlobs} blobs`,
      );
    }

    // Keep map aligned with authoritative ownersInFlight when provided.
    if (u.ownersInFlight) {
      const activeSet = new Set(u.ownersInFlight);
      for (const k of inFlightOwners.keys()) {
        if (!activeSet.has(k)) inFlightOwners.delete(k);
      }
    }

    let detail = '';
    const detailLines: string[] = [];
    let logLine: string | undefined;

    if (u.stage === 'pricing') {
      detail = `pricing ${u.pricedBlobs ?? 0}/${u.totalToPrice ?? u.eligibleBlobs} blobs · est WAL ${u.estimatedWal ?? '0.000000'}`;
      detailLines.push(
        `cohort:  ${u.eligibleBlobs} eligible blobs across ${u.eligibleAccounts ?? u.uniqueOwnersScanned} acct(s) · rows ${u.scannedRows}${skipPart}`,
      );
      if (u.latestBlobId) {
        const nsPart = u.latestNamespace ? ` (${u.latestNamespace})` : '';
        detailLines.push(
          `pricing: blob ${shortIdentifier(u.latestBlobId, 8, 6)}${nsPart} · endEpoch ${u.latestEndEpoch ?? '?'}`,
        );
      }
      logLine = `SCAN_PRICING: ${detail} · rows=${u.scannedRows} · skips=${u.skipsTotal}`;
    } else {
      const pagePart = u.page ? `p${u.page} · ` : '';
      detail = `${epochPart}${pagePart}rows ${u.scannedRows} · owners ${u.uniqueOwnersScanned} · eligible ${targetLabel}${skipPart}`;

      if (inFlightOwners.size > 0) {
        const progressTag =
          u.ownersTotalInPage && u.ownersTotalInPage > 0
            ? ` [${(u.ownersCompletedInPage ?? 0) + 1}/${u.ownersTotalInPage}]`
            : '';
        const activeList = [...inFlightOwners.values()];
        for (const line of activeList.slice(0, 2)) {
          detailLines.push(`active${progressTag}: ${line}`);
        }
        if (activeList.length > 2) {
          detailLines.push(`active:  +${activeList.length - 2} more owner(s) checking leases`);
        }
      } else if (u.stage === 'db_page') {
        detailLines.push(
          `db page ${u.page ?? 1}: ${u.scannedRows} rows fetched · ${u.ownersTotalInPage ?? 0} new owner(s) to check on-chain`,
        );
      }

      if (u.skipsTotal > 0 && u.skipsByReason) {
        const skipBreakdown = Object.entries(u.skipsByReason)
          .filter(([, n]) => n > 0)
          .sort((a, b) => b[1] - a[1])
          .slice(0, 4)
          .map(([r, n]) => `${r}=${n}`)
          .join(', ');
        if (skipBreakdown) {
          detailLines.push(`skips:   ${skipBreakdown}`);
        }
      }

      for (const line of recentLines.slice(0, 3)) {
        detailLines.push(line);
      }

      if (u.stage === 'owner_leases_progress' && u.owner) {
        const pages = u.leasePages ?? 0;
        const prov = u.provenanceChecked ?? 0;
        const prev = lastLoggedLeaseProgress.get(u.owner);
        const shouldLog =
          (!prev && (pages >= 5 || prov >= 10)) ||
          (prev !== undefined && (pages >= prev.pages + 10 || prov >= prev.prov + 25));
        if (shouldLog) {
          lastLoggedLeaseProgress.set(u.owner, { pages, prov });
          const targetPart = u.ownerTargetBlobs !== undefined ? ` dbBlobs=${u.ownerTargetBlobs}` : '';
          logLine = `SCAN [owner_leases_progress]: owner=${u.owner}${targetPart} pages=${pages} objs=${u.leaseObjectsSeen ?? 0} prov=${prov}`;
        }
      } else if (
        u.stage === 'db_page' ||
        u.stage === 'owner_leases_done' ||
        u.stage === 'page_done' ||
        u.stage === 'account_done'
      ) {
        const key = `${u.stage}:${u.page ?? 0}:${u.owner ?? ''}:${u.scannedRows}:${u.eligibleBlobs}:${u.skipsTotal}`;
        if (key !== lastLoggedKey) {
          lastLoggedKey = key;
          const ownerPart = u.owner ? ` owner=${u.owner}` : '';
          const targetPart =
            u.stage === 'owner_leases_done' && u.ownerTargetBlobs !== undefined
              ? ` dbBlobs=${u.ownerTargetBlobs}`
              : '';
          const leasePart = u.leasesFound !== undefined ? ` leases=${u.leasesFound}` : '';
          const statsPart =
            u.stage === 'owner_leases_done'
              ? ` pages=${u.leasePages ?? 0} objs=${u.leaseObjectsSeen ?? 0} prov=${u.provenanceChecked ?? 0}`
              : '';
          logLine = `SCAN [${u.stage}]:${ownerPart}${targetPart}${leasePart}${statsPart} rows=${u.scannedRows} owners=${u.uniqueOwnersScanned} eligible=${u.eligibleBlobs} skips=${u.skipsTotal}`;
        }
      }
    }

    return { detail, detailLines, logLine };
  };
}

/**
 * Stateful formatter translating `VerifyProgressUpdate` events from `verifyRun`
 * into live multi-row spinner details for both standalone `verify` and post-run audits.
 */
export function createVerifyProgressFormatter(): (update: VerifyProgressUpdate) => FormattedScanProgress {
  const recentLines: string[] = [];
  const pushRecent = (line: string) => {
    recentLines.unshift(line);
    if (recentLines.length > 3) recentLines.pop();
  };

  return (u: VerifyProgressUpdate): FormattedScanProgress => {
    const delPart = u.deletedTolerated > 0 ? ` · deleted ${u.deletedTolerated}` : '';
    const failPart = u.failures > 0 ? ` · failures ${u.failures}` : '';
    const detailLines: string[] = [];
    let detail = '';
    let logLine: string | undefined;

    if (u.step === 'db_audit') {
      if (u.phase === 'fetch_rows') {
        detail = `fetching ${u.total} vector_entries from Postgres...`;
      } else if (u.phase === 'fetch_tombstones') {
        detail = `checking ${u.missingIds ?? 0} missing row(s) against memory_tombstones...`;
      } else {
        detail = `${u.checked}/${u.total} vector rows validated${delPart}${failPart}`;
        if (u.latestBlobId) {
          const acctPart = u.latestOwner ? `acct ${shortIdentifier(u.latestOwner, 6, 4)} · ` : '';
          detailLines.push(`latest: ${acctPart}blob ${shortIdentifier(u.latestBlobId, 8, 6)}`);
        }
        logLine = `VERIFY [db_audit]: ${detail}`;
      }
      return { detail, detailLines, logLine };
    }

    if (u.phase === 'fetch_epoch') {
      detail = `fetching Walrus epoch schedule for ${u.total} migrated blob(s)...`;
      return { detail, detailLines };
    }

    const batchPart =
      u.batchIndex && u.totalBatches ? ` · batch ${u.batchIndex}/${u.totalBatches}` : '';
    detail = `${u.checked}/${u.total} blobs audited${batchPart}${delPart}${failPart}`;

    if (u.phase === 'batch_done' && u.batchIndex && u.totalBatches) {
      const latestPart = u.latestBlobId
        ? ` · blob ${shortIdentifier(u.latestBlobId, 8, 6)}${u.latestObjectId ? ` -> obj ${shortIdentifier(u.latestObjectId, 6, 4)}` : ''}`
        : '';
      pushRecent(`done:   batch ${u.batchIndex}/${u.totalBatches} (${u.batchSize ?? 0} objs)${latestPart}`);
      logLine = `VERIFY [chain_audit]: batch=${u.batchIndex}/${u.totalBatches} checked=${u.checked}/${u.total} deleted=${u.deletedTolerated} failures=${u.failures}`;
    } else if (u.phase === 'item_done' && u.latestBlobId) {
      const acctPart = u.latestOwner ? `acct ${shortIdentifier(u.latestOwner, 6, 4)} · ` : '';
      const objPart = u.latestObjectId ? ` -> obj ${shortIdentifier(u.latestObjectId, 6, 4)}` : '';
      pushRecent(`done:   ${acctPart}blob ${shortIdentifier(u.latestBlobId, 8, 6)}${objPart}`);
      logLine = `VERIFY [chain_audit]: checked=${u.checked}/${u.total} blob=${u.latestBlobId} failures=${u.failures}`;
    }

    for (const active of (u.activeBatches ?? []).slice(0, 3)) {
      detailLines.push(`active: ${active}`);
    }
    if ((u.activeBatches?.length ?? 0) > 3) {
      detailLines.push(`active: +${(u.activeBatches?.length ?? 0) - 3} more audit batch(es) in flight`);
    }
    for (const line of recentLines.slice(0, 3)) {
      detailLines.push(line);
    }
    return { detail, detailLines, logLine };
  };
}

/**
 * Stateful formatter translating `ReconcileProgressUpdate` events from `reconcilePending`
 * into live multi-row spinner details while verifying/replaying prepared Sui transactions.
 */
export function createReconcileProgressFormatter(): (update: ReconcileProgressUpdate) => FormattedScanProgress {
  const recentLines: string[] = [];
  const pushRecent = (line: string) => {
    recentLines.unshift(line);
    if (recentLines.length > 3) recentLines.pop();
  };
  const stageLabels: Record<ReconcileProgressUpdate['stage'], string> = {
    checking_chain: 'checking tx digest on Sui',
    checking_expiry: 'inspecting ValidDuring expiration',
    replaying: 'replaying exact saved BCS bytes',
    waiting_finality: 'waiting for Sui tx finality',
    resolved: 'resolved',
  };

  return (u: ReconcileProgressUpdate): FormattedScanProgress => {
    const counts = [
      `${u.index}/${u.total} pending TXs`,
      `finalized=${u.finalized}`,
      ...(u.replayed > 0 ? [`replayed=${u.replayed}`] : []),
      ...(u.expiredUnsubmitted > 0 ? [`expired=${u.expiredUnsubmitted}`] : []),
      ...(u.failedOnChain > 0 ? [`failed=${u.failedOnChain}`] : []),
    ].join(' · ');
    const txLabel = `${u.phase} · digest ${shortIdentifier(u.digest, 8, 6)} · acct ${shortIdentifier(u.owner, 6, 4)} · blob ${shortIdentifier(u.blobId, 8, 6)}`;
    const detailLines: string[] = [];
    let logLine: string | undefined;

    if (u.stage === 'resolved') {
      pushRecent(`done:   [${u.outcome ?? 'resolved'}] ${txLabel}`);
      logLine = `RECONCILE [${u.outcome ?? 'resolved'}]: ${u.index}/${u.total} phase=${u.phase} digest=${u.digest} owner=${u.owner} blobId=${u.blobId}`;
    } else {
      detailLines.push(`active: #${u.index}/${u.total} ${txLabel} · ${stageLabels[u.stage]}`);
    }
    for (const line of recentLines.slice(0, 3)) {
      detailLines.push(line);
    }
    return { detail: counts, detailLines, logLine };
  };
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
    return clipDisplayText(plain, limit);
  }
  const avail = limit - plainPrefixLen;
  const clippedBody = clipDisplayText(body, avail);
  return `${clack.S_BAR}  ${paintFrame(rawFrame)} ${clippedBody}`;
}

function formatClippedDetailLine(
  body: string,
  maxCols: number,
  paintDim: (text: string) => string,
): string {
  const limit = Math.max(1, maxCols);
  // Plain prefix is `${clack.S_BAR}    ` = 5 visible columns.
  const plainPrefixLen = 5;
  if (limit <= plainPrefixLen) {
    return clipDisplayText(`${clack.S_BAR}    ${body}`, limit);
  }
  const clipped = clipDisplayText(body, limit - plainPrefixLen);
  return `${clack.S_BAR}    ${paintDim(clipped)}`;
}

function formatSpinnerClearSequence(renderedLines: number): string {
  if (renderedLines <= 0) return '';
  if (renderedLines === 1) return '\r\x1b[2K';
  return `\x1b[${renderedLines - 1}A\r\x1b[J`;
}

export class RenewalUi {
  readonly format: ResolvedOutputFormat;
  private readonly stream: OutputStreamLike;
  private readonly clackOutput: Writable;
  private readonly animateSpinner: boolean;
  private readonly useColor: boolean;
  private readonly scrub: (text: string) => string;
  private readonly hasCustomScrub: boolean;
  private logPath: string | null = null;
  private logDisabled = false;
  private logWarningEmitted = false;
  private spinnerTimer: NodeJS.Timeout | null = null;
  private spinnerFrame = 0;
  private spinnerRenderedLines = 0;
  private introShown = false;
  private activeStep: { label: string; detail: string; detailLines: string[]; startedAtMs: number } | null = null;
  private scanFormatter: ((update: ScanProgressUpdate) => FormattedScanProgress) | null = null;
  private readonly activeBlobs = new Map<string, ActiveBlobTracker>();
  private runMigrated = 0;
  private runSkipped = 0;
  private runFailed = 0;
  private runTarget = 0;
  private currentAccountLabel: string | null = null;
  private detachStderr: (() => void) | null = null;

  constructor(options: {
    format?: OutputFormat;
    stream?: OutputStreamLike;
    animate?: boolean;
    color?: boolean;
    logPath?: string;
    scrub?: (text: string) => string;
    runHeader?: string;
  } = {}) {
    this.stream = options.stream ?? process.stdout;
    this.hasCustomScrub = Boolean(options.scrub);
    this.scrub = options.scrub ?? ((text) => text);
    this.format = resolveOutputFormat(options.format ?? 'auto', Boolean(this.stream.isTTY));
    const backingStream = this.stream;
    const outputStream: OutputStreamLike = {
      get isTTY() {
        return backingStream.isTTY;
      },
      get columns() {
        return normalizePositiveColumns(backingStream.columns);
      },
      write: (chunk: string) => {
        this.writeOutput(chunk);
        return true;
      },
    };
    this.clackOutput = toClackWritable(outputStream);
    this.animateSpinner =
      this.format === 'pretty' &&
      (options.animate ?? (Boolean(this.stream.isTTY) && process.env.TERM !== 'dumb'));
    this.useColor =
      options.color ??
      (this.format === 'pretty' &&
        !options.stream &&
        Boolean(this.stream.isTTY) &&
        process.env.NO_COLOR === undefined &&
        process.env.TERM !== 'dumb');
    if (options.logPath) {
      this.setLogPath(options.logPath, options.runHeader);
    }
    if (this.format === 'pretty' && !options.stream && Boolean(process.stderr.isTTY)) {
      this.detachStderr = attachStderrInterceptor((kind, line) => {
        const clean = this.scrub(line);
        this.ensureIntro();
        if (kind === 'warning') {
          this.withPausedSpinner(() => {
            clack.log.warn(this.paint('yellow', `⚠️ Warning: ${clean}`), {
              output: this.clackOutput,
              spacing: 1,
            });
          });
        } else {
          this.withPausedSpinner(() => {
            clack.log.error(this.paint('red', `❌ Error: ${clean}`), {
              output: this.clackOutput,
              spacing: 1,
            });
          });
        }
      });
    }
  }

  private handleLogWriteError(targetPath: string, error: unknown): void {
    this.logDisabled = true;
    this.logPath = null;
    if (this.logWarningEmitted) return;
    this.logWarningEmitted = true;
    try {
      const reason = error instanceof Error ? error.message : String(error);
      const msg = this.scrub(`Log file disabled (${targetPath}): ${reason}`);
      if (this.format === 'pretty') {
        this.clearSpinnerLine();
        this.stream.write(`\n⚠️ Warning: ${msg}\n`);
      } else {
        process.stderr.write(`⚠️ Warning: ${msg}\n`);
      }
    } catch {
      // Ignore broken output stream while warning about log-file write failure.
    }
  }

  get activeLogPath(): string | null {
    return this.logPath && !this.logDisabled ? this.logPath : null;
  }

  setLogPath(logPath: string, runHeader?: string): void {
    try {
      mkdirSync(path.dirname(logPath), { recursive: true, mode: 0o700 });
      const header = runHeader ?? `MemWal Storage Renewal log started at ${new Date().toISOString()}`;
      const clean = this.scrub(stripVTControlCharacters(header));
      const stamped = clean
        .split('\n')
        .map((line) => `[${new Date().toISOString()}] ${line}`)
        .join('\n');
      appendFileSync(logPath, `${stamped}\n`, { mode: 0o600 });
      this.logPath = logPath;
      this.logDisabled = false;
    } catch (error) {
      this.handleLogWriteError(logPath, error);
    }
  }

  private appendLogRaw(raw: string): void {
    if (!this.logPath || this.logDisabled) return;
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
      try {
        appendFileSync(this.logPath, `${stamped}\n`, { mode: 0o600 });
      } catch (error) {
        this.handleLogWriteError(this.logPath, error);
      }
    }
  }

  appendLogLines(text: string): void {
    if (!this.logPath || this.logDisabled) return;
    const clean = this.scrub(stripVTControlCharacters(text));
    const stamped = clean
      .split('\n')
      .map((line) => `[${new Date().toISOString()}] ${line}`)
      .join('\n');
    try {
      appendFileSync(this.logPath, `${stamped}\n`, { mode: 0o600 });
    } catch (error) {
      this.handleLogWriteError(this.logPath, error);
    }
  }

  get activeStepLabel(): string | null {
    return this.activeStep?.label ?? null;
  }

  private get terminalColumns(): number {
    return normalizePositiveColumns(this.stream.columns) ?? 78;
  }

  private get width(): number {
    return Math.max(20, Math.min(96, this.terminalColumns - 6));
  }

  private get spinnerMaxColumns(): number {
    return Math.max(1, this.terminalColumns - 1);
  }

  private get tableMaxWidth(): number {
    // Reserve 4 columns for clack's `│  ` prefix (3 cols) plus 1-column wrap margin.
    return Math.min(DEFAULT_TABLE_MAX_WIDTH, Math.max(20, this.terminalColumns - 4));
  }

  private paint(format: Parameters<typeof styleText>[0], text: string): string {
    return this.useColor ? styleText(format, text) : text;
  }

  private writeOutput(chunk: string): void {
    const clean = this.scrub(chunk);
    this.stream.write(clean);
    this.appendLogRaw(clean);
  }

  private serializeScrubbedJson(payload: unknown): string {
    return this.hasCustomScrub
      ? jsonStableScrubbed(payload, this.scrub, scrubCredentials)
      : jsonStableScrubbed(payload, this.scrub, this.scrub);
  }

  private writeJsonLine(payload: unknown): void {
    const line = this.serializeScrubbedJson(payload);
    this.stream.write(`${line}\n`);
  }

  private renderScrubbedTable(title: string, headers: string[], rows: string[][]): string {
    return renderTable(
      this.scrub(title),
      headers.map((h) => this.scrub(h)),
      rows.map((row) => row.map((cell) => this.scrub(cell))),
      this.tableMaxWidth,
    );
  }

  private clearSpinnerLine(): void {
    if (this.format !== 'pretty' || !this.animateSpinner || this.spinnerRenderedLines <= 0) return;
    const rendered = this.spinnerRenderedLines;
    this.spinnerRenderedLines = 0;
    this.stream.write(formatSpinnerClearSequence(rendered));
  }

  private clearActiveWork(): void {
    this.activeStep = null;
    this.scanFormatter = null;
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
    if (this.format !== 'pretty' || !this.animateSpinner || this.spinnerTimer) return;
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
    if (this.format !== 'pretty' || !this.animateSpinner) return;
    const rawFrame = SPINNER_FRAMES[this.spinnerFrame];
    let headline = '';
    const detailLines: string[] = [];

    if (this.activeBlobs.size > 0) {
      const prefix = this.currentAccountLabel ? `${this.currentAccountLabel} · ` : '';
      headline = `${prefix}[${this.runMigrated} ok · ${this.runSkipped} skip · ${this.runFailed} err / ${this.runTarget || '?'}] active=${this.activeBlobs.size}`;
      const activeList = [...this.activeBlobs.values()];
      const shown = activeList.slice(0, 4);
      for (const b of shown) {
        const nsPart = b.namespace ? ` (${b.namespace})` : '';
        const sizePart = b.bytes !== undefined && b.bytes > 0 ? ` [${formatByteSize(b.bytes)}]` : '';
        const stepBase = b.currentStep ? STEP_LABELS[b.currentStep] : 'init';
        const stepPart = b.currentDetail ? `${stepBase}: ${b.currentDetail}` : stepBase;
        const elapsedMs = b.stepStartedAtMs !== undefined ? Date.now() - b.stepStartedAtMs : 0;
        const elapsedPart = elapsedMs >= 1_000 ? ` (${formatDurationMs(elapsedMs)})` : '';
        detailLines.push(
          this.scrub(
            `#${b.index}/${b.total || '?'} acct ${shortIdentifier(b.owner, 6, 4)} · blob ${shortIdentifier(b.blobId, 6, 4)}${nsPart}${sizePart} · ${stepPart}${elapsedPart}`,
          ),
        );
      }
      if (activeList.length > shown.length) {
        detailLines.push(`... +${activeList.length - shown.length} more active`);
      }
    } else if (this.activeStep) {
      const elapsed = formatDurationMs(Date.now() - this.activeStep.startedAtMs);
      const detailSuffix = this.activeStep.detail ? ` — ${this.activeStep.detail}` : '';
      headline = `${this.activeStep.label}${detailSuffix} (${elapsed})`;
      for (const line of this.activeStep.detailLines.slice(0, MAX_SPINNER_DETAIL_ROWS)) {
        if (line.trim()) detailLines.push(this.scrub(line));
      }
    }
    if (!headline) return;

    const maxCols = this.spinnerMaxColumns;
    const rendered = [
      formatClippedSpinnerLine(rawFrame, this.scrub(headline), maxCols, (f) => this.paint('magenta', f)),
      ...detailLines.map((line) => formatClippedDetailLine(line, maxCols, (t) => this.paint('dim', t))),
    ];
    const clearSeq =
      this.spinnerRenderedLines > 0
        ? formatSpinnerClearSequence(this.spinnerRenderedLines)
        : '\r\x1b[2K';
    this.stream.write(`${clearSeq}${rendered.join('\n')}`);
    this.spinnerRenderedLines = rendered.length;
  }

  close(): void {
    const detach = this.detachStderr;
    this.detachStderr = null;
    try {
      detach?.();
    } catch {
      // Ignore broken output stream while flushing stderr on teardown.
    } finally {
      this.activeStep = null;
      this.scanFormatter = null;
      this.activeBlobs.clear();
      this.currentAccountLabel = null;
      if (this.spinnerTimer) {
        clearInterval(this.spinnerTimer);
        this.spinnerTimer = null;
      }
      try {
        this.clearSpinnerLine();
      } catch {
        // Ignore broken output stream (e.g. EPIPE) while clearing spinner line.
      }
    }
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

  private writeCopyableCommands(commands: CopyableCommand[]): void {
    const items = commands.filter((c) => c.command.trim().length > 0);
    if (items.length === 0) return;
    const blocks = items.map((item) => {
      const label = this.paint('dim', this.scrub(item.label));
      const cmd = this.scrub(item.command.trim());
      return `\n${label}\n${cmd}\n`;
    });
    this.writeOutput(blocks.join(''));
  }

  renderInterruptBanner(options: InterruptBannerOptions): void {
    if (this.format !== 'pretty') return;
    this.ensureIntro();
    const commands = collectInterruptCommands(options);
    this.withPausedSpinner(() => {
      clack.note(
        this.scrub(formatInterruptBannerBody(options)),
        this.scrub(options.title ?? '🛡️ Safe to Interrupt Anytime'),
        { output: this.clackOutput },
      );
      this.writeCopyableCommands(commands);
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

  startStep(label: string, detail = '', detailLines: string[] = []): void {
    this.activeStep = { label, detail, detailLines: [...detailLines], startedAtMs: Date.now() };
    this.appendLogLines(`STEP_START: ${label}${detail ? ` — ${detail}` : ''}`);
    if (this.format !== 'pretty') return;
    this.ensureIntro();
    if (this.animateSpinner) {
      this.ensureSpinnerTimer();
    } else {
      const suffix = detail ? ` — ${detail}` : '';
      clack.log.info(this.scrub(`[..] ${label}${suffix}`), { output: this.clackOutput, spacing: 0 });
    }
  }

  updateStep(detail: string, detailLines?: string[]): void {
    if (!this.activeStep) return;
    this.activeStep.detail = detail;
    if (detailLines !== undefined) {
      this.activeStep.detailLines = [...detailLines];
    }
    if (this.format === 'pretty' && this.animateSpinner) {
      this.redrawSpinner();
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
    if (this.format !== 'pretty') {
      const suffix = detail ? ` — ${detail}` : '';
      const timing = elapsedMs !== undefined ? ` (${formatDurationMs(elapsedMs)})` : '';
      this.appendLogLines(`STEP_OK: ${label}${suffix}${timing}`);
      return;
    }
    const parts = [this.paint('green', this.scrub(`[OK] ${label}`))];
    if (detail) parts.push(`— ${this.scrub(detail)}`);
    if (elapsedMs !== undefined) parts.push(this.paint('dim', `(${formatDurationMs(elapsedMs)})`));
    this.withPausedSpinner(() => {
      clack.log.success(parts.join(' '), { output: this.clackOutput, spacing: 0 });
    });
  }

  failStep(label: string, error: string): void {
    const elapsedMs = this.activeStep ? Date.now() - this.activeStep.startedAtMs : undefined;
    this.clearActiveWork();
    const timing = elapsedMs !== undefined ? ` (${formatDurationMs(elapsedMs)})` : '';
    if (this.format !== 'pretty') {
      this.appendLogLines(`STEP_ERR: ${label}${timing}: ${error}`);
      return;
    }
    const cleanLabel = this.scrub(label);
    const cleanErr = this.scrub(error);
    this.withPausedSpinner(() => {
      clack.log.error(this.paint('red', `❌ [ERR] ${cleanLabel}${timing}: ${cleanErr}`), {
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

  private logBlobStepUpload(data: Record<string, unknown>): void {
    const step = data.step as BlobStepName;
    if (step !== 'upload') return;
    const owner = String(data.owner ?? '');
    const blobId = String(data.blobId ?? '');
    const namespace = typeof data.namespace === 'string' && data.namespace ? data.namespace : undefined;
    const bytes = typeof data.bytes === 'number' && data.bytes > 0 ? data.bytes : undefined;
    const detail = typeof data.detail === 'string' && data.detail ? data.detail : undefined;
    const errorText = typeof data.error === 'string' && data.error ? data.error : undefined;
    const reusedCheckpoint = Boolean(data.reusedCheckpoint);
    const status = data.status as 'started' | 'progress' | 'completed' | 'skipped' | 'failed';
    const objPart = data.objectId ? ` objectId=${String(data.objectId)}` : '';
    const relayPart = data.relay ? ` relay=${String(data.relay)}` : '';
    const bytesPart = bytes !== undefined ? ` bytes=${bytes}` : '';
    const durPart = typeof data.durationMs === 'number' ? ` durationMs=${data.durationMs}` : '';
    const detailPart = detail ? ` detail=${detail}` : '';
    const errorPart = errorText ? ` error=${errorText}` : '';
    if (reusedCheckpoint) {
      if (status === 'completed') {
        this.appendLogLines(
          `BLOB_UPLOAD_CACHED: owner=${owner} blobId=${blobId} ns=${namespace ?? ''}${bytesPart}${objPart}`,
        );
      }
    } else {
      this.appendLogLines(
        `BLOB_UPLOAD_${status.toUpperCase()}: owner=${owner} blobId=${blobId} ns=${namespace ?? ''}${bytesPart}${objPart}${relayPart}${durPart}${detailPart}${errorPart}`,
      );
    }
  }

  emitEvent(event: string, data: Record<string, unknown> = {}): void {
    let formattedScan: FormattedScanProgress | undefined;
    if (event === 'scan_progress') {
      const mode: RunMode = data.mode === 'account' ? 'account' : 'blob';
      const targetCount = typeof data.targetCount === 'number' ? data.targetCount : undefined;
      if (!this.scanFormatter) {
        this.scanFormatter = createScanProgressFormatter(mode, targetCount);
      }
      formattedScan = this.scanFormatter(data as unknown as ScanProgressUpdate);
      if (formattedScan.logLine) {
        this.appendLogLines(formattedScan.logLine);
      }
    } else if (event === 'blob_step') {
      this.logBlobStepUpload(data);
    } else {
      this.appendLogLines(`EVENT ${event}: ${this.serializeScrubbedJson(data)}`);
    }
    if (event === 'cohort_scanned' || event === 'account_started') {
      this.scanFormatter = null;
    }
    if (this.format === 'json') {
      if (event === 'blob_step' || event === 'scan_progress') return;
      this.writeJsonLine({ at: new Date().toISOString(), event, ...data });
      return;
    }

    this.ensureIntro();
    switch (event) {
      case 'scan_progress': {
        if (formattedScan && this.activeBlobs.size === 0) {
          const stepLabel = 'Scan eligible cohort';
          if (this.activeStep?.label !== stepLabel) {
            this.startStep(stepLabel, formattedScan.detail, formattedScan.detailLines);
          } else {
            this.updateStep(formattedScan.detail, formattedScan.detailLines);
          }
        }
        break;
      }

      case 'run_resumed': {
        const migrated = Number(data.alreadyMigrated ?? 0);
        const skipped = Number(data.alreadySkipped ?? 0);
        const pending = Number(data.pendingCheckpoints ?? 0);
        const parts: string[] = [];
        parts.push(`${migrated} blob(s) already migrated`);
        if (skipped > 0) parts.push(`${skipped} already skipped`);
        if (pending > 0) parts.push(`${pending} resuming from saved checkpoint(s)`);
        let acctSuffix = '';
        if (data.runMode === 'account') {
          const doneAccts = Number(data.completedAccounts ?? 0);
          const activeAccts = Number(data.inProgressAccounts ?? 0);
          acctSuffix = ` · accounts: ${doneAccts} complete, ${activeAccts} in-progress`;
        }
        this.withPausedSpinner(() => {
          clack.log.info(
            this.paint('cyan', `🩹 [RESUME] Prior progress acknowledged: ${parts.join(', ')}${acctSuffix}`),
            { output: this.clackOutput, spacing: 0 },
          );
        });
        break;
      }

      case 'cohort_scanned': {
        if (this.activeStep?.label === 'Scan eligible cohort') {
          this.activeStep = null;
          this.maybeStopSpinnerTimer();
        }
        this.scanFormatter = null;
        const alreadyMigrated = Number(data.alreadyMigrated ?? 0);
        const alreadySkipped = Number(data.alreadySkipped ?? 0);
        const totalWork = Number(data.totalWork ?? 0);
        const resumedPending = Number(data.resumedPending ?? 0);
        const newlyEligible = Number(data.newlyEligible ?? 0);
        this.runTarget = totalWork + alreadyMigrated + alreadySkipped;
        this.runMigrated = alreadyMigrated;
        this.runSkipped = alreadySkipped;
        const alreadyParts: string[] = [];
        if (alreadyMigrated > 0) alreadyParts.push(`${alreadyMigrated} migrated`);
        if (alreadySkipped > 0) alreadyParts.push(`${alreadySkipped} skipped`);
        const priorSuffix =
          alreadyParts.length > 0
            ? ` · already processed: ${alreadyParts.join(', ')} (${this.runTarget} total)`
            : '';
        const resumeBadge = alreadyParts.length > 0 || resumedPending > 0 ? '🩹 ' : '';
        this.withPausedSpinner(() => {
          clack.log.success(
            `${resumeBadge}[OK] Cohort scan (${String(data.mode ?? 'blob')} mode) — ` +
              `${totalWork} queued (${resumedPending} resumed, ${newlyEligible} new)${priorSuffix} in ${formatDurationMs(Number(data.durationMs ?? 0))}`,
            { output: this.clackOutput, spacing: 0 },
          );
          clack.log.message(this.paint('dim', this.rule('─')), {
            output: this.clackOutput,
            spacing: 0,
          });
        });
        break;
      }

      case 'accounts_resumed': {
        const doneCount = Number(data.completedAccounts ?? 0);
        const owners = Array.isArray(data.completedOwners)
          ? data.completedOwners.map((o) => shortIdentifier(String(o), 6, 4))
          : [];
        const ownerPreview =
          owners.length > 0
            ? ` (${owners.slice(0, 3).join(', ')}${owners.length > 3 ? `, +${owners.length - 3} more` : ''})`
            : '';
        this.withPausedSpinner(() => {
          clack.log.info(
            this.paint(
              'cyan',
              `🩹 [RESUME] Skipping ${doneCount} already-completed account(s)${ownerPreview}`,
            ),
            { output: this.clackOutput, spacing: 0 },
          );
        });
        break;
      }

      case 'account_started': {
        if (this.activeStep?.label === 'Scan eligible cohort') {
          this.activeStep = null;
          this.maybeStopSpinnerTimer();
        }
        this.scanFormatter = null;
        const idx = Number(data.accountIndex ?? 1);
        const total = Number(data.accountTotal ?? 1);
        const owner = String(data.owner ?? '');
        const totalBlobs = Number(data.eligibleBlobs ?? 0);
        const alreadyMigrated = Number(data.alreadyMigrated ?? 0);
        const alreadySkipped = Number(data.alreadySkipped ?? 0);
        const resumedPending = Number(data.resumedPending ?? 0);
        const priorDone = alreadyMigrated + alreadySkipped;
        const remainingBlobs =
          data.remainingBlobs !== undefined
            ? Number(data.remainingBlobs)
            : Math.max(0, totalBlobs - priorDone);
        const newlyEligible =
          data.newlyEligible !== undefined
            ? Number(data.newlyEligible)
            : Math.max(0, remainingBlobs - resumedPending);
        const isResumingAccount = priorDone > 0 || resumedPending > 0;
        this.currentAccountLabel = `Acct ${idx}/${total} ${shortIdentifier(owner, 6, 4)}`;
        this.runTarget = totalBlobs;
        this.runMigrated = alreadyMigrated;
        this.runSkipped = alreadySkipped;
        this.runFailed = 0;
        const headerSummary = isResumingAccount
          ? `${totalBlobs} blobs · ${priorDone} done, ${remainingBlobs} remaining`
          : `${totalBlobs} blobs`;
        this.withPausedSpinner(() => {
          clack.log.step(
            this.paint(
              ['bold', 'magenta'],
              this.rule('━', `Account [${idx}/${total}] ${owner} (${headerSummary})`),
            ),
            { output: this.clackOutput, spacing: 1 },
          );
          if (isResumingAccount) {
            const ackParts: string[] = [];
            if (alreadyMigrated > 0) ackParts.push(`${alreadyMigrated} already migrated`);
            if (alreadySkipped > 0) ackParts.push(`${alreadySkipped} already skipped`);
            if (resumedPending > 0) ackParts.push(`${resumedPending} resuming from checkpoint`);
            if (newlyEligible > 0) ackParts.push(`${newlyEligible} remaining to renew`);
            clack.log.info(
              this.paint(
                'cyan',
                `🩹 [RESUME] Account ${shortIdentifier(owner, 6, 4)}: ${ackParts.join(' · ')} (${totalBlobs} total)`,
              ),
              { output: this.clackOutput, spacing: 0 },
            );
          }
        });
        break;
      }

      case 'account_completed': {
        this.clearActiveWork();
        const idx = Number(data.accountIndex ?? 1);
        const total = Number(data.accountTotal ?? 1);
        const owner = shortIdentifier(String(data.owner ?? ''));
        const ok = Boolean(data.completed);
        const badge = ok ? '[OK]' : '⚠️ [PARTIAL]';
        const migratedThisRun = Number(data.migrated ?? 0);
        const alreadyMigrated = Number(data.alreadyMigrated ?? 0);
        const alreadySkipped = Number(data.alreadySkipped ?? 0);
        const totalMigrated =
          data.totalMigrated !== undefined ? Number(data.totalMigrated) : alreadyMigrated + migratedThisRun;
        const totalBlobs =
          data.totalBlobs !== undefined
            ? Number(data.totalBlobs)
            : totalMigrated + alreadySkipped + Number(data.skipped ?? 0) + Number(data.failedAfterPayment ?? 0);
        const migratedLabel =
          alreadyMigrated > 0 || alreadySkipped > 0
            ? `${migratedThisRun} (${totalMigrated}/${totalBlobs} total)`
            : String(migratedThisRun);
        const line =
          `${badge} Account [${idx}/${total}] ${owner}: ` +
          `migrated=${migratedLabel}, skipped=${String(data.skipped ?? 0)}, failed=${String(data.failedAfterPayment ?? 0)} ` +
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
        const namespace = typeof data.namespace === 'string' && data.namespace ? data.namespace : undefined;
        const bytes = typeof data.bytes === 'number' && data.bytes > 0 ? data.bytes : undefined;
        const detail = typeof data.detail === 'string' && data.detail ? data.detail : undefined;
        const reusedCheckpoint = Boolean(data.reusedCheckpoint);
        const key = `${owner}\0${blobId}`;
        const step = data.step as BlobStepName;
        const status = data.status as 'started' | 'progress' | 'completed' | 'skipped' | 'failed';
        let tracker = this.activeBlobs.get(key);
        if (!tracker) {
          if (status !== 'started' && status !== 'progress' && !reusedCheckpoint) break;
          tracker = {
            owner,
            blobId,
            namespace,
            bytes,
            index: Number(data.index ?? 0),
            total: Number(data.total ?? 0),
            steps: {},
          };
          this.activeBlobs.set(key, tracker);
        } else {
          if (namespace && !tracker.namespace) tracker.namespace = namespace;
          if (bytes !== undefined) tracker.bytes = bytes;
        }
        tracker.currentStep = step;
        if (status === 'started') {
          tracker.currentDetail = detail;
          tracker.stepStartedAtMs = Date.now();
          tracker.steps[step] = { status: 'started', ...(reusedCheckpoint ? { reusedCheckpoint: true } : {}) };
        } else if (status === 'progress') {
          if (detail) tracker.currentDetail = detail;
        } else {
          tracker.currentDetail = undefined;
          tracker.steps[step] = {
            status,
            durationMs: typeof data.durationMs === 'number' ? data.durationMs : undefined,
            ...(reusedCheckpoint ? { reusedCheckpoint: true } : {}),
          };
        }
        if (status === 'started' || status === 'progress') {
          this.ensureSpinnerTimer();
          if (this.animateSpinner) {
            this.redrawSpinner();
          } else if (status === 'started') {
            const nsPart = tracker.namespace ? ` (${tracker.namespace})` : '';
            const sizePart = tracker.bytes ? ` [${formatByteSize(tracker.bytes)}]` : '';
            const detailSuffix = detail ? `: ${detail}` : '...';
            clack.log.info(
              this.scrub(
                `[..] Blob [${tracker.index}/${tracker.total}] acct ${shortIdentifier(owner, 6, 4)} · ${shortIdentifier(blobId)}${nsPart}${sizePart} · ${STEP_LABELS[step]}${detailSuffix}`,
              ),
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
            `[OK] Migrated ${shortIdentifier(String(data.oldObjectId ?? ''))} -> ${shortIdentifier(String(data.newObjectId ?? ''))} ` +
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
            this.scrub(`[-] Skipped (${String(data.reason ?? 'unknown')}): ${String(data.error ?? '')}`),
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
          clack.log.error(
            this.scrub(`❌ [ERR] ${event}: ${String(data.error ?? '')}`),
            {
              output: this.clackOutput,
              spacing: 0,
            },
          );
        });
        break;
      }

      case 'reconciled': {
        this.withPausedSpinner(() => {
          clack.log.success(
            `🩹 [OK] Reconciled ${String(data.phase ?? '')} tx ${shortIdentifier(String(data.digest ?? ''))}`,
            { output: this.clackOutput, spacing: 0 },
          );
        });
        break;
      }

      case 'shutdown_signal_received': {
        this.withPausedSpinner(() => {
          clack.log.warn(
            `⚠️ [!] ${String(data.signal ?? 'SIGNAL')} received — draining in-flight transactions and printing summary...`,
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
      const dur = entry.reusedCheckpoint
        ? ' cached'
        : entry.durationMs !== undefined
          ? ` ${formatDurationMs(entry.durationMs)}`
          : '';
      parts.push(`${STEP_LABELS[step]} ${mark}${dur}`);
    }
    return parts.join(' | ');
  }

  renderPlanSummary(plan: PlanSummary): void {
    this.appendLogLines(`PLAN_SUMMARY: ${this.serializeScrubbedJson(plan)}`);
    if (this.format === 'json') {
      this.writeJsonLine(plan);
      return;
    }

    this.close();
    this.ensureIntro();
    clack.log.step(this.paint(['bold', 'cyan'], `📊 ${this.rule('═', 'RENEWAL PLAN SUMMARY')}`), {
      output: this.clackOutput,
      spacing: 1,
    });
    clack.log.message(
      this.renderScrubbedTable(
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
        this.renderScrubbedTable(
          `Skips (${plan.skipsTotal} total)`,
          ['Reason', 'Count'],
          skipEntries.map(([reason, count]) => [reason, String(count)]),
        ),
        { output: this.clackOutput, spacing: 1 },
      );
    }
    if (this.logPath) {
      clack.note(`Full log: ${this.scrub(this.logPath)}`, 'Artifacts', { output: this.clackOutput });
    }
    clack.outro(this.paint('green', '✅ Read-only plan complete'), { output: this.clackOutput });
  }

  renderLogArtifactNote(title = 'Log Artifact'): void {
    const activeLogPath = this.activeLogPath;
    if (this.format !== 'pretty' || !activeLogPath) return;
    try {
      this.ensureIntro();
      this.withPausedSpinner(() => {
        const currentLogPath = this.activeLogPath;
        if (!currentLogPath) return;
        clack.note(`Full log saved to: ${this.scrub(currentLogPath)}`, this.scrub(title), {
          output: this.clackOutput,
        });
      });
    } catch {
      // Ignore broken output stream when emitting best-effort log note.
    }
  }

  renderCancelled(options: {
    title: string;
    reason: string;
    summaryLines?: string[];
    retryLabel?: string;
    retryCommand?: string;
  }): void {
    const lines = (options.summaryLines ?? []).filter((l) => l.trim().length > 0);
    // Persist the cancellation line to disk BEFORE closing/writing to stdout so EPIPE cannot lose it.
    this.appendLogLines(
      `CANCELLED [${options.title}]: ${options.reason}${lines.length > 0 ? ` · ${lines.join(' · ')}` : ''}`,
    );
    try {
      this.close();
    } catch {
      // Ignore broken output stream while clearing spinner/stderr teardown.
    }
    try {
      if (this.format === 'json') {
        const activeLogPath = this.activeLogPath;
        this.writeJsonLine({
          at: new Date().toISOString(),
          event: 'cancelled',
          title: options.title,
          reason: options.reason,
          ...(activeLogPath ? { logPath: activeLogPath } : {}),
        });
        return;
      }
      this.ensureIntro();
      const noteLines = lines.map((l) => this.scrub(l));
      const activeLogPath = this.activeLogPath;
      if (activeLogPath) {
        noteLines.push(`Full log saved to: ${this.scrub(activeLogPath)}`);
      }
      if (noteLines.length > 0) {
        clack.note(noteLines.join('\n'), 'Cancelled Summary', { output: this.clackOutput });
      }
      clack.cancel(`⚠️ ${this.scrub(options.title)}`, { output: this.clackOutput });
      if (options.retryCommand) {
        this.writeCopyableCommands([
          { label: options.retryLabel ?? 'Retry command:', command: options.retryCommand },
        ]);
      }
    } catch {
      // Preserve caller control flow on broken stdout (e.g. EPIPE).
    }
  }

  renderRunSummary(
    snapshot: RunSummarySnapshot,
    options: { reportPath?: string; stoppedMidway?: boolean; resumeCommand?: string } = {},
  ): void {
    this.appendLogLines(`RUN_SUMMARY: ${this.serializeScrubbedJson(snapshot)}`);
    this.close();
    if (this.format === 'json') {
      this.writeJsonLine({ at: new Date().toISOString(), event: 'run_summary', ...snapshot });
      return;
    }

    this.ensureIntro();
    const auditFailed = snapshot.audit ? !snapshot.audit.passed : false;
    const isPureAuditFailure =
      auditFailed &&
      !hasIncompleteRunWork(snapshot) &&
      Boolean(snapshot.audit && (snapshot.audit.dbFailures > 0 || snapshot.audit.chainFailures > 0));
    const stoppedMidway = Boolean(options.stoppedMidway) && !isPureAuditFailure;
    const outcome = stoppedMidway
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
        this.scrub(snapshot.lastError).replace(/\s+/g, ' ').slice(0, 120),
      ]);
    }

    const headerStyle: Parameters<typeof styleText>[0] = stoppedMidway
      ? ['bold', 'yellow']
      : outcome === 'FAILED'
        ? ['bold', 'red']
        : outcome === 'RUNNING'
          ? ['bold', 'cyan']
          : ['bold', 'green'];
    const headerIcon = stoppedMidway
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
    clack.log.message(this.renderScrubbedTable('Run Overview', ['Metric', 'Value'], overviewRows), {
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
    clack.log.message(this.renderScrubbedTable('Phase Timings', ['Phase', 'Items', 'Duration'], phaseRows), {
      output: this.clackOutput,
      spacing: 1,
    });

    const skipEntries = Object.entries(snapshot.skipsByReason);
    if (skipEntries.length > 0) {
      clack.log.message(
        this.renderScrubbedTable(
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
      this.renderScrubbedTable('Writer Cost Summary', ['Writer', 'Reg', 'Cert', 'Fail', 'SUI', 'WAL'], writerRows),
      { output: this.clackOutput, spacing: 1 },
    );

    if (snapshot.audit) {
      clack.log.message(
        this.renderScrubbedTable(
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
      notes.push(`Report: ${this.scrub(options.reportPath)}`);
    }
    if (this.logPath) {
      notes.push(`Full log: ${this.scrub(this.logPath)}`);
    }
    if (stoppedMidway && !options.resumeCommand) {
      notes.push(`Resume: re-run with --run-id ${snapshot.runId} (without --new-run) to finish remaining items cleanly.`);
    }
    if (notes.length > 0) {
      clack.note(notes.join('\n'), stoppedMidway && !options.resumeCommand ? 'Next Steps' : 'Artifacts', {
        output: this.clackOutput,
      });
    }

    if (stoppedMidway) {
      clack.cancel(`⚠️ Run stopped (${outcome})`, { output: this.clackOutput });
    } else if (outcome === 'FAILED') {
      clack.cancel(`❌ Run failed (${outcome})`, { output: this.clackOutput });
    } else if (outcome === 'RUNNING') {
      clack.outro(this.paint('cyan', `Run in progress (${outcome})`), { output: this.clackOutput });
    } else {
      clack.outro(this.paint('green', `✅ Run finished (${outcome})`), { output: this.clackOutput });
    }
    if (stoppedMidway && options.resumeCommand) {
      this.writeCopyableCommands([
        { label: 'Resume / retry command:', command: options.resumeCommand },
      ]);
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
  title?: string;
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
  retryCommand?: string;
  cleanupCommand?: string;
}

/**
 * Interactive & non-interactive pretty-print terminal presenter for `e2e` mode backed by
 * `@clack/prompts`. Every message is simultaneously scrubbed and appended to `e2e-<runTag>.log`.
 */
const MAX_SUMMARY_DIAGNOSTIC_ROWS = 20;

export class E2eTerminalUi {
  private readonly stream: OutputStreamLike;
  private readonly clackOutput: Writable;
  private readonly animateSpinner: boolean;
  private readonly useColor: boolean;
  private logPath: string | null = null;
  private logDisabled = false;
  private logWarningEmitted = false;
  private readonly scrub: (text: string) => string;
  private spinnerTimer: NodeJS.Timeout | null = null;
  private spinnerFrame = 0;
  private spinnerRenderedLines = 0;
  private activeSpinner: { label: string; detail: string; lines: string[]; startedAtMs: number } | null = null;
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

    try {
      mkdirSync(path.dirname(options.logPath), { recursive: true, mode: 0o700 });
      const header = options.runHeader ?? `MemWal E2E Live run started at ${new Date().toISOString()}`;
      const clean = this.scrub(stripVTControlCharacters(header));
      const stamped = clean
        .split('\n')
        .map((line) => `[${new Date().toISOString()}] ${line}`)
        .join('\n');
      appendFileSync(options.logPath, `${stamped}\n`, { mode: 0o600 });
      this.logPath = options.logPath;
    } catch (error) {
      this.handleLogWriteError(options.logPath, error);
    }

    const backingStream = this.stream;
    const teeStream: OutputStreamLike = {
      get isTTY() {
        return backingStream.isTTY;
      },
      get columns() {
        return normalizePositiveColumns(backingStream.columns);
      },
      write: (chunk: string) => {
        this.writeOutput(chunk);
        return true;
      },
    };
    this.clackOutput = toClackWritable(teeStream);

    if (!options.stream && Boolean(process.stderr.isTTY)) {
      this.detachStderr = attachStderrInterceptor((kind, line) => {
        this.handleCapturedStderrLine(kind, line);
      });
    }
  }

  private get activeLogPath(): string | null {
    return this.logPath && !this.logDisabled ? this.logPath : null;
  }

  private handleLogWriteError(targetPath: string, error: unknown): void {
    this.logDisabled = true;
    this.logPath = null;
    if (this.logWarningEmitted) return;
    this.logWarningEmitted = true;
    try {
      const reason = error instanceof Error ? error.message : String(error);
      const msg = this.scrub(`Log file disabled (${targetPath}): ${reason}`);
      this.clearSpinnerLine();
      this.stream.write(`\n⚠️ Warning: ${msg}\n`);
    } catch {
      // Ignore broken output stream while warning about log-file write failure.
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

  private get terminalColumns(): number {
    return normalizePositiveColumns(this.stream.columns) ?? 80;
  }

  private get width(): number {
    return Math.max(20, Math.min(96, this.terminalColumns - 6));
  }

  private get spinnerMaxColumns(): number {
    return Math.max(1, this.terminalColumns - 1);
  }

  private get tableMaxWidth(): number {
    return Math.min(DEFAULT_TABLE_MAX_WIDTH, Math.max(20, this.terminalColumns - 4));
  }

  private paint(format: Parameters<typeof styleText>[0], text: string): string {
    return this.useColor ? styleText(format, text) : text;
  }

  private writeOutput(chunk: string): void {
    const clean = this.scrub(chunk);
    this.stream.write(clean);
    this.appendLogRaw(clean);
  }

  private renderScrubbedTable(title: string, headers: string[], rows: string[][]): string {
    return renderTable(
      this.scrub(title),
      headers.map((h) => this.scrub(h)),
      rows.map((row) => row.map((cell) => this.scrub(cell))),
      this.tableMaxWidth,
    );
  }

  private appendLogRaw(raw: string): void {
    if (!this.logPath || this.logDisabled) return;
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
      try {
        appendFileSync(this.logPath, `${stamped}\n`, { mode: 0o600 });
      } catch (error) {
        this.handleLogWriteError(this.logPath, error);
      }
    }
  }

  appendLogLines(text: string): void {
    if (!this.logPath || this.logDisabled) return;
    const clean = this.scrub(stripVTControlCharacters(text));
    const stamped = clean
      .split('\n')
      .map((line) => `[${new Date().toISOString()}] ${line}`)
      .join('\n');
    try {
      appendFileSync(this.logPath, `${stamped}\n`, { mode: 0o600 });
    } catch (error) {
      this.handleLogWriteError(this.logPath, error);
    }
  }

  private clearSpinnerLine(): void {
    if (!this.animateSpinner || this.spinnerRenderedLines <= 0) return;
    const rendered = this.spinnerRenderedLines;
    this.spinnerRenderedLines = 0;
    this.stream.write(formatSpinnerClearSequence(rendered));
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
    const maxCols = this.spinnerMaxColumns;
    const rendered = [
      formatClippedSpinnerLine(rawFrame, this.scrub(body), maxCols, (f) => this.paint('magenta', f)),
      ...this.activeSpinner.lines
        .filter((l) => l.trim().length > 0)
        .slice(0, MAX_SPINNER_DETAIL_ROWS)
        .map((line) => formatClippedDetailLine(this.scrub(line), maxCols, (t) => this.paint('dim', t))),
    ];
    const clearSeq =
      this.spinnerRenderedLines > 0
        ? formatSpinnerClearSequence(this.spinnerRenderedLines)
        : '\r\x1b[2K';
    this.stream.write(`${clearSeq}${rendered.join('\n')}`);
    this.spinnerRenderedLines = rendered.length;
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
    const detach = this.detachStderr;
    this.detachStderr = null;
    try {
      detach?.();
    } catch {
      // Ignore broken output stream while flushing stderr on teardown.
    } finally {
      try {
        this.stopSpinner();
      } catch {
        // Ignore broken output stream (e.g. EPIPE) while clearing spinner line.
      }
    }
  }

  intro(params: {
    title?: string;
    runTag: string;
    phase: string;
    owners: string[];
    serverUrl: string;
    stateDir: string;
    logPath: string;
    reviewTable?: string;
  }): void {
    const introTitle = this.scrub(
      params.title ?? `🚀 MemWal E2E Live · phase=${params.phase} · tag=${params.runTag}`,
    );
    clack.intro(this.paint(['bold', 'cyan'], introTitle), {
      output: this.clackOutput,
    });
    if (params.reviewTable) {
      clack.log.message(this.scrub(params.reviewTable), {
        output: this.clackOutput,
        spacing: 1,
      });
      return;
    }
    const metaLines = [
      `Relayer:   ${params.serverUrl}`,
      `Owner(s):  ${params.owners.map((o) => shortIdentifier(o, 10, 6)).join(', ')}`,
      `State:     ${params.stateDir}`,
    ];
    if (this.activeLogPath) {
      metaLines.push(`Log file:  ${this.activeLogPath}`);
    }
    const meta = this.scrub(metaLines.join('\n'));
    clack.note(meta, 'Run Configuration', { output: this.clackOutput });
  }

  private writeCopyableCommands(commands: CopyableCommand[]): void {
    const items = commands.filter((c) => c.command.trim().length > 0);
    if (items.length === 0) return;
    const blocks = items.map((item) => {
      const label = this.paint('dim', this.scrub(item.label));
      const cmd = this.scrub(item.command.trim());
      return `\n${label}\n${cmd}\n`;
    });
    this.writeOutput(blocks.join(''));
  }

  renderInterruptBanner(options: InterruptBannerOptions): void {
    const commands = collectInterruptCommands(options);
    this.withPausedSpinner(() => {
      clack.note(
        this.scrub(formatInterruptBannerBody(options)),
        this.scrub(options.title ?? '🛡️ Safe to Interrupt Anytime'),
        { output: this.clackOutput },
      );
      this.writeCopyableCommands(commands);
    });
  }

  startPhase(emoji: string, label: string, detail = '', detailLines: string[] = []): void {
    this.stopSpinner();
    const header = this.scrub(emoji ? `${emoji} ${label}` : label);
    clack.log.step(this.paint(['bold', 'cyan'], header), {
      output: this.clackOutput,
      spacing: 1,
    });
    this.activeSpinner = { label, detail, lines: [...detailLines], startedAtMs: Date.now() };
    if (this.animateSpinner) {
      this.ensureSpinnerTimer();
    } else {
      const suffix = detail ? ` — ${detail}` : '';
      clack.log.info(this.scrub(`${label}${suffix}`), { output: this.clackOutput, spacing: 0 });
    }
  }

  updateSpinner(detail: string, detailLines?: string[]): void {
    if (!this.activeSpinner) return;
    this.activeSpinner.detail = detail;
    if (detailLines !== undefined) {
      this.activeSpinner.lines = [...detailLines];
    }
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

  completePhase(_emoji: string, label: string, detail?: string): void {
    const elapsedMs = this.activeSpinner ? Date.now() - this.activeSpinner.startedAtMs : undefined;
    this.stopSpinner();
    const parts = [this.paint('green', this.scrub(label))];
    if (detail) parts.push(`— ${this.scrub(detail)}`);
    if (elapsedMs !== undefined) parts.push(this.paint('dim', `(${formatDurationMs(elapsedMs)})`));
    clack.log.success(parts.join(' '), { output: this.clackOutput, spacing: 0 });
  }

  failPhase(label: string, errorMessage: string): void {
    const elapsedMs = this.activeSpinner ? Date.now() - this.activeSpinner.startedAtMs : undefined;
    this.stopSpinner();
    const cleanLabel = this.scrub(label);
    const cleanErr = this.scrub(errorMessage);
    this.errors.push(`${cleanLabel}: ${cleanErr}`);
    const timing = elapsedMs !== undefined ? ` (${formatDurationMs(elapsedMs)})` : '';
    clack.log.error(this.paint('red', `❌ ${cleanLabel} failed${timing}: ${cleanErr}`), {
      output: this.clackOutput,
      spacing: 1,
    });
  }

  renderSummary(summary: E2eRunSummary): void {
    if (this.summaryRendered) return;
    this.summaryRendered = true;
    this.close();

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

    const summaryLabel = this.scrub(summary.title ?? 'E2E SUMMARY');
    const ruleTitle = `══ ${summaryLabel} (${summary.outcome}) `;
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
    ];
    if (this.activeLogPath) {
      overviewRows.push(['Saved Log', this.activeLogPath]);
    }
    if (summary.errorMessage) {
      overviewRows.push(['Failure Reason', this.scrub(summary.errorMessage).replace(/\s+/g, ' ').slice(0, 120)]);
    }

    clack.log.message(this.renderScrubbedTable('Run Overview', ['Metric', 'Value'], overviewRows), {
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
      clack.log.message(
        this.renderScrubbedTable('Phase Results', ['Phase', 'Status', 'Duration', 'Details'], phaseRows),
        {
          output: this.clackOutput,
          spacing: 1,
        },
      );
    }

    if (this.warnings.length > 0) {
      const shownWarnings = this.warnings
        .slice(0, MAX_SUMMARY_DIAGNOSTIC_ROWS)
        .map((w, i) => [String(i + 1), this.scrub(w).replace(/\s+/g, ' ').slice(0, 120)]);
      if (this.warnings.length > MAX_SUMMARY_DIAGNOSTIC_ROWS) {
        shownWarnings.push([
          '...',
          `${this.warnings.length - MAX_SUMMARY_DIAGNOSTIC_ROWS} more warning(s) omitted (see full log)`,
        ]);
      }
      clack.log.message(
        this.renderScrubbedTable(`⚠️ Warnings (${this.warnings.length})`, ['#', 'Warning'], shownWarnings),
        { output: this.clackOutput, spacing: 1 },
      );
    }

    if (this.errors.length > 0) {
      const shownErrors = this.errors
        .slice(0, MAX_SUMMARY_DIAGNOSTIC_ROWS)
        .map((e, i) => [String(i + 1), this.scrub(e).replace(/\s+/g, ' ').slice(0, 120)]);
      if (this.errors.length > MAX_SUMMARY_DIAGNOSTIC_ROWS) {
        shownErrors.push([
          '...',
          `${this.errors.length - MAX_SUMMARY_DIAGNOSTIC_ROWS} more error(s) omitted (see full log)`,
        ]);
      }
      clack.log.message(
        this.renderScrubbedTable(`❌ Errors (${this.errors.length})`, ['#', 'Error'], shownErrors),
        { output: this.clackOutput, spacing: 1 },
      );
    }

    const footerCommands: CopyableCommand[] = [];
    if (summary.outcome !== 'PASSED' && summary.retryCommand) {
      footerCommands.push({ label: 'Retry / resume command:', command: summary.retryCommand });
    }
    if (summary.outcome !== 'PASSED' && summary.cleanupCommand) {
      footerCommands.push({ label: 'Cleanup test namespaces:', command: summary.cleanupCommand });
    }
    const footerLogPath = this.activeLogPath;
    if (footerLogPath) {
      clack.note(`Full log saved to: ${this.scrub(footerLogPath)}`, 'Log Artifact', {
        output: this.clackOutput,
      });
    }

    if (summary.outcome === 'PASSED') {
      clack.outro(this.paint('green', `✅ All checks passed in ${formatDurationMs(summary.durationMs)}`), {
        output: this.clackOutput,
      });
    } else {
      const cancelLogPath = this.activeLogPath;
      const inspectSuffix = cancelLogPath ? ` — inspect ${this.scrub(cancelLogPath)}` : '';
      clack.cancel(
        `❌ ${summaryLabel} ${summary.outcome.toLowerCase()} after ${formatDurationMs(summary.durationMs)}${inspectSuffix}`,
        { output: this.clackOutput },
      );
    }
    if (footerCommands.length > 0) {
      this.writeCopyableCommands(footerCommands);
    }
  }
}
