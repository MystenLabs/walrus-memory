import { appendFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { Writable } from 'node:stream';
import { stripVTControlCharacters, styleText } from 'node:util';
import * as clack from '@clack/prompts';
import type { PlanSummary, ScanProgressUpdate } from './cohort.js';
import type { BlobStepName, ReconcileProgressUpdate } from './renew.js';
import { jsonStable, type RunMode } from './store.js';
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

export const DEFAULT_TABLE_MAX_WIDTH = 120;

const WIDE_DINGBAT_CODEPOINTS = new Set([
  0x2705, // ✅
  0x2728, // ✨
  0x274c, // ❌
  0x274e, // ❎
  0x2753, // ❓
  0x2754, // ❔
  0x2755, // ❕
  0x2757, // ❗
  0x2795, // ➕
  0x2796, // ➖
  0x2797, // ➗
  0x27b0, // ➰
  0x27bf, // ➿
]);

function splitGraphemeClusters(text: string): Array<{ cluster: string; width: number }> {
  const clean = stripVTControlCharacters(text);
  const chars = [...clean];
  const out: Array<{ cluster: string; width: number }> = [];
  for (let i = 0; i < chars.length; i++) {
    let cluster = chars[i];
    const cp = cluster.codePointAt(0) ?? 0;
    let hasVs16 = false;
    while (i + 1 < chars.length) {
      const nextCp = chars[i + 1].codePointAt(0) ?? 0;
      if (nextCp === 0xfe0f) {
        hasVs16 = true;
        cluster += chars[++i];
      } else if (nextCp === 0xfe0e || nextCp === 0x200d || (nextCp >= 0x0300 && nextCp <= 0x036f)) {
        cluster += chars[++i];
      } else {
        break;
      }
    }
    let width = 1;
    if (cp === 0xfe0e || cp === 0xfe0f || cp === 0x200d || (cp >= 0x0300 && cp <= 0x036f)) {
      width = 0;
    } else if (
      hasVs16 ||
      cp >= 0x1f300 ||
      WIDE_DINGBAT_CODEPOINTS.has(cp) ||
      cp === 0x23f3 ||
      cp === 0x26a1 ||
      cp === 0x2b50 ||
      (cp >= 0x1100 && cp <= 0x115f) ||
      (cp >= 0x2e80 && cp <= 0xa4cf) ||
      (cp >= 0xac00 && cp <= 0xd7a3) ||
      (cp >= 0xf900 && cp <= 0xfaff) ||
      (cp >= 0xfe10 && cp <= 0xfe6f) ||
      (cp >= 0xff00 && cp <= 0xff60) ||
      (cp >= 0xffe0 && cp <= 0xffe6)
    ) {
      width = 2;
    }
    out.push({ cluster, width });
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

  const widths = headers.map((h, col) => {
    let w = Math.max(1, ...h.split('\n').map((l) => displayWidth(l)));
    for (const r of rows) {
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

  const lines = [
    ...wrapSingleLine(title, effectiveMaxWidth),
    border('┌', '┬', '┐'),
    ...renderRowLines(headers),
    border('├', '┼', '┤'),
    ...rows.flatMap(renderRowLines),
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
  private logPath: string | null = null;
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
  private readonly warnings: string[] = [];
  private readonly errors: string[] = [];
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
    this.scrub = options.scrub ?? ((text) => text);
    this.format = resolveOutputFormat(options.format ?? 'auto', Boolean(this.stream.isTTY));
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
    if (options.logPath) {
      this.setLogPath(options.logPath, options.runHeader);
    }
    if (this.format === 'pretty' && !options.stream) {
      this.detachStderr = attachStderrInterceptor((kind, line) => {
        const clean = this.scrub(line);
        this.ensureIntro();
        if (kind === 'warning') {
          this.warnings.push(clean);
          this.withPausedSpinner(() => {
            clack.log.warn(this.paint('yellow', `⚠️ Warning: ${clean}`), {
              output: this.clackOutput,
              spacing: 1,
            });
          });
        } else {
          this.errors.push(clean);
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

  get currentLogPath(): string | null {
    return this.logPath;
  }

  setLogPath(logPath: string, runHeader?: string): void {
    this.logPath = logPath;
    mkdirSync(path.dirname(logPath), { recursive: true, mode: 0o700 });
    this.appendLogLines(runHeader ?? `MemWal Storage Renewal log started at ${new Date().toISOString()}`);
  }

  private appendLogRaw(raw: string): void {
    if (!this.logPath) return;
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
    if (!this.logPath) return;
    const clean = this.scrub(stripVTControlCharacters(text));
    const stamped = clean
      .split('\n')
      .map((line) => `[${new Date().toISOString()}] ${line}`)
      .join('\n');
    appendFileSync(this.logPath, `${stamped}\n`, { mode: 0o600 });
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
    if (this.animateSpinner && this.spinnerRenderedLines > 0) {
      this.stream.write(formatSpinnerClearSequence(this.spinnerRenderedLines));
      this.spinnerRenderedLines = 0;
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
          `#${b.index}/${b.total || '?'} acct ${shortIdentifier(b.owner, 6, 4)} · blob ${shortIdentifier(b.blobId, 6, 4)}${nsPart}${sizePart} · ${stepPart}${elapsedPart}`,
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
    this.detachStderr?.();
    this.detachStderr = null;
    this.activeStep = null;
    this.scanFormatter = null;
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

  private writeTee(chunk: string): void {
    this.stream.write(chunk);
    this.appendLogRaw(chunk);
  }

  private writeCopyableCommands(commands: CopyableCommand[]): void {
    const items = commands.filter((c) => c.command.trim().length > 0);
    if (items.length === 0) return;
    const blocks = items.map((item) => {
      const label = this.paint('dim', this.scrub(item.label));
      const cmd = this.scrub(item.command.trim());
      return `\n${label}\n${cmd}\n`;
    });
    this.writeTee(blocks.join(''));
  }

  renderInterruptBanner(options: InterruptBannerOptions): void {
    if (this.format !== 'pretty') return;
    this.ensureIntro();
    const commands = collectInterruptCommands(options);
    this.withPausedSpinner(() => {
      clack.note(
        formatInterruptBannerBody(options),
        options.title ?? '🛡️ Safe to Interrupt Anytime',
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
      clack.log.info(`[..] ${label}${suffix}`, { output: this.clackOutput, spacing: 0 });
    }
  }

  updateStep(detail: string, detailLines?: string[]): void {
    if (!this.activeStep) return;
    this.activeStep.detail = detail;
    if (detailLines !== undefined) {
      this.activeStep.detailLines = [...detailLines];
    }
    if (this.animateSpinner) {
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
    const parts = [this.paint('green', `[OK] ${label}`)];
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
    const timing = elapsedMs !== undefined ? ` (${formatDurationMs(elapsedMs)})` : '';
    if (this.format !== 'pretty') {
      this.appendLogLines(`STEP_ERR: ${label}${timing}: ${error}`);
      return;
    }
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
    if (event !== 'blob_step' && event !== 'scan_progress') {
      this.appendLogLines(`EVENT ${event}: ${jsonStable(data)}`);
    }
    if (this.format === 'json') {
      if (event === 'blob_step' || event === 'scan_progress') return;
      this.stream.write(`${jsonStable({ at: new Date().toISOString(), event, ...data })}\n`);
      return;
    }

    this.ensureIntro();
    switch (event) {
      case 'scan_progress': {
        const mode: RunMode = data.mode === 'account' ? 'account' : 'blob';
        const targetCount = typeof data.targetCount === 'number' ? data.targetCount : undefined;
        if (!this.scanFormatter) {
          this.scanFormatter = createScanProgressFormatter(mode, targetCount);
        }
        const formatted = this.scanFormatter(data as unknown as ScanProgressUpdate);
        if (formatted.logLine) {
          this.appendLogLines(formatted.logLine);
        }
        if (this.activeBlobs.size === 0) {
          const stepLabel = 'Scan eligible cohort';
          if (this.activeStep?.label !== stepLabel) {
            this.startStep(stepLabel, formatted.detail, formatted.detailLines);
          } else {
            this.updateStep(formatted.detail, formatted.detailLines);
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
        if (step === 'upload') {
          const objPart = data.objectId ? ` objectId=${String(data.objectId)}` : '';
          const relayPart = data.relay ? ` relay=${String(data.relay)}` : '';
          const bytesPart = bytes !== undefined ? ` bytes=${bytes}` : '';
          const durPart = typeof data.durationMs === 'number' ? ` durationMs=${data.durationMs}` : '';
          const detailPart = detail ? ` detail=${detail}` : '';
          if (reusedCheckpoint) {
            if (status === 'completed') {
              this.appendLogLines(
                `BLOB_UPLOAD_CACHED: owner=${owner} blobId=${blobId} ns=${namespace ?? ''}${bytesPart}${objPart}`,
              );
            }
          } else {
            this.appendLogLines(
              `BLOB_UPLOAD_${status.toUpperCase()}: owner=${owner} blobId=${blobId} ns=${namespace ?? ''}${bytesPart}${objPart}${relayPart}${durPart}${detailPart}`,
            );
          }
        }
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
              `[..] Blob [${tracker.index}/${tracker.total}] acct ${shortIdentifier(owner, 6, 4)} · ${shortIdentifier(blobId)}${nsPart}${sizePart} · ${STEP_LABELS[step]}${detailSuffix}`,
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
            `[-] Skipped (${String(data.reason ?? 'unknown')}): ${String(data.error ?? '')}`,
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
    this.appendLogLines(`PLAN_SUMMARY: ${jsonStable(plan)}`);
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
    if (this.logPath) {
      clack.note(`Full log: ${this.logPath}`, 'Artifacts', { output: this.clackOutput });
    }
    clack.outro(this.paint('green', '✅ Read-only plan complete'), { output: this.clackOutput });
  }

  renderLogArtifactNote(title = 'Log Artifact'): void {
    if (this.format !== 'pretty' || !this.logPath) return;
    this.ensureIntro();
    this.withPausedSpinner(() => {
      clack.note(`Full log saved to: ${this.logPath}`, title, { output: this.clackOutput });
    });
  }

  renderCancelled(options: {
    title: string;
    reason: string;
    summaryLines?: string[];
    retryLabel?: string;
    retryCommand?: string;
  }): void {
    this.close();
    const lines = (options.summaryLines ?? []).filter((l) => l.trim().length > 0);
    this.appendLogLines(
      `CANCELLED [${options.title}]: ${options.reason}${lines.length > 0 ? ` · ${lines.join(' · ')}` : ''}`,
    );
    if (this.format === 'json') {
      this.stream.write(
        `${jsonStable({
          at: new Date().toISOString(),
          event: 'cancelled',
          title: options.title,
          reason: options.reason,
          ...(this.logPath ? { logPath: this.logPath } : {}),
        })}\n`,
      );
      return;
    }
    this.ensureIntro();
    const noteLines = [...lines];
    if (this.logPath) {
      noteLines.push(`Full log saved to: ${this.logPath}`);
    }
    if (noteLines.length > 0) {
      clack.note(noteLines.join('\n'), 'Cancelled Summary', { output: this.clackOutput });
    }
    clack.cancel(`⚠️ ${options.title}`, { output: this.clackOutput });
    if (options.retryCommand) {
      this.writeCopyableCommands([
        { label: options.retryLabel ?? 'Retry command:', command: options.retryCommand },
      ]);
    }
  }

  renderRunSummary(
    snapshot: RunSummarySnapshot,
    options: { reportPath?: string; stoppedMidway?: boolean; resumeCommand?: string } = {},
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
      notes.push(`Report: ${options.reportPath}`);
    }
    if (this.logPath) {
      notes.push(`Full log: ${this.logPath}`);
    }
    if (options.stoppedMidway && !options.resumeCommand) {
      notes.push(`Resume: re-run with --run-id ${snapshot.runId} (without --new-run) to finish remaining items cleanly.`);
    }
    if (notes.length > 0) {
      clack.note(notes.join('\n'), options.stoppedMidway && !options.resumeCommand ? 'Next Steps' : 'Artifacts', {
        output: this.clackOutput,
      });
    }

    if (options.stoppedMidway) {
      clack.cancel(`⚠️ Run stopped (${outcome})`, { output: this.clackOutput });
    } else if (outcome === 'FAILED') {
      clack.cancel(`❌ Run failed (${outcome})`, { output: this.clackOutput });
    } else if (outcome === 'RUNNING') {
      clack.outro(this.paint('cyan', `Run in progress (${outcome})`), { output: this.clackOutput });
    } else {
      clack.outro(this.paint('green', `✅ Run finished (${outcome})`), { output: this.clackOutput });
    }
    if (options.stoppedMidway && options.resumeCommand) {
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
export class E2eTerminalUi {
  private readonly stream: OutputStreamLike;
  private readonly clackOutput: Writable;
  private readonly animateSpinner: boolean;
  private readonly useColor: boolean;
  private readonly logPath: string;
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
    if (this.animateSpinner && this.spinnerRenderedLines > 0) {
      this.stream.write(formatSpinnerClearSequence(this.spinnerRenderedLines));
      this.spinnerRenderedLines = 0;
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
    this.detachStderr?.();
    this.detachStderr = null;
    this.stopSpinner();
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
    const introTitle = params.title ?? `🚀 MemWal E2E Live · phase=${params.phase} · tag=${params.runTag}`;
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
    const meta = [
      `Relayer:   ${params.serverUrl}`,
      `Owner(s):  ${params.owners.map((o) => shortIdentifier(o, 10, 6)).join(', ')}`,
      `State:     ${params.stateDir}`,
      `Log file:  ${params.logPath}`,
    ].join('\n');
    clack.note(meta, 'Run Configuration', { output: this.clackOutput });
  }

  private writeTee(chunk: string): void {
    this.stream.write(chunk);
    this.appendLogRaw(chunk);
  }

  private writeCopyableCommands(commands: CopyableCommand[]): void {
    const items = commands.filter((c) => c.command.trim().length > 0);
    if (items.length === 0) return;
    const blocks = items.map((item) => {
      const label = this.paint('dim', this.scrub(item.label));
      const cmd = this.scrub(item.command.trim());
      return `\n${label}\n${cmd}\n`;
    });
    this.writeTee(blocks.join(''));
  }

  renderInterruptBanner(options: InterruptBannerOptions): void {
    const commands = collectInterruptCommands(options);
    this.withPausedSpinner(() => {
      clack.note(
        this.scrub(formatInterruptBannerBody(options)),
        options.title ?? '🛡️ Safe to Interrupt Anytime',
        { output: this.clackOutput },
      );
      this.writeCopyableCommands(commands);
    });
  }

  startPhase(emoji: string, label: string, detail = '', detailLines: string[] = []): void {
    this.stopSpinner();
    const header = emoji ? `${emoji} ${label}` : label;
    clack.log.step(this.paint(['bold', 'cyan'], header), {
      output: this.clackOutput,
      spacing: 1,
    });
    this.activeSpinner = { label, detail, lines: [...detailLines], startedAtMs: Date.now() };
    if (this.animateSpinner) {
      this.ensureSpinnerTimer();
    } else {
      const suffix = detail ? ` — ${detail}` : '';
      clack.log.info(`${label}${suffix}`, { output: this.clackOutput, spacing: 0 });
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
    const parts = [this.paint('green', label)];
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

    const summaryLabel = summary.title ?? 'E2E SUMMARY';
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

    const footerNotes = [`Full log saved to: ${summary.logPath}`];
    const footerCommands: CopyableCommand[] = [];
    if (summary.outcome !== 'PASSED' && summary.retryCommand) {
      footerCommands.push({ label: 'Retry / resume command:', command: summary.retryCommand });
    }
    if (summary.outcome !== 'PASSED' && summary.cleanupCommand) {
      footerCommands.push({ label: 'Cleanup test namespaces:', command: summary.cleanupCommand });
    }
    clack.note(footerNotes.join('\n'), 'Log Artifact', {
      output: this.clackOutput,
    });

    if (summary.outcome === 'PASSED') {
      clack.outro(this.paint('green', `✅ All checks passed in ${formatDurationMs(summary.durationMs)}`), {
        output: this.clackOutput,
      });
    } else {
      clack.cancel(
        `❌ ${summaryLabel} ${summary.outcome.toLowerCase()} after ${formatDurationMs(summary.durationMs)} — inspect ${summary.logPath}`,
        { output: this.clackOutput },
      );
    }
    if (footerCommands.length > 0) {
      this.writeCopyableCommands(footerCommands);
    }
  }
}
