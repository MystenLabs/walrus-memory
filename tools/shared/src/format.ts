import { stripVTControlCharacters } from 'node:util';

export type OutputFormat = 'auto' | 'pretty' | 'json';
export type ResolvedOutputFormat = 'pretty' | 'json';

export interface OutputStreamLike {
  write(chunk: string): boolean | void;
  isTTY?: boolean;
  columns?: number;
}

export const DEFAULT_TABLE_MAX_WIDTH = 120;

const GRAPHEME_SEGMENTER = new Intl.Segmenter('en', { granularity: 'grapheme' });
const ZERO_WIDTH_CLUSTER_RE = /^[\p{Cc}\p{Cf}\p{Mn}\p{Me}\p{Default_Ignorable_Code_Point}]+$/u;
const EMOJI_PRESENTATION_RE = /\p{Emoji_Presentation}/u;
const REGIONAL_INDICATOR_RE = /\p{Regional_Indicator}/u;
const SOFT_BREAK_CHARS = new Set([' ', '/', ',', '·', '-']);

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

export function formatByteSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${Math.round(bytes)} B`;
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
  return [
    ...titleLines,
    border('┌', '┬', '┐'),
    ...renderRowLines(normalizedHeaders),
    border('├', '┼', '┤'),
    ...normalizedRows.flatMap(renderRowLines),
    border('└', '┴', '┘'),
  ].join('\n');
}
