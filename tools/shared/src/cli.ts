import path from 'node:path';
import type { parseArgs } from 'node:util';

export interface CliOptionDef {
  name: string;
  type: 'string' | 'boolean';
  multiple?: boolean;
  short?: string;
  default?: string | boolean;
  valueHint?: string;
  description: string;
}

export interface CliOptionGroup {
  title: string;
  options: readonly CliOptionDef[];
}

export interface CliModeSpec<M extends string = string> {
  id: M;
  emoji: string;
  title: string;
  summary: string;
  description: string;
  usage: string;
  envNotes: readonly string[];
  interruptNote: string;
  optionGroups: readonly CliOptionGroup[];
}

export type ParseArgsOptionsConfig = NonNullable<Parameters<typeof parseArgs>[0]>['options'];

/** Derive the exact `node:util` `parseArgs` schema for a CLI mode from its grouped option spec. */
export function buildParseArgsOptions<M extends string>(
  spec: CliModeSpec<M>,
): NonNullable<ParseArgsOptionsConfig> {
  const options: NonNullable<ParseArgsOptionsConfig> = {};
  for (const group of spec.optionGroups) {
    for (const opt of group.options) {
      const entry: Record<string, unknown> = { type: opt.type };
      if (opt.multiple) entry.multiple = true;
      if (opt.short) entry.short = opt.short;
      if (opt.default !== undefined) entry.default = opt.default;
      options[opt.name] = entry as unknown as NonNullable<ParseArgsOptionsConfig>[string];
    }
  }
  return options;
}

export interface FormatMainUsageOptions {
  localBinPrefix?: string;
  localDirHint?: string;
  interactiveHint?: string;
  modeColumnWidth?: number;
}

export function formatMainUsage<M extends string>(
  binPrefix: string,
  modes: readonly M[],
  specs: Readonly<Record<M, CliModeSpec<M>>>,
  options: FormatMainUsageOptions = {},
): string {
  const padWidth = options.modeColumnWidth ?? 16;
  const modeLines = modes.map((id) => {
    const spec = specs[id];
    return `  ${id.padEnd(padWidth)} ${spec.summary}`;
  });
  const usageLines = [`Usage: ${binPrefix} -- [mode] [options]`];
  if (options.localBinPrefix) {
    const dirHint = options.localDirHint ? `  (${options.localDirHint})` : '';
    usageLines.push(`   or: ${options.localBinPrefix} -- [mode] [options]${dirHint}`);
  }
  const interactiveLines = options.interactiveHint
    ? options.interactiveHint.split('\n').map((line) => `  ${line}`)
    : [
        `  Run \`${binPrefix}\` on a TTY to select a mode first,`,
        '  read what that mode does, and review/enter only the options relevant to that mode.',
      ];

  return [
    ...usageLines,
    '',
    'Interactive mode:',
    ...interactiveLines,
    '',
    'Modes:',
    ...modeLines,
    '',
    'Mode-specific grouped options:',
    `  ${binPrefix} -- <mode> --help`,
  ].join('\n');
}

export function formatModeUsage<M extends string>(
  spec: CliModeSpec<M>,
  binPrefix?: string,
): string {
  const usageLine =
    binPrefix && !spec.usage.startsWith(binPrefix)
      ? `${binPrefix} -- ${spec.usage}`
      : spec.usage;
  const lines: string[] = [
    `Usage: ${usageLine}`,
    '',
    `${spec.emoji} ${spec.title} — ${spec.summary}`,
    '',
    `Interrupt & Resume: ${spec.interruptNote}`,
  ];

  if (spec.envNotes.length > 0) {
    lines.push('', 'Environment:');
    for (const note of spec.envNotes) {
      lines.push(`  ${note}`);
    }
  }

  for (const group of spec.optionGroups) {
    lines.push('', `${group.title}:`);
    for (const opt of group.options) {
      const shortPart = opt.short ? `-${opt.short}, ` : '    ';
      const valPart = opt.valueHint ? ` ${opt.valueHint}` : '';
      const flagLabel = `${shortPart}--${opt.name}${valPart}`;
      lines.push(`  ${flagLabel.padEnd(36)} ${opt.description}`);
    }
  }

  return lines.join('\n');
}

export function parsePositiveInt(
  raw: string | undefined,
  fallback: number,
  label: string,
  max: number,
): number {
  if (raw === undefined) return fallback;
  const trimmed = raw.trim();
  if (!trimmed || !/^\d+$/.test(trimmed)) {
    throw new Error(`${label} must be an integer between 1 and ${max}, got ${JSON.stringify(raw)}`);
  }
  const n = Number(trimmed);
  if (!Number.isInteger(n) || n < 1 || n > max) {
    throw new Error(`${label} must be an integer between 1 and ${max}, got ${JSON.stringify(raw)}`);
  }
  return n;
}

export function parseOptionalNonNegInt(raw: string | undefined, label: string): number | null {
  if (raw === undefined) return null;
  const trimmed = raw.trim();
  if (!trimmed || !/^\d+$/.test(trimmed)) {
    throw new Error(`${label} must be a non-negative integer, got ${JSON.stringify(raw)}`);
  }
  const n = Number(trimmed);
  if (!Number.isInteger(n) || n < 0) {
    throw new Error(`${label} must be a non-negative integer, got ${JSON.stringify(raw)}`);
  }
  return n;
}

export const DEFAULT_SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

export function validateSafeId(
  raw: string,
  label: string,
  pattern: RegExp = DEFAULT_SAFE_ID_RE,
): string {
  const trimmed = raw.trim();
  if (!trimmed || !pattern.test(trimmed) || trimmed === '.' || trimmed === '..' || trimmed.includes('..')) {
    throw new Error(
      `${label} must match ${pattern} without ".." or path separators, got ${JSON.stringify(raw)}`,
    );
  }
  return trimmed;
}

export function shellQuote(arg: string): string {
  if (arg.length > 0 && /^[A-Za-z0-9_./:@%+=,-]+$/.test(arg)) return arg;
  return `'${arg.replace(/'/g, "'\\''")}'`;
}

export function isSameResolvedPath(a: string, b?: string): boolean {
  return Boolean(b && path.resolve(a) === path.resolve(b));
}
