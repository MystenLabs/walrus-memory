import { createHash } from 'node:crypto';
import { normalizeSuiAddressStrict } from '@memwal/tools-shared/network';
import type { ReplayWindowOptions, ValidatedWindow } from './types.js';

const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const ISO_TS_RE =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$/;
const JOB_ID_RE = /^[0-9a-fA-F-]{8,64}$/;
const APALIS_ID_RE = /^[0-9A-Za-z._:-]{1,128}$/;
const SAFE_TAG_RE = /^[a-zA-Z0-9._:-]{1,64}$/;

export function sqlLiteral(value: string | number | null | undefined): string {
  if (value === null || value === undefined) return 'NULL';
  return `'${String(value).replaceAll("'", "''")}'`;
}

export function assertIsoTimestamp(value: unknown, label: string): string {
  if (typeof value !== 'string' || !ISO_TS_RE.test(value)) {
    throw new Error(`Invalid ISO-8601 timestamp for ${label}: ${String(value)}`);
  }
  return value;
}

export function assertJobId(id: unknown): string {
  if (typeof id !== 'string' || !JOB_ID_RE.test(id)) {
    throw new Error(`Invalid remember_job_id: ${String(id)}`);
  }
  return id;
}

export function assertApalisId(id: unknown): string {
  if (typeof id !== 'string' || !APALIS_ID_RE.test(id)) {
    throw new Error(`Invalid apalis job id: ${String(id)}`);
  }
  return id;
}

export function assertSafeTag(tag: unknown): string {
  if (typeof tag !== 'string' || !SAFE_TAG_RE.test(tag)) {
    throw new Error(`Invalid replay tag (expected [a-zA-Z0-9._:-]{1,64}): ${String(tag)}`);
  }
  return tag;
}

export function assertErrorSubstring(value: unknown): string {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new Error('--error-substring must be a non-empty literal substring');
  }
  return value;
}

export function assertPositiveInt(value: unknown, label: string): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 1) {
    throw new Error(`${label} must be a positive integer, got ${String(value)}`);
  }
  return value;
}

export function assertSuiAddr(value: unknown, label: string): string {
  if (typeof value !== 'string') {
    throw new Error(`Invalid Sui address for ${label}: ${String(value)}`);
  }
  try {
    return normalizeSuiAddressStrict(value);
  } catch {
    throw new Error(`Invalid Sui address for ${label}: ${value}`);
  }
}

/**
 * Canonicalize a PostgreSQL text expression holding a Sui address to the same
 * 66-char lowercase zero-padded `0x...` form produced by `normalizeSuiAddressStrict`.
 */
export function sqlNormalizeSuiAddr(expr: string): string {
  return `CASE WHEN (${expr}) ~ '^0x[0-9a-fA-F]{1,64}$' THEN '0x' || lpad(lower(substring((${expr}) FROM 3)), 64, '0') ELSE lower(COALESCE(${expr}, '')) END`;
}

export function sqlTextArray(
  values: readonly string[] | undefined,
  validator: (value: unknown, label: string) => string,
  label: string,
): string | null {
  if (!values || values.length === 0) return null;
  const cleaned = [...new Set(values.map((v) => validator(v, label)))];
  return `ARRAY[${cleaned.map(sqlLiteral).join(', ')}]::text[]`;
}

export function validateWindow(opts: ReplayWindowOptions): ValidatedWindow {
  const createdFrom = assertIsoTimestamp(opts.createdFrom, 'createdFrom');
  const createdTo = assertIsoTimestamp(opts.createdTo, 'createdTo');
  const killedFrom = assertIsoTimestamp(opts.killedFrom ?? createdFrom, 'killedFrom');
  const killedTo = assertIsoTimestamp(opts.killedTo ?? createdTo, 'killedTo');
  return { createdFrom, createdTo, killedFrom, killedTo };
}

/**
 * Deterministic 128-bit Crockford Base32 ULID matching
 * `deterministic_bulk_wallet_task_id` in services/server/src/jobs.rs.
 */
export function deterministicReplayUlid(tag: string, rememberJobId: string): string {
  assertSafeTag(tag);
  assertJobId(rememberJobId);
  const digest = createHash('sha256')
    .update('memwal:replay-task-id:v1\0')
    .update(tag)
    .update('\0')
    .update(rememberJobId)
    .digest();
  let val = 0n;
  for (let i = 0; i < 16; i += 1) {
    val = (val << 8n) | BigInt(digest[i]);
  }
  const chars = new Array<string>(26);
  for (let i = 25; i >= 0; i -= 1) {
    chars[i] = CROCKFORD[Number(val & 31n)];
    val >>= 5n;
  }
  return chars.join('');
}
