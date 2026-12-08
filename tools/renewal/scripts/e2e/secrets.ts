import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';

const STRIPPED_CHILD_ENV_KEYS = [
  'MEMWAL_PRIVATE_KEY',
  'MEMWAL_OWNER_BEARER_TOKEN',
  'MEMWAL_DELEGATE_KEY',
] as const;

const SECRET_REGEXES = [
  /suiprivkey1[a-z0-9]+/gi,
  /Bearer\s+[A-Za-z0-9._-]{20,}/g,
  /postgres(?:ql)?:\/\/[^/\s:@]+:[^/\s@]+@/gi,
];

/** Build child env without E2E client secrets (`MEMWAL_PRIVATE_KEY`, `MEMWAL_OWNER_BEARER_TOKEN`). */
export function buildSanitizedChildEnv(
  extra?: NodeJS.ProcessEnv,
  base: NodeJS.ProcessEnv = process.env,
): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...base };
  for (const key of STRIPPED_CHILD_ENV_KEYS) {
    delete env[key];
  }
  if (extra) {
    Object.assign(env, extra);
  }
  return env;
}

/** Extract password tokens (raw + URL-decoded + full URL) from a Postgres connection URL. */
export function extractDatabasePasswordTokens(databaseUrl: string): string[] {
  const tokens = new Set<string>();
  const trimmed = databaseUrl.trim();
  if (!trimmed) return [];
  tokens.add(trimmed);
  try {
    const parsed = new URL(trimmed);
    if (parsed.password) {
      tokens.add(parsed.password);
      try {
        const decoded = decodeURIComponent(parsed.password);
        if (decoded) tokens.add(decoded);
      } catch {
        // Keep raw password token if malformed percent-encoding.
      }
    }
  } catch {
    // Keep full trimmed string only.
  }
  return [...tokens];
}

/** Scrub secret patterns and known sensitive tokens from a log/error string. */
export function scrubSecrets(text: string, forbiddenTokens: string[]): string {
  let out = text;
  for (const rx of SECRET_REGEXES) {
    out = out.replace(rx, '[REDACTED]');
  }
  const sorted = [...new Set(forbiddenTokens.filter((t) => t && t.length >= 4))].sort(
    (a, b) => b.length - a.length,
  );
  for (const token of sorted) {
    out = out.split(token).join('[REDACTED]');
  }
  return out;
}

/**
 * Scan logs, stderr, and output files to prove zero private keys, DB passwords,
 * bearer tokens, or user plaintext sentinels leaked into artifacts or console logs.
 */
export async function assertNoSecretOrPlaintextLeak(
  sources: Array<{ label: string; content?: string; filePath?: string; optional?: boolean }>,
  forbiddenTokens: string[],
): Promise<void> {
  const checks = [...new Set(forbiddenTokens.filter((t) => t && t.length >= 4))];
  for (const src of sources) {
    let body = '';
    if (src.content !== undefined) {
      body = src.content;
    } else if (src.filePath) {
      if (src.optional && !existsSync(src.filePath)) continue;
      body = await readFile(src.filePath, 'utf8');
    }
    for (const rx of SECRET_REGEXES) {
      rx.lastIndex = 0;
      if (rx.test(body)) {
        throw new Error(`Secret pattern ${rx} leaked in ${src.label}`);
      }
    }
    for (const token of checks) {
      if (body.includes(token)) {
        throw new Error(`Sensitive/plaintext token leaked in ${src.label}`);
      }
    }
  }
}
