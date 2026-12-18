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

export const DEFAULT_NON_SECRET_JSON_KEYS: ReadonlySet<string> = new Set([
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

const DEFAULT_SECRET_ENV_KEYS = [
  'MEMWAL_PRIVATE_KEY',
  'MEMWAL_OWNER_BEARER_TOKEN',
  'MEMWAL_DELEGATE_KEY',
  'PGPASSWORD',
] as const;

const DEFAULT_ENDPOINT_ENV_KEYS = [
  'SUI_GRAPHQL_URL',
  'SUI_GRPC_URL',
  'WALRUS_RELAY_URL',
  'WALRUS_AGGREGATOR_URL',
] as const;

const SENSITIVE_QUERY_PARAM_RE =
  /^(?:x[-_])?(?:api[-_]?key|apikey|key|token|access[-_]?token|auth|authorization|bearer|secret|password|passwd|pwd|credential|sig|signature)$/i;

const SENSITIVE_QUERY_SCRUB_RE =
  /([?&](?:x[-_])?(?:api[-_]?key|apikey|key|token|access[-_]?token|auth|authorization|bearer|secret|password|passwd|pwd|credential|sig|signature)=)[^&\s#"'`]+/gi;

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
    const parsed = new URL(rawUrl);
    return parsed.hostname || '[invalid url]';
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

/** Return true if a URL embeds userinfo credentials or sensitive query parameters (e.g. `?api_key=`, `?token=`). */
export function hasUrlCredentials(rawUrl?: string): boolean {
  const trimmed = rawUrl?.trim();
  if (!trimmed) return false;
  try {
    const parsed = new URL(trimmed);
    if (parsed.username || parsed.password) return true;
    for (const [key] of parsed.searchParams) {
      if (SENSITIVE_QUERY_PARAM_RE.test(key)) return true;
    }
    return false;
  } catch {
    return (
      /[?&](?:x[-_])?(?:api[-_]?key|apikey|key|token|access[-_]?token|auth|authorization|bearer|secret|password|passwd|pwd|credential|sig|signature)=/i.test(
        trimmed,
      ) || /:\/\/[^/\s:@?#]+:[^\s/?#]+@/.test(trimmed)
    );
  }
}

/** Extract high-entropy userinfo passwords and sensitive query parameter values from any endpoint URL. */
export function extractUrlSecretTokens(rawUrl?: string): string[] {
  const trimmed = rawUrl?.trim();
  if (!trimmed) return [];
  const tokens = new Set<string>();
  try {
    const parsed = new URL(trimmed);
    const excludedLower = new Set<string>([parsed.hostname.toLowerCase()]);
    for (const seg of parsed.pathname.split('/')) {
      if (seg) excludedLower.add(seg.toLowerCase());
    }
    const addCandidate = (raw: string | undefined | null) => {
      if (!raw) return;
      if (isHighEntropyLiteralSecret(raw, excludedLower)) tokens.add(raw);
      try {
        const decoded = decodeURIComponent(raw);
        if (decoded && isHighEntropyLiteralSecret(decoded, excludedLower)) tokens.add(decoded);
      } catch {
        // Ignore malformed percent-encoding.
      }
    };
    if (parsed.password) addCandidate(parsed.password);
    for (const [key, val] of parsed.searchParams) {
      if (SENSITIVE_QUERY_PARAM_RE.test(key)) addCandidate(val);
    }
  } catch {
    // Fall back to pattern scrubbing only.
  }
  return [...tokens];
}

/** Redact common secret patterns (DB/HTTP credentials, sensitive query params, Bearer tokens, Sui private keys) and literal tokens. */
export function scrubCredentials(text: string, extraSecrets: readonly string[] = []): string {
  let out = text
    .replace(/suiprivkey1[a-z0-9]+/gi, '[REDACTED]')
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, '[REDACTED]')
    .replace(/((?:postgres(?:ql)?|https?|wss?):\/\/)[^/\s:@?#"'`]*:[^\s/?#"'`]+@/gi, '$1[REDACTED]@')
    .replace(SENSITIVE_QUERY_SCRUB_RE, '$1[REDACTED]');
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

export function jsonStable(value: unknown): string {
  return JSON.stringify(value, (_k, v) => (typeof v === 'bigint' ? v.toString() : v));
}

/** Serialize JSONL/JSON payloads while scrubbing string values before JSON escaping without corrupting structured non-secret keys. */
export function jsonStableScrubbed(
  value: unknown,
  scrub: (text: string) => string = scrubCredentials,
  structuralScrub?: (text: string) => string,
  nonSecretKeys: ReadonlySet<string> = DEFAULT_NON_SECRET_JSON_KEYS,
): string {
  const safeKeyScrub = structuralScrub ?? scrubCredentials;
  return JSON.stringify(value, (k, v) => {
    if (typeof v === 'bigint') return v.toString();
    if (typeof v === 'string') {
      return nonSecretKeys.has(k) ? safeKeyScrub(v) : scrub(v);
    }
    return v;
  });
}

export interface SecretTracker {
  addDatabaseUrl(url?: string): void;
  addEndpointUrl(url?: string): void;
  addToken(token?: string): void;
  getTokens(): string[];
  scrub(text: string): string;
}

export function createSecretTracker(
  env: NodeJS.ProcessEnv = process.env,
  extraSecretEnvKeys: readonly string[] = [],
): SecretTracker {
  const tokens = new Set<string>();
  const addDatabaseUrl = (url?: string): void => {
    for (const token of extractDatabaseSecretTokens(url)) {
      tokens.add(token);
    }
  };
  const addEndpointUrl = (url?: string): void => {
    for (const token of extractUrlSecretTokens(url)) {
      tokens.add(token);
    }
  };
  const addToken = (token?: string): void => {
    const trimmed = token?.trim();
    if (trimmed) tokens.add(trimmed);
  };
  addDatabaseUrl(env.DATABASE_URL);
  for (const [key, val] of Object.entries(env)) {
    if (key.endsWith('_DATABASE_URL')) {
      addDatabaseUrl(val);
    }
  }
  for (const key of DEFAULT_ENDPOINT_ENV_KEYS) {
    addEndpointUrl(env[key]);
  }
  for (const key of [...DEFAULT_SECRET_ENV_KEYS, ...extraSecretEnvKeys]) {
    addToken(env[key]);
  }
  return {
    addDatabaseUrl,
    addEndpointUrl,
    addToken,
    getTokens: () => [...tokens],
    scrub: (text: string) => scrubCredentials(text, [...tokens]),
  };
}
