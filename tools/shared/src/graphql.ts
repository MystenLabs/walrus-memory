import { SystemicRunError, withBackoffRetry } from './retry.js';

export const DEFAULT_GRAPHQL_TIMEOUT_MS = 30_000;

const TRANSIENT_GRAPHQL_ERROR_RE =
  /rate|limit|429|timeout|timed out|unavailable|overload|internal|busy|temporar|try again/i;

export interface SuiGraphqlErrorEntry {
  message?: string;
  [key: string]: unknown;
}

/**
 * Classify HTTP 200 GraphQL `errors[]` entries into either a retryable transient error
 * (HTTP 503 status attached) or a fail-closed `SystemicRunError`.
 */
export function classifyGraphqlErrors(errors: readonly unknown[]): Error {
  const msg = errors
    .map((entry) => {
      if (entry && typeof entry === 'object' && 'message' in entry) {
        return String((entry as SuiGraphqlErrorEntry).message ?? 'unknown GraphQL error');
      }
      return String(entry ?? 'unknown GraphQL error');
    })
    .join('; ');
  if (TRANSIENT_GRAPHQL_ERROR_RE.test(msg)) {
    return Object.assign(new Error(`Sui GraphQL transient error: ${msg}`), { status: 503 });
  }
  return new SystemicRunError(`Sui GraphQL error: ${msg}`);
}

export interface SuiGraphqlRequestOptions {
  url: string;
  query: string;
  variables?: Record<string, unknown>;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  signal?: AbortSignal;
  maxAttempts?: number;
  baseDelayMs?: number;
  maxDelayMs?: number;
  sleep?: (ms: number) => Promise<void>;
  label?: string;
}

/**
 * Execute a read-only Sui GraphQL POST query with per-attempt `AbortSignal.timeout`,
 * HTTP status classification, fail-closed `errors[]` handling, and exponential backoff retry.
 */
export async function querySuiGraphql<T = Record<string, unknown>>(
  options: SuiGraphqlRequestOptions,
): Promise<T> {
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_GRAPHQL_TIMEOUT_MS;
  const label = options.label ?? 'sui.graphql.query';

  return withBackoffRetry(
    label,
    async () => {
      const reqSignal = options.signal
        ? AbortSignal.any([AbortSignal.timeout(timeoutMs), options.signal])
        : AbortSignal.timeout(timeoutMs);
      const response = await fetchImpl(options.url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          query: options.query,
          ...(options.variables !== undefined ? { variables: options.variables } : {}),
        }),
        signal: reqSignal,
      });
      if (!response.ok) {
        let detail = '';
        try {
          const text = (await response.text()).trim();
          if (text) detail = `: ${text.slice(0, 300)}`;
        } catch {
          // Ignore body read error on non-2xx response.
        }
        const err = new Error(`Sui GraphQL returned HTTP ${response.status}${detail}`) as Error & {
          status?: number;
        };
        err.status = response.status;
        throw err;
      }

      const payload = (await response.json()) as {
        data?: T | null;
        errors?: unknown[];
      } | null;

      if (Array.isArray(payload?.errors) && payload.errors.length > 0) {
        throw classifyGraphqlErrors(payload.errors);
      }
      if (!payload || typeof payload !== 'object' || payload.data === undefined || payload.data === null) {
        throw Object.assign(new Error('Sui GraphQL response missing data'), { status: 503 });
      }
      return payload.data;
    },
    {
      maxAttempts: options.maxAttempts ?? 4,
      baseDelayMs: options.baseDelayMs ?? 500,
      maxDelayMs: options.maxDelayMs ?? 10_000,
      signal: options.signal,
      sleep: options.sleep,
    },
  );
}

export interface FetchSuiGraphqlChainIdOptions {
  url: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  signal?: AbortSignal;
  maxAttempts?: number;
  baseDelayMs?: number;
  maxDelayMs?: number;
  sleep?: (ms: number) => Promise<void>;
}

const CHAIN_IDENTIFIER_QUERY = 'query { chainIdentifier }';

export async function fetchSuiGraphqlChainId(
  options: FetchSuiGraphqlChainIdOptions,
): Promise<string> {
  const data = await querySuiGraphql<{ chainIdentifier?: unknown }>({
    ...options,
    query: CHAIN_IDENTIFIER_QUERY,
    label: 'sui.graphql.getChainIdentifier',
  });
  if (typeof data.chainIdentifier !== 'string' || !data.chainIdentifier.trim()) {
    throw new SystemicRunError(
      `Sui GraphQL returned invalid chainIdentifier: ${JSON.stringify(data.chainIdentifier)}`,
    );
  }
  return data.chainIdentifier.trim();
}
