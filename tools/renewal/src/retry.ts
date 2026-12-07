export class TransientExhaustedError extends Error {
  readonly kind = 'transient_exhausted' as const;
  constructor(
    message: string,
    readonly statusCode?: number,
    options?: { cause?: unknown },
  ) {
    super(message, options);
    this.name = 'TransientExhaustedError';
  }
}

export class PerMemorySkipError extends Error {
  readonly kind = 'per_memory_skip' as const;
  constructor(
    readonly reason: string,
    message: string,
    readonly detail?: Record<string, unknown>,
  ) {
    super(message);
    this.name = 'PerMemorySkipError';
  }
}

export class SystemicRunError extends Error {
  readonly kind = 'systemic_run_error' as const;
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'SystemicRunError';
  }
}

export interface RetryOptions {
  maxAttempts?: number;
  baseDelayMs?: number;
  maxDelayMs?: number;
  timeoutMs?: number;
  sleep?: (ms: number) => Promise<void>;
  fetchImpl?: typeof fetch;
}

const defaultSleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

export function isRetryableHttpStatus(status: number): boolean {
  return status === 408 || status === 425 || status === 429 || (status >= 500 && status <= 599);
}

/**
 * Returns true ONLY for confirmed gRPC/RPC NOT_FOUND responses (status code 5 / NOT_FOUND),
 * never for timeouts, UNAVAILABLE, 429, 5xx, or network errors.
 */
export function isConfirmedNotFoundError(error: unknown): boolean {
  if (!error || typeof error !== 'object') return false;
  const err = error as { code?: unknown; status?: unknown; message?: unknown };
  if (err.code === 5 || err.code === 'NOT_FOUND' || err.status === 'NOT_FOUND') return true;
  const msg = typeof err.message === 'string' ? err.message : String(error);
  if (/\b(UNAVAILABLE|DEADLINE_EXCEEDED|INTERNAL|RESOURCE_EXHAUSTED|429|500|502|503|504)\b/i.test(msg)) {
    return false;
  }
  return /\bNOT_FOUND\b|\bnot found\b|\bdoes not exist\b/i.test(msg);
}

export function isDefaultRetryableError(error: unknown): boolean {
  if (error instanceof PerMemorySkipError || error instanceof SystemicRunError) return false;
  const err = error as { code?: unknown; name?: unknown; message?: unknown } | null;
  if (err?.name === 'TimeoutError' || err?.name === 'AbortError') return true;
  if (err?.code === 'UNAVAILABLE' || err?.code === 14 || err?.code === 4 || err?.code === 8) return true;
  const msg = cleanError(error);
  return /\b(408|425|429|5\d\d)\b|timeout|aborted|ECONNRESET|ETIMEDOUT|ENOTFOUND|EPIPE|UND_ERR|UNAVAILABLE|DEADLINE_EXCEEDED|RESOURCE_EXHAUSTED|CongestedObjects|fetch failed|network error/i.test(
    msg,
  );
}

function retryDelayMs(
  attempt: number,
  baseDelayMs: number,
  maxDelayMs: number,
  retryAfterHeader?: string | null,
): number {
  if (retryAfterHeader) {
    const seconds = Number(retryAfterHeader);
    if (Number.isFinite(seconds) && seconds > 0) {
      return Math.min(maxDelayMs, Math.ceil(seconds * 1000));
    }
    const when = Date.parse(retryAfterHeader);
    if (Number.isFinite(when)) {
      const delta = when - Date.now();
      if (delta > 0) return Math.min(maxDelayMs, delta);
    }
  }
  const exp = Math.min(maxDelayMs, baseDelayMs * 2 ** (attempt - 1));
  const jitter = Math.floor(exp * 0.2 * Math.random());
  return Math.min(maxDelayMs, exp + jitter);
}

export type BlobFetchResult =
  | { status: 'ok'; bytes: Uint8Array; httpStatus: number; attempts: number }
  | { status: 'not_found'; httpStatus: number; attempts: number };

/**
 * Download ciphertext bytes from the Walrus aggregator.
 * Retries 408/425/429/5xx and network/timeout errors with backoff.
 * Returns `not_found` ONLY for verified 404/410 responses; throws
 * TransientExhaustedError if transient failures persist.
 */
export async function fetchBlobWithRetry(
  url: string,
  options: RetryOptions = {},
): Promise<BlobFetchResult> {
  const maxAttempts = options.maxAttempts ?? 5;
  const baseDelayMs = options.baseDelayMs ?? 500;
  const maxDelayMs = options.maxDelayMs ?? 15_000;
  const timeoutMs = options.timeoutMs ?? 120_000;
  const sleep = options.sleep ?? defaultSleep;
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;

  let lastStatus: number | undefined;
  let lastError: unknown;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      const response = await fetchImpl(url, { signal: AbortSignal.timeout(timeoutMs) });
      if (response.status === 200) {
        const bytes = new Uint8Array(await response.arrayBuffer());
        return { status: 'ok', bytes, httpStatus: 200, attempts: attempt };
      }
      if (response.status === 404 || response.status === 410) {
        return { status: 'not_found', httpStatus: response.status, attempts: attempt };
      }
      lastStatus = response.status;
      if (!isRetryableHttpStatus(response.status)) {
        throw new TransientExhaustedError(
          `Unexpected HTTP ${response.status} fetching ${url}`,
          response.status,
        );
      }
      if (attempt < maxAttempts) {
        const delay = retryDelayMs(
          attempt,
          baseDelayMs,
          maxDelayMs,
          response.headers.get('retry-after'),
        );
        await sleep(delay);
        continue;
      }
      throw new TransientExhaustedError(
        `Aggregator returned HTTP ${response.status} after ${maxAttempts} attempts for ${url}`,
        response.status,
      );
    } catch (error) {
      if (error instanceof TransientExhaustedError) throw error;
      lastError = error;
      if (attempt < maxAttempts) {
        await sleep(retryDelayMs(attempt, baseDelayMs, maxDelayMs));
        continue;
      }
      const detail = cleanError(error);
      throw new TransientExhaustedError(
        `Aggregator network error after ${maxAttempts} attempts for ${url}: ${detail}`,
        lastStatus,
        { cause: lastError },
      );
    }
  }
  throw new TransientExhaustedError(`Aggregator fetch exhausted for ${url}`, lastStatus);
}

/**
 * Generic retry helper for JSON HTTP calls (sidecar) and idempotent RPC reads.
 * Throws TransientExhaustedError when retries are exhausted on a retryable error,
 * and rethrows non-retryable errors immediately.
 */
export async function withBackoffRetry<T>(
  label: string,
  fn: () => Promise<T>,
  options: {
    maxAttempts?: number;
    baseDelayMs?: number;
    maxDelayMs?: number;
    shouldRetry?: (error: unknown) => boolean;
    sleep?: (ms: number) => Promise<void>;
  } = {},
): Promise<T> {
  const maxAttempts = options.maxAttempts ?? 4;
  const baseDelayMs = options.baseDelayMs ?? 400;
  const maxDelayMs = options.maxDelayMs ?? 10_000;
  const sleep = options.sleep ?? defaultSleep;
  const shouldRetry = options.shouldRetry ?? isDefaultRetryableError;

  let lastError: unknown;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      return await fn();
    } catch (error) {
      lastError = error;
      if (!shouldRetry(error)) {
        throw error;
      }
      if (attempt >= maxAttempts) {
        throw new TransientExhaustedError(
          `${label} failed after ${maxAttempts} attempts: ${cleanError(error)}`,
          undefined,
          { cause: error },
        );
      }
      await sleep(retryDelayMs(attempt, baseDelayMs, maxDelayMs));
    }
  }
  throw new TransientExhaustedError(`${label} failed after ${maxAttempts} attempts`, undefined, {
    cause: lastError,
  });
}

export function cleanError(error: unknown): string {
  return String(error instanceof Error ? error.message : error).slice(0, 1500);
}
