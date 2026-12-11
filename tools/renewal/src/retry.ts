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
  retryNotFound?: boolean;
  signal?: AbortSignal;
  sleep?: (ms: number) => Promise<void>;
  fetchImpl?: typeof fetch;
  onRetry?: (info: { attempt: number; maxAttempts: number; delayMs: number; error: string }) => void;
}

const RETRYABLE_GRPC_CODES = new Set<string | number>([
  'UNAVAILABLE',
  'DEADLINE_EXCEEDED',
  'RESOURCE_EXHAUSTED',
  'INTERNAL',
  'ABORTED',
  'DATA_LOSS',
  'CANCELLED',
  'UNKNOWN',
  1,
  2,
  4,
  8,
  10,
  13,
  14,
  15,
]);

function makeAbortError(signal?: AbortSignal): Error {
  const reason = signal?.reason;
  if (reason instanceof Error) return reason;
  const err = new Error(typeof reason === 'string' && reason ? reason : 'Operation aborted');
  err.name = 'AbortError';
  return err;
}

export function sleepWithSignal(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return Promise.reject(makeAbortError(signal));
  if (ms <= 0) return Promise.resolve();
  return new Promise<void>((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(makeAbortError(signal));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

export function isRetryableHttpStatus(status: number): boolean {
  return status === 408 || status === 425 || status === 429 || (status >= 500 && status <= 599);
}

/**
 * Returns true ONLY for confirmed gRPC/RPC NOT_FOUND responses (status code 5 / NOT_FOUND
 * or HTTP 404), never for TransientExhaustedError, timeouts, non-NOT_FOUND RpcErrors,
 * 429, 5xx, or network errors.
 */
const CONFIRMED_NOT_FOUND_CODES = new Set<string | number>([
  5,
  'NOT_FOUND',
  'notExists',
  'dynamicFieldNotFound',
  'deleted',
]);

export function isConfirmedNotFoundError(error: unknown): boolean {
  if (
    !error ||
    typeof error !== 'object' ||
    error instanceof TransientExhaustedError ||
    error instanceof SystemicRunError ||
    error instanceof PerMemorySkipError
  ) {
    return false;
  }
  const err = error as { code?: unknown; status?: unknown; message?: unknown };
  let matchedStructuredNotFound = false;
  if (err.code !== undefined && err.code !== null) {
    if (
      (typeof err.code !== 'string' && typeof err.code !== 'number') ||
      !CONFIRMED_NOT_FOUND_CODES.has(err.code)
    ) {
      return false;
    }
    matchedStructuredNotFound = true;
  }
  if (err.status !== undefined && err.status !== null) {
    if (err.status !== 404 && err.status !== 'NOT_FOUND') return false;
    matchedStructuredNotFound = true;
  }
  if (matchedStructuredNotFound) return true;

  const msg = typeof err.message === 'string' ? err.message : String(error);
  if (
    /\b(UNAVAILABLE|DEADLINE_EXCEEDED|INTERNAL|RESOURCE_EXHAUSTED|ABORTED|DATA_LOSS|CANCELLED|UNKNOWN)\b/.test(
      msg,
    ) ||
    /\b(408|425|429|5\d\d)\b|Too Many Requests|Bad Gateway|Service Unavailable|Gateway Timeout|Internal Server Error|timeout|aborted/i.test(
      msg,
    )
  ) {
    return false;
  }
  return /\bNOT_FOUND\b|\bnot found\b|\bdoes not exist\b/i.test(msg);
}

function matchesDefaultRetryable(error: unknown, depth = 0): boolean {
  if (!error || depth > 5) return false;
  if (
    error instanceof PerMemorySkipError ||
    error instanceof SystemicRunError ||
    error instanceof TransientExhaustedError
  ) {
    return false;
  }
  const err = error as {
    code?: unknown;
    status?: unknown;
    statusCode?: unknown;
    name?: unknown;
    message?: unknown;
    cause?: unknown;
    executionError?: unknown;
  };
  if (err.executionError !== undefined && err.executionError !== null) {
    return false;
  }
  const msg = cleanError(error);
  if (/\b(?:MoveAbort|move_abort)\b/i.test(msg)) {
    return false;
  }
  if (err.name === 'TimeoutError' || err.name === 'AbortError') return true;
  if (
    (typeof err.code === 'string' || typeof err.code === 'number') &&
    RETRYABLE_GRPC_CODES.has(err.code)
  ) {
    return true;
  }
  const hasRetryableStatus =
    (typeof err.status === 'number' && isRetryableHttpStatus(err.status)) ||
    (typeof err.statusCode === 'number' && isRetryableHttpStatus(err.statusCode));
  if (hasRetryableStatus) {
    return true;
  }
  const hasExplicitNonRetryableStatus =
    (typeof err.status === 'number' && !isRetryableHttpStatus(err.status)) ||
    (typeof err.statusCode === 'number' && !isRetryableHttpStatus(err.statusCode));
  if (hasExplicitNonRetryableStatus) {
    if (err.cause && err.cause !== error) {
      return matchesDefaultRetryable(err.cause, depth + 1);
    }
    return false;
  }
  if (
    /\b(UNAVAILABLE|DEADLINE_EXCEEDED|RESOURCE_EXHAUSTED|INTERNAL|ABORTED|DATA_LOSS|CANCELLED)\b/.test(
      msg,
    )
  ) {
    return true;
  }
  if (
    /\b(?:HTTP(?:\/\d(?:\.\d)?)?|status(?:Code)?)[=:\s]+(408|425|429|5\d\d)\b|Too Many Requests|Request Timeout|Too Early|Bad Gateway|Service Unavailable|Gateway Timeout|Internal Server Error|timeout|timed out|ECONNRESET|ETIMEDOUT|ENOTFOUND|EPIPE|UND_ERR|CongestedObjects|fetch failed|network error|connection error|connection reset|socket hang up/i.test(
      msg,
    )
  ) {
    return true;
  }
  if (err.cause && err.cause !== error) {
    return matchesDefaultRetryable(err.cause, depth + 1);
  }
  return false;
}

export function isDefaultRetryableError(error: unknown): boolean {
  return matchesDefaultRetryable(error, 0);
}

function matchesRateLimit(error: unknown, depth = 0): boolean {
  if (!error || depth > 5) return false;
  if (
    error instanceof PerMemorySkipError ||
    error instanceof SystemicRunError ||
    error instanceof TransientExhaustedError
  ) {
    return false;
  }
  const err = error as { code?: unknown; status?: unknown; cause?: unknown };
  if (err.code === 'RESOURCE_EXHAUSTED' || err.code === 8 || err.status === 429) {
    return true;
  }
  if (
    /\bRESOURCE_EXHAUSTED\b|\b(?:HTTP|status(?:Code)?)[=:\s]+429\b|Too Many Requests/i.test(
      cleanError(error),
    )
  ) {
    return true;
  }
  if (err.cause && err.cause !== error) {
    return matchesRateLimit(err.cause, depth + 1);
  }
  return false;
}

/**
 * Narrow rate-limit detector used for safe idempotent retries of already-signed
 * exact transaction bytes rejected pre-execution with gRPC RESOURCE_EXHAUSTED / HTTP 429.
 * Explicitly excludes ambiguous timeouts, disconnects, and 5xx errors so ambiguous
 * post-submission failures still stop and reconcile.
 */
export function isRateLimitError(error: unknown): boolean {
  return matchesRateLimit(error, 0);
}

export class Semaphore {
  private available: number;
  private readonly waiters: Array<{ resolve: () => void; reject: (err: Error) => void }> = [];

  constructor(limit: number) {
    this.available = Math.max(1, limit);
  }

  cancelWaiters(error: Error): void {
    for (const waiter of this.waiters.splice(0)) {
      waiter.reject(error);
    }
  }

  async run<T>(
    fn: () => Promise<T>,
    options: { isCancelled?: () => boolean; makeCancelError?: () => Error } = {},
  ): Promise<T> {
    const cancelErr = () => options.makeCancelError?.() ?? new Error('Semaphore acquisition cancelled');
    if (options.isCancelled?.()) throw cancelErr();
    if (this.available > 0) {
      this.available -= 1;
    } else {
      await new Promise<void>((resolve, reject) => {
        this.waiters.push({ resolve, reject });
      });
    }
    try {
      if (options.isCancelled?.()) throw cancelErr();
      return await fn();
    } finally {
      const next = this.waiters.shift();
      if (next) next.resolve();
      else this.available += 1;
    }
  }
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
 * Retries 408/425/429/5xx and network/timeout errors with backoff, and retries
 * 404 responses with backoff when `retryNotFound` is true (410 is never retried).
 * Returns `not_found` for verified 404/410 responses once any 404 retries are
 * exhausted; throws TransientExhaustedError if transient failures persist.
 */
export async function fetchBlobWithRetry(
  url: string,
  options: RetryOptions = {},
): Promise<BlobFetchResult> {
  const maxAttempts = options.maxAttempts ?? 5;
  const baseDelayMs = options.baseDelayMs ?? 500;
  const maxDelayMs = options.maxDelayMs ?? 15_000;
  const timeoutMs = options.timeoutMs ?? 120_000;
  const signal = options.signal;
  const sleep = async (ms: number) => {
    if (signal?.aborted) throw makeAbortError(signal);
    if (options.sleep) {
      await options.sleep(ms);
      if (signal?.aborted) throw makeAbortError(signal);
      return;
    }
    await sleepWithSignal(ms, signal);
  };
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;

  let lastStatus: number | undefined;
  let lastError: unknown;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    if (signal?.aborted) throw makeAbortError(signal);
    try {
      const reqSignal = signal
        ? AbortSignal.any([AbortSignal.timeout(timeoutMs), signal])
        : AbortSignal.timeout(timeoutMs);
      const response = await fetchImpl(url, { signal: reqSignal });
      if (response.status === 200) {
        const bytes = new Uint8Array(await response.arrayBuffer());
        return { status: 'ok', bytes, httpStatus: 200, attempts: attempt };
      }
      if (response.status === 404 && options.retryNotFound === true && attempt < maxAttempts) {
        const delay = retryDelayMs(
          attempt,
          baseDelayMs,
          maxDelayMs,
          response.headers.get('retry-after'),
        );
        options.onRetry?.({
          attempt,
          maxAttempts,
          delayMs: delay,
          error: 'HTTP 404',
        });
        await sleep(delay);
        continue;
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
        const delayMs = retryDelayMs(
          attempt,
          baseDelayMs,
          maxDelayMs,
          response.headers.get('retry-after'),
        );
        options.onRetry?.({
          attempt,
          maxAttempts,
          delayMs,
          error: `HTTP ${response.status}`,
        });
        await sleep(delayMs);
        continue;
      }
      throw new TransientExhaustedError(
        `Aggregator returned HTTP ${response.status} after ${maxAttempts} attempts for ${url}`,
        response.status,
      );
    } catch (error) {
      if (signal?.aborted) throw error;
      if (error instanceof TransientExhaustedError) throw error;
      lastError = error;
      if (attempt < maxAttempts) {
        const delayMs = retryDelayMs(attempt, baseDelayMs, maxDelayMs);
        options.onRetry?.({
          attempt,
          maxAttempts,
          delayMs,
          error: cleanError(error),
        });
        await sleep(delayMs);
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
 * Generic retry helper for JSON HTTP calls (relayer /config, GraphQL) and idempotent RPC reads.
 * Throws TransientExhaustedError when retries are exhausted on a retryable error,
 * and rethrows non-retryable or operator-aborted errors immediately.
 */
export async function withBackoffRetry<T>(
  label: string,
  fn: () => Promise<T>,
  options: {
    maxAttempts?: number;
    baseDelayMs?: number;
    maxDelayMs?: number;
    signal?: AbortSignal;
    shouldRetry?: (error: unknown) => boolean;
    sleep?: (ms: number) => Promise<void>;
    onRetry?: (info: { attempt: number; maxAttempts: number; delayMs: number; error: string }) => void;
  } = {},
): Promise<T> {
  const maxAttempts = options.maxAttempts ?? 4;
  const baseDelayMs = options.baseDelayMs ?? 400;
  const maxDelayMs = options.maxDelayMs ?? 10_000;
  const signal = options.signal;
  const sleep = async (ms: number) => {
    if (signal?.aborted) throw makeAbortError(signal);
    if (options.sleep) {
      await options.sleep(ms);
      if (signal?.aborted) throw makeAbortError(signal);
      return;
    }
    await sleepWithSignal(ms, signal);
  };
  const shouldRetry = options.shouldRetry ?? isDefaultRetryableError;

  let lastError: unknown;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    if (signal?.aborted) throw makeAbortError(signal);
    try {
      return await fn();
    } catch (error) {
      lastError = error;
      if (signal?.aborted) throw error;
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
      const delayMs = retryDelayMs(attempt, baseDelayMs, maxDelayMs);
      options.onRetry?.({
        attempt,
        maxAttempts,
        delayMs,
        error: cleanError(error),
      });
      await sleep(delayMs);
    }
  }
  throw new TransientExhaustedError(`${label} failed after ${maxAttempts} attempts`, undefined, {
    cause: lastError,
  });
}

export function cleanError(error: unknown): string {
  if (error instanceof Error) {
    const meta = error as Error & {
      code?: unknown;
      status?: unknown;
      serviceName?: unknown;
      methodName?: unknown;
    };
    const msg = error.message?.trim() ?? '';
    const parts: string[] = [];
    if (meta.code !== undefined && meta.code !== null && String(meta.code) !== '') {
      parts.push(`code=${String(meta.code)}`);
    }
    if (meta.status !== undefined && meta.status !== null && String(meta.status) !== '') {
      parts.push(`status=${String(meta.status)}`);
    }
    if (typeof meta.serviceName === 'string' && meta.serviceName) {
      parts.push(
        typeof meta.methodName === 'string' && meta.methodName
          ? `${meta.serviceName}/${meta.methodName}`
          : meta.serviceName,
      );
    }
    const suffix = parts.length > 0 ? ` [${parts.join(' ')}]` : '';
    if (msg) {
      const codeAlreadyInMsg =
        typeof meta.code === 'string' && meta.code.length >= 3 && msg.includes(meta.code);
      return `${msg}${codeAlreadyInMsg ? '' : suffix}`.slice(0, 1500);
    }
    return `${error.name || 'Error'}${suffix}`.slice(0, 1500);
  }
  return String(error).slice(0, 1500);
}
