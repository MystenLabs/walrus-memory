import {
  Semaphore,
  SystemicRunError,
  TransientExhaustedError,
  cleanError,
  computeRetryDelayMs,
  isConfirmedNotFoundError,
  isDefaultRetryableError,
  isRateLimitError,
  isRetryableHttpStatus,
  sleepWithSignal,
  withBackoffRetry,
} from '@memwal/tools-shared/retry';

export {
  Semaphore,
  SystemicRunError,
  TransientExhaustedError,
  cleanError,
  isConfirmedNotFoundError,
  isDefaultRetryableError,
  isRateLimitError,
  isRetryableHttpStatus,
  sleepWithSignal,
  withBackoffRetry,
};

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

function makeAbortError(signal?: AbortSignal): Error {
  const reason = signal?.reason;
  if (reason instanceof Error) return reason;
  const err = new Error(typeof reason === 'string' && reason ? reason : 'Operation aborted');
  err.name = 'AbortError';
  return err;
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
        const delay = computeRetryDelayMs(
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
        const delayMs = computeRetryDelayMs(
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
        const delayMs = computeRetryDelayMs(attempt, baseDelayMs, maxDelayMs);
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
