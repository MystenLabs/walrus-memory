import {
  SystemicRunError,
  TransientExhaustedError,
  cleanError,
  isConfirmedNotFoundError,
  isDefaultRetryableError,
  isRateLimitError,
  isRetryableHttpStatus,
} from './retry-classify.js';

export {
  SystemicRunError,
  TransientExhaustedError,
  cleanError,
  isConfirmedNotFoundError,
  isDefaultRetryableError,
  isRateLimitError,
  isRetryableHttpStatus,
};

export interface RetryInfo {
  attempt: number;
  maxAttempts: number;
  delayMs: number;
  error: string;
}

export interface RetryOptions {
  maxAttempts?: number;
  baseDelayMs?: number;
  maxDelayMs?: number;
  signal?: AbortSignal;
  shouldRetry?: (error: unknown) => boolean;
  sleep?: (ms: number) => Promise<void>;
  onRetry?: (info: RetryInfo) => void;
}

function makeAbortError(signal?: AbortSignal, fallbackMessage = 'Operation aborted'): Error {
  const reason = signal?.reason;
  if (reason instanceof Error) return reason;
  const err = new Error(typeof reason === 'string' && reason ? reason : fallbackMessage);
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
    const cancelErr = () =>
      options.makeCancelError?.() ?? new Error('Semaphore acquisition cancelled');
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

export function computeRetryDelayMs(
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

export async function withBackoffRetry<T>(
  label: string,
  fn: () => Promise<T>,
  options: RetryOptions = {},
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
      if (!shouldRetry(error)) throw error;
      if (attempt >= maxAttempts) {
        throw new TransientExhaustedError(
          `${label} failed after ${maxAttempts} attempts: ${cleanError(error)}`,
          undefined,
          { cause: error },
        );
      }
      const delayMs = computeRetryDelayMs(attempt, baseDelayMs, maxDelayMs);
      options.onRetry?.({ attempt, maxAttempts, delayMs, error: cleanError(error) });
      await sleep(delayMs);
    }
  }
  throw new TransientExhaustedError(`${label} failed after ${maxAttempts} attempts`, undefined, {
    cause: lastError,
  });
}

export async function runAbortableRpc<T>(
  label: string,
  timeoutMs: number,
  outerSignal: AbortSignal | undefined,
  fn: (signal: AbortSignal) => Promise<T>,
): Promise<T> {
  if (outerSignal?.aborted) throw makeAbortError(outerSignal, `${label} aborted`);
  const ac = new AbortController();
  let timer: NodeJS.Timeout | undefined;
  let onOuterAbort: (() => void) | undefined;
  try {
    const promise = fn(ac.signal);
    promise.catch(() => {});
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          const err = new Error(`${label} timed out after ${timeoutMs}ms`);
          err.name = 'TimeoutError';
          ac.abort(err);
          reject(err);
        }, timeoutMs);
        if (outerSignal) {
          onOuterAbort = () => {
            const err = makeAbortError(outerSignal, `${label} aborted`);
            ac.abort(err);
            reject(err);
          };
          outerSignal.addEventListener('abort', onOuterAbort, { once: true });
        }
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
    if (outerSignal && onOuterAbort) outerSignal.removeEventListener('abort', onOuterAbort);
  }
}

export function withRpcTimeout<T>(
  label: string,
  promise: Promise<T>,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<T> {
  promise.catch(() => {});
  return runAbortableRpc(label, timeoutMs, signal, () => promise);
}
