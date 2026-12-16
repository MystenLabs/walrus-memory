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

export class SystemicRunError extends Error {
  readonly kind = 'systemic_run_error' as const;
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'SystemicRunError';
  }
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
  1, 2, 4, 8, 10, 13, 14, 15,
]);

const CONFIRMED_NOT_FOUND_CODES = new Set<string | number>([
  5,
  'NOT_FOUND',
  'notExists',
  'dynamicFieldNotFound',
  'deleted',
]);

const NON_RETRYABLE_ERROR_KINDS = new Set([
  'per_memory_skip',
  'non_retryable',
  'systemic_run_error',
  'transient_exhausted',
]);

function isTerminalErrorKind(error: unknown): boolean {
  if (!error || typeof error !== 'object') return false;
  if (error instanceof TransientExhaustedError || error instanceof SystemicRunError) return true;
  const kind = (error as { kind?: unknown }).kind;
  return typeof kind === 'string' && NON_RETRYABLE_ERROR_KINDS.has(kind);
}

export function isRetryableHttpStatus(status: number): boolean {
  return status === 408 || status === 425 || status === 429 || (status >= 500 && status <= 599);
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

export function isConfirmedNotFoundError(error: unknown): boolean {
  if (!error || typeof error !== 'object' || isTerminalErrorKind(error)) return false;
  const err = error as { code?: unknown; status?: unknown; message?: unknown };
  let matchedStructured = false;
  if (err.code !== undefined && err.code !== null) {
    if (
      (typeof err.code !== 'string' && typeof err.code !== 'number') ||
      !CONFIRMED_NOT_FOUND_CODES.has(err.code)
    ) {
      return false;
    }
    matchedStructured = true;
  }
  if (err.status !== undefined && err.status !== null) {
    if (err.status !== 404 && err.status !== 'NOT_FOUND') return false;
    matchedStructured = true;
  }
  if (matchedStructured) return true;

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
  if (!error || depth > 5 || isTerminalErrorKind(error)) return false;
  const err = error as {
    code?: unknown;
    status?: unknown;
    statusCode?: unknown;
    name?: unknown;
    cause?: unknown;
    executionError?: unknown;
  };
  if (err.executionError !== undefined && err.executionError !== null) return false;
  const msg = cleanError(error);
  if (/\b(?:MoveAbort|move_abort)\b/i.test(msg)) return false;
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
  if (hasRetryableStatus) return true;
  const hasExplicitNonRetryableStatus =
    (typeof err.status === 'number' && !isRetryableHttpStatus(err.status)) ||
    (typeof err.statusCode === 'number' && !isRetryableHttpStatus(err.statusCode));
  if (hasExplicitNonRetryableStatus) {
    return Boolean(err.cause && err.cause !== error && matchesDefaultRetryable(err.cause, depth + 1));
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
  return Boolean(err.cause && err.cause !== error && matchesDefaultRetryable(err.cause, depth + 1));
}

export function isDefaultRetryableError(error: unknown): boolean {
  return matchesDefaultRetryable(error, 0);
}

function matchesRateLimit(error: unknown, depth = 0): boolean {
  if (!error || depth > 5 || isTerminalErrorKind(error)) return false;
  const err = error as { code?: unknown; status?: unknown; cause?: unknown };
  if (err.code === 'RESOURCE_EXHAUSTED' || err.code === 8 || err.status === 429) return true;
  if (
    /\bRESOURCE_EXHAUSTED\b|\b(?:HTTP|status(?:Code)?)[=:\s]+429\b|Too Many Requests/i.test(
      cleanError(error),
    )
  ) {
    return true;
  }
  return Boolean(err.cause && err.cause !== error && matchesRateLimit(err.cause, depth + 1));
}

export function isRateLimitError(error: unknown): boolean {
  return matchesRateLimit(error, 0);
}
