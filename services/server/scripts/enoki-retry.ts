import { decodePercentEscapes } from "./walrus-error-detection.js";

export type EnokiRetryPolicy = {
    maxAttempts: number;
    baseDelayMs: number;
    maxDelayMs: number;
};

export type EnokiRetryInput = EnokiRetryPolicy & {
    attempt: number;
    status?: number;
    body?: string;
    retryAfter?: string | null;
    transportError?: boolean;
};

export function isTransientEnokiStatus(status: number): boolean {
    return status === 429 || (status >= 500 && status <= 599);
}

export function parseRetryAfterMs(value: string | null | undefined, nowMs = Date.now()): number | null {
    if (!value) return null;
    const trimmed = value.trim();
    if (!trimmed) return null;

    const seconds = Number(trimmed);
    if (Number.isFinite(seconds) && seconds >= 0) {
        return Math.round(seconds * 1000);
    }

    const dateMs = Date.parse(trimmed);
    if (Number.isFinite(dateMs)) {
        return Math.max(0, dateMs - nowMs);
    }

    return null;
}

export function parseTryAgainBodyDelayMs(body: string | undefined): number | null {
    if (!body) return null;
    const match = body.match(/try again in\s+(\d+(?:\.\d+)?)\s*(seconds?|s|minutes?|m)\b/i);
    if (!match) return null;

    const amount = Number(match[1]);
    if (!Number.isFinite(amount) || amount < 0) return null;

    const unit = match[2].toLowerCase();
    const multiplier = unit.startsWith("m") ? 60_000 : 1000;
    return Math.round(amount * multiplier);
}

export function isSponsoredTransactionInvalidatedMessage(message: string | undefined): boolean {
    if (!message) return false;
    return /sponsored transaction has expired/i.test(message)
        || /"code"\s*:\s*"expired"/i.test(message)
        || /sponsored transaction not found/i.test(message)
        || /"code"\s*:\s*"not_found"/i.test(message);
}

const TRANSIENT_ENOKI_BUILD_OUTAGE_PATTERN =
    /service unavailable|temporarily unavailable|timed out|timeout|deadline[_ ]exceeded/i;

/**
 * True when an Enoki HTTP 400 body is a `transaction_build_failed` wrapper
 * around a transient upstream fullnode outage/timeout (e.g. `Service Unavailable`).
 *
 * Stale object version skew (`provided version doesn't match`) is intentionally
 * not retried inside `callEnoki` (which replays identical bytes); instead
 * `submitRebuildableWalletTransaction` handles it via
 * `isWalrusReferencedObjectStale` with fresh transaction rebuilds.
 */
export function isTransientEnokiClientErrorBody(body: string | undefined): boolean {
    if (!body) return false;
    try {
        const parsed = JSON.parse(body) as {
            errors?: Array<{ code?: unknown; message?: unknown }>;
        };
        if (!Array.isArray(parsed?.errors) || parsed.errors.length === 0) {
            return false;
        }
        return parsed.errors.every((entry) => {
            if (typeof entry?.code !== "string" || typeof entry?.message !== "string") {
                return false;
            }
            if (entry.code.toLowerCase() !== "transaction_build_failed") {
                return false;
            }
            const decoded = decodePercentEscapes(entry.message);
            return !/move\s*abort/i.test(decoded)
                && TRANSIENT_ENOKI_BUILD_OUTAGE_PATTERN.test(decoded);
        });
    } catch {
        return false;
    }
}

/**
 * Parse a 3-digit HTTP status from an `Enoki API error (<status>): ...` string
 * (matching the last occurrence, mirroring `WalletJobError::enoki_http_status`).
 */
export function parseEnokiErrorStatus(message: string | undefined): number | null {
    if (!message) return null;
    const lower = message.toLowerCase();
    const idx = lower.lastIndexOf("enoki api error (");
    if (idx === -1) return null;
    const afterPrefix = message.slice(idx + "enoki api error (".length);
    const sep = afterPrefix.indexOf("):");
    if (sep === -1) return null;
    const statusStr = afterPrefix.slice(0, sep);
    if (!/^\d{3}$/.test(statusStr)) return null;
    return Number(statusStr);
}

/**
 * True when an `Enoki API error (400): <json>` error string carries a
 * transient wrapped-outage body per `isTransientEnokiClientErrorBody`.
 */
export function isTransientEnoki400ErrorMessage(message: string | undefined): boolean {
    if (parseEnokiErrorStatus(message) !== 400 || !message) return false;
    const idx = message.toLowerCase().lastIndexOf("enoki api error (");
    const afterPrefix = message.slice(idx + "enoki api error (".length);
    const sep = afterPrefix.indexOf("):");
    return isTransientEnokiClientErrorBody(afterPrefix.slice(sep + 2).trim());
}

export function getEnokiRetryDelayMs(input: EnokiRetryInput): number | null {
    if (input.attempt >= input.maxAttempts) return null;

    const retryable = input.transportError
        || (typeof input.status === "number" && isTransientEnokiStatus(input.status))
        || (input.status === 400 && isTransientEnokiClientErrorBody(input.body));
    if (!retryable) return null;

    const hintedDelayMs = parseRetryAfterMs(input.retryAfter)
        ?? parseTryAgainBodyDelayMs(input.body);
    const fallbackDelayMs = input.baseDelayMs * 2 ** Math.max(0, input.attempt - 1);
    const rawDelayMs = hintedDelayMs ?? fallbackDelayMs;

    return Math.max(0, Math.min(input.maxDelayMs, rawDelayMs));
}
