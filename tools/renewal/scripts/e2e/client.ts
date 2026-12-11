import assert from 'node:assert/strict';
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  randomUUID,
  sign,
  type KeyObject,
} from 'node:crypto';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import {
  MemWal,
  type DeletedMemorySummary,
  type MemoriesResult,
  type MemorySummary,
} from '@mysten-incubation/memwal';
import { decodeSuiPrivateKey } from '@mysten/sui/cryptography';
import { normalizeSuiAddress } from '@mysten/sui/utils';
import { sleepWithSignal } from '../../src/retry.js';

const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const MAX_BULK_BATCH = 20;
const RATE_LIMIT_RE = /Rate limit exceeded|\(429\)|\[status=429\]/i;
const RETRY_AFTER_SECS_RE = /"retry_after_seconds"\s*:\s*(\d+)/i;

function isRelayerRateLimitError(error: unknown): boolean {
  if (!error || typeof error !== 'object') return false;
  const e = error as { status?: unknown; code?: unknown; message?: unknown };
  if (e.status === 429 || e.code === 429) return true;
  return typeof e.message === 'string' && RATE_LIMIT_RE.test(e.message);
}

function parseRateLimitWaitMs(
  error: unknown,
  attempt: number,
  defaultWaitMs: number,
  maxWaitMs: number,
): number {
  const e = error as { retryAfterSeconds?: unknown; message?: unknown } | null;
  if (typeof e?.retryAfterSeconds === 'number' && Number.isFinite(e.retryAfterSeconds) && e.retryAfterSeconds > 0) {
    return Math.min(maxWaitMs, Math.max(1_000, Math.ceil(e.retryAfterSeconds + 1) * 1_000));
  }
  const msg = typeof e?.message === 'string' ? e.message : '';
  const match = RETRY_AFTER_SECS_RE.exec(msg);
  if (match) {
    const secs = Number(match[1]);
    if (Number.isFinite(secs) && secs > 0) {
      return Math.min(maxWaitMs, Math.max(1_000, (secs + 1) * 1_000));
    }
  }
  return Math.min(maxWaitMs, defaultWaitMs * attempt);
}

/**
 * Retry relayer HTTP 429 rate-limit responses (honoring `retry_after_seconds` and `AbortSignal`).
 * Non-429 errors propagate immediately without retry.
 */
export async function withRateLimitRetry<T>(
  fn: () => Promise<T>,
  opts: {
    signal?: AbortSignal;
    maxAttempts?: number;
    defaultWaitMs?: number;
    maxWaitMs?: number;
  } = {},
): Promise<T> {
  const maxAttempts = opts.maxAttempts ?? 3;
  const defaultWaitMs = opts.defaultWaitMs ?? 15_000;
  const maxWaitMs = opts.maxWaitMs ?? 65_000;
  for (let attempt = 1; ; attempt++) {
    if (opts.signal?.aborted) throw makeAbortError('Relayer request', opts.signal);
    try {
      return await fn();
    } catch (error) {
      if (opts.signal?.aborted || attempt >= maxAttempts || !isRelayerRateLimitError(error)) {
        throw error;
      }
      const waitMs = parseRateLimitWaitMs(error, attempt, defaultWaitMs, maxWaitMs);
      await sleepWithSignal(waitMs, opts.signal);
    }
  }
}

const BLOB_ID_RE = /\bblob_id=([A-Za-z0-9_-]+)/;
const JOB_ID_RE = /\bjob_id=([0-9a-f-]+)/i;
const STILL_UPLOADING_RE = /STILL UPLOADING/i;
const MCP_RECALL_EMPTY_RE = /No matching memories|outside maxDistance/i;
const MCP_RECALL_DEGRADED_RE = /could not be decrypted|failed to download or decrypt|were omitted/i;
const MCP_RECALL_HIT_LINE_RE = /^\s*1\.\s+\[score=/m;

interface MemWalClientConfig {
  serverUrl: string;
  delegatePrivateKey: string;
  accountId: string;
  ownerBearerToken?: string;
}

interface McpToolCallResult {
  isError: boolean;
  text: string;
}

interface McpSession {
  callTool: (
    name: string,
    args: Record<string, unknown>,
    signal?: AbortSignal,
  ) => Promise<McpToolCallResult>;
  close: () => Promise<void>;
}

function makeAbortError(label: string, signal?: AbortSignal): Error {
  const reason = signal?.reason;
  if (reason instanceof Error) return reason;
  const err = new Error(typeof reason === 'string' && reason ? reason : `${label} aborted`);
  err.name = 'AbortError';
  return err;
}

function raceWithAbort<T>(label: string, promise: Promise<T>, signal?: AbortSignal): Promise<T> {
  if (!signal) return promise;
  if (signal.aborted) {
    promise.catch(() => {});
    return Promise.reject(makeAbortError(label, signal));
  }
  promise.catch(() => {});
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(makeAbortError(label, signal));
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      (val) => {
        signal.removeEventListener('abort', onAbort);
        resolve(val);
      },
      (err) => {
        signal.removeEventListener('abort', onAbort);
        reject(err);
      },
    );
  });
}

export function parseEd25519Seed(raw: string): {
  seedHex: string;
  publicKeyHex: string;
  privKey: KeyObject;
} {
  const trimmed = raw.trim();
  let seed: Buffer;
  if (trimmed.startsWith('suiprivkey')) {
    const decoded = decodeSuiPrivateKey(trimmed);
    assert.equal(decoded.scheme, 'ED25519', `Unsupported delegate key scheme ${decoded.scheme}`);
    seed = Buffer.from(decoded.secretKey);
  } else {
    const hex = trimmed.replace(/^0x/i, '');
    assert.match(hex, /^[0-9a-fA-F]{64}$/, 'Delegate private key must be 64 hex chars or suiprivkey1...');
    seed = Buffer.from(hex, 'hex');
  }
  const privKey = createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
    format: 'der',
    type: 'pkcs8',
  });
  const spki = createPublicKey(privKey).export({ format: 'der', type: 'spki' }) as Buffer;
  return { seedHex: seed.toString('hex'), publicKeyHex: spki.subarray(-32).toString('hex'), privKey };
}

export interface RememberBulkBatchProgress {
  batchIndex: number;
  totalBatches: number;
  status: 'submitted' | 'polling' | 'completed';
  batchSize: number;
  completedCount: number;
  totalCount: number;
  namespaces: string[];
  jobIds: string[];
  batchDone?: number;
  batchUploaded?: number;
  batchRunning?: number;
  batchPending?: number;
  batchFailed?: number;
  newlyCompleted?: Array<{ jobId: string; namespace: string; blobId: string }>;
  memories?: Array<{ jobId: string; namespace: string; blobId: string }>;
}

export interface PollRememberJobsResult {
  results: Array<{
    id: string;
    blob_id: string;
    status: 'done' | 'failed' | 'timeout';
    namespace: string;
    error?: string;
  }>;
  total: number;
  succeeded: number;
  failed: number;
}

/**
 * Poll bulk remember jobs via `sdk.getRememberBulkStatus` with AbortSignal-aware sleep,
 * transient 429/5xx backoff, and live per-poll status/completion callbacks so callers
 * can display real-time progress inside long-running 20-item Walrus upload batches.
 */
export async function pollRememberJobsWithProgress(
  sdk: Pick<MemWal, 'getRememberBulkStatus'>,
  jobIds: string[],
  namespaces: string[],
  opts: {
    timeoutMs?: number;
    pollIntervalMs?: number;
    signal?: AbortSignal;
    onPoll?: (info: {
      done: number;
      uploaded: number;
      running: number;
      pending: number;
      failed: number;
      total: number;
      newlyCompleted: Array<{ jobId: string; namespace: string; blobId: string }>;
    }) => void;
  } = {},
): Promise<PollRememberJobsResult> {
  const timeoutMs = opts.timeoutMs ?? 180_000;
  const pollIntervalMs = opts.pollIntervalMs ?? 3_000;
  const deadline = Date.now() + timeoutMs;

  const results: PollRememberJobsResult['results'] = jobIds.map((jobId, idx) => ({
    id: jobId,
    blob_id: '',
    status: 'timeout',
    namespace: namespaces[idx] ?? '',
    error: `polling timed out after ${timeoutMs}ms`,
  }));
  const liveStates: Array<'pending' | 'running' | 'uploaded' | 'done' | 'failed'> = jobIds.map(
    () => 'pending',
  );
  const pendingSet = new Set(jobIds);
  let retryAfterMs = 0;

  while (pendingSet.size > 0) {
    if (opts.signal?.aborted) {
      throw makeAbortError('SDK pollRememberJobs', opts.signal);
    }
    const remainingBeforeSleep = Math.max(0, deadline - Date.now());
    if (remainingBeforeSleep <= 0) break;
    const delay = Math.min(retryAfterMs > 0 ? retryAfterMs : pollIntervalMs, remainingBeforeSleep);
    retryAfterMs = 0;
    if (delay > 0) {
      await sleepWithSignal(delay, opts.signal);
    }

    const pendingIds = [...new Set(jobIds.filter((id) => pendingSet.has(id)))];
    if (pendingIds.length === 0) break;

    let batchStatus: Awaited<ReturnType<MemWal['getRememberBulkStatus']>>;
    try {
      const reqTimeout = Math.max(5_000, Math.min(30_000, Math.max(0, deadline - Date.now())));
      batchStatus = await raceWithAbort(
        'SDK getRememberBulkStatus',
        sdk.getRememberBulkStatus(pendingIds, { timeoutMs: reqTimeout }),
        opts.signal,
      );
    } catch (err) {
      if (opts.signal?.aborted) throw err;
      const status = (err as { status?: number })?.status ?? 0;
      const isTransient =
        isRelayerRateLimitError(err) || status === 502 || status === 503 || status === 504;
      if (!isTransient || Date.now() >= deadline) {
        throw err;
      }
      retryAfterMs = Math.max(
        pollIntervalMs,
        parseRateLimitWaitMs(err, 1, pollIntervalMs * 2, 30_000),
      );
      continue;
    }

    const statusById = new Map<string, typeof batchStatus.results>();
    for (const item of batchStatus.results) {
      const bucket = statusById.get(item.job_id);
      if (bucket) bucket.push(item);
      else statusById.set(item.job_id, [item]);
    }

    const newlyCompleted: Array<{ jobId: string; namespace: string; blobId: string }> = [];
    for (const jobId of pendingIds) {
      const st = statusById.get(jobId)?.shift();
      if (!st) continue;
      const terminal = st.status === 'done' || st.status === 'failed' || st.status === 'not_found';
      for (let idx = 0; idx < jobIds.length; idx++) {
        if (jobIds[idx] !== jobId) continue;
        const ns = namespaces[idx] || st.namespace || '';
        if (st.status === 'done') {
          const wasDone = liveStates[idx] === 'done';
          liveStates[idx] = 'done';
          results[idx] = { id: jobId, blob_id: st.blob_id ?? '', status: 'done', namespace: ns };
          if (!wasDone && st.blob_id) {
            newlyCompleted.push({ jobId, namespace: ns, blobId: st.blob_id });
          }
        } else if (st.status === 'failed' || st.status === 'not_found') {
          liveStates[idx] = 'failed';
          results[idx] = {
            id: jobId,
            blob_id: '',
            status: 'failed',
            namespace: ns,
            error: st.status === 'not_found' ? 'job not found' : (st.error ?? 'unknown error'),
          };
        } else {
          liveStates[idx] = st.status;
        }
      }
      if (terminal) {
        pendingSet.delete(jobId);
      }
    }

    let done = 0;
    let uploaded = 0;
    let running = 0;
    let pending = 0;
    let failed = 0;
    for (const s of liveStates) {
      if (s === 'done') done += 1;
      else if (s === 'uploaded') uploaded += 1;
      else if (s === 'running') running += 1;
      else if (s === 'failed') failed += 1;
      else pending += 1;
    }
    opts.onPoll?.({
      done,
      uploaded,
      running,
      pending,
      failed,
      total: jobIds.length,
      newlyCompleted,
    });
  }

  const succeeded = results.filter((r) => r.status === 'done').length;
  return {
    results,
    total: results.length,
    succeeded,
    failed: results.length - succeeded,
  };
}

export class E2eMemWalClient {
  readonly serverUrl: string;
  readonly accountId: string;
  readonly seedHex: string;
  readonly publicKeyHex: string;
  readonly ownerBearerToken?: string;
  readonly sdk: MemWal;
  private readonly privKey: KeyObject;

  constructor(cfg: MemWalClientConfig) {
    this.serverUrl = cfg.serverUrl.replace(/\/+$/, '');
    this.accountId = normalizeSuiAddress(cfg.accountId);
    const parsed = parseEd25519Seed(cfg.delegatePrivateKey);
    this.seedHex = parsed.seedHex;
    this.publicKeyHex = parsed.publicKeyHex;
    this.privKey = parsed.privKey;
    this.ownerBearerToken = cfg.ownerBearerToken?.trim() || undefined;
    this.sdk = MemWal.create({
      key: this.seedHex,
      accountId: this.accountId,
      serverUrl: this.serverUrl,
      requestTimeoutMs: 60_000,
    });
  }

  destroy(): void {
    this.sdk.destroy();
  }

  /** Signed POST helper for admin endpoints (`/api/stats`, `/api/forget`) not exposed on the public SDK. */
  private async signedPost<T>(
    pathAndQuery: string,
    body: Record<string, unknown>,
    opts: { timeoutMs?: number; signal?: AbortSignal } = {},
  ): Promise<T> {
    return withRateLimitRetry(
      async () => {
        const bodyStr = JSON.stringify(body);
        const bodyHash = createHash('sha256').update(bodyStr).digest('hex');
        const timestamp = Math.floor(Date.now() / 1000).toString();
        const nonce = randomUUID();
        const canonical = `${timestamp}.POST.${pathAndQuery}.${bodyHash}.${nonce}.${this.accountId}`;
        const sigHex = sign(null, Buffer.from(canonical, 'utf8'), this.privKey).toString('hex');

        const timeoutSignal = AbortSignal.timeout(opts.timeoutMs ?? 60_000);
        const reqSignal = opts.signal ? AbortSignal.any([timeoutSignal, opts.signal]) : timeoutSignal;
        const res = await fetch(`${this.serverUrl}${pathAndQuery}`, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'x-public-key': this.publicKeyHex,
            'x-signature': sigHex,
            'x-timestamp': timestamp,
            'x-nonce': nonce,
            'x-account-id': this.accountId,
          },
          body: bodyStr,
          signal: reqSignal,
        });
        const text = await res.text();
        if (!res.ok) {
          throw Object.assign(new Error(`POST ${pathAndQuery} failed (${res.status}): ${text.slice(0, 300)}`), {
            status: res.status,
          });
        }
        return JSON.parse(text) as T;
      },
      { signal: opts.signal },
    );
  }

  async stats(namespace: string): Promise<{ owner: string; namespace: string; memory_count: number; storage_bytes: number }> {
    return this.signedPost('/api/stats', { namespace });
  }

  async forget(
    namespace: string,
    signal?: AbortSignal,
  ): Promise<{ deleted: number; namespace: string; owner: string }> {
    return this.signedPost('/api/forget', { namespace }, { signal });
  }

  async rememberBulkItemsAndWait(
    items: Array<{ namespace: string; text: string }>,
    opts: {
      timeoutMs?: number;
      signal?: AbortSignal;
      onBatchProgress?: (info: RememberBulkBatchProgress) => void;
    } = {},
  ): Promise<string[]> {
    const timeoutMs = opts.timeoutMs ?? 180_000;
    const blobIds: string[] = [];
    const totalBatches = Math.max(1, Math.ceil(items.length / MAX_BULK_BATCH));
    for (let offset = 0, batchIndex = 1; offset < items.length; offset += MAX_BULK_BATCH, batchIndex += 1) {
      const batch = items.slice(offset, offset + MAX_BULK_BATCH);
      const batchNamespaces = [...new Set(batch.map((item) => item.namespace))];
      const accepted = await withRateLimitRetry(
        () => raceWithAbort('SDK rememberBulkAsync', this.sdk.rememberBulkAsync(batch), opts.signal),
        { signal: opts.signal },
      );
      opts.onBatchProgress?.({
        batchIndex,
        totalBatches,
        status: 'submitted',
        batchSize: batch.length,
        completedCount: blobIds.length,
        totalCount: items.length,
        namespaces: batchNamespaces,
        jobIds: accepted.job_ids,
      });
      const batchItemNamespaces = batch.map((item) => item.namespace);
      const baseCompletedCount = blobIds.length;
      const result =
        typeof this.sdk.getRememberBulkStatus === 'function'
          ? await pollRememberJobsWithProgress(
              this.sdk,
              accepted.job_ids,
              batchItemNamespaces,
              {
                timeoutMs,
                pollIntervalMs: 3_000,
                signal: opts.signal,
                onPoll: (poll) => {
                  opts.onBatchProgress?.({
                    batchIndex,
                    totalBatches,
                    status: 'polling',
                    batchSize: batch.length,
                    completedCount: baseCompletedCount + poll.done,
                    totalCount: items.length,
                    namespaces: batchNamespaces,
                    jobIds: accepted.job_ids,
                    batchDone: poll.done,
                    batchUploaded: poll.uploaded,
                    batchRunning: poll.running,
                    batchPending: poll.pending,
                    batchFailed: poll.failed,
                    newlyCompleted: poll.newlyCompleted,
                  });
                },
              },
            )
          : await withRateLimitRetry(
              () =>
                raceWithAbort(
                  'SDK waitForRememberJobs',
                  this.sdk.waitForRememberJobs(accepted.job_ids, batchItemNamespaces, {
                    timeoutMs,
                    pollIntervalMs: 3_000,
                  }),
                  opts.signal,
                ),
              { signal: opts.signal },
            );
      if (result.failed > 0) {
        const failed = result.results.filter((r) => r.status !== 'done');
        throw new Error(
          `${result.failed}/${result.total} bulk remember jobs failed: ${failed
            .slice(0, 3)
            .map((f) => `${f.id}:${f.status}:${f.error ?? 'unknown'}`)
            .join(', ')}`,
        );
      }
      const createdMemories: Array<{ jobId: string; namespace: string; blobId: string }> = [];
      for (let i = 0; i < result.results.length; i++) {
        const item = result.results[i];
        assert.ok(item.blob_id, `Bulk remember job ${item.id} completed without blob_id`);
        blobIds.push(item.blob_id);
        createdMemories.push({
          jobId: item.id,
          namespace: batch[i]?.namespace ?? batchNamespaces[0] ?? '',
          blobId: item.blob_id,
        });
      }
      opts.onBatchProgress?.({
        batchIndex,
        totalBatches,
        status: 'completed',
        batchSize: batch.length,
        completedCount: blobIds.length,
        totalCount: items.length,
        namespaces: batchNamespaces,
        jobIds: accepted.job_ids,
        memories: createdMemories,
      });
    }
    return blobIds;
  }

  async rememberBulkAndWait(
    namespace: string,
    items: Array<{ text: string }>,
    timeoutMs = 180_000,
    signal?: AbortSignal,
    onBatchProgress?: (info: RememberBulkBatchProgress) => void,
  ): Promise<string[]> {
    return this.rememberBulkItemsAndWait(
      items.map((item) => ({ namespace, text: item.text })),
      { timeoutMs, signal, onBatchProgress },
    );
  }

  /** Abort-aware single remember + poll wrapper so teardown never blocks on a 120s SDK wait. */
  async rememberAndWait(
    namespace: string,
    text: string,
    opts: { timeoutMs?: number; pollIntervalMs?: number; signal?: AbortSignal } = {},
  ): Promise<{ jobId: string; blobId: string }> {
    const timeoutMs = opts.timeoutMs ?? 120_000;
    const pollIntervalMs = opts.pollIntervalMs ?? 3_000;
    const signal = opts.signal;
    if (signal?.aborted) throw makeAbortError('SDK remember', signal);

    const accepted = await withRateLimitRetry(
      () => raceWithAbort('SDK rememberAsync', this.sdk.rememberAsync(text, namespace), signal),
      { signal },
    );
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (signal?.aborted) throw makeAbortError('SDK remember poll', signal);
      const status = await withRateLimitRetry(
        () => raceWithAbort('SDK getRememberStatus', this.sdk.getRememberStatus(accepted.job_id), signal),
        { signal },
      );
      if (status.status === 'done') {
        assert.ok(status.blob_id, `Remember job ${accepted.job_id} completed without blob_id`);
        return { jobId: accepted.job_id, blobId: status.blob_id };
      }
      if (status.status === 'failed' || status.status === 'not_found') {
        throw new Error(`Remember job ${accepted.job_id} ${status.status}: ${status.error ?? 'unknown error'}`);
      }
      const remaining = deadline - Date.now();
      if (remaining <= 0) break;
      await sleepWithSignal(Math.min(pollIntervalMs, remaining), signal);
    }
    throw new Error(`Remember job ${accepted.job_id} did not complete within ${timeoutMs}ms`);
  }

  async listAllMemories(
    owner: string,
    opts: { cursor?: string; useBearerToken?: boolean; signal?: AbortSignal } = {},
  ): Promise<{
    memories: MemorySummary[];
    deleted: DeletedMemorySummary[];
    cursor: string | null;
    mustResync: boolean;
  }> {
    const normOwner = normalizeSuiAddress(owner);
    let cursor = opts.cursor;
    let hasMore = true;
    let mustResync = false;
    const memories: MemorySummary[] = [];
    const deleted: DeletedMemorySummary[] = [];

    while (hasMore) {
      const currentCursor = cursor;
      const page: MemoriesResult = await withRateLimitRetry(
        async () => {
          if (opts.useBearerToken) {
            assert.ok(this.ownerBearerToken, 'MEMWAL_OWNER_BEARER_TOKEN is required for bearer Read API check');
            const qs = new URLSearchParams({ limit: '500' });
            if (currentCursor) qs.set('updated_after', currentCursor);
            const pathAndQuery = `/v1/owners/${normOwner}/memories?${qs.toString()}`;
            const timeoutSignal = AbortSignal.timeout(30_000);
            const reqSignal = opts.signal ? AbortSignal.any([timeoutSignal, opts.signal]) : timeoutSignal;
            const res = await fetch(`${this.serverUrl}${pathAndQuery}`, {
              headers: { authorization: `Bearer ${this.ownerBearerToken}` },
              signal: reqSignal,
            });
            if (!res.ok) {
              const body = await res.text().catch(() => '');
              throw Object.assign(
                new Error(`Bearer GET ${pathAndQuery} failed (${res.status}): ${body.slice(0, 300)}`),
                { status: res.status },
              );
            }
            return (await res.json()) as MemoriesResult;
          }
          return raceWithAbort(
            'SDK listMemories',
            this.sdk.listMemories({ cursor: currentCursor, limit: 500 }),
            opts.signal,
          );
        },
        { signal: opts.signal },
      );
      memories.push(...page.memories);
      deleted.push(...(page.deleted ?? []));
      if (page.must_resync) mustResync = true;
      cursor = page.next_cursor ?? cursor;
      hasMore = page.has_more;
    }

    return { memories, deleted, cursor: cursor ?? null, mustResync };
  }

  mcpSession(): Promise<McpSession> {
    return openMcpSession(this.serverUrl, this.seedHex, this.accountId);
  }
}

function extractToolText(result: Record<string, unknown>): string {
  const content = result.content;
  if (!Array.isArray(content)) return '';
  return content
    .map((block: any) => (block && typeof block.text === 'string' ? block.text : ''))
    .filter(Boolean)
    .join('\n');
}

/** Drive the live relayer Streamable HTTP MCP endpoint (`POST /api/mcp`) via `@modelcontextprotocol/sdk`. */
async function openMcpSession(
  serverUrl: string,
  seedHex: string,
  accountId: string,
): Promise<McpSession> {
  const endpoint = new URL(`${serverUrl.replace(/\/+$/, '')}/api/mcp`);
  const transport = new StreamableHTTPClientTransport(endpoint, {
    requestInit: {
      headers: {
        authorization: `Bearer ${seedHex}`,
        'x-memwal-account-id': accountId,
        'x-memwal-client': 'renewal-e2e',
      },
    },
  });
  const client = new Client({ name: 'renewal-e2e', version: '1.0.0' });
  await client.connect(transport);

  return {
    callTool: async (name, args, signal) => {
      const result = await client.callTool(
        { name, arguments: args },
        undefined,
        signal ? { signal } : undefined,
      );
      return {
        isError: result.isError === true,
        text: extractToolText(result),
      };
    },
    close: async () => {
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        await Promise.race([
          transport.terminateSession().catch(() => {}),
          new Promise<void>((resolve) => {
            timer = setTimeout(resolve, 3_000);
            timer.unref?.();
          }),
        ]);
      } finally {
        if (timer) clearTimeout(timer);
      }
      await client.close().catch(() => {});
    },
  };
}

/**
 * Verify a `memwal_recall` MCP tool reply returned at least one non-degraded decrypted hit.
 * Fails on tool errors, empty/cutoff replies, partial decrypt-drop notices, or missing hit lines.
 */
export function assertMcpRecallHealthy(
  result: McpToolCallResult,
  expectedSubstring?: string,
): void {
  assert.equal(result.isError, false, `MCP recall returned isError=true: ${result.text}`);
  if (MCP_RECALL_EMPTY_RE.test(result.text)) {
    throw new Error(`MCP recall returned no hits: ${result.text}`);
  }
  if (MCP_RECALL_DEGRADED_RE.test(result.text)) {
    throw new Error(`MCP recall reported dropped/undecryptable hits: ${result.text}`);
  }
  if (!MCP_RECALL_HIT_LINE_RE.test(result.text)) {
    throw new Error(`MCP recall reply did not include numbered scored hits: ${result.text}`);
  }
  if (expectedSubstring && !result.text.includes(expectedSubstring)) {
    throw new Error('MCP recall hits did not contain expected namespace sentinel');
  }
}

/**
 * Submit a `memwal_remember` tool call and verify durable completion (`blob_id=`).
 * Supports inline completion and async `memwal_remember_status` polling; aborts cleanly on `signal`.
 */
export async function rememberViaMcpAndWait(
  session: Pick<McpSession, 'callTool'>,
  params: {
    namespace: string;
    text: string;
    timeoutMs?: number;
    pollWaitMs?: number;
    pollDelayMs?: number;
    signal?: AbortSignal;
  },
): Promise<{ blobId: string; jobId: string | null }> {
  if (params.signal?.aborted) {
    throw makeAbortError('MCP remember', params.signal);
  }
  const initial = await withRateLimitRetry(
    () =>
      session.callTool(
        'memwal_remember',
        { namespace: params.namespace, text: params.text },
        params.signal,
      ),
    { signal: params.signal },
  );
  assert.equal(initial.isError, false, `MCP remember failed: ${initial.text}`);

  const inlineBlob = BLOB_ID_RE.exec(initial.text)?.[1];
  if (inlineBlob) {
    return { blobId: inlineBlob, jobId: JOB_ID_RE.exec(initial.text)?.[1] ?? null };
  }

  const jobId = JOB_ID_RE.exec(initial.text)?.[1];
  assert.ok(jobId, `MCP remember returned neither blob_id nor job_id: ${initial.text}`);

  const timeoutMs = params.timeoutMs ?? 120_000;
  const pollWaitMs = params.pollWaitMs ?? 30_000;
  const pollDelayMs = params.pollDelayMs ?? 1_500;
  const deadline = Date.now() + timeoutMs;

  while (Date.now() < deadline) {
    if (params.signal?.aborted) {
      throw makeAbortError('MCP remember poll', params.signal);
    }
    const remainingMs = Math.max(1_000, deadline - Date.now());
    const status: McpToolCallResult = await withRateLimitRetry(
      () =>
        session.callTool(
          'memwal_remember_status',
          { job_id: jobId, waitMs: Math.min(pollWaitMs, remainingMs) },
          params.signal,
        ),
      { signal: params.signal },
    );
    assert.equal(status.isError, false, `MCP remember_status error for ${jobId}: ${status.text}`);

    const landedBlob = BLOB_ID_RE.exec(status.text)?.[1];
    if (landedBlob) {
      return { blobId: landedBlob, jobId };
    }
    if (STILL_UPLOADING_RE.test(status.text)) {
      const left = deadline - Date.now();
      if (left <= 0 || left <= pollDelayMs) break;
      await sleepWithSignal(pollDelayMs, params.signal);
      continue;
    }
    throw new Error(`MCP remember_status for ${jobId} returned unexpected response: ${status.text}`);
  }

  throw new Error(`MCP remember job ${jobId} did not produce blob_id within ${timeoutMs}ms`);
}
