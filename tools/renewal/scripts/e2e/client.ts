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

export interface RelayerConfig {
  network: string;
  packageId?: string;
  registryId?: string;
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
      throw new Error(`POST ${pathAndQuery} failed (${res.status}): ${text.slice(0, 300)}`);
    }
    return JSON.parse(text) as T;
  }

  async config(): Promise<RelayerConfig> {
    const res = await fetch(`${this.serverUrl}/config`, { signal: AbortSignal.timeout(15_000) });
    if (!res.ok) throw new Error(`GET /config failed (${res.status})`);
    return (await res.json()) as RelayerConfig;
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

  async rememberBulkAndWait(
    namespace: string,
    items: Array<{ text: string }>,
    timeoutMs = 180_000,
  ): Promise<string[]> {
    const blobIds: string[] = [];
    for (let offset = 0; offset < items.length; offset += MAX_BULK_BATCH) {
      const batch = items.slice(offset, offset + MAX_BULK_BATCH).map((item) => ({
        text: item.text,
        namespace,
      }));
      const result = await this.sdk.rememberBulkAndWait(batch, { timeoutMs, pollIntervalMs: 2_000 });
      if (result.failed > 0) {
        const failed = result.results.filter((r) => r.status !== 'done');
        throw new Error(
          `${result.failed}/${result.total} bulk remember jobs failed: ${failed
            .slice(0, 3)
            .map((f) => `${f.id}:${f.status}:${f.error ?? 'unknown'}`)
            .join(', ')}`,
        );
      }
      for (const item of result.results) {
        assert.ok(item.blob_id, `Bulk remember job ${item.id} completed without blob_id`);
        blobIds.push(item.blob_id);
      }
    }
    return blobIds;
  }

  /** Abort-aware single remember + poll wrapper so teardown never blocks on a 120s SDK wait. */
  async rememberAndWait(
    namespace: string,
    text: string,
    opts: { timeoutMs?: number; pollIntervalMs?: number; signal?: AbortSignal } = {},
  ): Promise<{ jobId: string; blobId: string }> {
    const timeoutMs = opts.timeoutMs ?? 120_000;
    const pollIntervalMs = opts.pollIntervalMs ?? 2_000;
    const signal = opts.signal;
    if (signal?.aborted) throw makeAbortError('SDK remember', signal);

    const accepted = await raceWithAbort('SDK rememberAsync', this.sdk.rememberAsync(text, namespace), signal);
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (signal?.aborted) throw makeAbortError('SDK remember poll', signal);
      const status = await raceWithAbort(
        'SDK getRememberStatus',
        this.sdk.getRememberStatus(accepted.job_id),
        signal,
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
    opts: { cursor?: string; useBearerToken?: boolean } = {},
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
      let page: MemoriesResult;
      if (opts.useBearerToken) {
        assert.ok(this.ownerBearerToken, 'MEMWAL_OWNER_BEARER_TOKEN is required for bearer Read API check');
        const qs = new URLSearchParams({ limit: '500' });
        if (cursor) qs.set('updated_after', cursor);
        const pathAndQuery = `/v1/owners/${normOwner}/memories?${qs.toString()}`;
        const res = await fetch(`${this.serverUrl}${pathAndQuery}`, {
          headers: { authorization: `Bearer ${this.ownerBearerToken}` },
          signal: AbortSignal.timeout(30_000),
        });
        if (!res.ok) throw new Error(`Bearer GET ${pathAndQuery} failed (${res.status})`);
        page = (await res.json()) as MemoriesResult;
      } else {
        page = await this.sdk.listMemories({ cursor, limit: 500 });
      }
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
  const initial = await session.callTool(
    'memwal_remember',
    { namespace: params.namespace, text: params.text },
    params.signal,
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
    const status = await session.callTool(
      'memwal_remember_status',
      { job_id: jobId, waitMs: Math.min(pollWaitMs, remainingMs) },
      params.signal,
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
