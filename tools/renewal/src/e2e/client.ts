import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, randomUUID, sign } from 'node:crypto';
import { decodeSuiPrivateKey } from '@mysten/sui/cryptography';
import { normalizeSuiAddress } from '@mysten/sui/utils';
import { openMcpSession, type McpSession } from './mcp.js';

const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

export interface MemWalClientConfig {
  serverUrl: string;
  delegatePrivateKey: string;
  accountId: string;
  ownerBearerToken?: string;
}

export interface MemoryReadItem {
  memory_id: string;
  namespace_id: string;
  blob_id: string;
  created_at: string;
  updated_at: string;
  size: number;
  status: string;
  end_epoch: number | null;
  expires_at: string | null;
  importance: number | null;
}

export interface MemoriesPage {
  memories: MemoryReadItem[];
  deleted: Array<{ memory_id: string; namespace_id: string; deleted_at: string }>;
  next_cursor: string | null;
  has_more: boolean;
  must_resync: boolean;
  snapshot_version: number;
}

export interface RecallResultItem {
  blob_id: string;
  text: string;
  distance: number;
  created_at?: string | null;
}

export interface RecallResponse {
  results: RecallResultItem[];
  total: number;
  dropped?: number;
  dropped_count?: number;
}

export function parseEd25519Seed(raw: string): { seedHex: string; publicKeyHex: string } {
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
  return { seedHex: seed.toString('hex'), publicKeyHex: spki.subarray(-32).toString('hex') };
}

export class E2eMemWalClient {
  readonly serverUrl: string;
  readonly accountId: string;
  readonly seedHex: string;
  readonly publicKeyHex: string;
  readonly ownerBearerToken?: string;
  private readonly privKey: ReturnType<typeof createPrivateKey>;

  constructor(cfg: MemWalClientConfig) {
    this.serverUrl = cfg.serverUrl.replace(/\/+$/, '');
    this.accountId = normalizeSuiAddress(cfg.accountId);
    const parsed = parseEd25519Seed(cfg.delegatePrivateKey);
    this.seedHex = parsed.seedHex;
    this.publicKeyHex = parsed.publicKeyHex;
    this.ownerBearerToken = cfg.ownerBearerToken?.trim() || undefined;
    this.privKey = createPrivateKey({
      key: Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(this.seedHex, 'hex')]),
      format: 'der',
      type: 'pkcs8',
    });
  }

  private async signedFetch<T>(
    method: 'GET' | 'POST',
    pathAndQuery: string,
    body?: Record<string, unknown>,
    opts: { includeDelegateKey?: boolean; timeoutMs?: number } = {},
  ): Promise<T> {
    const bodyStr = method === 'GET' ? '' : JSON.stringify(body ?? {});
    const bodyHash = createHash('sha256').update(bodyStr).digest('hex');
    const timestamp = Math.floor(Date.now() / 1000).toString();
    const nonce = randomUUID();
    const canonical = `${timestamp}.${method}.${pathAndQuery}.${bodyHash}.${nonce}.${this.accountId}`;
    const sigHex = sign(null, Buffer.from(canonical, 'utf8'), this.privKey).toString('hex');

    const headers: Record<string, string> = {
      'x-public-key': this.publicKeyHex,
      'x-signature': sigHex,
      'x-timestamp': timestamp,
      'x-nonce': nonce,
      'x-account-id': this.accountId,
    };
    if (method === 'POST') headers['content-type'] = 'application/json';
    if (opts.includeDelegateKey) headers['x-delegate-key'] = this.seedHex;

    const res = await fetch(`${this.serverUrl}${pathAndQuery}`, {
      method,
      headers,
      body: method === 'GET' ? undefined : bodyStr,
      signal: AbortSignal.timeout(opts.timeoutMs ?? 60_000),
    });
    const text = await res.text();
    if (!res.ok) {
      throw new Error(`${method} ${pathAndQuery} failed (${res.status}): ${text.slice(0, 300)}`);
    }
    return JSON.parse(text) as T;
  }

  async health(): Promise<{ status: string; write_ready?: boolean; writes?: string; version?: string }> {
    const res = await fetch(`${this.serverUrl}/health`, { signal: AbortSignal.timeout(15_000) });
    if (!res.ok) throw new Error(`GET /health failed (${res.status})`);
    return (await res.json()) as any;
  }

  async stats(namespace: string): Promise<{ owner: string; namespace: string; memory_count: number; storage_bytes: number }> {
    return this.signedFetch('POST', '/api/stats', { namespace });
  }

  async rememberBulk(namespace: string, items: Array<{ text: string; importance?: number }>): Promise<string[]> {
    const res = await this.signedFetch<{ jobs?: Array<{ job_id: string }>; job_ids?: string[] }>(
      'POST',
      '/api/remember/bulk',
      { namespace, items: items.map((i) => ({ text: i.text, importance: i.importance ?? 0.5 })) },
    );
    if (Array.isArray(res.jobs)) return res.jobs.map((j) => j.job_id);
    if (Array.isArray(res.job_ids)) return res.job_ids;
    throw new Error(`Unexpected /api/remember/bulk response: ${JSON.stringify(res).slice(0, 200)}`);
  }

  async rememberAndWait(namespace: string, text: string, timeoutMs = 120_000): Promise<{ jobId: string; blobId: string }> {
    const accepted = await this.signedFetch<{ job_id: string }>('POST', '/api/remember', { text, namespace });
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const st = await this.signedFetch<{ status: string; blob_id?: string; error?: string }>(
        'GET',
        `/api/remember/${accepted.job_id}`,
      );
      if (st.status === 'done' && st.blob_id) return { jobId: accepted.job_id, blobId: st.blob_id };
      if (st.status === 'failed') throw new Error(`remember job ${accepted.job_id} failed: ${st.error ?? 'unknown'}`);
      await new Promise((r) => setTimeout(r, 2_000));
    }
    throw new Error(`remember job ${accepted.job_id} timed out after ${timeoutMs}ms`);
  }

  async waitForBulkJobs(jobIds: string[], timeoutMs = 180_000): Promise<Map<string, string>> {
    const done = new Map<string, string>();
    const pending = new Set(jobIds);
    const deadline = Date.now() + timeoutMs;
    while (pending.size > 0 && Date.now() < deadline) {
      const batch = [...pending].slice(0, 50);
      const res = await this.signedFetch<{
        jobs: Array<{ job_id: string; status: string; blob_id?: string; error?: string }>;
      }>('POST', '/api/remember/bulk/status', { job_ids: batch });
      for (const j of res.jobs) {
        if (j.status === 'done' && j.blob_id) {
          done.set(j.job_id, j.blob_id);
          pending.delete(j.job_id);
        } else if (j.status === 'failed') {
          throw new Error(`bulk remember job ${j.job_id} failed: ${j.error ?? 'unknown'}`);
        }
      }
      if (pending.size > 0) await new Promise((r) => setTimeout(r, 2_500));
    }
    if (pending.size > 0) throw new Error(`${pending.size} bulk remember jobs timed out`);
    return done;
  }

  async recall(
    namespace: string,
    query: string,
    opts: { limit?: number; sort?: 'relevance' | 'recent' } = {},
  ): Promise<RecallResponse> {
    return this.signedFetch(
      'POST',
      '/api/recall',
      { namespace, query, limit: opts.limit ?? 20, ...(opts.sort ? { sort: opts.sort } : {}) },
      { includeDelegateKey: true },
    );
  }

  async forget(namespace: string): Promise<{ deleted: number; namespace: string; owner: string }> {
    return this.signedFetch('POST', '/api/forget', { namespace });
  }

  async restore(namespace: string, limit = 20): Promise<{ restored: number; skipped: number; failed: number; total: number }> {
    return this.signedFetch('POST', '/api/restore', { namespace, limit }, { includeDelegateKey: true, timeoutMs: 120_000 });
  }

  async listAllMemories(
    owner: string,
    opts: { cursor?: string; useBearerToken?: boolean } = {},
  ): Promise<{ memories: MemoryReadItem[]; deleted: MemoriesPage['deleted']; cursor: string | null; mustResync: boolean }> {
    const normOwner = normalizeSuiAddress(owner);
    let cursor = opts.cursor;
    let hasMore = true;
    let mustResync = false;
    const memories: MemoryReadItem[] = [];
    const deleted: MemoriesPage['deleted'] = [];
    while (hasMore) {
      const qs = new URLSearchParams({ limit: '500' });
      if (cursor) qs.set('updated_after', cursor);
      const pathAndQuery = `/v1/owners/${normOwner}/memories?${qs.toString()}`;
      let page: MemoriesPage;
      if (opts.useBearerToken) {
        assert.ok(this.ownerBearerToken, 'MEMWAL_OWNER_BEARER_TOKEN is required for bearer Read API check');
        const res = await fetch(`${this.serverUrl}${pathAndQuery}`, {
          headers: { authorization: `Bearer ${this.ownerBearerToken}` },
          signal: AbortSignal.timeout(30_000),
        });
        if (!res.ok) throw new Error(`Bearer GET ${pathAndQuery} failed (${res.status})`);
        page = (await res.json()) as MemoriesPage;
      } else {
        page = await this.signedFetch<MemoriesPage>('GET', pathAndQuery);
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
