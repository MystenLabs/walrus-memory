import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, randomUUID, sign } from 'node:crypto';
import {
  MemWal,
  type DeletedMemorySummary,
  type HealthResult,
  type MemoriesResult,
  type MemorySummary,
  type RecallResult,
  type RestoreResult,
} from '@mysten-incubation/memwal';
import { decodeSuiPrivateKey } from '@mysten/sui/cryptography';
import { normalizeSuiAddress } from '@mysten/sui/utils';
import { openMcpSession, type McpSession } from './mcp.js';

const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const MAX_BULK_BATCH = 20;

export interface MemWalClientConfig {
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
  private readonly sdk: MemWal;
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
  private async signedPost<T>(pathAndQuery: string, body: Record<string, unknown>, timeoutMs = 60_000): Promise<T> {
    const bodyStr = JSON.stringify(body);
    const bodyHash = createHash('sha256').update(bodyStr).digest('hex');
    const timestamp = Math.floor(Date.now() / 1000).toString();
    const nonce = randomUUID();
    const canonical = `${timestamp}.POST.${pathAndQuery}.${bodyHash}.${nonce}.${this.accountId}`;
    const sigHex = sign(null, Buffer.from(canonical, 'utf8'), this.privKey).toString('hex');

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
      signal: AbortSignal.timeout(timeoutMs),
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

  async health(): Promise<HealthResult> {
    return this.sdk.health();
  }

  async stats(namespace: string): Promise<{ owner: string; namespace: string; memory_count: number; storage_bytes: number }> {
    return this.signedPost('/api/stats', { namespace });
  }

  async forget(namespace: string): Promise<{ deleted: number; namespace: string; owner: string }> {
    return this.signedPost('/api/forget', { namespace });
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

  async rememberAndWait(namespace: string, text: string, timeoutMs = 120_000): Promise<{ jobId: string; blobId: string }> {
    const res = await this.sdk.rememberAndWait(text, namespace, { timeoutMs, pollIntervalMs: 2_000 });
    return { jobId: res.job_id ?? res.id, blobId: res.blob_id };
  }

  async recall(
    namespace: string,
    query: string,
    opts: { limit?: number; sort?: 'relevance' | 'recent' } = {},
  ): Promise<RecallResult> {
    return this.sdk.recall({
      query,
      namespace,
      limit: opts.limit ?? 20,
      ...(opts.sort ? { sort: opts.sort } : {}),
    });
  }

  async restore(namespace: string, limit = 20): Promise<RestoreResult> {
    return this.sdk.restore(namespace, limit);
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
