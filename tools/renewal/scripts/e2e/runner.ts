import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { normalizeSuiAddress } from '@mysten/sui/utils';
import postgres from 'postgres';
import { LiveChainClient, type RelayerConfig } from '../../src/chain.js';
import { RENEWAL_ADVISORY_LOCK_KEY } from '../../src/db.js';
import {
  NETWORK_DEFAULTS,
  assertChainIdentity,
  assertDatabaseHostAllowed,
  resolveNetworkConfig,
} from '../../src/network.js';
import { RenewalStore } from '../../src/store.js';
import { extractDatabaseSecretTokens } from '../../src/ui.js';
import { loadWritersFromFile, type WriterSpec } from '../../src/writers.js';
import type { E2eMemWalClient } from './client.js';

const PACKAGE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const CLI_ENTRY = path.join(PACKAGE_ROOT, 'src', 'cli.ts');
const TSX_LOADER = path.join(PACKAGE_ROOT, 'node_modules', 'tsx', 'dist', 'esm', 'index.mjs');

const PROD_TOKEN_RE = /(^|[-_.])(prod|production|mainnet)($|[-_.])/i;
const PRODUCTION_RELAYER_HOSTS = new Set(['relayer.memwal.ai', 'relayer.memory.walrus.xyz']);

const STRIPPED_CHILD_ENV_KEYS = [
  'MEMWAL_PRIVATE_KEY',
  'MEMWAL_OWNER_BEARER_TOKEN',
  'MEMWAL_DELEGATE_KEY',
] as const;

const SECRET_REGEXES = [
  /suiprivkey1[a-z0-9]+/gi,
  /Bearer\s+[A-Za-z0-9._~+/=-]{20,}/gi,
  /postgres(?:ql)?:\/\/[^/\s:@?#"'`]*:[^\s/?#"'`]+@/gi,
  /[?&]password=[^&\s#"'`]+/gi,
];

/** Build child env without E2E client secrets (`MEMWAL_PRIVATE_KEY`, `MEMWAL_OWNER_BEARER_TOKEN`). */
export function buildSanitizedChildEnv(
  extra?: NodeJS.ProcessEnv,
  base: NodeJS.ProcessEnv = process.env,
): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...base };
  for (const key of STRIPPED_CHILD_ENV_KEYS) {
    delete env[key];
  }
  if (extra) {
    Object.assign(env, extra);
  }
  return env;
}

/** Extract full URL plus high-entropy password tokens (raw + URL-decoded) from a Postgres connection URL. */
export function extractDatabasePasswordTokens(databaseUrl: string): string[] {
  const trimmed = databaseUrl.trim();
  if (!trimmed) return [];
  const tokens = new Set<string>([trimmed, ...extractDatabaseSecretTokens(trimmed)]);
  return [...tokens];
}

/** Scrub secret patterns and known sensitive tokens from a log/error string. */
export function scrubSecrets(text: string, forbiddenTokens: string[]): string {
  let out = text;
  for (const rx of SECRET_REGEXES) {
    out = out.replace(rx, '[REDACTED]');
  }
  const sorted = [...new Set(forbiddenTokens.filter((t) => t && t.length >= 4))].sort(
    (a, b) => b.length - a.length,
  );
  for (const token of sorted) {
    out = out.split(token).join('[REDACTED]');
  }
  return out;
}

/**
 * Scan logs, stderr, and output files to prove zero private keys, DB passwords,
 * bearer tokens, or user plaintext sentinels leaked into artifacts or console logs.
 */
export async function assertNoSecretOrPlaintextLeak(
  sources: Array<{ label: string; content?: string; filePath?: string; optional?: boolean }>,
  forbiddenTokens: string[],
): Promise<void> {
  const checks = [...new Set(forbiddenTokens.filter((t) => t && t.length >= 4))];
  for (const src of sources) {
    let body = '';
    if (src.content !== undefined) {
      body = src.content;
    } else if (src.filePath) {
      if (src.optional && !existsSync(src.filePath)) continue;
      body = await readFile(src.filePath, 'utf8');
    }
    for (const rx of SECRET_REGEXES) {
      rx.lastIndex = 0;
      if (rx.test(body)) {
        throw new Error(`Secret pattern ${rx} leaked in ${src.label}`);
      }
    }
    for (const token of checks) {
      if (body.includes(token)) {
        throw new Error(`Sensitive/plaintext token leaked in ${src.label}`);
      }
    }
  }
}

export function assertSafeTestnetServerUrl(serverUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(serverUrl);
  } catch {
    throw new Error('MEMWAL_SERVER_URL must be a valid http(s) URL');
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`MEMWAL_SERVER_URL must use http or https protocol, got ${parsed.protocol}`);
  }
  const host = parsed.hostname.toLowerCase();
  if (PRODUCTION_RELAYER_HOSTS.has(host) || PROD_TOKEN_RE.test(host)) {
    throw new Error(
      `Refusing to run live E2E harness against production/mainnet relayer host ${JSON.stringify(host)}`,
    );
  }
  return parsed.href.replace(/\/+$/, '');
}

export function assertSafeTestnetDatabaseUrl(databaseUrl: string): void {
  // Enforce direct (non-pooler) Postgres URL upfront, matching PostgresAdvisoryLock.
  assertDatabaseHostAllowed(databaseUrl, true, true);
  const parsed = new URL(databaseUrl);
  const host = parsed.hostname.toLowerCase();
  const dbName = decodeURIComponent(parsed.pathname.replace(/^\/+/, '')).toLowerCase();
  if (PROD_TOKEN_RE.test(host) || (dbName && PROD_TOKEN_RE.test(dbName))) {
    throw new Error(
      `Refusing to run live E2E harness against production/mainnet database target (${host}/${dbName || '?'})`,
    );
  }
}

export type E2eSqlQueryable = (
  strings: TemplateStringsArray,
  ...values: unknown[]
) => Promise<Array<Record<string, unknown>>>;

/**
 * Fail-closed target-DB guard for `e2e` and `e2e-cleanup`:
 * requires `watermarks` to exist with >= 1 non-NULL `chain_id` matching testnet
 * (`NETWORK_DEFAULTS.testnet.shortChainId`) and rejects mainnet or unknown chain IDs
 * so managed Postgres URLs without `prod`/`mainnet` tokens cannot pass.
 */
export async function assertTestnetDatabaseChainId(sql: E2eSqlQueryable): Promise<string> {
  const [hasWatermarks] = await sql`
    SELECT to_regclass('watermarks') IS NOT NULL AS exists
  `;
  if (!hasWatermarks?.exists) {
    throw new Error(
      'REFUSING to run live E2E harness against a database without a watermarks table (cannot verify testnet watermarks.chain_id)',
    );
  }
  const rows = await sql`
    SELECT DISTINCT encode(chain_id, 'hex') AS hex_chain_id
    FROM watermarks
  `;
  if (rows.length === 0) {
    throw new Error(
      'REFUSING to run live E2E harness against a database with an empty watermarks table (cannot verify testnet watermarks.chain_id)',
    );
  }
  for (const row of rows) {
    if (row.hex_chain_id === null || row.hex_chain_id === undefined || String(row.hex_chain_id) === '') {
      throw new Error(
        'REFUSING to run live E2E harness against a database with NULL watermarks.chain_id (cannot verify testnet chain_id)',
      );
    }
    const hex = String(row.hex_chain_id).toLowerCase();
    if (hex.startsWith(NETWORK_DEFAULTS.mainnet.shortChainId)) {
      throw new Error(
        `REFUSING to run live E2E harness against a MAINNET database (watermarks.chain_id starts with ${NETWORK_DEFAULTS.mainnet.shortChainId})`,
      );
    }
    if (!hex.startsWith(NETWORK_DEFAULTS.testnet.shortChainId)) {
      throw new Error(
        `REFUSING to run live E2E harness against a non-testnet database (watermarks.chain_id ${JSON.stringify(hex)} does not match testnet ${NETWORK_DEFAULTS.testnet.shortChainId})`,
      );
    }
  }
  return NETWORK_DEFAULTS.testnet.shortChainId;
}

async function verifyTestnetDatabaseChainId(
  databaseUrl: string,
  db?: Pick<E2eDb, 'assertTestnetChainId'>,
): Promise<string> {
  if (db) {
    return db.assertTestnetChainId();
  }
  const tempDb = new E2eDb(databaseUrl);
  try {
    return await tempDb.assertTestnetChainId();
  } finally {
    await tempDb.close();
  }
}

export function assertSafeRelayerConfig(config: Pick<RelayerConfig, 'network'>): void {
  const network = String(config.network ?? '').trim().toLowerCase();
  if (network !== 'testnet') {
    throw new Error(
      `Refusing to run live E2E harness: relayer GET /config reported network=${JSON.stringify(config.network)}, expected "testnet"`,
    );
  }
}

export function validateStopAfterBounds(phase: string, bulkCount: number, stopAfter: number): void {
  if (phase === 'all' || phase === 'stop-resume') {
    if (bulkCount < 2) {
      throw new Error(
        `--bulk-count (${bulkCount}) must be at least 2 for --phase ${phase} so stop/resume has an interrupt threshold strictly less than --bulk-count`,
      );
    }
    if (stopAfter >= bulkCount) {
      throw new Error(
        `stopAfter (${stopAfter}) must be strictly less than --bulk-count (${bulkCount})`,
      );
    }
  }
}

export interface TestnetGuardResult {
  serverBaseUrl: string;
  relayerConfig: RelayerConfig;
  writers: WriterSpec[];
  trustedUploaders: Set<string>;
  trustedUploaderCount: number;
  graphqlShortChainId: string;
  chain: LiveChainClient;
}

/**
 * Upfront safety verification executed before ANY phase writes blobs, mutates Postgres,
 * calls `/api/forget`, or spawns `tools/renewal` with `--allow-production`.
 */
export async function assertSafeTestnetTarget(params: {
  serverUrl: string;
  databaseUrl: string;
  db?: Pick<E2eDb, 'assertTestnetChainId'>;
  writersFile: string;
  owner: string;
  statsNamespace: string;
  client: E2eMemWalClient;
  signal?: AbortSignal;
}): Promise<TestnetGuardResult> {
  const serverBaseUrl = assertSafeTestnetServerUrl(params.serverUrl);
  assertSafeTestnetDatabaseUrl(params.databaseUrl);
  await verifyTestnetDatabaseChainId(params.databaseUrl, params.db);

  const writers = await loadWritersFromFile(params.writersFile, { requireMultiple: true });
  const networkConfig = resolveNetworkConfig('testnet', {
    relayerUrl: serverBaseUrl,
    suiGrpcUrl: process.env.SUI_GRPC_URL?.trim() || undefined,
    suiGraphqlUrl: process.env.SUI_GRAPHQL_URL?.trim() || undefined,
    relayUrl: process.env.WALRUS_RELAY_URL?.trim() || undefined,
    walrusAggregatorUrl: process.env.WALRUS_AGGREGATOR_URL?.trim() || undefined,
  });
  const chain = new LiveChainClient(networkConfig);

  const relayerConfig = await chain.checkRelayerConfig(
    serverBaseUrl,
    writers.map((w) => w.fundingAddress),
  );
  assertSafeRelayerConfig(relayerConfig);
  const trustedUploaders = new Set(
    relayerConfig.trustedBlobUploaderAddresses.map((addr) => normalizeSuiAddress(addr)),
  );

  const graphqlChainId = await chain.getGraphqlChainIdentifier(params.signal);
  const graphqlChain = assertChainIdentity(graphqlChainId, networkConfig);

  const stats = await params.client.stats(params.statsNamespace);
  assert.equal(
    normalizeSuiAddress(stats.owner),
    normalizeSuiAddress(params.owner),
    'Delegate key resolved owner does not match --owner',
  );

  return {
    serverBaseUrl,
    relayerConfig,
    writers,
    trustedUploaders,
    trustedUploaderCount: trustedUploaders.size,
    graphqlShortChainId: graphqlChain.shortChainId,
    chain,
  };
}

export interface TestnetCleanupGuardResult {
  serverBaseUrl: string;
  relayerConfig: RelayerConfig;
}

/**
 * Lightweight upfront testnet safety verification for `e2e-cleanup` (no writers file required,
 * since cleanup only calls `/api/forget` and reads Postgres `vector_entries`).
 */
export async function assertSafeTestnetCleanupTarget(params: {
  serverUrl: string;
  databaseUrl: string;
  db?: Pick<E2eDb, 'assertTestnetChainId'>;
  owner: string;
  statsNamespace: string;
  client: E2eMemWalClient;
  signal?: AbortSignal;
}): Promise<TestnetCleanupGuardResult> {
  const serverBaseUrl = assertSafeTestnetServerUrl(params.serverUrl);
  assertSafeTestnetDatabaseUrl(params.databaseUrl);
  await verifyTestnetDatabaseChainId(params.databaseUrl, params.db);

  const networkConfig = resolveNetworkConfig('testnet', {
    relayerUrl: serverBaseUrl,
    suiGrpcUrl: process.env.SUI_GRPC_URL?.trim() || undefined,
    suiGraphqlUrl: process.env.SUI_GRAPHQL_URL?.trim() || undefined,
    relayUrl: process.env.WALRUS_RELAY_URL?.trim() || undefined,
    walrusAggregatorUrl: process.env.WALRUS_AGGREGATOR_URL?.trim() || undefined,
  });
  const chain = new LiveChainClient(networkConfig);
  const relayerConfig = await chain.checkRelayerConfig(serverBaseUrl, []);
  assertSafeRelayerConfig(relayerConfig);

  const stats = await params.client.stats(params.statsNamespace);
  assert.equal(
    normalizeSuiAddress(stats.owner),
    normalizeSuiAddress(params.owner),
    'Delegate key resolved owner does not match --owner',
  );

  return { serverBaseUrl, relayerConfig };
}

export interface CliRunResult {
  exitCode: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
  events: Array<Record<string, unknown>>;
}

interface SpawnRenewalOptions {
  args: string[];
  env?: NodeJS.ProcessEnv;
  stopAfterMigrated?: number;
  stopSignal?: NodeJS.Signals;
  onEvent?: (event: Record<string, unknown>) => void;
  signal?: AbortSignal;
  graceMs?: number;
  killMs?: number;
  /** Internal test hook: override spawned command/args instead of default renewal CLI. */
  commandOverride?: { command: string; args: string[]; cwd?: string };
}

/**
 * Spawn `src/cli.ts` as a real Node subprocess, parsing NDJSON stdout lines live,
 * stripping E2E client secrets from the environment, and cleanly tearing down the
 * child on `AbortSignal` (`SIGINT` -> `SIGTERM` -> `SIGKILL`).
 */
export async function spawnRenewalCli(opts: SpawnRenewalOptions): Promise<CliRunResult> {
  if (opts.signal?.aborted) {
    throw new Error('Renewal CLI spawn aborted before start');
  }

  return new Promise((resolve, reject) => {
    const cliArgs = opts.args.includes('--no-env-files')
      ? opts.args
      : [...opts.args, '--no-env-files'];
    const cmd = opts.commandOverride?.command ?? process.execPath;
    const cmdArgs = opts.commandOverride?.args ?? [
      '--no-deprecation',
      '--import',
      TSX_LOADER,
      '--',
      CLI_ENTRY,
      ...cliArgs,
    ];
    const child = spawn(cmd, cmdArgs, {
      cwd: opts.commandOverride?.cwd ?? PACKAGE_ROOT,
      env: buildSanitizedChildEnv(opts.env),
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    let stdout = '';
    let stderr = '';
    let lineBuf = '';
    const events: Array<Record<string, unknown>> = [];
    let migratedCount = 0;
    let signalSent = false;
    let settled = false;
    let termTimer: ReturnType<typeof setTimeout> | null = null;
    let killTimer: ReturnType<typeof setTimeout> | null = null;

    const cleanupTimersAndListeners = () => {
      if (termTimer) clearTimeout(termTimer);
      if (killTimer) clearTimeout(killTimer);
      termTimer = null;
      killTimer = null;
      if (opts.signal) opts.signal.removeEventListener('abort', onAbort);
    };

    const requestShutdown = (sig: NodeJS.Signals) => {
      if (settled || child.exitCode !== null || child.signalCode !== null) return;
      child.kill(sig);
      if (!termTimer) {
        termTimer = setTimeout(() => {
          if (!settled && child.exitCode === null && child.signalCode === null) {
            child.kill('SIGTERM');
          }
          killTimer = setTimeout(() => {
            if (!settled && child.exitCode === null && child.signalCode === null) {
              child.kill('SIGKILL');
            }
          }, opts.killMs ?? 5_000);
          killTimer.unref?.();
        }, opts.graceMs ?? 10_000);
        termTimer.unref?.();
      }
    };

    const onAbort = () => {
      signalSent = true;
      requestShutdown('SIGINT');
    };

    if (opts.signal) {
      opts.signal.addEventListener('abort', onAbort, { once: true });
    }

    const handleLine = (line: string) => {
      const trimmed = line.trim();
      if (!trimmed.startsWith('{')) return;
      let parsed: Record<string, unknown>;
      try {
        parsed = JSON.parse(trimmed) as Record<string, unknown>;
      } catch {
        // Ignore non-JSON stdout lines.
        return;
      }
      events.push(parsed);
      opts.onEvent?.(parsed);
      if (parsed.event === 'migrated') {
        migratedCount += 1;
        if (
          opts.stopAfterMigrated !== undefined &&
          !signalSent &&
          migratedCount >= opts.stopAfterMigrated
        ) {
          signalSent = true;
          requestShutdown(opts.stopSignal ?? 'SIGINT');
        }
      }
    };

    child.stdout.on('data', (chunk: Buffer) => {
      const text = chunk.toString('utf8');
      stdout += text;
      lineBuf += text;
      let nl = lineBuf.indexOf('\n');
      while (nl !== -1) {
        handleLine(lineBuf.slice(0, nl));
        lineBuf = lineBuf.slice(nl + 1);
        nl = lineBuf.indexOf('\n');
      }
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
    });
    child.on('error', (err) => {
      settled = true;
      cleanupTimersAndListeners();
      reject(err);
    });
    child.on('close', (exitCode, signal) => {
      settled = true;
      cleanupTimersAndListeners();
      if (lineBuf.trim()) handleLine(lineBuf);
      resolve({ exitCode, signal, stdout, stderr, events });
    });
  });
}

export interface VectorChecksumRow {
  blobId: string;
  namespace: string;
  endEpoch: number | null;
  expiresAt: string | null;
  expirySyncedAt: string | null;
  importance: number | null;
  embeddingMd5: string;
}

export interface E2eDbNamespaceRow {
  namespace: string;
  rowCount: number;
  lastUpdatedAt: string | null;
}

/** Single shared Postgres connection pool for an entire live E2E run. */
export class E2eDb {
  private readonly sql: ReturnType<typeof postgres>;

  constructor(databaseUrl: string) {
    this.sql = postgres(databaseUrl, { max: 2, idle_timeout: 10 });
  }

  async assertTestnetChainId(): Promise<string> {
    return assertTestnetDatabaseChainId(this.sql as unknown as E2eSqlQueryable);
  }

  async listE2eNamespaces(owner: string): Promise<E2eDbNamespaceRow[]> {
    const normOwner = normalizeSuiAddress(owner);
    const rows = await this.sql`
      SELECT v.namespace,
             COUNT(*)::int AS row_count,
             MAX(v.updated_at) AS last_updated_at
      FROM vector_entries v
      LEFT JOIN memory_tombstones t ON t.memory_id = v.id
      WHERE t.memory_id IS NULL
        AND v.owner = ${normOwner}
        AND v.namespace LIKE 'renew-e2e-%'
      GROUP BY v.namespace
      ORDER BY MAX(v.updated_at) DESC NULLS LAST, v.namespace ASC
    `;
    return rows.map((r) => ({
      namespace: String(r.namespace),
      rowCount: Number(r.row_count ?? 0),
      lastUpdatedAt: r.last_updated_at ? new Date(r.last_updated_at).toISOString() : null,
    }));
  }

  async isRenewalAdvisoryLockHeld(): Promise<boolean> {
    const rows = await this.sql`
      SELECT EXISTS (
        SELECT 1 FROM pg_locks
        WHERE locktype = 'advisory'
          AND objsubid = 1
          AND granted = true
          AND ((classid::bigint << 32) | (objid::bigint & 4294967295)) = ${RENEWAL_ADVISORY_LOCK_KEY}::bigint
      ) AS held
    `;
    return Boolean(rows[0]?.held);
  }

  async updateVectorImportance(ids: string[], importance: number): Promise<number> {
    const rows = await this.sql`
      UPDATE vector_entries
      SET importance = ${importance}, updated_at = NOW()
      WHERE id = ANY(${ids})
      RETURNING id
    `;
    return rows.length;
  }

  async resetExpiryForSweep(ids: string[]): Promise<number> {
    const rows = await this.sql`
      UPDATE vector_entries
      SET expiry_synced_at = NULL,
          expires_at = NULL
      WHERE id = ANY(${ids})
      RETURNING id
    `;
    return rows.length;
  }

  async fetchVectorChecksums(
    owner: string,
    namespaces: string[],
  ): Promise<Map<string, VectorChecksumRow>> {
    const rows = await this.sql`
      SELECT id,
             blob_id,
             namespace,
             end_epoch,
             expires_at,
             expiry_synced_at,
             importance,
             md5(embedding::text) AS embedding_md5
      FROM vector_entries
      WHERE owner = ${owner}
        AND namespace = ANY(${namespaces})
    `;
    const map = new Map<string, VectorChecksumRow>();
    for (const r of rows) {
      map.set(String(r.id), {
        blobId: String(r.blob_id),
        namespace: String(r.namespace),
        endEpoch: r.end_epoch === null ? null : Number(r.end_epoch),
        expiresAt: r.expires_at ? new Date(r.expires_at).toISOString() : null,
        expirySyncedAt: r.expiry_synced_at ? new Date(r.expiry_synced_at).toISOString() : null,
        importance: r.importance === null ? null : Number(r.importance),
        embeddingMd5: String(r.embedding_md5),
      });
    }
    return map;
  }

  async close(): Promise<void> {
    await this.sql.end({ timeout: 5 });
  }
}

/**
 * Verify every renewed `(owner, blob_id)` in SQLite journal executed at most one
 * finalized `renew.register` and one finalized `renew.certify_transfer`.
 */
export function assertExactlyOnceRenewalJournal(
  stateDir: string,
  runId: string,
): { migrated: number; finalizedRegisters: number; finalizedCertifies: number } {
  const store = new RenewalStore(stateDir, { readOnly: true });
  try {
    const memories = store.listMemories(runId);
    let finalizedRegisters = 0;
    let finalizedCertifies = 0;
    for (const m of memories) {
      const regs = store.getJournalEntries(runId, m.owner, m.blobId, 'renew.register', 'finalized');
      const certs = store.getJournalEntries(
        runId,
        m.owner,
        m.blobId,
        'renew.certify_transfer',
        'finalized',
      );
      if (regs.length > 1) {
        throw new Error(`Double register detected for ${m.owner}/${m.blobId}: ${regs.length} txs`);
      }
      if (certs.length > 1) {
        throw new Error(`Double certify detected for ${m.owner}/${m.blobId}: ${certs.length} txs`);
      }
      finalizedRegisters += regs.length;
      finalizedCertifies += certs.length;
    }
    return {
      migrated: memories.filter((m) => m.stage === 'migrated').length,
      finalizedRegisters,
      finalizedCertifies,
    };
  } finally {
    store.close();
  }
}
