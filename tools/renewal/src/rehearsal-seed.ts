import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { parseArgs, promisify } from 'node:util';
import { Transaction } from '@mysten/sui/transactions';
import { normalizeSuiAddress } from '@mysten/sui/utils';
import postgres from 'postgres';
import {
  LiveChainClient,
  addressBalanceExpiration,
  computeExpiryDate,
  extractBlobEndEpoch,
} from './chain.js';
import {
  buildParseArgsOptions,
  buildRehearsalSeedResumeCommand,
  formatModeUsage,
  parsePositiveInt,
} from './cli-modes.js';
import {
  resolveCliEnvDefaults,
  resolveDefaultSeedStateDir,
  resolveRenewalLogPath,
} from './env.js';
import { MetadataWorkerPool } from './metadata.js';
import {
  MAX_WALRUS_EPOCHS,
  NETWORK_DEFAULTS,
  assertChainIdentity,
  assertDatabaseHostAllowed,
  isForbiddenFetchUrl,
  resolveNetworkConfig,
} from './network.js';
import {
  RelayCertificate,
  extractCreatedBlobObjectId,
  shouldInvalidateWalrusOnError,
} from './renew.js';
import {
  Semaphore,
  cleanError,
  isDefaultRetryableError,
  withBackoffRetry,
} from './retry.js';
import { jsonStable } from './store.js';
import {
  RenewalUi,
  extractDatabaseSecretTokens,
  formatDurationMs,
  jsonStableScrubbed,
  scrubCredentials,
  shortIdentifier,
} from './ui.js';
import {
  AddressBalanceLedger,
  CliSigner,
  enforceAddressBalanceCoinIntents,
  loadWritersFromFile,
  type WriterSpec,
} from './writers.js';

const exec = promisify(execFile);

class SeedAbortedError extends Error {
  constructor(message = 'Seed aborted') {
    super(message);
    this.name = 'SeedAbortedError';
  }
}

/**
 * Synthetic multi-bucket ciphertext size distribution approximating typical
 * encrypted memory payloads (mostly 256B-4KiB with a heavy tail up to ~768KiB).
 */
export const PRODUCTION_SIZE_BUCKETS = [
  { label: '256B-512B', weight: 3_800, minBytes: 256, maxBytes: 512, targetAvgBytes: 384 },
  { label: '513B-1KiB', weight: 2_900, minBytes: 513, maxBytes: 1_024, targetAvgBytes: 720 },
  { label: '1KiB-2KiB', weight: 800, minBytes: 1_025, maxBytes: 2_048, targetAvgBytes: 1_400 },
  { label: '2KiB-4KiB', weight: 2_150, minBytes: 2_049, maxBytes: 4_096, targetAvgBytes: 2_650 },
  { label: '4KiB-16KiB', weight: 240, minBytes: 4_097, maxBytes: 16_384, targetAvgBytes: 7_200 },
  { label: '16KiB-64KiB', weight: 95, minBytes: 16_385, maxBytes: 65_536, targetAvgBytes: 34_000 },
  { label: '64KiB-256KiB', weight: 12, minBytes: 65_537, maxBytes: 262_144, targetAvgBytes: 115_000 },
  { label: '256KiB-768KiB', weight: 3, minBytes: 262_145, maxBytes: 786_432, targetAvgBytes: 480_000 },
] as const;

const TOTAL_BUCKET_WEIGHT = PRODUCTION_SIZE_BUCKETS.reduce((acc, b) => acc + b.weight, 0);
const REHEARSAL_NAMESPACES = ['default', 'work', 'personal', 'agent-session', 'coding'] as const;
const EMBEDDING_DIM = 1536;
const UNIT_EMBEDDING_LITERAL = `[1,${Array.from({ length: EMBEDDING_DIM - 1 }, () => '0').join(',')}]`;

/** Fast deterministic PRNG (Mulberry32) for reproducible synthetic cohorts. */
export function createSeededRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296;
  };
}

function sampleTriangularInt(min: number, max: number, mode: number, u: number): number {
  if (min >= max) return min;
  const clampedMode = Math.max(min, Math.min(max, mode));
  const split = (clampedMode - min) / (max - min);
  const val =
    u < split
      ? min + Math.sqrt(u * (max - min) * (clampedMode - min))
      : max - Math.sqrt((1 - u) * (max - min) * (max - clampedMode));
  return Math.max(min, Math.min(max, Math.round(val)));
}

export function sampleProductionSizeBytes(rng: () => number): { bytes: number; bucket: string } {
  const pick = rng() * TOTAL_BUCKET_WEIGHT;
  let acc = 0;
  let chosen: (typeof PRODUCTION_SIZE_BUCKETS)[number] = PRODUCTION_SIZE_BUCKETS[0];
  for (const b of PRODUCTION_SIZE_BUCKETS) {
    acc += b.weight;
    if (pick <= acc) {
      chosen = b;
      break;
    }
  }
  const mode = 3 * chosen.targetAvgBytes - chosen.minBytes - chosen.maxBytes;
  const bytes = sampleTriangularInt(chosen.minBytes, chosen.maxBytes, mode, rng());
  return { bytes, bucket: chosen.label };
}

export function buildSyntheticOwners(ownerCount: number, seedTag: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < ownerCount; i++) {
    const hex = createHash('sha256').update(`memwal-rehearsal-owner:${seedTag}:${i}`).digest('hex');
    out.push(normalizeSuiAddress(`0x${hex}`));
  }
  return out;
}

/**
 * Synthetic skewed owner distribution (1 heavy owner ~20% of blobs, a small tier of medium
 * owners ~20%, and a long tail of smaller owners ~60%) so per-owner lease scan caching
 * is realistically exercised during rehearsal.
 */
export function assignSkewedOwnerIndex(seq: number, totalCount: number, ownerCount: number): number {
  if (ownerCount <= 1) return 0;
  const whaleQuota = Math.max(1, Math.floor(totalCount * 0.2));
  if (seq < whaleQuota) return 0;
  if (ownerCount >= 7) {
    const mediumOwners = Math.min(5, ownerCount - 2);
    const mediumQuota = whaleQuota + Math.floor(totalCount * 0.2);
    if (seq < mediumQuota) {
      return 1 + ((seq - whaleQuota) % mediumOwners);
    }
    const tailOwners = ownerCount - 1 - mediumOwners;
    return 1 + mediumOwners + ((seq - mediumQuota) % tailOwners);
  }
  return 1 + ((seq - whaleQuota) % (ownerCount - 1));
}

export interface RehearsalSeedItem {
  seq: number;
  vectorEntryId: string;
  owner: string;
  namespace: string;
  sizeBytes: number;
  bucket: string;
}

export interface RehearsalCohortPlan {
  seedTag: string;
  count: number;
  ownerCount: number;
  totalBytes: number;
  avgBytes: number;
  minBytes: number;
  p50Bytes: number;
  p95Bytes: number;
  p99Bytes: number;
  maxBytes: number;
  whaleOwnerBlobs: number;
  buckets: Record<string, number>;
  items: RehearsalSeedItem[];
}

export function buildRehearsalCohortPlan(params: {
  count: number;
  ownerCount: number;
  seedTag: string;
  seed?: number;
}): RehearsalCohortPlan {
  const rng = createSeededRng(params.seed ?? 2026_0101);
  const owners = buildSyntheticOwners(params.ownerCount, params.seedTag);
  const items: RehearsalSeedItem[] = [];
  const buckets: Record<string, number> = {};
  const sizes: number[] = [];
  let totalBytes = 0;
  let whaleOwnerBlobs = 0;

  for (let seq = 0; seq < params.count; seq++) {
    const { bytes, bucket } = sampleProductionSizeBytes(rng);
    const ownerIdx = assignSkewedOwnerIndex(seq, params.count, params.ownerCount);
    if (ownerIdx === 0) whaleOwnerBlobs += 1;
    const owner = owners[ownerIdx];
    const namespace = REHEARSAL_NAMESPACES[seq % REHEARSAL_NAMESPACES.length];
    items.push({
      seq,
      vectorEntryId: `rehearsal-${params.seedTag}-${String(seq).padStart(6, '0')}`,
      owner,
      namespace,
      sizeBytes: bytes,
      bucket,
    });
    buckets[bucket] = (buckets[bucket] ?? 0) + 1;
    sizes.push(bytes);
    totalBytes += bytes;
  }

  sizes.sort((a, b) => a - b);
  const pct = (p: number) =>
    sizes.length === 0 ? 0 : sizes[Math.min(sizes.length - 1, Math.max(0, Math.ceil(p * sizes.length) - 1))];

  return {
    seedTag: params.seedTag,
    count: params.count,
    ownerCount: params.ownerCount,
    totalBytes,
    avgBytes: sizes.length > 0 ? Math.round((totalBytes / sizes.length) * 10) / 10 : 0,
    minBytes: sizes[0] ?? 0,
    p50Bytes: pct(0.5),
    p95Bytes: pct(0.95),
    p99Bytes: pct(0.99),
    maxBytes: sizes[sizes.length - 1] ?? 0,
    whaleOwnerBlobs,
    buckets,
    items,
  };
}

/** Generate deterministic opaque ciphertext bytes unique per (seedTag, seq). */
export function generateDeterministicCiphertext(seedTag: string, seq: number, sizeBytes: number): Uint8Array {
  const out = new Uint8Array(sizeBytes);
  let offset = 0;
  let counter = 0;
  while (offset < sizeBytes) {
    const block = createHash('sha256')
      .update(`memwal-rehearsal-blob:${seedTag}:${seq}:${counter++}`)
      .digest();
    const take = Math.min(block.length, sizeBytes - offset);
    out.set(block.subarray(0, take), offset);
    offset += take;
  }
  return out;
}

export interface SeedCliOptions {
  help: boolean;
  interactive: boolean;
  ci: boolean;
  count: number;
  ownerCount: number;
  seedTag: string;
  seedEpochs: number;
  workers: number;
  chainConcurrency: number;
  metadataThreads: number;
  writersFile?: string;
  stateDir: string;
  dryRun: boolean;
  allowRehearsalDb: boolean;
  truncateExisting: boolean;
  envFiles: string[];
  noEnvFiles: boolean;
  suiGrpcUrl?: string;
  relayUrl?: string;
  databaseUrlOverride?: string;
}

export function parseSeedArgs(argv: string[]): SeedCliOptions {
  const { values } = parseArgs({
    args: argv,
    allowPositionals: false,
    options: buildParseArgsOptions('rehearsal-seed'),
  });

  if (values.help) {
    return { help: true } as SeedCliOptions;
  }

  const seedTag = ((values['seed-tag'] as string | undefined) ?? 'rehearsal').trim();
  if (!/^[A-Za-z0-9-]{1,40}$/.test(seedTag)) {
    throw new Error(`--seed-tag must match /^[A-Za-z0-9-]{1,40}$/, got ${JSON.stringify(seedTag)}`);
  }

  let stateDirArg: string | undefined;
  if (values['state-dir'] !== undefined) {
    const trimmed = String(values['state-dir']).trim();
    if (!trimmed) {
      throw new Error('--state-dir must be a non-empty path');
    }
    stateDirArg = trimmed;
  }

  return {
    help: false,
    interactive: Boolean(values.interactive),
    ci: Boolean(values.ci),
    count: parsePositiveInt(values.count as string | undefined, 10_000, '--count', 100_000),
    ownerCount: parsePositiveInt(values['owner-count'] as string | undefined, 100, '--owner-count', 5_000),
    seedTag,
    seedEpochs: parsePositiveInt(values['seed-epochs'] as string | undefined, 2, '--seed-epochs', MAX_WALRUS_EPOCHS),
    workers: parsePositiveInt(values.workers as string | undefined, 16, '--workers', 64),
    chainConcurrency: parsePositiveInt(values['chain-concurrency'] as string | undefined, 16, '--chain-concurrency', 32),
    metadataThreads: parsePositiveInt(values['metadata-threads'] as string | undefined, 8, '--metadata-threads', 16),
    writersFile: (values['writers-file'] as string | undefined)?.trim() || undefined,
    stateDir: stateDirArg ? path.resolve(stateDirArg) : resolveDefaultSeedStateDir(),
    dryRun: Boolean(values['dry-run']),
    allowRehearsalDb: Boolean(values['allow-rehearsal-db']),
    truncateExisting: Boolean(values['truncate-existing']),
    envFiles: (values['env-file'] as string[] | undefined) ?? [],
    noEnvFiles: Boolean(values['no-env-files']),
    suiGrpcUrl: (values['sui-grpc-url'] as string | undefined)?.trim() || undefined,
    relayUrl: (values['relay-url'] as string | undefined)?.trim() || undefined,
  };
}

function openSeedStore(stateDir: string): DatabaseSync {
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const db = new DatabaseSync(path.join(stateDir, 'seed.sqlite'));
  db.exec('PRAGMA busy_timeout = 5000;');
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA synchronous = NORMAL;');
  db.exec(`
    CREATE TABLE IF NOT EXISTS seed_items (
      seed_tag TEXT NOT NULL,
      seq INTEGER NOT NULL,
      vector_entry_id TEXT NOT NULL,
      owner TEXT NOT NULL,
      namespace TEXT NOT NULL,
      size_bytes INTEGER NOT NULL,
      blob_id TEXT NULL,
      object_id TEXT NULL,
      end_epoch INTEGER NULL,
      register_digest TEXT NULL,
      certify_digest TEXT NULL,
      stage TEXT NOT NULL DEFAULT 'pending',
      last_error TEXT NULL,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (seed_tag, seq)
    );
  `);
  return db;
}

export type SqlQueryable = (strings: TemplateStringsArray, ...values: any[]) => Promise<any[]>;

export function cohortVectorIdRegex(seedTag: string): string {
  assert.match(seedTag, /^[A-Za-z0-9-]{1,40}$/, `Invalid seedTag ${JSON.stringify(seedTag)}`);
  return `^rehearsal-${seedTag}-[0-9]+$`;
}

export async function truncateRehearsalCohort(sql: SqlQueryable, seedTag: string): Promise<string> {
  const pattern = cohortVectorIdRegex(seedTag);
  const [hasTombstones] = await sql`
    SELECT to_regclass('memory_tombstones') IS NOT NULL AS exists
  `;
  if (hasTombstones?.exists) {
    await sql`DELETE FROM memory_tombstones WHERE memory_id ~ ${pattern}`;
  }
  await sql`DELETE FROM vector_entries WHERE id ~ ${pattern}`;
  return pattern;
}

/**
 * Fail-closed target-DB guard for the testnet rehearsal seeder:
 * - When `watermarks` exists, requires >= 1 row and rejects any NULL, mainnet, or non-testnet `chain_id`.
 * - Rejects any database containing non-`rehearsal-%` rows in `vector_entries` or `memory_tombstones`
 *   (so server-only databases without an indexer `watermarks` table still fail closed).
 */
export async function assertNotMainnetDatabase(sql: SqlQueryable): Promise<void> {
  const [hasWatermarks] = await sql`
    SELECT to_regclass('watermarks') IS NOT NULL AS exists
  `;
  if (hasWatermarks?.exists) {
    const rows = await sql`
      SELECT DISTINCT encode(chain_id, 'hex') AS hex_chain_id
      FROM watermarks
    `;
    if (rows.length === 0) {
      throw new Error(
        'REFUSING to seed against a database with empty watermarks table (cannot verify testnet chain_id)',
      );
    }
    for (const row of rows) {
      if (row.hex_chain_id === null || row.hex_chain_id === undefined || String(row.hex_chain_id) === '') {
        throw new Error(
          'REFUSING to seed against a database with NULL watermarks.chain_id (cannot verify testnet chain_id)',
        );
      }
      const hex = String(row.hex_chain_id).toLowerCase();
      if (hex.startsWith(NETWORK_DEFAULTS.mainnet.shortChainId)) {
        throw new Error(
          `REFUSING to seed against a MAINNET database (watermarks.chain_id starts with ${NETWORK_DEFAULTS.mainnet.shortChainId})`,
        );
      }
      if (!hex.startsWith(NETWORK_DEFAULTS.testnet.shortChainId)) {
        throw new Error(
          `REFUSING to seed against a non-testnet database (watermarks.chain_id ${JSON.stringify(hex)} does not match testnet ${NETWORK_DEFAULTS.testnet.shortChainId})`,
        );
      }
    }
  }

  const [nonRehearsalVectors] = await sql`
    SELECT EXISTS (
      SELECT 1 FROM vector_entries WHERE id NOT LIKE 'rehearsal-%' LIMIT 1
    ) AS has_rows
  `;
  if (nonRehearsalVectors?.has_rows) {
    throw new Error(
      'REFUSING to seed against a database containing non-rehearsal vector_entries rows; use a dedicated empty or rehearsal-only testnet database',
    );
  }

  const [hasTombstones] = await sql`
    SELECT to_regclass('memory_tombstones') IS NOT NULL AS exists
  `;
  if (hasTombstones?.exists) {
    const [nonRehearsalTombstones] = await sql`
      SELECT EXISTS (
        SELECT 1 FROM memory_tombstones WHERE memory_id NOT LIKE 'rehearsal-%' LIMIT 1
      ) AS has_rows
    `;
    if (nonRehearsalTombstones?.has_rows) {
      throw new Error(
        'REFUSING to seed against a database containing non-rehearsal memory_tombstones rows; use a dedicated rehearsal-only testnet database',
      );
    }
  }
}

async function upsertRehearsalVectorEntry(
  sql: SqlQueryable,
  hasUpdatedXidColumn: boolean,
  params: {
    id: string;
    owner: string;
    blobId: string;
    namespace: string;
    sizeBytes: number;
    endEpoch: number;
    expiresAt: Date;
  },
): Promise<void> {
  if (hasUpdatedXidColumn) {
    await sql`
      INSERT INTO vector_entries (
        id, owner, blob_id, embedding, namespace, blob_size_bytes,
        importance, end_epoch, expires_at, expiry_synced_at, updated_xid
      ) VALUES (
        ${params.id},
        ${params.owner},
        ${params.blobId},
        ${UNIT_EMBEDDING_LITERAL}::vector,
        ${params.namespace},
        ${params.sizeBytes},
        0.5,
        ${params.endEpoch},
        ${params.expiresAt},
        NOW(),
        pg_current_xact_id()
      )
      ON CONFLICT (id) DO UPDATE SET
        owner = EXCLUDED.owner,
        namespace = EXCLUDED.namespace,
        blob_id = EXCLUDED.blob_id,
        blob_size_bytes = EXCLUDED.blob_size_bytes,
        end_epoch = EXCLUDED.end_epoch,
        expires_at = EXCLUDED.expires_at,
        expiry_synced_at = NOW(),
        updated_at = NOW(),
        updated_xid = pg_current_xact_id()
    `;
    return;
  }
  await sql`
    INSERT INTO vector_entries (
      id, owner, blob_id, embedding, namespace, blob_size_bytes,
      importance, end_epoch, expires_at, expiry_synced_at
    ) VALUES (
      ${params.id},
      ${params.owner},
      ${params.blobId},
      ${UNIT_EMBEDDING_LITERAL}::vector,
      ${params.namespace},
      ${params.sizeBytes},
      0.5,
      ${params.endEpoch},
      ${params.expiresAt},
      NOW()
    )
    ON CONFLICT (id) DO UPDATE SET
      owner = EXCLUDED.owner,
      namespace = EXCLUDED.namespace,
      blob_id = EXCLUDED.blob_id,
      blob_size_bytes = EXCLUDED.blob_size_bytes,
      end_epoch = EXCLUDED.end_epoch,
      expires_at = EXCLUDED.expires_at,
      expiry_synced_at = NOW(),
      updated_at = NOW()
  `;
}

function createTestnetGuardedFetch(nativeFetch: typeof fetch, defaultTimeoutMs = 60_000): typeof fetch {
  return (async (input: any, init?: any) => {
    const rawUrl = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    if (isForbiddenFetchUrl(rawUrl, 'testnet')) {
      throw new Error(`Forbidden service or cross-network request blocked: ${rawUrl}`);
    }
    if (init?.signal != null) {
      return nativeFetch(input, init);
    }
    if (input instanceof Request && input.signal != null) {
      if (init && 'signal' in init) {
        const { signal: _nullSignal, ...restInit } = init;
        return nativeFetch(input, restInit);
      }
      return nativeFetch(input, init);
    }
    return nativeFetch(input, { ...(init ?? {}), signal: AbortSignal.timeout(defaultTimeoutMs) });
  }) as typeof fetch;
}

export async function executeRehearsalSeed(opts: SeedCliOptions): Promise<void> {
  if (opts.help) {
    console.log(formatModeUsage('rehearsal-seed'));
    return;
  }

  const envDefaults = resolveCliEnvDefaults({
    explicitEnvFiles: opts.envFiles,
    noEnvFiles: opts.noEnvFiles,
    network: 'testnet',
  });

  const cohort = buildRehearsalCohortPlan({
    count: opts.count,
    ownerCount: opts.ownerCount,
    seedTag: opts.seedTag,
  });

  if (opts.dryRun) {
    const { items: _items, ...summary } = cohort;
    console.log(
      jsonStable({
        mode: 'dry_run',
        network: 'testnet',
        seedEpochs: opts.seedEpochs,
        ...summary,
      }),
    );
    return;
  }

  const databaseUrl = opts.databaseUrlOverride?.trim() || process.env.DATABASE_URL?.trim();
  if (!databaseUrl) throw new Error('DATABASE_URL environment variable is required');
  const resolvedWritersFile = opts.writersFile ?? envDefaults.defaultTestnetWritersFile;
  if (!resolvedWritersFile) throw new Error('--writers-file <path> is required');

  try {
    assertDatabaseHostAllowed(databaseUrl, opts.allowRehearsalDb, false);
  } catch (error) {
    const msg = cleanError(error).replace('--allow-production', '--allow-rehearsal-db');
    throw new Error(msg, { cause: error });
  }
  let writers: WriterSpec[];
  try {
    writers = await loadWritersFromFile(resolvedWritersFile, { requireMultiple: true });
  } catch (error) {
    const msg = cleanError(error).replace(
      /;\s*pass --allow-single-writer.*$/i,
      '; rehearsal seeding requires at least 2 writers in --writers-file',
    );
    throw new Error(msg, { cause: error });
  }

  const dbSecretTokens = extractDatabaseSecretTokens(databaseUrl);
  const scrub = (text: string) => scrubCredentials(text, dbSecretTokens);
  const seedLogPath = resolveRenewalLogPath({
    mode: 'rehearsal-seed',
    id: opts.seedTag,
    stateDir: opts.stateDir,
    defaultStateDir: resolveDefaultSeedStateDir(),
  });
  const ui = new RenewalUi({
    format: 'auto',
    logPath: seedLogPath,
    scrub,
    runHeader: `=== rehearsal-seed tag=${opts.seedTag} count=${opts.count} owners=${opts.ownerCount} epochs=${opts.seedEpochs} ===`,
  });
  const emitSeedEvent = (event: string, data: Record<string, unknown> = {}) => {
    ui.appendLogLines(`EVENT ${event}: ${jsonStableScrubbed(data, scrub, scrubCredentials)}`);
    if (ui.format === 'json') {
      console.log(
        jsonStableScrubbed({ at: new Date().toISOString(), event, ...data }, scrub, scrubCredentials),
      );
    }
  };

  const resumeCommand = buildRehearsalSeedResumeCommand({
    seedTag: opts.seedTag,
    count: opts.count,
    ownerCount: opts.ownerCount,
    seedEpochs: opts.seedEpochs,
    writersFile: resolvedWritersFile,
    defaultWritersFile: envDefaults.defaultTestnetWritersFile,
    workers: opts.workers,
    chainConcurrency: opts.chainConcurrency,
    metadataThreads: opts.metadataThreads,
    stateDir: opts.stateDir,
    defaultStateDir: resolveDefaultSeedStateDir(),
    allowRehearsalDb: opts.allowRehearsalDb,
    envFiles: opts.envFiles,
    noEnvFiles: opts.noEnvFiles,
    suiGrpcUrl: opts.suiGrpcUrl,
    relayUrl: opts.relayUrl,
  });

  let stepFailed = false;
  try {
    const networkConfig = resolveNetworkConfig('testnet', {
      suiGrpcUrl: opts.suiGrpcUrl ?? (process.env.SUI_GRPC_URL?.trim() || undefined),
      relayUrl: opts.relayUrl ?? (process.env.WALRUS_RELAY_URL?.trim() || undefined),
    });
    globalThis.fetch = createTestnetGuardedFetch(globalThis.fetch);

    ui.section(`Rehearsal Seed (${opts.seedTag})`);
    const preflightStep = 'Verify Sui testnet env & rehearsal DB safety';
    ui.startStep(preflightStep, 'checking sui client active-env...');

    const activeEnv = (await exec('sui', ['client', 'active-env'])).stdout.trim();
    if (activeEnv !== 'testnet') {
      throw new Error(`Sui CLI active-env is ${JSON.stringify(activeEnv)}, expected "testnet"`);
    }

    const rpcReadConcurrency = Math.max(8, Math.min(16, opts.chainConcurrency));
    const chain = new LiveChainClient(
      networkConfig,
      globalThis.fetch,
      undefined,
      undefined,
      undefined,
      rpcReadConcurrency,
    );
    ui.updateStep('verifying Sui testnet chain identity...');
    const actualChainId = await chain.getChainIdentifier();
    assertChainIdentity(actualChainId, networkConfig);

    const sql = postgres(databaseUrl, { max: Math.min(16, Math.max(4, opts.workers)), idle_timeout: 20 });
    const metadataPool = new MetadataWorkerPool(opts.metadataThreads);
    const chainSem = new Semaphore(opts.chainConcurrency);
    let seedStore: DatabaseSync | null = null;

    const abortController = new AbortController();
    const triggerAbort = (reason: unknown) => {
      if (!abortController.signal.aborted) {
        abortController.abort(reason);
      }
      chainSem.cancelWaiters(new SeedAbortedError());
    };
    const onSignal = (sig: NodeJS.Signals) => {
      const firstSignal = !abortController.signal.aborted;
      triggerAbort(new Error(`Interrupted by ${sig}`));
      if (firstSignal) {
        try {
          ui.emitEvent('shutdown_signal_received', { signal: sig });
        } catch {
          // Ignore output-stream write errors during signal handling.
        }
      }
    };
    process.on('SIGINT', onSignal);
    process.on('SIGTERM', onSignal);

    try {
      ui.updateStep('verifying rehearsal-only testnet DB watermarks & row safety...');
      await assertNotMainnetDatabase(sql);
      ui.updateStep('opening seed.sqlite & probing Postgres schema...');
      seedStore = openSeedStore(opts.stateDir);
      const [updatedXidProbe] = (await sql`
        SELECT EXISTS (
          SELECT 1 FROM pg_attribute
          WHERE attrelid = 'vector_entries'::regclass
            AND attname = 'updated_xid'
            AND NOT attisdropped
        ) AS exists
      `) as Array<{ exists?: boolean }>;
      const hasUpdatedXidColumn = Boolean(updatedXidProbe?.exists);

      if (opts.truncateExisting) {
        const doneBefore = (
          seedStore
            .prepare(`SELECT COUNT(*) AS c FROM seed_items WHERE seed_tag = ? AND stage = 'done'`)
            .get(opts.seedTag) as { c: number }
        ).c;
        if (doneBefore > 0) {
          throw new Error(
            `Refusing --truncate-existing when local seed.sqlite already has ${doneBefore} completed items for tag ${opts.seedTag}`,
          );
        }
        ui.updateStep(`truncating prior rehearsal-${opts.seedTag}-* rows in Postgres...`);
        const pattern = await truncateRehearsalCohort(sql, opts.seedTag);
        emitSeedEvent('seed_truncated_existing', { seedTag: opts.seedTag, pattern });
      }

      const existingRows = seedStore
        .prepare(`SELECT seq, owner, stage FROM seed_items WHERE seed_tag = ?`)
        .all(opts.seedTag) as Array<{ seq: number; owner: string; stage: string }>;
      const doneSeqs = new Set(existingRows.filter((r) => r.stage === 'done').map((r) => Number(r.seq)));
      const seenAccounts = new Set(
        existingRows.filter((r) => r.stage === 'done' && r.owner).map((r) => String(r.owner)),
      );

      const pending = cohort.items.filter((item) => !doneSeqs.has(item.seq));
      ui.updateStep(`fetching SUI/WAL balances for ${writers.length} testnet writer(s)...`, [
        `checkpoints: ${doneSeqs.size} done · ${pending.length} pending`,
      ]);
      const balancesBefore = await chain.getWriterBalances(writers.map((w) => w.fundingAddress));
      ui.completeStep(
        preflightStep,
        `tag=${opts.seedTag} · ${doneSeqs.size} done, ${pending.length} pending · ${writers.length} writers`,
      );
      emitSeedEvent('seed_start', {
        seedTag: opts.seedTag,
        totalTarget: cohort.count,
        alreadyDone: doneSeqs.size,
        remaining: pending.length,
        ownerCount: cohort.ownerCount,
        whaleOwnerBlobs: cohort.whaleOwnerBlobs,
        avgBytes: cohort.avgBytes,
        seedEpochs: opts.seedEpochs,
        writers: writers.length,
        balancesBefore,
      });

      if (pending.length === 0) {
        emitSeedEvent('seed_complete', { seedTag: opts.seedTag, seeded: cohort.count, newlySeeded: 0 });
        ui.completeStep('Seed synthetic cohort', `all ${cohort.count} items already seeded`);
        return;
      }

      ui.renderInterruptBanner({
        message:
          `Press Ctrl-C once at any time to pause cleanly. Completed items checkpoint in ${path.join(opts.stateDir, 'seed.sqlite')} (full log: ${seedLogPath}).`,
        resumeLabel: 'Resume / retry (omit --truncate-existing):',
        resumeCommand,
      });

      const seedStep = `Seeding ${pending.length} synthetic testnet memories (tag=${opts.seedTag})`;
      const startMs = Date.now();
      let newlySeeded = 0;
      let failures = 0;
      const activeWorkers = new Map<number, string>();
      const recentCreated: string[] = [];

      const formatByteSize = (b: number): string =>
        b >= 1024 * 1024
          ? `${(b / (1024 * 1024)).toFixed(2)} MiB`
          : b >= 1024
            ? `${(b / 1024).toFixed(1)} KiB`
            : `${b} B`;
      const relayHost = (() => {
        try {
          return new URL(networkConfig.relayUrl).host;
        } catch {
          return networkConfig.relayUrl;
        }
      })();

      const refreshSeedSpinner = () => {
        const totalDone = doneSeqs.size + newlySeeded;
        const elapsedMs = Math.max(1, Date.now() - startMs);
        const rate = newlySeeded > 0 ? ` · ${(newlySeeded / (elapsedMs / 60_000)).toFixed(1)}/min` : '';
        const failPart = failures > 0 ? ` · ${failures} err` : '';
        const detail = `${totalDone}/${cohort.count} memories · ${seenAccounts.size}/${cohort.ownerCount} accounts${rate}${failPart}`;
        const lines: string[] = [];
        for (const activeLine of [...activeWorkers.values()].slice(0, 3)) {
          lines.push(`active:  ${activeLine}`);
        }
        if (activeWorkers.size > 3) {
          lines.push(`active:  +${activeWorkers.size - 3} more worker(s) in flight`);
        }
        for (const createdLine of recentCreated.slice(0, 3)) {
          lines.push(`created: ${createdLine}`);
        }
        ui.updateStep(detail, lines);
      };

      ui.startStep(seedStep, `${doneSeqs.size}/${cohort.count} memories · ${seenAccounts.size}/${cohort.ownerCount} accounts`);

      const signers = new Map(
        writers.map((w) => [w.fundingAddress, new CliSigner(w.fundingAlias, w.fundingPublicKey)]),
      );
      const ledger = new AddressBalanceLedger(new Set(writers.map((w) => w.fundingAddress)), chain);

      const upsertItem = seedStore.prepare(`
        INSERT INTO seed_items (
          seed_tag, seq, vector_entry_id, owner, namespace, size_bytes,
          blob_id, object_id, end_epoch, register_digest, certify_digest, stage, last_error, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(seed_tag, seq) DO UPDATE SET
          blob_id = COALESCE(excluded.blob_id, seed_items.blob_id),
          object_id = COALESCE(excluded.object_id, seed_items.object_id),
          end_epoch = COALESCE(excluded.end_epoch, seed_items.end_epoch),
          register_digest = COALESCE(excluded.register_digest, seed_items.register_digest),
          certify_digest = COALESCE(excluded.certify_digest, seed_items.certify_digest),
          stage = excluded.stage,
          last_error = excluded.last_error,
          updated_at = excluded.updated_at
      `);

      const submitTx = async (
        writerAddress: string,
        buildTx: () => Transaction,
        tag: string,
      ): Promise<{ digest: string; transaction: any }> => {
        return chainSem.run(
          async () => {
            if (abortController.signal.aborted) throw new SeedAbortedError();
            const signer = signers.get(writerAddress)!;
            const sender = normalizeSuiAddress(signer.toSuiAddress());

            let bytes!: Uint8Array;
            let digest!: string;
            let data!: ReturnType<Transaction['getData']>;
            for (let attempt = 0; attempt < 2; attempt++) {
              if (abortController.signal.aborted) throw new SeedAbortedError();
              try {
                bytes = await withBackoffRetry(
                  `seed.tx.build(${tag})`,
                  async () => {
                    if (abortController.signal.aborted) throw new SeedAbortedError();
                    const tx = buildTx();
                    tx.setSenderIfNotSet(sender);
                    enforceAddressBalanceCoinIntents(tx);
                    tx.setGasPayment([]);
                    const suiEpoch = await chain.getCurrentSuiEpoch();
                    tx.setExpiration(
                      addressBalanceExpiration(
                        suiEpoch,
                        Buffer.from(`${opts.seedTag}:${tag}`),
                        networkConfig.chainId,
                        `${attempt}`,
                      ),
                    );
                    return tx.build({ client: chain.sui });
                  },
                  {
                    maxAttempts: 6,
                    baseDelayMs: 500,
                    maxDelayMs: 15_000,
                    signal: abortController.signal,
                  },
                );
                const built = Transaction.from(bytes);
                digest = await built.getDigest();
                data = built.getData();
                break;
              } catch (error) {
                if (abortController.signal.aborted || error instanceof SeedAbortedError) throw error;
                if (shouldInvalidateWalrusOnError(error)) {
                  chain.invalidateWalrusClient();
                  if (attempt === 0) continue;
                }
                throw error;
              }
            }

            if (abortController.signal.aborted) throw new SeedAbortedError();
            const release = await ledger.reserveForTransaction(data);
            let submittedToChain = false;
            try {
              if (abortController.signal.aborted) throw new SeedAbortedError();
              const signed = await signer.signTransaction(bytes);
              if (abortController.signal.aborted) throw new SeedAbortedError();
              submittedToChain = true;
              const execRes = await chain.executeTransaction(bytes, signed.signature, sender);
              if (execRes?.FailedTransaction) {
                const statusStr = JSON.stringify(execRes.FailedTransaction.status);
                if (shouldInvalidateWalrusOnError(statusStr)) {
                  chain.invalidateWalrusClient();
                }
                throw new Error(`On-chain tx failed (${digest}): ${statusStr}`);
              }
              const waited = await chain.waitForTransaction(digest);
              if (waited?.FailedTransaction) {
                const statusStr = JSON.stringify(waited.FailedTransaction.status);
                if (shouldInvalidateWalrusOnError(statusStr)) {
                  chain.invalidateWalrusClient();
                }
                throw new Error(`Finalized tx failed (${digest}): ${statusStr}`);
              }
              const finalTx = waited?.Transaction ?? execRes?.Transaction;
              assert.ok(finalTx, `Missing finalized transaction for ${digest}`);
              return { digest, transaction: finalTx };
            } catch (error) {
              if (shouldInvalidateWalrusOnError(error)) {
                chain.invalidateWalrusClient();
              }
              throw error;
            } finally {
              if (submittedToChain) {
                chain.invalidateBalanceCache(sender);
              }
              release();
            }
          },
          {
            isCancelled: () => abortController.signal.aborted,
            makeCancelError: () => new SeedAbortedError(),
          },
        );
      };

      const seedOne = async (item: RehearsalSeedItem): Promise<void> => {
        const setWorkerStage = (stage: string) => {
          activeWorkers.set(
            item.seq,
            `#${item.seq} acct ${shortIdentifier(item.owner, 6, 4)} · mem ${item.vectorEntryId} (${item.namespace}, ${formatByteSize(item.sizeBytes)}) · ${stage}`,
          );
          refreshSeedSpinner();
        };

        try {
          const writer = writers[item.seq % writers.length];
          setWorkerStage('encode');
          const bytes = generateDeterministicCiphertext(opts.seedTag, item.seq, item.sizeBytes);
          const sha256 = createHash('sha256').update(bytes).digest('hex');
          const sysState = await chain.getSystemState();
          const computed = await metadataPool.computeUnverified({
            bytes,
            numShards: sysState.numShards,
          });

          const nonce = randomBytes(32);
          const attributes = {
            memwal_owner: item.owner,
            memwal_namespace: item.namespace,
          };

          setWorkerStage('register');
          const reg = await submitTx(
            writer.fundingAddress,
            () => {
              const walrus = chain.getWalrusClient();
              const tx = new Transaction();
              tx.add(
                walrus.sendUploadRelayTip({
                  size: bytes.length,
                  blobDigest: new Uint8Array(Buffer.from(sha256, 'hex')),
                  nonce,
                }),
              );
              const blob = tx.add(
                walrus.registerBlob({
                  size: bytes.length,
                  epochs: opts.seedEpochs,
                  blobId: computed.blobId,
                  rootHash: computed.rootHash,
                  deletable: true,
                  attributes,
                }),
              );
              tx.transferObjects([blob], normalizeSuiAddress(writer.fundingAddress));
              return tx;
            },
            `seed-reg:${item.seq}`,
          );
          const createdObjectId = extractCreatedBlobObjectId(reg.transaction, networkConfig.walrusPackageId);

          const uploadStartedMs = Date.now();
          setWorkerStage(
            `upload -> ${relayHost} · blob ${shortIdentifier(computed.blobId, 8, 6)} · obj ${shortIdentifier(createdObjectId, 6, 4)}`,
          );
          const relayResp = await withBackoffRetry(
            `seed.uploadRelay(${computed.blobId})`,
            () =>
              chain.getWalrusClient().writeBlobToUploadRelay({
                blobId: computed.blobId,
                blob: bytes,
                nonce,
                txDigest: reg.digest,
                blobObjectId: createdObjectId,
                deletable: true,
                encodingType: 'RS2',
              }),
            {
              signal: abortController.signal,
              shouldRetry: (err) =>
                isDefaultRetryableError(err) || /not found|indexing|transaction.*unknown|tip/i.test(cleanError(err)),
              onRetry: ({ attempt, maxAttempts, delayMs, error }) => {
                setWorkerStage(
                  `upload retry ${attempt + 1}/${maxAttempts} in ${formatDurationMs(delayMs)} · blob ${shortIdentifier(computed.blobId, 8, 6)}`,
                );
                ui.appendLogLines(
                  `BLOB_UPLOAD_RETRY: seq=${item.seq} id=${item.vectorEntryId} owner=${item.owner} blobId=${computed.blobId} objectId=${createdObjectId} bytes=${bytes.length} attempt=${attempt + 1}/${maxAttempts} delayMs=${delayMs} error=${error}`,
                );
              },
            },
          );
          ui.appendLogLines(
            `BLOB_UPLOADED: seq=${item.seq} id=${item.vectorEntryId} owner=${item.owner} blobId=${computed.blobId} objectId=${createdObjectId} bytes=${bytes.length} relay=${relayHost} durationMs=${Date.now() - uploadStartedMs}`,
          );
          const certificate = RelayCertificate.serialize(relayResp.certificate).toBase64();

          setWorkerStage(`certify · obj ${shortIdentifier(createdObjectId, 6, 4)}`);
          const cert = await submitTx(
            writer.fundingAddress,
            () => {
              const tx = chain.getWalrusClient().certifyBlobTransaction({
                blobId: computed.blobId,
                blobObjectId: createdObjectId,
                certificate,
                deletable: true,
              });
              tx.transferObjects([tx.object(createdObjectId)], normalizeSuiAddress(item.owner));
              return tx;
            },
            `seed-cert:${item.seq}`,
          );

          setWorkerStage(`upsert db · blob ${shortIdentifier(computed.blobId, 8, 6)}`);
          const [obj, schedule] = await Promise.all([
            chain.getObject(createdObjectId, { retryNotFound: true, signal: abortController.signal }),
            chain.getEpochSchedule(),
          ]);
          const endEpoch = extractBlobEndEpoch(obj);
          const expiresAt = computeExpiryDate(endEpoch, schedule);

          await withBackoffRetry(
            `seed.db.upsert(${item.vectorEntryId})`,
            () =>
              upsertRehearsalVectorEntry(sql, hasUpdatedXidColumn, {
                id: item.vectorEntryId,
                owner: item.owner,
                blobId: computed.blobId,
                namespace: item.namespace,
                sizeBytes: bytes.length,
                endEpoch,
                expiresAt,
              }),
            {
              maxAttempts: 4,
              baseDelayMs: 500,
              maxDelayMs: 5_000,
              signal: abortController.signal,
              shouldRetry: (err) => {
                if (isDefaultRetryableError(err)) return true;
                const code =
                  err && typeof err === 'object' && 'code' in err
                    ? String((err as { code?: unknown }).code ?? '')
                    : '';
                return /^(CONNECTION_CLOSED|CONNECT_TIMEOUT|CONNECTION_ENDED|53300|57P0[123]|40001|40P01|0800[036])$/.test(
                  code,
                );
              },
            },
          );

          upsertItem.run(
            opts.seedTag,
            item.seq,
            item.vectorEntryId,
            item.owner,
            item.namespace,
            bytes.length,
            computed.blobId,
            createdObjectId,
            endEpoch,
            reg.digest,
            cert.digest,
            'done',
            null,
            new Date().toISOString(),
          );

          const isNewAccount = !seenAccounts.has(item.owner);
          if (isNewAccount) {
            seenAccounts.add(item.owner);
            ui.appendLogLines(
              `ACCOUNT_CREATED: account #${seenAccounts.size}/${cohort.ownerCount} owner=${item.owner} firstMemory=${item.vectorEntryId}`,
            );
          }
          ui.appendLogLines(
            `MEMORY_CREATED: seq=${item.seq} id=${item.vectorEntryId} owner=${item.owner} ns=${item.namespace} bytes=${bytes.length} blobId=${computed.blobId} objectId=${createdObjectId} endEpoch=${endEpoch} reg=${reg.digest} cert=${cert.digest}`,
          );
          const acctTag = isNewAccount ? ' [new acct]' : '';
          recentCreated.unshift(
            `#${item.seq} acct ${shortIdentifier(item.owner, 6, 4)}${acctTag} · mem ${item.vectorEntryId} (${item.namespace}) · blob ${shortIdentifier(computed.blobId, 8, 6)} · epoch ${endEpoch}`,
          );
          if (recentCreated.length > 6) recentCreated.pop();
        } finally {
          activeWorkers.delete(item.seq);
        }
      };

      let cursor = 0;

      await Promise.all(
        Array.from({ length: Math.min(opts.workers, pending.length) }, async () => {
          while (!abortController.signal.aborted) {
            const idx = cursor++;
            if (idx >= pending.length) break;
            const item = pending[idx];
            try {
              await seedOne(item);
              newlySeeded += 1;
              refreshSeedSpinner();
              if (newlySeeded % 100 === 0 || newlySeeded === pending.length) {
                const elapsedMs = Math.max(1, Date.now() - startMs);
                const rate = Math.round((newlySeeded / (elapsedMs / 60_000)) * 10) / 10;
                emitSeedEvent('seed_progress', {
                  seedTag: opts.seedTag,
                  newlySeeded,
                  totalDone: doneSeqs.size + newlySeeded,
                  accountsSeeded: seenAccounts.size,
                  target: cohort.count,
                  failures,
                  elapsedMs,
                  itemsPerMinute: rate,
                });
              }
            } catch (error) {
              if (error instanceof SeedAbortedError || abortController.signal.aborted) {
                break;
              }
              failures += 1;
              const msg = scrub(cleanError(error));
              ui.appendLogLines(
                `MEMORY_FAILED: seq=${item.seq} id=${item.vectorEntryId} owner=${item.owner} ns=${item.namespace} error=${msg}`,
              );
              upsertItem.run(
                opts.seedTag,
                item.seq,
                item.vectorEntryId,
                item.owner,
                item.namespace,
                item.sizeBytes,
                null,
                null,
                null,
                null,
                null,
                'failed',
                msg,
                new Date().toISOString(),
              );
              emitSeedEvent('seed_item_failed', { seq: item.seq, error: msg });
              refreshSeedSpinner();
              if (/Insufficient settled|Insufficient .* address balance/i.test(msg)) {
                triggerAbort(error);
                break;
              }
            }
          }
        }),
      );

      let balancesAfter: Record<string, { suiMist: string; walFrost: string }> | undefined;
      if (!abortController.signal.aborted) {
        ui.updateStep(`snapshot post-seed balances for ${writers.length} writer(s)...`, [
          `seeded ${doneSeqs.size + newlySeeded}/${cohort.count} memories · ${seenAccounts.size}/${cohort.ownerCount} accounts`,
        ]);
        balancesAfter = await chain.getWriterBalances(writers.map((w) => w.fundingAddress));
      }
      const elapsedMs = Date.now() - startMs;
      const stopped = abortController.signal.aborted;
      emitSeedEvent(stopped ? 'seed_stopped' : 'seed_complete', {
        seedTag: opts.seedTag,
        totalDone: doneSeqs.size + newlySeeded,
        newlySeeded,
        failures,
        durationMs: elapsedMs,
        itemsPerMinute: Math.round((newlySeeded / (Math.max(1, elapsedMs) / 60_000)) * 10) / 10,
        ...(balancesAfter ? { balancesAfter } : {}),
      });

      if (stopped || failures > 0) {
        stepFailed = true;
        ui.failStep(
          seedStep,
          `${stopped ? 'interrupted' : 'completed with failures'} (${doneSeqs.size + newlySeeded}/${cohort.count} memories across ${seenAccounts.size} accounts, ${failures} failed in ${formatDurationMs(elapsedMs)}; log: ${seedLogPath})`,
        );
        ui.renderInterruptBanner({
          title: '🩹 Resume / Retry Rehearsal Seed',
          message: `Progress is saved in ${path.join(opts.stateDir, 'seed.sqlite')} (full log: ${seedLogPath}). Re-run without --truncate-existing to resume remaining items:`,
          resumeCommand,
        });
        process.exitCode = 1;
      } else {
        ui.completeStep(
          seedStep,
          `${doneSeqs.size + newlySeeded}/${cohort.count} memories across ${seenAccounts.size} accounts in ${formatDurationMs(elapsedMs)} (log: ${seedLogPath})`,
        );
      }
    } finally {
      process.off('SIGINT', onSignal);
      process.off('SIGTERM', onSignal);
      await metadataPool.close();
      seedStore?.close();
      await sql.end({ timeout: 5 });
    }
  } catch (error) {
    if (!stepFailed) {
      try {
        ui.failStep(
          ui.activeStepLabel ?? `Rehearsal seed (${opts.seedTag}) failed`,
          scrub(cleanError(error)),
        );
      } catch {
        // Preserve original error on broken stdout.
      }
    }
    throw error;
  } finally {
    ui.close();
  }
}
