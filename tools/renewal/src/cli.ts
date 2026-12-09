#!/usr/bin/env node
import { execFile } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs, promisify } from 'node:util';
import { normalizeSuiAddress } from '@mysten/sui/utils';
import { LiveChainClient } from './chain.js';
import {
  buildLivePlan,
  loadOptOutOwners,
  loadTargetOwners,
  prepareLiveCohort,
  type LeaseSource,
} from './cohort.js';
import { PostgresAdvisoryLock, PostgresRenewalDb } from './db.js';
import { MetadataWorkerPool } from './metadata.js';
import {
  MAX_WALRUS_EPOCHS,
  assertChainIdentity,
  assertDatabaseHostAllowed,
  isForbiddenFetchUrl,
  parseSidecarUrl,
  resolveNetworkConfig,
} from './network.js';
import { migrateCohort, reconcilePending } from './renew.js';
import { cleanError } from './retry.js';
import {
  LocalRunLock,
  RenewalStore,
  jsonStable,
  resolveStateDir,
  validateRunId,
} from './store.js';
import { verifyRun } from './verify.js';
import {
  AddressBalanceLedger,
  CliSigner,
  loadWritersFromFile,
  validateWriters,
  writersFingerprint,
  type WriterSpec,
} from './writers.js';

const exec = promisify(execFile);

export interface CliOptions {
  command: 'plan' | 'run' | 'verify' | 'status';
  network: 'mainnet' | 'testnet';
  count: number;
  renewalEpochs: number;
  maxEndEpoch: number | null;
  workers: number;
  chainConcurrency: number;
  metadataThreads: number;
  verifyConcurrency: number;
  leaseSource: LeaseSource;
  maxPerMinute?: number;
  runId?: string;
  newRun: boolean;
  execute: boolean;
  allowProduction: boolean;
  allowSingleWriter: boolean;
  useAdvisoryLock: boolean;
  skipProvenanceCheck: boolean;
  stateDir: string;
  writersFile?: string;
  fundingAliases: string[];
  fundingPublicKeys: string[];
  owners: string[];
  ownersFile?: string;
  optOutFile?: string;
  suiGrpcUrl?: string;
  suiGraphqlUrl?: string;
  walrusPackageId?: string;
  walCoinType?: string;
  relayUrl?: string;
  walrusAggregatorUrl?: string;
}

export function parsePositiveInt(
  raw: string | undefined,
  fallback: number,
  label: string,
  max: number,
): number {
  if (raw === undefined) return fallback;
  const trimmed = raw.trim();
  if (!trimmed || !/^\d+$/.test(trimmed)) {
    throw new Error(`${label} must be an integer between 1 and ${max}, got ${JSON.stringify(raw)}`);
  }
  const n = Number(trimmed);
  if (!Number.isInteger(n) || n < 1 || n > max) {
    throw new Error(`${label} must be an integer between 1 and ${max}, got ${JSON.stringify(raw)}`);
  }
  return n;
}

function parseOptionalNonNegInt(raw: string | undefined, label: string): number | null {
  if (raw === undefined) return null;
  const trimmed = raw.trim();
  if (!trimmed || !/^\d+$/.test(trimmed)) {
    throw new Error(`${label} must be a non-negative integer, got ${JSON.stringify(raw)}`);
  }
  const n = Number(trimmed);
  if (!Number.isInteger(n) || n < 0) {
    throw new Error(`${label} must be a non-negative integer, got ${JSON.stringify(raw)}`);
  }
  return n;
}

export function parseCliArgs(argv: string[]): CliOptions {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      network: { type: 'string', default: 'testnet' },
      count: { type: 'string' },
      'renewal-epochs': { type: 'string' },
      'max-end-epoch': { type: 'string' },
      workers: { type: 'string' },
      'chain-concurrency': { type: 'string' },
      'metadata-threads': { type: 'string' },
      'verify-concurrency': { type: 'string' },
      'lease-source': { type: 'string', default: 'sidecar' },
      'max-per-minute': { type: 'string' },
      'run-id': { type: 'string' },
      'new-run': { type: 'boolean', default: false },
      execute: { type: 'boolean', default: false },
      'allow-production': { type: 'boolean', default: false },
      'allow-single-writer': { type: 'boolean', default: false },
      'no-advisory-lock': { type: 'boolean', default: false },
      'skip-provenance-check': { type: 'boolean', default: false },
      'state-dir': { type: 'string' },
      'writers-file': { type: 'string' },
      'funding-alias': { type: 'string', multiple: true },
      'funding-public-key': { type: 'string', multiple: true },
      owner: { type: 'string', multiple: true },
      'owners-file': { type: 'string' },
      'opt-out-file': { type: 'string' },
      'sui-grpc-url': { type: 'string' },
      'sui-graphql-url': { type: 'string' },
      'walrus-package-id': { type: 'string' },
      'wal-coin-type': { type: 'string' },
      'relay-url': { type: 'string' },
      'walrus-aggregator-url': { type: 'string' },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });

  if (values.help || positionals.length === 0) {
    printUsage();
    process.exit(0);
  }

  if (positionals.length > 1) {
    throw new Error(
      `Unexpected extra positional argument(s): ${positionals.slice(1).join(' ')}. Use flags such as --network mainnet.`,
    );
  }

  const command = positionals[0];
  if (command !== 'plan' && command !== 'run' && command !== 'verify' && command !== 'status') {
    throw new Error(`Unknown command ${JSON.stringify(command)}; expected plan, run, verify, or status`);
  }

  const network = values.network;
  if (network !== 'mainnet' && network !== 'testnet') {
    throw new Error(`--network must be mainnet or testnet, got ${JSON.stringify(network)}`);
  }

  const runId = values['run-id'] !== undefined ? validateRunId(values['run-id']) : undefined;
  if (values['new-run'] && runId) {
    throw new Error('--new-run cannot be combined with --run-id');
  }

  const defaultEpochs = network === 'mainnet' ? 15 : 5;
  const leaseSource = values['lease-source'];
  if (leaseSource !== 'grpc' && leaseSource !== 'sidecar') {
    throw new Error(`--lease-source must be grpc or sidecar, got ${JSON.stringify(leaseSource)}`);
  }
  const workers = parsePositiveInt(values.workers, 8, '--workers', 64);
  const chainConcurrency = parsePositiveInt(values['chain-concurrency'], 4, '--chain-concurrency', 32);
  const metadataThreads = parsePositiveInt(values['metadata-threads'], 4, '--metadata-threads', 16);
  const verifyConcurrency = parsePositiveInt(
    values['verify-concurrency'],
    Math.min(16, Math.max(4, workers)),
    '--verify-concurrency',
    32,
  );
  const maxPerMinute =
    values['max-per-minute'] !== undefined
      ? parsePositiveInt(values['max-per-minute'], 60, '--max-per-minute', 10_000)
      : undefined;

  let ownersFile: string | undefined;
  if (values['owners-file'] !== undefined) {
    ownersFile = values['owners-file'].trim();
    if (!ownersFile) {
      throw new Error('--owners-file must be a non-empty file path');
    }
  }

  return {
    command,
    network,
    count: parsePositiveInt(values.count, 100, '--count', 500_000),
    renewalEpochs: parsePositiveInt(
      values['renewal-epochs'],
      defaultEpochs,
      '--renewal-epochs',
      MAX_WALRUS_EPOCHS,
    ),
    maxEndEpoch: parseOptionalNonNegInt(values['max-end-epoch'], '--max-end-epoch'),
    workers,
    chainConcurrency,
    metadataThreads,
    verifyConcurrency,
    leaseSource,
    maxPerMinute,
    runId,
    newRun: Boolean(values['new-run']),
    execute: Boolean(values.execute),
    allowProduction: Boolean(values['allow-production']),
    allowSingleWriter: Boolean(values['allow-single-writer']),
    useAdvisoryLock: !values['no-advisory-lock'],
    skipProvenanceCheck: Boolean(values['skip-provenance-check']),
    stateDir: resolveStateDir(values['state-dir']),
    writersFile: values['writers-file']?.trim() || undefined,
    fundingAliases: values['funding-alias'] ?? [],
    fundingPublicKeys: values['funding-public-key'] ?? [],
    owners: values.owner ?? [],
    ownersFile,
    optOutFile: values['opt-out-file']?.trim() || undefined,
    suiGrpcUrl: values['sui-grpc-url']?.trim() || undefined,
    suiGraphqlUrl: values['sui-graphql-url']?.trim() || undefined,
    walrusPackageId: values['walrus-package-id']?.trim() || undefined,
    walCoinType: values['wal-coin-type']?.trim() || undefined,
    relayUrl: values['relay-url']?.trim() || undefined,
    walrusAggregatorUrl: values['walrus-aggregator-url']?.trim() || undefined,
  };
}

function printUsage(): void {
  console.log(`Usage: npm run renewal -- <plan|run|verify|status> [options]

Commands:
  plan     Read-only cohort scan, skip breakdown, live Walrus WAL cost, SUI estimate, and ETA.
  run      Preflight, reconcile, prepare, renew, verify, and write sanitized report (--execute required).
  verify   Re-run live DB, on-chain, and multi-writer cost verification for an existing --run-id.
  status   Print local SQLite run progress and skip summary (no DB/chain access required).

Required env:
  DATABASE_URL        Direct Postgres URL (plan/run/verify; secrets stay in env, never written to disk)
  SIDECAR_URL         MemWal sidecar base URL (plan/run only)
  SIDECAR_AUTH_TOKEN  Optional bearer token for sidecar /walrus/query-blobs (plan/run)

Optional env overrides:
  MEMWAL_RENEWAL_STATE_DIR  Local SQLite & scratch directory (default: .memwal-renewal)
  SUI_GRPC_URL              Override Sui gRPC fullnode URL (same as --sui-grpc-url)
  SUI_GRAPHQL_URL           Override Sui archival GraphQL URL (same as --sui-graphql-url)
  WALRUS_AGGREGATOR_URL     Override Walrus aggregator URL (same as --walrus-aggregator-url)
  WALRUS_RELAY_URL          Override Walrus upload relay URL (same as --relay-url)

Key options:
  --network <testnet|mainnet>     Target network (default: testnet)
  --count <N>                     Max unique blobs to renew in this run (default: 100)
  --renewal-epochs <N>            Target Walrus storage epochs (default: 15 mainnet, 5 testnet; max 53)
  --max-end-epoch <N>             Only renew blobs expiring on or before Walrus epoch N
  --writers-file <path>           JSON array of { fundingAlias, fundingPublicKey, fundingAddress? }
  --funding-alias <alias>         Repeatable paired with --funding-public-key
  --funding-public-key <b64>      Repeatable canonical 33-byte flagged Ed25519 public key
  --owner <0x...>                 Repeatable Sui owner address filter (only renew listed owners)
  --owners-file <path>            JSON array or newline-delimited list of target Sui owner addresses
  --opt-out-file <path>           JSON array or newline-delimited list of opted-out Sui owner addresses
  --lease-source <sidecar|grpc>   Source lease lookup backend (default: sidecar; grpc verifies creation provenance)
  --workers <1..64>               Concurrent memory & prepare workers (default: 8)
  --chain-concurrency <1..32>     Concurrent Sui transactions (default: 4)
  --metadata-threads <1..16>      WASM metadata worker threads (default: 4)
  --verify-concurrency <1..32>    Concurrent post-run on-chain audit workers (default: min(16, max(4, workers)))
  --max-per-minute <N>            Optional rate limit on chain transactions per minute
  --run-id <id>                   Resume or inspect an exact run ID
  --new-run                       Start a fresh run ID instead of resuming the latest incomplete run
  --execute                       Required to submit transactions or mutate vector_entries
  --allow-production              Required for any non-localhost DATABASE_URL host
  --no-advisory-lock              Disable Postgres session advisory lock (default: enabled)
  --state-dir <dir>               Local SQLite & scratch directory (default: .memwal-renewal)
`);
}

async function resolveWritersFromCli(opts: CliOptions): Promise<WriterSpec[]> {
  const requireMultiple = !opts.allowSingleWriter;
  if (opts.writersFile) {
    return loadWritersFromFile(opts.writersFile, { requireMultiple });
  }
  if (opts.fundingAliases.length > 0 || opts.fundingPublicKeys.length > 0) {
    if (opts.fundingAliases.length !== opts.fundingPublicKeys.length) {
      throw new Error('Repeat --funding-alias and --funding-public-key the same number of times');
    }
    const raw = opts.fundingAliases.map((alias, idx) => ({
      fundingAlias: alias,
      fundingPublicKey: opts.fundingPublicKeys[idx],
    }));
    return validateWriters(raw, { requireMultiple });
  }
  throw new Error(
    'Provide writers via --writers-file <path> or repeated --funding-alias/--funding-public-key pairs',
  );
}

export const DEFAULT_FETCH_TIMEOUT_MS = 60_000;

export function createGuardedFetch(
  nativeFetch: typeof fetch,
  network: 'mainnet' | 'testnet',
  sidecarOrigin?: string,
  defaultTimeoutMs = DEFAULT_FETCH_TIMEOUT_MS,
): typeof fetch {
  return (async (input: any, init?: any) => {
    const rawUrl = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    if (isForbiddenFetchUrl(rawUrl, network, sidecarOrigin)) {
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

function installFetchGuard(network: 'mainnet' | 'testnet', sidecarOrigin?: string): void {
  globalThis.fetch = createGuardedFetch(globalThis.fetch, network, sidecarOrigin);
}

export function resolveNetworkOverridesFromEnv(
  opts: Pick<
    CliOptions,
    'suiGrpcUrl' | 'suiGraphqlUrl' | 'walrusPackageId' | 'walCoinType' | 'relayUrl' | 'walrusAggregatorUrl'
  >,
  env: NodeJS.ProcessEnv = process.env,
) {
  return {
    suiGrpcUrl: opts.suiGrpcUrl ?? (env.SUI_GRPC_URL?.trim() || undefined),
    suiGraphqlUrl: opts.suiGraphqlUrl ?? (env.SUI_GRAPHQL_URL?.trim() || undefined),
    walrusPackageId: opts.walrusPackageId,
    walCoinType: opts.walCoinType,
    relayUrl: opts.relayUrl ?? (env.WALRUS_RELAY_URL?.trim() || undefined),
    walrusAggregatorUrl:
      opts.walrusAggregatorUrl ?? (env.WALRUS_AGGREGATOR_URL?.trim() || undefined),
  };
}

function logEvent(event: string, data: Record<string, unknown> = {}): void {
  console.log(jsonStable({ at: new Date().toISOString(), event, ...data }));
}

async function main(): Promise<void> {
  const opts = parseCliArgs(process.argv.slice(2));

  if (opts.command === 'status') {
    const store = new RenewalStore(opts.stateDir, { readOnly: true });
    try {
      const run = opts.runId ? store.getRun(opts.runId) : store.getLatestRun(opts.network);
      if (!run) {
        console.log(jsonStable({ status: 'no_matching_run', network: opts.network, stateDir: opts.stateDir }));
        return;
      }
      const memories = store.listMemories(run.runId);
      const skips = store.listSkips(run.runId);
      const pendingPrepared = store.listPendingPrepared(run.runId);
      console.log(
        jsonStable({
          runId: run.runId,
          network: run.network,
          status: run.status,
          renewalEpochs: run.renewalEpochs,
          maxEndEpoch: run.maxEndEpoch,
          targetCount: run.targetCount,
          writerCount: run.writers.length,
          counts: {
            total: memories.length,
            seeded: memories.filter((m) => m.stage === 'seeded').length,
            migrated: memories.filter((m) => m.stage === 'migrated').length,
            skipped: memories.filter((m) => m.stage === 'skipped').length,
            failedAfterPayment: memories.filter((m) => m.stage === 'failed_after_payment').length,
          },
          pendingPrepared: pendingPrepared.length,
          skipsTotal: skips.length,
          lastError: run.lastError,
        }),
      );
      return;
    } finally {
      store.close();
    }
  }

  if (opts.command === 'run' && !opts.execute) {
    throw new Error('Mutating `run` requires --execute (use `plan` for read-only estimation)');
  }
  if (opts.network === 'mainnet' && opts.leaseSource === 'grpc' && opts.skipProvenanceCheck) {
    throw new Error('--lease-source grpc cannot be combined with --skip-provenance-check on mainnet');
  }

  const databaseUrl = process.env.DATABASE_URL?.trim();
  if (!databaseUrl) throw new Error('DATABASE_URL environment variable is required');

  const networkConfig = resolveNetworkConfig(opts.network, resolveNetworkOverridesFromEnv(opts));

  let sidecar: { baseUrl: string; origin: string } | undefined;
  const sidecarAuthToken = process.env.SIDECAR_AUTH_TOKEN?.trim() || undefined;
  if (opts.command === 'plan' || opts.command === 'run') {
    const rawSidecarUrl = process.env.SIDECAR_URL?.trim();
    if (!rawSidecarUrl) throw new Error('SIDECAR_URL environment variable is required');
    sidecar = parseSidecarUrl(rawSidecarUrl);
  }

  installFetchGuard(networkConfig.network, sidecar?.origin);

  const requireDirectLock = opts.command === 'run' && opts.useAdvisoryLock;
  assertDatabaseHostAllowed(databaseUrl, opts.allowProduction, requireDirectLock);

  const db = new PostgresRenewalDb(databaseUrl, Math.min(16, Math.max(4, opts.workers)));
  const rpcReadConcurrency = Math.max(8, Math.min(16, opts.chainConcurrency));
  const chain = new LiveChainClient(
    networkConfig,
    globalThis.fetch,
    undefined,
    undefined,
    undefined,
    rpcReadConcurrency,
  );

  try {
    const actualChainId = await chain.getChainIdentifier();
    const chainCheck = assertChainIdentity(actualChainId, networkConfig);
    logEvent('network_verified', { network: networkConfig.network, ...chainCheck });

    if (opts.command === 'plan') {
      const store = new RenewalStore(opts.stateDir, { readOnly: true });
      try {
        const writers = await resolveWritersFromCli(opts);
        const [targetOwners, optOutOwners] = await Promise.all([
          loadTargetOwners(opts.owners, opts.ownersFile),
          loadOptOutOwners(opts.optOutFile),
        ]);
        let trustedUploaders: Set<string> | undefined;
        if (!opts.skipProvenanceCheck) {
          const ready = await chain.checkSidecarReadiness(
            sidecar!.baseUrl,
            writers.map((w) => w.fundingAddress),
          );
          trustedUploaders = new Set(
            [...ready.serverKeyAddresses, ...(ready.trustedBlobUploaderAddresses ?? [])].map((addr) =>
              normalizeSuiAddress(addr),
            ),
          );
          if (opts.leaseSource === 'grpc') {
            const graphqlChainId = await chain.getGraphqlChainIdentifier();
            const gqlCheck = assertChainIdentity(graphqlChainId, networkConfig);
            logEvent('graphql_network_verified', { network: networkConfig.network, ...gqlCheck });
          }
        }
        const plan = await buildLivePlan({
          db,
          chain,
          store,
          sidecarBaseUrl: sidecar!.baseUrl,
          sidecarAuthToken,
          leaseSource: opts.leaseSource,
          trustedUploaders,
          limit: opts.count,
          renewalEpochs: opts.renewalEpochs,
          maxEndEpoch: opts.maxEndEpoch,
          targetOwners,
          optOutOwners,
          writers,
          workers: opts.workers,
          chainConcurrency: opts.chainConcurrency,
        });
        console.log(jsonStable(plan));
        return;
      } finally {
        store.close();
      }
    }

    if (opts.command === 'verify') {
      if (!opts.runId) throw new Error('verify requires --run-id <id>');
      const store = new RenewalStore(opts.stateDir, { readOnly: true });
      try {
        const runDir = path.join(opts.stateDir, 'runs', opts.runId);
        const report = await verifyRun({
          db,
          chain,
          store,
          runId: opts.runId,
          runDir,
          chainAuditConcurrency: opts.verifyConcurrency,
        });
        const { records: _records, ...summary } = report;
        console.log(jsonStable({ ...summary, reportPath: path.join(runDir, 'report.json') }));
        if (!report.passed) process.exitCode = 1;
        return;
      } finally {
        store.close();
      }
    }

    const writers = await resolveWritersFromCli(opts);
    const [targetOwners, optOutOwners] = await Promise.all([
      loadTargetOwners(opts.owners, opts.ownersFile),
      loadOptOutOwners(opts.optOutFile),
    ]);
    const activeEnv = (await exec('sui', ['client', 'active-env'])).stdout.trim();
    if (activeEnv !== networkConfig.network) {
      throw new Error(
        `Sui CLI active-env is ${JSON.stringify(activeEnv)}, expected ${JSON.stringify(networkConfig.network)}`,
      );
    }
    let trustedUploaders: Set<string> | undefined;
    if (!opts.skipProvenanceCheck) {
      const ready = await chain.checkSidecarReadiness(
        sidecar!.baseUrl,
        writers.map((w) => w.fundingAddress),
      );
      trustedUploaders = new Set(
        [...ready.serverKeyAddresses, ...(ready.trustedBlobUploaderAddresses ?? [])].map((addr) =>
          normalizeSuiAddress(addr),
        ),
      );
      if (opts.leaseSource === 'grpc') {
        const graphqlChainId = await chain.getGraphqlChainIdentifier();
        const gqlCheck = assertChainIdentity(graphqlChainId, networkConfig);
        logEvent('graphql_network_verified', { network: networkConfig.network, ...gqlCheck });
      }
    }

    // Construct worker pool before acquiring local run.lock so invalid config never leaks a lock.
    const metadataPool = new MetadataWorkerPool(opts.metadataThreads);
    const localLock = new LocalRunLock(opts.stateDir);
    let localLockAcquired = false;
    let store: RenewalStore | null = null;
    const abortController = new AbortController();
    let advisoryLockLossReason: string | null = null;
    const advisoryLock = opts.useAdvisoryLock
      ? new PostgresAdvisoryLock(databaseUrl, (reason) => {
          advisoryLockLossReason = reason;
          logEvent('advisory_lock_lost', { reason });
          abortController.abort(new Error(reason));
        })
      : null;

    let signalReceived = false;
    const onSignal = (sig: NodeJS.Signals) => {
      if (!signalReceived) {
        signalReceived = true;
        logEvent('shutdown_signal_received', {
          signal: sig,
          note: 'Draining in-flight work and releasing locks cleanly',
        });
        abortController.abort(new Error(`Interrupted by ${sig}`));
      } else {
        logEvent('shutdown_signal_ignored', { signal: sig, note: 'Cleanup already in progress' });
      }
    };
    process.on('SIGINT', onSignal);
    process.on('SIGTERM', onSignal);

    let activeRunId: string | undefined = opts.runId;
    let runCreated = false;
    const preflightStartedAt = new Date().toISOString();
    const preflightStartMs = Date.now();
    try {
      localLock.acquire();
      localLockAcquired = true;
      if (advisoryLock) await advisoryLock.acquire();
      store = new RenewalStore(opts.stateDir, { readOnly: false });

      if (!activeRunId && !opts.newRun) {
        const incomplete = store.getLatestIncompleteRun(networkConfig.network);
        if (incomplete) activeRunId = incomplete.runId;
      }
      activeRunId ??= `renew-${networkConfig.network}-${new Date().toISOString().replace(/[:.]/g, '-')}-${randomUUID().slice(0, 8)}`;

      const fp = writersFingerprint(writers);
      const { resumed } = store.createOrResumeRun({
        runId: activeRunId,
        network: networkConfig.network,
        renewalEpochs: opts.renewalEpochs,
        maxEndEpoch: opts.maxEndEpoch,
        targetCount: opts.count,
        targetOwners,
        writersFingerprint: fp,
        writers,
      });
      runCreated = true;

      const runDir = path.join(opts.stateDir, 'runs', activeRunId);
      const dbVersion = await db.serverVersion();
      const balancesBefore = await chain.getWriterBalances(writers.map((w) => w.fundingAddress));
      store.recordPhaseTiming({
        runId: activeRunId,
        phase: 'preflight',
        startedAt: preflightStartedAt,
        endedAt: new Date().toISOString(),
        durationMs: Date.now() - preflightStartMs,
        itemsProcessed: writers.length,
        detail: { resumed, leaseSource: opts.leaseSource },
      });
      logEvent('preflight_complete', {
        runId: activeRunId,
        resumed,
        network: networkConfig.network,
        databaseVersion: dbVersion,
        writers: writers.map((w) => w.fundingAddress),
        balancesBefore,
      });

      const signers = new Map(
        writers.map((w) => [w.fundingAddress, new CliSigner(w.fundingAlias, w.fundingPublicKey)]),
      );
      const ledger = new AddressBalanceLedger(new Set(writers.map((w) => w.fundingAddress)), chain);
      const engineDeps = {
        db,
        chain,
        store,
        metadataPool,
        signers,
        ledger,
        runId: activeRunId,
        runDir,
        renewalEpochs: opts.renewalEpochs,
        workers: opts.workers,
        chainConcurrency: opts.chainConcurrency,
        maxPerMinute: opts.maxPerMinute,
        execute: opts.execute,
        retryOptions: { signal: abortController.signal },
        signal: abortController.signal,
        isAdvisoryLockLost: () => Boolean(advisoryLockLossReason || advisoryLock?.isLost),
        onMetric: logEvent,
      };

      const reconcileStartedAt = new Date().toISOString();
      const reconcileStartMs = Date.now();
      const reconcileSummary = await reconcilePending(engineDeps);
      store.recordPhaseTiming({
        runId: activeRunId,
        phase: 'reconcile',
        startedAt: reconcileStartedAt,
        endedAt: new Date().toISOString(),
        durationMs: Date.now() - reconcileStartMs,
        itemsProcessed: reconcileSummary.checked,
        detail: { ...reconcileSummary },
      });

      const stoppedEarly = () =>
        Boolean(advisoryLockLossReason || advisoryLock?.isLost || abortController.signal.aborted);

      const prepareStartedAt = new Date().toISOString();
      const prepareStartMs = Date.now();
      let prepareItems = 0;
      try {
        const prepRes = await prepareLiveCohort({
          db,
          chain,
          store,
          runId: activeRunId,
          runDir,
          sidecarBaseUrl: sidecar!.baseUrl,
          sidecarAuthToken,
          leaseSource: opts.leaseSource,
          trustedUploaders,
          limit: opts.count,
          renewalEpochs: opts.renewalEpochs,
          maxEndEpoch: opts.maxEndEpoch,
          targetOwners,
          optOutOwners,
          writers,
          prepareConcurrency: opts.workers,
          retryOptions: { signal: abortController.signal },
          signal: abortController.signal,
          onMetric: logEvent,
        });
        prepareItems = prepRes.newlySeeded;
      } finally {
        store.recordPhaseTiming({
          runId: activeRunId,
          phase: 'prepare',
          startedAt: prepareStartedAt,
          endedAt: new Date().toISOString(),
          durationMs: Date.now() - prepareStartMs,
          itemsProcessed: prepareItems,
          detail: { resumed, leaseSource: opts.leaseSource },
        });
      }

      if (stoppedEarly()) {
        const reason =
          advisoryLockLossReason ??
          (advisoryLock?.isLost ? 'Postgres session advisory lock lost' : null) ??
          'Interrupted by signal during prepare; re-run to resume cleanly';
        store.markRunStatus(activeRunId, 'failed', reason);
        logEvent('run_stopped', { runId: activeRunId, reason });
        process.exitCode = 1;
        return;
      }

      const migrateStartedAt = new Date().toISOString();
      const migrateStartMs = Date.now();
      let batchSummary!: Awaited<ReturnType<typeof migrateCohort>>;
      try {
        batchSummary = await migrateCohort(engineDeps);
      } finally {
        const migratedThisSegment = batchSummary
          ? Math.max(0, batchSummary.migrated - batchSummary.alreadyMigrated)
          : 0;
        store.recordPhaseTiming({
          runId: activeRunId,
          phase: 'migrate',
          startedAt: migrateStartedAt,
          endedAt: new Date().toISOString(),
          durationMs: Date.now() - migrateStartMs,
          itemsProcessed: migratedThisSegment,
          detail: {
            resumed,
            workers: opts.workers,
            chainConcurrency: opts.chainConcurrency,
            stoppedBySystemicError: batchSummary?.stoppedBySystemicError ?? null,
          },
        });
      }

      if (stoppedEarly()) {
        const reason =
          advisoryLockLossReason ??
          (advisoryLock?.isLost ? 'Postgres session advisory lock lost' : null) ??
          batchSummary.stoppedBySystemicError ??
          'Interrupted by signal; re-run to resume cleanly';
        store.markRunStatus(activeRunId, 'failed', reason);
        logEvent('run_stopped', { runId: activeRunId, reason });
        process.exitCode = 1;
      } else {
        const balancesAfter = await chain.getWriterBalances(writers.map((w) => w.fundingAddress));
        if (stoppedEarly()) {
          const reason =
            advisoryLockLossReason ??
            (advisoryLock?.isLost ? 'Postgres session advisory lock lost' : null) ??
            batchSummary.stoppedBySystemicError ??
            'Interrupted by signal; re-run to resume cleanly';
          store.markRunStatus(activeRunId, 'failed', reason);
          logEvent('run_stopped', { runId: activeRunId, reason });
          process.exitCode = 1;
        } else {
          const report = await verifyRun({
            db,
            chain,
            store,
            runId: activeRunId,
            runDir,
            chainAuditConcurrency: opts.verifyConcurrency,
            balancesBefore,
            balancesAfter,
            recordTiming: true,
            signal: abortController.signal,
          });

          if (batchSummary.stoppedBySystemicError || !report.passed) {
            const reason =
              batchSummary.stoppedBySystemicError ??
              `Verification incomplete (pending=${report.counts.pendingSeeded}, pendingPrepared=${report.counts.pendingPrepared}, failedAfterPayment=${report.counts.failedAfterPayment}, dbFailures=${report.dbAudit.failures.length}, chainFailures=${report.chainAudit.failures.length})`;
            store.markRunStatus(activeRunId, 'failed', reason);
            logEvent('run_stopped', {
              runId: activeRunId,
              reason,
              reportPath: path.join(runDir, 'report.json'),
            });
            process.exitCode = 1;
          } else {
            store.markRunStatus(activeRunId, 'complete', null);
            logEvent('run_complete', {
              runId: activeRunId,
              migrated: report.counts.migrated,
              skipped: report.counts.skipped,
              totalSui: report.costAudit.totalSui,
              totalWal: report.costAudit.totalWal,
              migratedMemoriesPerMinute: report.performance.migratedMemoriesPerMinute,
              endToEndMemoriesPerMinute: report.performance.endToEndMemoriesPerMinute,
              phaseDurationsMs: report.performance.phaseDurationsMs,
              reportPath: path.join(runDir, 'report.json'),
            });
          }
        }
      }
    } catch (error) {
      if (store && runCreated && activeRunId) {
        const reason =
          advisoryLockLossReason ??
          (advisoryLock?.isLost ? 'Postgres session advisory lock lost' : null) ??
          cleanError(error);
        try {
          store.markRunStatus(activeRunId, 'failed', reason);
        } catch {
          // Preserve original exception.
        }
      }
      throw error;
    } finally {
      process.off('SIGINT', onSignal);
      process.off('SIGTERM', onSignal);
      await metadataPool.close();
      if (advisoryLock) await advisoryLock.release();
      store?.close();
      if (localLockAcquired) localLock.release();
    }
  } finally {
    await db.close();
  }
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  main().catch((error) => {
    console.error(jsonStable({ at: new Date().toISOString(), event: 'fatal', error: cleanError(error) }));
    process.exit(1);
  });
}
