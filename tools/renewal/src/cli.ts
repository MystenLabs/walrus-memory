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
} from './cohort.js';
import { PostgresAdvisoryLock, PostgresRenewalDb } from './db.js';
import { resolveCliEnvDefaults } from './env.js';
import { MetadataWorkerPool } from './metadata.js';
import {
  MAX_WALRUS_EPOCHS,
  assertChainIdentity,
  assertDatabaseHostAllowed,
  isForbiddenFetchUrl,
  resolveNetworkConfig,
  type NetworkConfig,
} from './network.js';
import { reconcilePending, runAccountPipeline, runBlobPipeline } from './renew.js';
import { cleanError } from './retry.js';
import {
  LocalRunLock,
  RenewalStore,
  jsonStable,
  resolveStateDir,
  validateRunId,
  type RunMode,
} from './store.js';
import {
  RenewalUi,
  createReconcileProgressFormatter,
  createScanProgressFormatter,
  createVerifyProgressFormatter,
  extractDatabaseSecretTokens,
  hasIncompleteRunWork,
  jsonStableScrubbed,
  scrubCredentials,
} from './ui.js';
import { buildRunSummarySnapshot, verifyRun } from './verify.js';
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
  mode: RunMode;
  count: number;
  renewalEpochs: number;
  maxEndEpoch: number | null;
  workers: number;
  chainConcurrency: number;
  metadataThreads: number;
  verifyConcurrency: number;
  maxPerMinute?: number;
  runId?: string;
  newRun: boolean;
  execute: boolean;
  allowProduction: boolean;
  allowSingleWriter: boolean;
  useAdvisoryLock: boolean;
  skipProvenanceCheck: boolean;
  stateDir: string;
  stateDirOverride?: string;
  envFiles: string[];
  noEnvFiles: boolean;
  writersFile?: string;
  fundingAliases: string[];
  fundingPublicKeys: string[];
  owners: string[];
  ownersFile?: string;
  optOutFile?: string;
  relayerUrl?: string;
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
      mode: { type: 'string', default: 'blob' },
      count: { type: 'string' },
      'renewal-epochs': { type: 'string' },
      'max-end-epoch': { type: 'string' },
      workers: { type: 'string' },
      'chain-concurrency': { type: 'string' },
      'metadata-threads': { type: 'string' },
      'verify-concurrency': { type: 'string' },
      'max-per-minute': { type: 'string' },
      'run-id': { type: 'string' },
      'new-run': { type: 'boolean', default: false },
      execute: { type: 'boolean', default: false },
      'allow-production': { type: 'boolean', default: false },
      'allow-single-writer': { type: 'boolean', default: false },
      'no-advisory-lock': { type: 'boolean', default: false },
      'skip-provenance-check': { type: 'boolean', default: false },
      'state-dir': { type: 'string' },
      'env-file': { type: 'string', multiple: true },
      'no-env-files': { type: 'boolean', default: false },
      'writers-file': { type: 'string' },
      'funding-alias': { type: 'string', multiple: true },
      'funding-public-key': { type: 'string', multiple: true },
      owner: { type: 'string', multiple: true },
      'owners-file': { type: 'string' },
      'opt-out-file': { type: 'string' },
      'relayer-url': { type: 'string' },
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
    throw new Error(
      `Unknown command ${JSON.stringify(command)}; expected plan, run, verify, status, e2e, e2e-cleanup, or rehearsal-seed`,
    );
  }

  const network = values.network;
  if (network !== 'mainnet' && network !== 'testnet') {
    throw new Error(`--network must be mainnet or testnet, got ${JSON.stringify(network)}`);
  }

  const mode = values.mode;
  if (mode !== 'blob' && mode !== 'account') {
    throw new Error(`--mode must be blob or account, got ${JSON.stringify(mode)}`);
  }

  const runId = values['run-id'] !== undefined ? validateRunId(values['run-id']) : undefined;
  if (values['new-run'] && runId) {
    throw new Error('--new-run cannot be combined with --run-id');
  }

  const defaultEpochs = network === 'mainnet' ? 15 : 5;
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
    mode,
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
    maxPerMinute,
    runId,
    newRun: Boolean(values['new-run']),
    execute: Boolean(values.execute),
    allowProduction: Boolean(values['allow-production']),
    allowSingleWriter: Boolean(values['allow-single-writer']),
    useAdvisoryLock: !values['no-advisory-lock'],
    skipProvenanceCheck: Boolean(values['skip-provenance-check']),
    stateDir: resolveStateDir(values['state-dir']),
    stateDirOverride: values['state-dir']?.trim() || undefined,
    envFiles: values['env-file'] ?? [],
    noEnvFiles: Boolean(values['no-env-files']),
    writersFile: values['writers-file']?.trim() || undefined,
    fundingAliases: values['funding-alias'] ?? [],
    fundingPublicKeys: values['funding-public-key'] ?? [],
    owners: values.owner ?? [],
    ownersFile,
    optOutFile: values['opt-out-file']?.trim() || undefined,
    relayerUrl: values['relayer-url']?.trim() || undefined,
    suiGrpcUrl: values['sui-grpc-url']?.trim() || undefined,
    suiGraphqlUrl: values['sui-graphql-url']?.trim() || undefined,
    walrusPackageId: values['walrus-package-id']?.trim() || undefined,
    walCoinType: values['wal-coin-type']?.trim() || undefined,
    relayUrl: values['relay-url']?.trim() || undefined,
    walrusAggregatorUrl: values['walrus-aggregator-url']?.trim() || undefined,
  };
}

function printUsage(): void {
  console.log(`Usage: npm run renewal -- <plan|run|verify|status|e2e|e2e-cleanup|rehearsal-seed> [options]

Commands:
  plan            Read-only cohort scan, skip breakdown, live Walrus WAL cost, SUI estimate, and ETA.
  run             Preflight, reconcile, prepare, renew, verify, and write sanitized report (--execute required).
  verify          Re-run live DB, on-chain, and multi-writer cost verification for an existing --run-id.
  status          Print local SQLite run progress and skip summary (no DB/chain access required).
  e2e             Live dev/testnet E2E orchestrator (run \`e2e --help\` for mode options).
  e2e-cleanup     Discover and clean dev/testnet E2E sessions (run \`e2e-cleanup --help\` for mode options).
  rehearsal-seed  Seed synthetic testnet scale rehearsal cohort (run \`rehearsal-seed --help\` for mode options).

Required env:
  DATABASE_URL        Direct Postgres URL (plan/run/verify; secrets stay in env, never written to disk)

Optional env overrides:
  MEMWAL_SERVER_URL         Override MemWal relayer URL for /config provenance checks (same as --relayer-url)
  MEMWAL_RENEWAL_STATE_DIR  Local SQLite & scratch directory (default: .local/renewal/state)
  SUI_GRPC_URL              Override Sui gRPC fullnode URL (same as --sui-grpc-url)
  SUI_GRAPHQL_URL           Override Sui archival GraphQL URL (same as --sui-graphql-url)
  WALRUS_AGGREGATOR_URL     Override Walrus aggregator URL (same as --walrus-aggregator-url)
  WALRUS_RELAY_URL          Override Walrus upload relay URL (same as --relay-url)

Key options:
  --network <testnet|mainnet>     Target network (default: testnet)
  --mode <blob|account>           Execution unit: unique blobs or whole owner accounts (default: blob)
  --count <N>                     Max unique blobs (blob mode) or accounts (account mode) to renew (default: 100)
  --renewal-epochs <N>            Target Walrus storage epochs (default: 15 mainnet, 5 testnet; max 53)
  --max-end-epoch <N>             Only renew blobs expiring on or before Walrus epoch N
  --writers-file <path>           JSON array of { fundingAlias, fundingPublicKey, fundingAddress? }
  --funding-alias <alias>         Repeatable paired with --funding-public-key
  --funding-public-key <b64>      Repeatable canonical 33-byte flagged Ed25519 public key
  --owner <0x...>                 Repeatable Sui owner address filter (only renew listed owners)
  --owners-file <path>            JSON array or newline-delimited list of target Sui owner addresses
  --opt-out-file <path>           JSON array or newline-delimited list of opted-out Sui owner addresses
  --relayer-url <url>             Override MemWal relayer base URL (default per --network)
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
  --state-dir <dir>               Local SQLite & scratch directory (default: .local/renewal/state)
  --env-file <path>               Repeatable env file to load before reading env vars (fails if missing)
  --no-env-files                  Disable implicit testnet .env and .local/renewal/writers.testnet.json auto-loading
`);
}

async function resolveWritersFromCli(
  opts: CliOptions,
  defaultTestnetWritersFile?: string,
): Promise<WriterSpec[]> {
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
  if (opts.network === 'testnet' && defaultTestnetWritersFile) {
    return loadWritersFromFile(defaultTestnetWritersFile, { requireMultiple });
  }
  throw new Error(
    'Provide writers via --writers-file <path> or repeated --funding-alias/--funding-public-key pairs',
  );
}

export const DEFAULT_FETCH_TIMEOUT_MS = 60_000;

export function createGuardedFetch(
  nativeFetch: typeof fetch,
  network: 'mainnet' | 'testnet',
  defaultTimeoutMs = DEFAULT_FETCH_TIMEOUT_MS,
): typeof fetch {
  return (async (input: any, init?: any) => {
    const rawUrl = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    if (isForbiddenFetchUrl(rawUrl, network)) {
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

function installFetchGuard(network: 'mainnet' | 'testnet'): void {
  globalThis.fetch = createGuardedFetch(globalThis.fetch, network);
}

export function resolveNetworkOverridesFromEnv(
  opts: Pick<
    CliOptions,
    | 'relayerUrl'
    | 'suiGrpcUrl'
    | 'suiGraphqlUrl'
    | 'walrusPackageId'
    | 'walCoinType'
    | 'relayUrl'
    | 'walrusAggregatorUrl'
  >,
  env: NodeJS.ProcessEnv = process.env,
) {
  return {
    relayerUrl: opts.relayerUrl ?? (env.MEMWAL_SERVER_URL?.trim() || undefined),
    suiGrpcUrl: opts.suiGrpcUrl ?? (env.SUI_GRPC_URL?.trim() || undefined),
    suiGraphqlUrl: opts.suiGraphqlUrl ?? (env.SUI_GRAPHQL_URL?.trim() || undefined),
    walrusPackageId: opts.walrusPackageId,
    walCoinType: opts.walCoinType,
    relayUrl: opts.relayUrl ?? (env.WALRUS_RELAY_URL?.trim() || undefined),
    walrusAggregatorUrl:
      opts.walrusAggregatorUrl ?? (env.WALRUS_AGGREGATOR_URL?.trim() || undefined),
  };
}

const VERIFY_STEP_LABELS = {
  db_audit: 'Audit vector_entries DB consistency',
  chain_audit: 'Audit renewed blobs on-chain',
  write_report: 'Write sanitized verification report',
} as const;

function formatVerifyStepDetail(detail?: Record<string, unknown>): string | undefined {
  if (!detail) return undefined;
  const parts = Object.entries(detail).map(([k, v]) => `${k}=${String(v)}`);
  return parts.length > 0 ? parts.join(', ') : undefined;
}

async function verifyRelayerAndGraphqlProvenance(
  chain: LiveChainClient,
  networkConfig: NetworkConfig,
  writers: WriterSpec[],
  skipProvenanceCheck: boolean,
  emit: (event: string, data?: Record<string, unknown>) => void,
  onDetail?: (detail: string, detailLines?: string[]) => void,
): Promise<Set<string> | undefined> {
  if (skipProvenanceCheck) return undefined;
  onDetail?.(`checking ${networkConfig.relayerUrl}/config...`);
  const relayerConfig = await chain.checkRelayerConfig(
    networkConfig.relayerUrl,
    writers.map((w) => w.fundingAddress),
  );
  const trustedUploaders = new Set(
    relayerConfig.trustedBlobUploaderAddresses.map((addr) => normalizeSuiAddress(addr.trim())),
  );
  emit('relayer_provenance_verified', {
    relayerUrl: networkConfig.relayerUrl,
    network: relayerConfig.network,
    trustedUploaderCount: trustedUploaders.size,
    writerCount: writers.length,
  });
  onDetail?.('verifying archival GraphQL chain identity...', [
    `relayer ok (${trustedUploaders.size} trusted uploader(s)) · checking ${networkConfig.suiGraphqlUrl}`,
  ]);
  const graphqlChainId = await chain.getGraphqlChainIdentifier();
  const gqlCheck = assertChainIdentity(graphqlChainId, networkConfig);
  emit('graphql_network_verified', { network: networkConfig.network, ...gqlCheck });
  return trustedUploaders;
}

async function main(): Promise<void> {
  const rawArgv = process.argv.slice(2);
  if (rawArgv[0] === 'e2e') {
    const { runE2eMode } = await import('./e2e-mode.js');
    await runE2eMode(rawArgv.slice(1));
    return;
  }
  if (rawArgv[0] === 'e2e-cleanup') {
    const { runE2eCleanupMode } = await import('./e2e-cleanup-mode.js');
    await runE2eCleanupMode(rawArgv.slice(1));
    return;
  }
  if (rawArgv[0] === 'rehearsal-seed') {
    const { executeRehearsalSeed, parseSeedArgs } = await import('./rehearsal-seed.js');
    await executeRehearsalSeed(parseSeedArgs(rawArgv.slice(1)));
    return;
  }

  const opts = parseCliArgs(rawArgv);
  const extraSecrets: string[] = [];
  const registerDbSecrets = (url?: string) => {
    if (!url) return;
    for (const token of extractDatabaseSecretTokens(url)) {
      if (!extraSecrets.includes(token)) extraSecrets.push(token);
    }
  };
  registerDbSecrets(process.env.DATABASE_URL);
  const scrub = (text: string) => scrubCredentials(text, extraSecrets);
  const ui = new RenewalUi({ format: 'auto', scrub });
  const emit = (event: string, data: Record<string, unknown> = {}) => ui.emitEvent(event, data);

  try {
    const envDefaults = resolveCliEnvDefaults({
      explicitEnvFiles: opts.envFiles,
      noEnvFiles: opts.noEnvFiles,
      network: opts.network,
    });
    registerDbSecrets(process.env.DATABASE_URL);
    opts.stateDir = resolveStateDir(opts.stateDirOverride);

    if (opts.command === 'status') {
      const store = new RenewalStore(opts.stateDir, { readOnly: true });
      try {
        const run = opts.runId ? store.getRun(opts.runId) : store.getLatestRun(opts.network);
        if (!run) {
          if (ui.format === 'pretty') {
            console.log(`No matching run found for ${opts.network} in ${opts.stateDir}.`);
          } else {
            console.log(
              jsonStableScrubbed(
                { status: 'no_matching_run', network: opts.network, stateDir: opts.stateDir },
                scrub,
              ),
            );
          }
          return;
        }
        const snapshot = buildRunSummarySnapshot({ store, runId: run.runId });
        if (!snapshot) return;
        if (ui.format === 'pretty') {
          ui.renderRunSummary(snapshot, {
            stoppedMidway: run.status === 'failed' && hasIncompleteRunWork(snapshot),
          });
          return;
        }
        const skipsTotal = Object.values(snapshot.skipsByReason).reduce((a, b) => a + b, 0);
        console.log(
          jsonStableScrubbed(
            {
              runId: run.runId,
              network: run.network,
              runMode: run.runMode,
              status: run.status,
              renewalEpochs: run.renewalEpochs,
              maxEndEpoch: run.maxEndEpoch,
              targetCount: run.targetCount,
              writerCount: run.writers.length,
              counts: {
                total: snapshot.counts.totalSeeded,
                seeded: snapshot.counts.pendingSeeded,
                migrated: snapshot.counts.migrated,
                skipped: snapshot.counts.skipped,
                failedAfterPayment: snapshot.counts.failedAfterPayment,
              },
              ownersTouched: snapshot.ownersTouched,
              ...(snapshot.accounts ? { accounts: snapshot.accounts } : {}),
              pendingPrepared: snapshot.counts.pendingPrepared,
              skipsTotal,
              lastError: run.lastError,
            },
            scrub,
          ),
        );
        return;
      } finally {
        store.close();
      }
    }

    if (opts.command === 'run' && !opts.execute) {
      throw new Error('Mutating `run` requires --execute (use `plan` for read-only estimation)');
    }
    if (opts.command === 'verify' && !opts.runId) {
      throw new Error('verify requires --run-id <id>');
    }
    if (opts.network === 'mainnet' && opts.skipProvenanceCheck) {
      throw new Error('--skip-provenance-check is not allowed on mainnet');
    }

    const databaseUrl = process.env.DATABASE_URL?.trim();
    if (!databaseUrl) throw new Error('DATABASE_URL environment variable is required');

    const networkConfig = resolveNetworkConfig(opts.network, resolveNetworkOverridesFromEnv(opts));

    installFetchGuard(networkConfig.network);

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

    let stepFailed = false;
    try {
      ui.section('Preflight');
      const netStep = 'Verify Sui RPC chain identity';
      ui.startStep(netStep);
      const actualChainId = await chain.getChainIdentifier();
      const chainCheck = assertChainIdentity(actualChainId, networkConfig);
      emit('network_verified', { network: networkConfig.network, ...chainCheck });
      ui.completeStep(netStep, `${networkConfig.network} (${chainCheck.chainIdentifier})`);

      if (opts.command === 'plan') {
        const store = new RenewalStore(opts.stateDir, { readOnly: true });
        try {
          const writersStep = 'Resolve writers & target filters';
          ui.startStep(writersStep);
          const writers = await resolveWritersFromCli(opts, envDefaults.defaultTestnetWritersFile);
          const [targetOwners, optOutOwners] = await Promise.all([
            loadTargetOwners(opts.owners, opts.ownersFile),
            loadOptOutOwners(opts.optOutFile),
          ]);
          ui.completeStep(writersStep, `${writers.length} writers`);

          const provStep = 'Verify relayer & GraphQL provenance';
          ui.startStep(provStep);
          const trustedUploaders = await verifyRelayerAndGraphqlProvenance(
            chain,
            networkConfig,
            writers,
            opts.skipProvenanceCheck,
            emit,
            (detail, detailLines) => ui.updateStep(detail, detailLines),
          );
          ui.completeStep(
            provStep,
            trustedUploaders ? `${trustedUploaders.size} trusted uploader(s)` : 'skipped (testnet)',
          );
          ui.stepSeparator();

          ui.section(`Plan (${opts.mode} mode)`);
          const scanStep = 'Scan eligible cohort & estimate cost';
          const formatScan = createScanProgressFormatter(opts.mode, opts.count);
          ui.startStep(scanStep, 'fetching Postgres candidates & chain epoch...');
          const plan = await buildLivePlan({
            db,
            chain,
            store,
            trustedUploaders,
            mode: opts.mode,
            limit: opts.count,
            renewalEpochs: opts.renewalEpochs,
            maxEndEpoch: opts.maxEndEpoch,
            targetOwners,
            optOutOwners,
            writers,
            workers: opts.workers,
            chainConcurrency: opts.chainConcurrency,
            onProgress: (update) => {
              const formatted = formatScan(update);
              ui.updateStep(formatted.detail, formatted.detailLines);
            },
          });
          ui.completeStep(scanStep, `${plan.eligibleUniqueBlobs} eligible blobs`);
          ui.renderPlanSummary(plan);
          return;
        } finally {
          store.close();
        }
      }

      if (opts.command === 'verify') {
        const verifyRunId = opts.runId!;
        const store = new RenewalStore(opts.stateDir, { readOnly: true });
        try {
          ui.section(`Verify Run (${verifyRunId})`);
          const runDir = path.join(opts.stateDir, 'runs', verifyRunId);
          const reportPath = path.join(runDir, 'report.json');
          const formatVerify = createVerifyProgressFormatter();
          const report = await verifyRun({
            db,
            chain,
            store,
            runId: verifyRunId,
            runDir,
            chainAuditConcurrency: opts.verifyConcurrency,
            onStep: (step, status, detail) => {
              const label = VERIFY_STEP_LABELS[step];
              if (status === 'started') ui.startStep(label);
              else ui.completeStep(label, formatVerifyStepDetail(detail));
            },
            onProgress: (update) => {
              const f = formatVerify(update);
              ui.updateStep(f.detail, f.detailLines);
            },
          });
          if (ui.format === 'pretty') {
            const snapshot = buildRunSummarySnapshot({ store, runId: verifyRunId, report });
            if (snapshot) {
              ui.renderRunSummary(snapshot, {
                reportPath,
                stoppedMidway: hasIncompleteRunWork(report),
              });
            }
          } else {
            const { records: _records, ...summary } = report;
            console.log(jsonStableScrubbed({ ...summary, reportPath }, scrub));
          }
          if (!report.passed) process.exitCode = 1;
          return;
        } finally {
          store.close();
        }
      }

      const writersStep = 'Resolve writers & target filters';
      ui.startStep(writersStep);
      const writers = await resolveWritersFromCli(opts, envDefaults.defaultTestnetWritersFile);
      const [targetOwners, optOutOwners] = await Promise.all([
        loadTargetOwners(opts.owners, opts.ownersFile),
        loadOptOutOwners(opts.optOutFile),
      ]);
      ui.completeStep(writersStep, `${writers.length} writers`);

      const envStep = 'Verify Sui CLI env & relayer provenance';
      ui.startStep(envStep, 'checking sui client active-env...');
      const activeEnv = (await exec('sui', ['client', 'active-env'])).stdout.trim();
      if (activeEnv !== networkConfig.network) {
        throw new Error(
          `Sui CLI active-env is ${JSON.stringify(activeEnv)}, expected ${JSON.stringify(networkConfig.network)}`,
        );
      }
      const trustedUploaders = await verifyRelayerAndGraphqlProvenance(
        chain,
        networkConfig,
        writers,
        opts.skipProvenanceCheck,
        emit,
        (detail, detailLines) => ui.updateStep(detail, detailLines),
      );
      ui.completeStep(
        envStep,
        `active-env=${activeEnv}${trustedUploaders ? ` · ${trustedUploaders.size} trusted uploader(s)` : ''}`,
      );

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
            emit('advisory_lock_lost', { reason });
            abortController.abort(new Error(reason));
          })
        : null;

      let signalReceived = false;
      const onSignal = (sig: NodeJS.Signals) => {
        if (!signalReceived) {
          signalReceived = true;
          emit('shutdown_signal_received', {
            signal: sig,
            note: 'Draining in-flight work and releasing locks cleanly',
          });
          abortController.abort(new Error(`Interrupted by ${sig}`));
        } else {
          emit('shutdown_signal_ignored', { signal: sig, note: 'Cleanup already in progress' });
        }
      };
      process.on('SIGINT', onSignal);
      process.on('SIGTERM', onSignal);

      let activeRunId: string | undefined = opts.runId;
      let runCreated = false;
      let balancesBefore: Record<string, { suiMist: string; walFrost: string }> | undefined;
      let balancesAfter: Record<string, { suiMist: string; walFrost: string }> | undefined;
      let reportPath: string | undefined;
      let summaryRendered = false;
      const preflightStartedAt = new Date().toISOString();
      const preflightStartMs = Date.now();
      const lockStep = 'Acquire locks & open run state';
      ui.startStep(lockStep, 'acquiring local run.lock...');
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
          runMode: opts.mode,
          renewalEpochs: opts.renewalEpochs,
          maxEndEpoch: opts.maxEndEpoch,
          targetCount: opts.count,
          targetOwners,
          writersFingerprint: fp,
          writers,
          pipelined: true,
        });
        runCreated = true;

        const runDir = path.join(opts.stateDir, 'runs', activeRunId);
        const dbVersion = await db.serverVersion();
        balancesBefore = await chain.getWriterBalances(writers.map((w) => w.fundingAddress));
        store.recordPhaseTiming({
          runId: activeRunId,
          phase: 'preflight',
          startedAt: preflightStartedAt,
          endedAt: new Date().toISOString(),
          durationMs: Date.now() - preflightStartMs,
          itemsProcessed: writers.length,
          detail: { resumed, mode: opts.mode },
        });
        emit('preflight_complete', {
          runId: activeRunId,
          resumed,
          runMode: opts.mode,
          network: networkConfig.network,
          databaseVersion: dbVersion,
          writers: writers.map((w) => w.fundingAddress),
          balancesBefore,
        });
        ui.completeStep(lockStep, `run=${activeRunId} (${resumed ? 'resumed' : 'new'})`);
        if (resumed) {
          const priorMemories = store.listMemories(activeRunId);
          const priorMigrated = priorMemories.filter((m) => m.stage === 'migrated').length;
          const priorSkipped = priorMemories.filter((m) => m.stage === 'skipped').length;
          const priorPendingCheckpoints = priorMemories.filter(
            (m) => m.stage === 'seeded' || m.stage === 'failed_after_payment',
          ).length;
          const priorAccounts = opts.mode === 'account' ? store.listRunAccounts(activeRunId) : [];
          const completedAccounts = priorAccounts.filter((a) => a.status === 'complete').length;
          const inProgressAccounts = priorAccounts.filter((a) => a.status !== 'complete').length;
          emit('run_resumed', {
            runId: activeRunId,
            runMode: opts.mode,
            alreadyMigrated: priorMigrated,
            alreadySkipped: priorSkipped,
            pendingCheckpoints: priorPendingCheckpoints,
            ...(opts.mode === 'account'
              ? {
                  completedAccounts,
                  inProgressAccounts,
                  totalAccountsStarted: priorAccounts.length,
                }
              : {}),
          });
        }
        ui.stepSeparator();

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
          onMetric: emit,
        };

        ui.section('Reconcile Pending Transactions');
        const reconcileStep = 'Reconcile pending prepared TXs';
        ui.startStep(reconcileStep, 'scanning journal for prepared TXs...');
        const reconcileStartedAt = new Date().toISOString();
        const reconcileStartMs = Date.now();
        const formatReconcile = createReconcileProgressFormatter();
        const reconcileSummary = await reconcilePending(engineDeps, {
          onProgress: (update) => {
            const f = formatReconcile(update);
            ui.updateStep(f.detail, f.detailLines);
          },
        });
        store.recordPhaseTiming({
          runId: activeRunId,
          phase: 'reconcile',
          startedAt: reconcileStartedAt,
          endedAt: new Date().toISOString(),
          durationMs: Date.now() - reconcileStartMs,
          itemsProcessed: reconcileSummary.checked,
          detail: { ...reconcileSummary },
        });
        const reconcileParts = [`${reconcileSummary.checked} checked`];
        if (reconcileSummary.checked > 0) {
          reconcileParts.push(
            `finalized=${reconcileSummary.finalized}`,
            `replayed=${reconcileSummary.replayed}`,
            `expired=${reconcileSummary.expiredUnsubmitted}`,
            `failed=${reconcileSummary.failedOnChain}`,
          );
        }
        ui.completeStep(reconcileStep, reconcileParts.join(' · '));
        ui.stepSeparator();

        const stoppedEarly = () =>
          Boolean(advisoryLockLossReason || advisoryLock?.isLost || abortController.signal.aborted);

        const renderSummaryNow = (
          stoppedMidway: boolean,
          report?: Awaited<ReturnType<typeof verifyRun>>,
        ) => {
          if (summaryRendered || !store || !activeRunId) return;
          const snapshot = buildRunSummarySnapshot({
            store,
            runId: activeRunId,
            balancesBefore,
            balancesAfter,
            report,
          });
          if (snapshot) {
            ui.renderRunSummary(snapshot, { reportPath, stoppedMidway });
            summaryRendered = true;
          }
        };

        const handleStoppedEarly = (fallbackReason: string, systemicReason?: string | null): void => {
          const reason =
            advisoryLockLossReason ??
            (advisoryLock?.isLost ? 'Postgres session advisory lock lost' : null) ??
            systemicReason ??
            fallbackReason;
          store!.markRunStatus(activeRunId!, 'failed', reason);
          emit('run_stopped', { runId: activeRunId, reason });
          renderSummaryNow(true);
          process.exitCode = 1;
        };

        if (stoppedEarly()) {
          handleStoppedEarly('Interrupted by signal during reconcile; re-run to resume cleanly');
          return;
        }

        ui.section(opts.mode === 'account' ? 'Renew Accounts' : 'Renew Blobs');
        const pipelineStartedAt = new Date().toISOString();
        const pipelineStartMs = Date.now();
        let pipelineRes:
          | Awaited<ReturnType<typeof runBlobPipeline>>
          | Awaited<ReturnType<typeof runAccountPipeline>>
          | undefined;
        try {
          if (opts.mode === 'account') {
            pipelineRes = await runAccountPipeline(engineDeps, {
              trustedUploaders,
              limit: opts.count,
              maxEndEpoch: opts.maxEndEpoch,
              targetOwners,
              optOutOwners,
              writers,
            });
          } else {
            pipelineRes = await runBlobPipeline(engineDeps, {
              trustedUploaders,
              limit: opts.count,
              maxEndEpoch: opts.maxEndEpoch,
              targetOwners,
              optOutOwners,
              writers,
            });
          }
        } finally {
          const totalDurationMs = Date.now() - pipelineStartMs;
          const scanDurationMs = pipelineRes?.scanDurationMs ?? 0;
          const scanEndedMs = pipelineStartMs + scanDurationMs;
          store.recordPhaseTiming({
            runId: activeRunId,
            phase: 'prepare',
            startedAt: pipelineStartedAt,
            endedAt: new Date(scanEndedMs).toISOString(),
            durationMs: scanDurationMs,
            itemsProcessed:
              pipelineRes && 'newlyStaged' in pipelineRes
                ? pipelineRes.newlyStaged
                : (pipelineRes?.scannedRows ?? 0),
            detail: { resumed, mode: opts.mode },
          });
          const migratedThisSegment = pipelineRes
            ? Math.max(0, pipelineRes.migrated - pipelineRes.alreadyMigrated)
            : 0;
          store.recordPhaseTiming({
            runId: activeRunId,
            phase: 'migrate',
            startedAt: new Date(scanEndedMs).toISOString(),
            endedAt: new Date().toISOString(),
            durationMs: Math.max(0, totalDurationMs - scanDurationMs),
            itemsProcessed: migratedThisSegment,
            detail: {
              resumed,
              mode: opts.mode,
              workers: opts.workers,
              chainConcurrency: opts.chainConcurrency,
              stoppedBySystemicError: pipelineRes?.stoppedBySystemicError ?? null,
            },
          });
        }
        ui.stepSeparator();

        if (stoppedEarly()) {
          handleStoppedEarly(
            'Interrupted by signal; re-run to resume cleanly',
            pipelineRes.stoppedBySystemicError,
          );
        } else {
          const balStep = 'Snapshot post-run writer balances';
          ui.startStep(balStep, `fetching balances for ${writers.length} writer(s)...`);
          balancesAfter = await chain.getWriterBalances(writers.map((w) => w.fundingAddress));
          ui.completeStep(balStep, `${writers.length} writers`);
          if (stoppedEarly()) {
            handleStoppedEarly(
              'Interrupted by signal; re-run to resume cleanly',
              pipelineRes.stoppedBySystemicError,
            );
          } else {
            ui.section('Verify Run');
            const formatVerify = createVerifyProgressFormatter();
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
              onStep: (step, status, detail) => {
                const label = VERIFY_STEP_LABELS[step];
                if (status === 'started') ui.startStep(label);
                else ui.completeStep(label, formatVerifyStepDetail(detail));
              },
              onProgress: (update) => {
                const f = formatVerify(update);
                ui.updateStep(f.detail, f.detailLines);
              },
            });
            reportPath = path.join(runDir, 'report.json');

            if (pipelineRes.stoppedBySystemicError || !report.passed) {
              const reason =
                pipelineRes.stoppedBySystemicError ??
                `Verification incomplete (pipelineCompleted=${String(report.pipelineCompleted)}, incompleteAccounts=${report.counts.incompleteAccounts}, pending=${report.counts.pendingSeeded}, pendingPrepared=${report.counts.pendingPrepared}, failedAfterPayment=${report.counts.failedAfterPayment}, dbFailures=${report.dbAudit.failures.length}, chainFailures=${report.chainAudit.failures.length})`;
              store.markRunStatus(activeRunId, 'failed', reason);
              emit('run_stopped', {
                runId: activeRunId,
                reason,
                reportPath,
              });
              renderSummaryNow(hasIncompleteRunWork(report, pipelineRes.stoppedBySystemicError), report);
              process.exitCode = 1;
            } else {
              store.markRunStatus(activeRunId, 'complete', null);
              emit('run_complete', {
                runId: activeRunId,
                migrated: report.counts.migrated,
                skipped: report.counts.skipped,
                totalSui: report.costAudit.totalSui,
                totalWal: report.costAudit.totalWal,
                migratedMemoriesPerMinute: report.performance.migratedMemoriesPerMinute,
                endToEndMemoriesPerMinute: report.performance.endToEndMemoriesPerMinute,
                phaseDurationsMs: report.performance.phaseDurationsMs,
                reportPath,
              });
              renderSummaryNow(false, report);
            }
          }
        }
      } catch (error) {
        stepFailed = true;
        try {
          ui.failStep('Run aborted', cleanError(error));
        } catch {
          // Preserve original exception and ensure run status cleanup still runs.
        }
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
          if (!summaryRendered) {
            try {
              const snapshot = buildRunSummarySnapshot({
                store,
                runId: activeRunId,
                balancesBefore,
                balancesAfter,
              });
              if (snapshot) {
                ui.renderRunSummary(snapshot, { reportPath, stoppedMidway: true });
                summaryRendered = true;
              }
            } catch {
              // Preserve original exception.
            }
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
    } catch (error) {
      if (!stepFailed) {
        try {
          ui.failStep(ui.activeStepLabel ?? `${opts.command} failed`, cleanError(error));
        } catch {
          // Preserve original exception on broken stdout (e.g., EPIPE).
        }
      }
      throw error;
    } finally {
      await db.close();
    }
  } finally {
    ui.close();
  }
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  const fatalScrub = (text: string) =>
    scrubCredentials(text, [
      ...extractDatabaseSecretTokens(process.env.DATABASE_URL),
      ...(process.env.MEMWAL_PRIVATE_KEY ? [process.env.MEMWAL_PRIVATE_KEY] : []),
      ...(process.env.MEMWAL_OWNER_BEARER_TOKEN ? [process.env.MEMWAL_OWNER_BEARER_TOKEN] : []),
    ]);
  main().catch((error) => {
    console.error(
      jsonStable({
        at: new Date().toISOString(),
        event: 'fatal',
        error: fatalScrub(cleanError(error)),
      }),
    );
    process.exit(1);
  });
}
