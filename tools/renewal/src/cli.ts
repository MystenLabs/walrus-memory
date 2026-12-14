#!/usr/bin/env node
import { execFile } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs, promisify } from 'node:util';
import { normalizeSuiAddress } from '@mysten/sui/utils';
import { LiveChainClient } from './chain.js';
import {
  buildParseArgsOptions,
  buildPlanRetryCommand,
  buildRenewalResumeCommand,
  buildVerifyRetryCommand,
  formatMainUsage,
  formatModeUsage,
  parseOptionalNonNegInt,
  parsePositiveInt,
  shellQuote,
} from './cli-modes.js';
import {
  buildLivePlan,
  loadOptOutOwners,
  loadTargetOwners,
  type ScanProgressUpdate,
} from './cohort.js';
import { PostgresAdvisoryLock, PostgresRenewalDb } from './db.js';
import {
  resolveCliEnvDefaults,
  resolveDefaultStateDir,
  resolveRenewalLogPath,
} from './env.js';
import {
  promptInteractivePlanOrRun,
  promptInteractiveRehearsalSeed,
  promptInteractiveStatus,
  promptInteractiveVerify,
  promptSelectCliMode,
} from './interactive.js';
import { MetadataWorkerPool } from './metadata.js';
import {
  MAX_WALRUS_EPOCHS,
  assertChainIdentity,
  assertDatabaseHostAllowed,
  formatDatabaseIdentity,
  isForbiddenFetchUrl,
  resolveNetworkConfig,
  type NetworkConfig,
} from './network.js';
import { reconcilePending, runAccountPipeline, runBlobPipeline } from './renew.js';
import { cleanError } from './retry.js';
import {
  LocalRunLock,
  RenewalStore,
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

const extraFatalSecrets = new Set<string>();

export function registerFatalSecrets(databaseUrl?: string): void {
  for (const token of extractDatabaseSecretTokens(databaseUrl)) {
    extraFatalSecrets.add(token);
  }
}

export function scrubFatalText(text: string, env: NodeJS.ProcessEnv = process.env): string {
  const tokens = new Set<string>(extraFatalSecrets);
  for (const token of extractDatabaseSecretTokens(env.DATABASE_URL)) {
    tokens.add(token);
  }
  if (env.MEMWAL_PRIVATE_KEY) tokens.add(env.MEMWAL_PRIVATE_KEY);
  if (env.MEMWAL_OWNER_BEARER_TOKEN) tokens.add(env.MEMWAL_OWNER_BEARER_TOKEN);
  return scrubCredentials(text, [...tokens]);
}

export { parsePositiveInt };

export interface CliOptions {
  command: 'plan' | 'run' | 'verify' | 'status';
  interactive: boolean;
  ci: boolean;
  network: 'mainnet' | 'testnet';
  mode: RunMode;
  count: number;
  renewalEpochs: number;
  renewalEpochsExplicit?: boolean;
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
  databaseUrlOverride?: string;
}

export function parseCliArgs(argv: string[]): CliOptions {
  if (argv.length === 0 || argv[0] === '-h' || argv[0] === '--help') {
    console.log(formatMainUsage());
    process.exit(0);
  }

  const command = argv[0];
  if (command !== 'plan' && command !== 'run' && command !== 'verify' && command !== 'status') {
    throw new Error(
      `Unknown command ${JSON.stringify(command)}; expected plan, run, verify, status, e2e, e2e-cleanup, or rehearsal-seed`,
    );
  }

  const { values, positionals } = parseArgs({
    args: argv.slice(1),
    allowPositionals: true,
    options: buildParseArgsOptions(command),
  });

  if (values.help) {
    console.log(formatModeUsage(command));
    process.exit(0);
  }

  if (positionals.length > 0) {
    throw new Error(
      `Unexpected extra positional argument(s): ${positionals.join(' ')}. Use flags such as --network mainnet.`,
    );
  }

  const network = (values.network as string | undefined) ?? 'testnet';
  if (network !== 'mainnet' && network !== 'testnet') {
    throw new Error(`--network must be mainnet or testnet, got ${JSON.stringify(network)}`);
  }

  const mode = (values.mode as string | undefined) ?? 'blob';
  if (mode !== 'blob' && mode !== 'account') {
    throw new Error(`--mode must be blob or account, got ${JSON.stringify(mode)}`);
  }

  const rawRunId = values['run-id'] as string | undefined;
  const runId = rawRunId !== undefined ? validateRunId(rawRunId) : undefined;
  if (values['new-run'] && runId) {
    throw new Error('--new-run cannot be combined with --run-id');
  }

  const defaultEpochs = network === 'mainnet' ? 15 : 5;
  const workers = parsePositiveInt(values.workers as string | undefined, 8, '--workers', 64);
  const chainConcurrency = parsePositiveInt(
    values['chain-concurrency'] as string | undefined,
    4,
    '--chain-concurrency',
    32,
  );
  const metadataThreads = parsePositiveInt(
    values['metadata-threads'] as string | undefined,
    4,
    '--metadata-threads',
    16,
  );
  const verifyConcurrency = parsePositiveInt(
    values['verify-concurrency'] as string | undefined,
    Math.min(16, Math.max(4, workers)),
    '--verify-concurrency',
    32,
  );
  const maxPerMinute =
    values['max-per-minute'] !== undefined
      ? parsePositiveInt(values['max-per-minute'] as string, 60, '--max-per-minute', 10_000)
      : undefined;

  let ownersFile: string | undefined;
  if (values['owners-file'] !== undefined) {
    ownersFile = String(values['owners-file']).trim();
    if (!ownersFile) {
      throw new Error('--owners-file must be a non-empty file path');
    }
  }

  return {
    command,
    interactive: Boolean(values.interactive),
    ci: Boolean(values.ci),
    network,
    mode,
    count: parsePositiveInt(values.count as string | undefined, 100, '--count', 500_000),
    renewalEpochs: parsePositiveInt(
      values['renewal-epochs'] as string | undefined,
      defaultEpochs,
      '--renewal-epochs',
      MAX_WALRUS_EPOCHS,
    ),
    renewalEpochsExplicit: values['renewal-epochs'] !== undefined,
    maxEndEpoch: parseOptionalNonNegInt(values['max-end-epoch'] as string | undefined, '--max-end-epoch'),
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
    stateDir: resolveStateDir(values['state-dir'] as string | undefined),
    stateDirOverride: (values['state-dir'] as string | undefined)?.trim() || undefined,
    envFiles: (values['env-file'] as string[] | undefined) ?? [],
    noEnvFiles: Boolean(values['no-env-files']),
    writersFile: (values['writers-file'] as string | undefined)?.trim() || undefined,
    fundingAliases: (values['funding-alias'] as string[] | undefined) ?? [],
    fundingPublicKeys: (values['funding-public-key'] as string[] | undefined) ?? [],
    owners: (values.owner as string[] | undefined) ?? [],
    ownersFile,
    optOutFile: (values['opt-out-file'] as string | undefined)?.trim() || undefined,
    relayerUrl: (values['relayer-url'] as string | undefined)?.trim() || undefined,
    suiGrpcUrl: (values['sui-grpc-url'] as string | undefined)?.trim() || undefined,
    suiGraphqlUrl: (values['sui-graphql-url'] as string | undefined)?.trim() || undefined,
    walrusPackageId: (values['walrus-package-id'] as string | undefined)?.trim() || undefined,
    walCoinType: (values['wal-coin-type'] as string | undefined)?.trim() || undefined,
    relayUrl: (values['relay-url'] as string | undefined)?.trim() || undefined,
    walrusAggregatorUrl: (values['walrus-aggregator-url'] as string | undefined)?.trim() || undefined,
  };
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

async function verifyRelayerAndGraphqlProvenance(
  chain: LiveChainClient,
  networkConfig: NetworkConfig,
  writers: WriterSpec[],
  skipProvenanceCheck: boolean,
  emit: (event: string, data?: Record<string, unknown>) => void,
  onDetail?: (detail: string, detailLines?: string[]) => void,
): Promise<Set<string> | undefined> {
  if (skipProvenanceCheck) return undefined;
  onDetail?.(`checking relayer /config (${networkConfig.relayerUrl})...`, [
    `verifying ${writers.length} writer address(es) against trustedBlobUploaderAddresses`,
  ]);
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

async function executeRenewalCommand(opts: CliOptions): Promise<void> {
  const extraSecrets: string[] = [];
  const registerDbSecrets = (url?: string) => {
    registerFatalSecrets(url);
    for (const token of extractDatabaseSecretTokens(url)) {
      if (!extraSecrets.includes(token)) extraSecrets.push(token);
    }
  };
  registerDbSecrets(opts.databaseUrlOverride);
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
              ...(run.dbIdentity ? { dbIdentity: run.dbIdentity } : {}),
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

    const databaseUrl = opts.databaseUrlOverride?.trim() || process.env.DATABASE_URL?.trim();
    if (!databaseUrl) throw new Error('DATABASE_URL environment variable is required');
    registerDbSecrets(databaseUrl);

    const networkConfig = resolveNetworkConfig(opts.network, resolveNetworkOverridesFromEnv(opts));

    installFetchGuard(networkConfig.network);

    const requireDirectLock = opts.command === 'run' && opts.useAdvisoryLock;
    assertDatabaseHostAllowed(databaseUrl, opts.allowProduction, requireDirectLock);
    const dbIdentity = formatDatabaseIdentity(databaseUrl);

    // Fail closed before connecting to Postgres or Sui RPC when resuming/verifying a saved run
    // whose stored database identity does not match the current DATABASE_URL.
    if (opts.command === 'verify' || (opts.command === 'run' && !opts.newRun)) {
      const precheckStore = new RenewalStore(opts.stateDir, { readOnly: true });
      try {
        const candidateRun = opts.runId
          ? precheckStore.getRun(opts.runId)
          : opts.command === 'run'
            ? precheckStore.getLatestIncompleteRun(networkConfig.network)
            : null;
        if (candidateRun?.dbIdentity && candidateRun.dbIdentity !== dbIdentity) {
          throw new Error(
            `Saved run ${candidateRun.runId} is bound to database ${candidateRun.dbIdentity}, cannot ${opts.command} against ${dbIdentity}; set DATABASE_URL to the original database before retrying`,
          );
        }
      } finally {
        precheckStore.close();
      }
    }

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
    const defaultStateDir = resolveDefaultStateDir();
    if (opts.command === 'plan') {
      const planId = `${networkConfig.network}-${new Date().toISOString().replace(/[:.]/g, '-')}-${randomUUID().slice(0, 8)}`;
      const planLogPath = resolveRenewalLogPath({
        mode: 'plan',
        id: planId,
        stateDir: opts.stateDir,
        defaultStateDir,
      });
      ui.setLogPath(
        planLogPath,
        `=== renewal plan id=${planId} network=${networkConfig.network} mode=${opts.mode} count=${opts.count} epochs=${opts.renewalEpochs} ===`,
      );
    } else if (opts.command === 'verify') {
      const verifyLogPath = resolveRenewalLogPath({
        mode: 'verify',
        id: opts.runId!,
        stateDir: opts.stateDir,
        defaultStateDir,
      });
      ui.setLogPath(
        verifyLogPath,
        `=== renewal verify runId=${opts.runId!} network=${networkConfig.network} ===`,
      );
    }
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
          const planRetryCommand = buildPlanRetryCommand({
            network: networkConfig.network,
            mode: opts.mode,
            count: opts.count,
            renewalEpochs: opts.renewalEpochs,
            maxEndEpoch: opts.maxEndEpoch,
            workers: opts.workers,
            chainConcurrency: opts.chainConcurrency,
            stateDir: opts.stateDir,
            defaultStateDir,
            writersFile: opts.writersFile,
            defaultWritersFile: envDefaults.defaultTestnetWritersFile,
            fundingAliases: opts.fundingAliases,
            fundingPublicKeys: opts.fundingPublicKeys,
            owners: opts.owners,
            ownersFile: opts.ownersFile,
            optOutFile: opts.optOutFile,
            envFiles: opts.envFiles,
            noEnvFiles: opts.noEnvFiles,
            allowProduction: opts.allowProduction,
            allowSingleWriter: opts.allowSingleWriter,
            skipProvenanceCheck: opts.skipProvenanceCheck,
            relayerUrl: opts.relayerUrl,
            suiGrpcUrl: opts.suiGrpcUrl,
            suiGraphqlUrl: opts.suiGraphqlUrl,
            walrusPackageId: opts.walrusPackageId,
            walCoinType: opts.walCoinType,
            relayUrl: opts.relayUrl,
            walrusAggregatorUrl: opts.walrusAggregatorUrl,
          });
          ui.renderInterruptBanner({
            message:
              'Read-only scan: press Ctrl-C anytime to cancel (no Postgres or SQLite writes).',
            resumeLabel: 'Quick retry command:',
            resumeCommand: planRetryCommand,
            ...(ui.activeLogPath ? { extraHints: [`Full log: ${ui.activeLogPath}`] } : {}),
          });
          const scanStep = 'Scan eligible cohort & estimate cost';
          const planAbort = new AbortController();
          const onPlanSignal = (sig: NodeJS.Signals) => {
            const firstSignal = !planAbort.signal.aborted;
            planAbort.abort(new Error(`Interrupted by ${sig}`));
            if (firstSignal) {
              try {
                ui.appendLogLines(`SIGNAL: ${sig} received — cancelling read-only plan scan`);
              } catch {
                // Ignore log/stream errors while handling signal.
              }
            }
          };
          process.on('SIGINT', onPlanSignal);
          process.on('SIGTERM', onPlanSignal);
          const formatScan = createScanProgressFormatter(opts.mode, opts.count);
          const scopeLine =
            targetOwners.length > 0
              ? `scope: ${targetOwners.length} target owner(s) · limit ${opts.count} ${opts.mode === 'account' ? 'accounts' : 'blobs'}`
              : `scope: all eligible owners · limit ${opts.count} ${opts.mode === 'account' ? 'accounts' : 'blobs'}`;
          ui.startStep(scanStep, 'fetching Postgres candidates & chain epoch...', [scopeLine]);
          let lastScanProgress: ScanProgressUpdate | null = null;
          let plan;
          try {
            plan = await buildLivePlan({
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
              signal: planAbort.signal,
              onProgress: (update) => {
                lastScanProgress = update;
                const formatted = formatScan(update);
                if (formatted.logLine) ui.appendLogLines(formatted.logLine);
                ui.updateStep(formatted.detail, formatted.detailLines);
              },
            });
          } catch (err) {
            const msg = cleanError(err);
            stepFailed = true;
            try {
              ui.failStep(scanStep, msg);
            } catch {
              // Preserve cancellation/error flow on broken stdout (e.g. EPIPE).
            }
            if (planAbort.signal.aborted) {
              const summaryLines: string[] = [];
              if (lastScanProgress) {
                const p: ScanProgressUpdate = lastScanProgress;
                summaryLines.push(
                  `Progress before cancel: rows=${p.scannedRows} · owners=${p.uniqueOwnersScanned} · eligible=${p.eligibleBlobs} blobs · skips=${p.skipsTotal}`,
                );
              }
              ui.renderCancelled({
                title: 'Plan cancelled by user',
                reason: msg,
                summaryLines,
                retryLabel: 'Quick retry command:',
                retryCommand: planRetryCommand,
              });
              process.exitCode = 1;
              return;
            }
            throw err;
          } finally {
            process.off('SIGINT', onPlanSignal);
            process.off('SIGTERM', onPlanSignal);
          }
          ui.completeStep(
            scanStep,
            `${plan.eligibleUniqueBlobs} blobs across ${plan.eligibleAccounts} accounts · rows=${plan.scannedRows} · skips=${plan.skipsTotal} · est ${plan.estimatedWal} WAL`,
          );
          ui.renderPlanSummary(plan);
          return;
        } finally {
          store.close();
        }
      }

      if (opts.command === 'verify') {
        const verifyRunId = opts.runId!;
        const store = new RenewalStore(opts.stateDir, { readOnly: true });
        const verifyAbort = new AbortController();
        const onVerifySignal = (sig: NodeJS.Signals) => {
          const firstSignal = !verifyAbort.signal.aborted;
          verifyAbort.abort(new Error(`Interrupted by ${sig}`));
          if (firstSignal) {
            try {
              ui.appendLogLines(`SIGNAL: ${sig} received — cancelling read-only verification`);
            } catch {
              // Ignore log/stream errors while handling signal.
            }
          }
        };
        process.on('SIGINT', onVerifySignal);
        process.on('SIGTERM', onVerifySignal);
        try {
          ui.stepSeparator();
          ui.section(`Verify Run (${verifyRunId})`);
          const verifyRetryCommand = buildVerifyRetryCommand({
            network: networkConfig.network,
            runId: verifyRunId,
            verifyConcurrency: opts.verifyConcurrency,
            stateDir: opts.stateDir,
            defaultStateDir,
            envFiles: opts.envFiles,
            noEnvFiles: opts.noEnvFiles,
            allowProduction: opts.allowProduction,
            suiGrpcUrl: opts.suiGrpcUrl,
            suiGraphqlUrl: opts.suiGraphqlUrl,
            walrusPackageId: opts.walrusPackageId,
            walCoinType: opts.walCoinType,
            walrusAggregatorUrl: opts.walrusAggregatorUrl,
          });
          ui.renderInterruptBanner({
            message: 'Read-only audit: press Ctrl-C anytime to cancel.',
            resumeLabel: 'Quick retry command:',
            resumeCommand: verifyRetryCommand,
            ...(ui.activeLogPath ? { extraHints: [`Full log: ${ui.activeLogPath}`] } : {}),
          });
          const runDir = path.join(opts.stateDir, 'runs', verifyRunId);
          const reportPath = path.join(runDir, 'report.json');
          const formatVerify = createVerifyProgressFormatter();
          let report;
          try {
            report = await verifyRun({
              db,
              chain,
              store,
              runId: verifyRunId,
              runDir,
              chainAuditConcurrency: opts.verifyConcurrency,
              signal: verifyAbort.signal,
              scrub,
              onStep: (step, status, detail) => {
                const label = VERIFY_STEP_LABELS[step];
                if (status === 'started') ui.startStep(label);
                else ui.completeStep(label, formatVerifyStepDetail(detail));
              },
              onProgress: (update) => {
                const f = formatVerify(update);
                if (f.logLine) ui.appendLogLines(f.logLine);
                ui.updateStep(f.detail, f.detailLines);
              },
            });
          } catch (err) {
            const msg = cleanError(err);
            stepFailed = true;
            try {
              ui.failStep('Verify Run', msg);
            } catch {
              // Preserve cancellation/error flow on broken stdout (e.g. EPIPE).
            }
            if (verifyAbort.signal.aborted) {
              ui.renderCancelled({
                title: 'Verification cancelled by user',
                reason: msg,
                retryLabel: 'Quick retry command:',
                retryCommand: verifyRetryCommand,
              });
              process.exitCode = 1;
              return;
            }
            throw err;
          }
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
          process.off('SIGINT', onVerifySignal);
          process.off('SIGTERM', onVerifySignal);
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
            abortController.abort(new Error(reason));
            try {
              emit('advisory_lock_lost', { reason });
            } catch {
              // Ignore output stream errors while aborting after advisory lock loss.
            }
          })
        : null;

      let signalReceived = false;
      const onSignal = (sig: NodeJS.Signals) => {
        const firstSignal = !signalReceived;
        signalReceived = true;
        if (firstSignal) {
          abortController.abort(new Error(`Interrupted by ${sig}`));
        }
        try {
          if (firstSignal) {
            emit('shutdown_signal_received', {
              signal: sig,
              note: 'Draining in-flight work and releasing locks cleanly',
            });
          } else {
            emit('shutdown_signal_ignored', { signal: sig, note: 'Cleanup already in progress' });
          }
        } catch {
          // Ignore output stream errors during signal handling.
        }
      };
      process.on('SIGINT', onSignal);
      process.on('SIGTERM', onSignal);

      let activeRunId: string | undefined = opts.runId;
      let runCreated = false;
      let balancesBefore: Record<string, { suiMist: string; walFrost: string }> | undefined;
      let balancesAfter: Record<string, { suiMist: string; walFrost: string }> | undefined;
      let reportPath: string | undefined;
      let resumeCommand: string | undefined;
      let summaryRendered = false;
      const preflightStartedAt = new Date().toISOString();
      const preflightStartMs = Date.now();
      const lockStep = 'Acquire locks & open run state';
      ui.startStep(lockStep, 'acquiring local run.lock...');
      try {
        localLock.acquire();
        localLockAcquired = true;
        if (advisoryLock) {
          ui.updateStep('acquiring Postgres session advisory lock...');
          await advisoryLock.acquire();
        }
        ui.updateStep('opening local renewal.sqlite state...');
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
          dbIdentity,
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
        const runLogPath = resolveRenewalLogPath({
          mode: 'run',
          id: activeRunId,
          stateDir: opts.stateDir,
          defaultStateDir,
        });
        ui.setLogPath(
          runLogPath,
          `=== renewal run runId=${activeRunId} network=${networkConfig.network} mode=${opts.mode} count=${opts.count} epochs=${opts.renewalEpochs} ===`,
        );
        ui.updateStep(`checking Postgres version & balances for ${writers.length} writer(s)...`, [
          `run: ${activeRunId} (${resumed ? 'resuming' : 'new'})`,
        ]);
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
        resumeCommand = buildRenewalResumeCommand({
          network: networkConfig.network,
          mode: opts.mode,
          count: opts.count,
          renewalEpochs: opts.renewalEpochs,
          maxEndEpoch: opts.maxEndEpoch,
          runId: activeRunId,
          stateDir: opts.stateDir,
          defaultStateDir,
          writersFile: opts.writersFile,
          defaultWritersFile: envDefaults.defaultTestnetWritersFile,
          fundingAliases: opts.fundingAliases,
          fundingPublicKeys: opts.fundingPublicKeys,
          owners: opts.owners,
          ownersFile: opts.ownersFile,
          optOutFile: opts.optOutFile,
          workers: opts.workers,
          chainConcurrency: opts.chainConcurrency,
          metadataThreads: opts.metadataThreads,
          verifyConcurrency: opts.verifyConcurrency,
          maxPerMinute: opts.maxPerMinute,
          envFiles: opts.envFiles,
          noEnvFiles: opts.noEnvFiles,
          allowProduction: opts.allowProduction,
          allowSingleWriter: opts.allowSingleWriter,
          useAdvisoryLock: opts.useAdvisoryLock,
          skipProvenanceCheck: opts.skipProvenanceCheck,
          relayerUrl: opts.relayerUrl,
          suiGrpcUrl: opts.suiGrpcUrl,
          suiGraphqlUrl: opts.suiGraphqlUrl,
          walrusPackageId: opts.walrusPackageId,
          walCoinType: opts.walCoinType,
          relayUrl: opts.relayUrl,
          walrusAggregatorUrl: opts.walrusAggregatorUrl,
        });
        const statusParts = [
          'npm --prefix tools/renewal start -- status',
          '--network', networkConfig.network,
          '--run-id', shellQuote(activeRunId),
        ];
        if (path.resolve(opts.stateDir) !== path.resolve(defaultStateDir)) {
          statusParts.push('--state-dir', shellQuote(opts.stateDir));
        }
        if (opts.noEnvFiles) {
          statusParts.push('--no-env-files');
        }
        const statusCommand = statusParts.join(' ');
        const interruptHints: string[] = [];
        if (ui.activeLogPath) interruptHints.push(`Full log: ${ui.activeLogPath}`);
        if (opts.databaseUrlOverride?.trim()) {
          interruptHints.push(
            `Target DB: ${dbIdentity} (ensure DATABASE_URL points to this database before running the resume command)`,
          );
        }
        ui.renderInterruptBanner({
          message:
            'Press Ctrl-C once at any time to pause cleanly (drains in-flight TXs & releases locks with zero double-spend).',
          resumeLabel: 'Resume / retry command:',
          resumeCommand,
          ...(interruptHints.length > 0 ? { extraHints: interruptHints } : {}),
          extraCommands: [{ label: 'Monitor progress from another terminal:', command: statusCommand }],
        });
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
          scrub,
          onMetric: emit,
        };

        ui.section('Reconcile Pending Transactions');
        const reconcileStep = 'Reconcile pending prepared TXs';
        ui.startStep(reconcileStep, 'scanning journal for prepared TXs...');
        const reconcileStartedAt = new Date().toISOString();
        const reconcileStartMs = Date.now();
        const formatReconcile = createReconcileProgressFormatter();
        const reconcileSummary = await reconcilePending(engineDeps, {
          optOutOwners,
          onProgress: (update) => {
            const f = formatReconcile(update);
            if (f.logLine) ui.appendLogLines(f.logLine);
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
            ui.renderRunSummary(snapshot, { reportPath, stoppedMidway, resumeCommand });
            summaryRendered = true;
          }
        };

        const handleStoppedEarly = (fallbackReason: string, systemicReason?: string | null): void => {
          const reason = scrub(
            advisoryLockLossReason ??
              (advisoryLock?.isLost ? 'Postgres session advisory lock lost' : null) ??
              systemicReason ??
              fallbackReason,
          );
          store!.markRunStatus(activeRunId!, 'failed', reason);
          try {
            emit('run_stopped', { runId: activeRunId, reason });
          } catch {
            // Preserve failed run status and exit code on broken stdout (e.g. EPIPE).
          }
          try {
            renderSummaryNow(true);
          } catch {
            // Preserve failed run status and exit code on broken stdout (e.g. EPIPE).
          }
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
        if (stoppedEarly()) {
          handleStoppedEarly(
            'Interrupted by signal; re-run to resume cleanly',
            pipelineRes.stoppedBySystemicError,
          );
        } else {
          ui.stepSeparator();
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
              scrub,
              onStep: (step, status, detail) => {
                const label = VERIFY_STEP_LABELS[step];
                if (status === 'started') ui.startStep(label);
                else ui.completeStep(label, formatVerifyStepDetail(detail));
              },
              onProgress: (update) => {
                const f = formatVerify(update);
                if (f.logLine) ui.appendLogLines(f.logLine);
                ui.updateStep(f.detail, f.detailLines);
              },
            });
            reportPath = path.join(runDir, 'report.json');

            if (pipelineRes.stoppedBySystemicError || !report.passed) {
              const reason = scrub(
                pipelineRes.stoppedBySystemicError ??
                  `Verification incomplete (pipelineCompleted=${String(report.pipelineCompleted)}, incompleteAccounts=${report.counts.incompleteAccounts}, pending=${report.counts.pendingSeeded}, pendingPrepared=${report.counts.pendingPrepared}, failedAfterPayment=${report.counts.failedAfterPayment}, dbFailures=${report.dbAudit.failures.length}, chainFailures=${report.chainAudit.failures.length})`,
              );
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
          const reason = scrub(
            advisoryLockLossReason ??
              (advisoryLock?.isLost ? 'Postgres session advisory lock lost' : null) ??
              cleanError(error),
          );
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
                ui.renderRunSummary(snapshot, { reportPath, stoppedMidway: true, resumeCommand });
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
      if (opts.command === 'plan' || opts.command === 'verify') {
        try {
          const stack = error instanceof Error ? error.stack ?? error.message : String(error);
          ui.appendLogLines(`${opts.command.toUpperCase()}_ERROR: ${stack}`);
          ui.renderLogArtifactNote('Log Artifact');
        } catch {
          // Preserve original exception on broken stdout or log errors.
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

async function runModeInteractive(
  mode: 'plan' | 'run' | 'verify' | 'status' | 'e2e' | 'e2e-cleanup' | 'rehearsal-seed',
  subArgs: string[],
  skipIntro: boolean,
  preParsedOpts?: CliOptions,
): Promise<void> {
  if (mode === 'e2e') {
    const { runE2eMode } = await import('./e2e-mode.js');
    await runE2eMode(subArgs, { skipIntro });
    return;
  }
  if (mode === 'e2e-cleanup') {
    const { runE2eCleanupMode } = await import('./e2e-cleanup-mode.js');
    await runE2eCleanupMode(subArgs, { skipIntro });
    return;
  }
  if (mode === 'rehearsal-seed') {
    const { executeRehearsalSeed, parseSeedArgs } = await import('./rehearsal-seed.js');
    const initial = parseSeedArgs(subArgs);
    if (initial.help) {
      console.log(formatModeUsage('rehearsal-seed'));
      return;
    }
    const configured = await promptInteractiveRehearsalSeed(initial, { skipIntro });
    if (!configured) {
      process.exitCode = 1;
      return;
    }
    registerFatalSecrets(configured.databaseUrlOverride);
    await executeRehearsalSeed(configured);
    return;
  }
  const initial = preParsedOpts ?? parseCliArgs([mode, ...subArgs]);
  if (mode === 'plan' || mode === 'run') {
    const res = await promptInteractivePlanOrRun(mode, initial, { skipIntro });
    if (!res) {
      process.exitCode = 1;
      return;
    }
    registerFatalSecrets(res.databaseUrl);
    await executeRenewalCommand({ ...res.opts, databaseUrlOverride: res.databaseUrl });
    return;
  }
  if (mode === 'verify') {
    const res = await promptInteractiveVerify(initial, { skipIntro });
    if (!res) {
      process.exitCode = 1;
      return;
    }
    registerFatalSecrets(res.databaseUrl);
    await executeRenewalCommand({ ...res.opts, databaseUrlOverride: res.databaseUrl });
    return;
  }
  const statusOpts = await promptInteractiveStatus(initial, { skipIntro });
  if (!statusOpts) {
    process.exitCode = 1;
    return;
  }
  await executeRenewalCommand(statusOpts);
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  if (argv.length > 0 && (argv[0] === '-h' || argv[0] === '--help')) {
    console.log(formatMainUsage());
    return;
  }

  // No mode specified (or explicit `-i` / `--interactive` at top level):
  // ask the user to choose a CLI mode first on TTY, then prompt only that mode's relevant args.
  const bareInteractive =
    argv.length === 0 || (argv.length === 1 && (argv[0] === '-i' || argv[0] === '--interactive'));
  if (bareInteractive) {
    if (!process.stdin.isTTY) {
      if (argv.length === 1) {
        throw new Error('Interactive mode requires a TTY stdin (pass a mode and flags for non-interactive runs)');
      }
      console.log(formatMainUsage());
      return;
    }
    const chosenMode = await promptSelectCliMode();
    if (!chosenMode) {
      process.exitCode = 1;
      return;
    }
    await runModeInteractive(chosenMode, [], true);
    return;
  }

  const first = argv[0];
  const rest = argv.slice(1);

  if (first === 'e2e') {
    const { runE2eMode } = await import('./e2e-mode.js');
    await runE2eMode(rest);
    return;
  }

  if (first === 'e2e-cleanup') {
    const { runE2eCleanupMode } = await import('./e2e-cleanup-mode.js');
    await runE2eCleanupMode(rest);
    return;
  }

  if (first === 'rehearsal-seed') {
    const { executeRehearsalSeed, parseSeedArgs } = await import('./rehearsal-seed.js');
    const seedOpts = parseSeedArgs(rest);
    if (seedOpts.help) {
      console.log(formatModeUsage('rehearsal-seed'));
      return;
    }
    const wantsInteractive =
      seedOpts.interactive || (rest.length === 0 && Boolean(process.stdin.isTTY) && !seedOpts.ci);
    if (wantsInteractive) {
      await runModeInteractive('rehearsal-seed', rest, false);
      return;
    }
    await executeRehearsalSeed(seedOpts);
    return;
  }

  if (first === 'plan' || first === 'run' || first === 'verify' || first === 'status') {
    if (rest.includes('-h') || rest.includes('--help')) {
      console.log(formatModeUsage(first));
      return;
    }
    const opts = parseCliArgs(argv);
    const bareNeedsPrompt =
      rest.length === 0 && first !== 'status' && Boolean(process.stdin.isTTY) && !opts.ci;
    if (opts.interactive || bareNeedsPrompt) {
      await runModeInteractive(first, rest, false, opts);
      return;
    }
    await executeRenewalCommand(opts);
    return;
  }

  // Trigger standard validation error for unknown commands.
  parseCliArgs(argv);
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  main().catch((error) => {
    console.error(
      jsonStableScrubbed(
        {
          at: new Date().toISOString(),
          event: 'fatal',
          error: cleanError(error),
        },
        scrubFatalText,
      ),
    );
    process.exit(1);
  });
}
