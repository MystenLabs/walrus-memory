#!/usr/bin/env node
import { randomUUID } from 'node:crypto';
import { appendFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { mkdir } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { normalizeSuiAddress } from '@mysten/sui/utils';
import { readRenewalProgress, resolveE2eDefaults } from '../src/env.js';
import { cleanError } from '../src/retry.js';
import { jsonStable } from '../src/store.js';
import { E2eMemWalClient } from './e2e/client.js';
import { runConcurrencyPhase } from './e2e/concurrency.js';
import {
  e2eNamespaces,
  runCleanupPhase,
  runExpiryVerifyPhase,
  runPreflightPhase,
  runSeedPhase,
  runStopResumePhase,
  type E2eLiveContext,
} from './e2e/phases.js';
import {
  assertNoSecretOrPlaintextLeak,
  assertSafeTestnetTarget,
  E2eDb,
  extractDatabasePasswordTokens,
  scrubSecrets,
  validateStopAfterBounds,
} from './e2e/runner.js';

type Phase = 'all' | 'preflight' | 'seed' | 'stop-resume' | 'concurrency' | 'expiry-verify' | 'cleanup';

const activeForbiddenTokens: string[] = [];

function parsePosInt(raw: string | undefined, fallback: number, label: string): number {
  if (!raw) return fallback;
  const n = Number(raw.trim());
  if (!Number.isInteger(n) || n < 1) throw new Error(`${label} must be a positive integer`);
  return n;
}

function formatElapsed(ms: number): string {
  const totalSec = Math.max(0, Math.floor(ms / 1000));
  const min = String(Math.floor(totalSec / 60)).padStart(2, '0');
  const sec = String(totalSec % 60).padStart(2, '0');
  return `${min}:${sec}`;
}

function sanitizeTagSegment(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9_-]/g, '_');
}

function printUsage(): void {
  console.log(`Usage: npm --prefix tools/renewal run e2e:live -- [options]

Options:
  --phase <all|preflight|seed|stop-resume|concurrency|expiry-verify|cleanup>  (default: all)
  --owner <0x...>                    Dedicated E2E account owner address (default: E2E_OWNER_ADDRESS)
  --writers-file <path>              Public writers JSON with >=2 testnet writers (default: .local/e2e-renewal/writers.testnet.json)
  --opt-out-owner <0x...>            Optional second owner for --opt-out-file skip check
  --run-tag <tag>                    Namespace tag (reuse across seed -> expiry-verify; default: random 8-char hex)
  --state-dir <dir>                  Scratch SQLite/report directory (default: .local/e2e-renewal/state or /tmp/memwal-renewal-e2e)
  --bulk-count <N>                   Stop/resume bulk memory count (default: 100)
  --stop-after <N>                   Intentional SIGINT trigger count (default: 35, must be < --bulk-count)
  --renewal-epochs <N>               Target testnet epochs (default: 6)
  --concurrency-max-per-minute <N>   Rate cap during concurrency phase (default: 30)
  --expiry-sweep-timeout-sec <N>     Max wait for 5-min relayer expiry sweep in expiry-verify (default: 420)
  --delete-old-blob                  Run walrus delete --object-id on 1 renewed short-lease blob
  --out <path>                       Write streaming JSONL progress + summary artifact (default: <local-e2e-dir|state-dir>/evidence-<runTag>-<phase>.jsonl)
  --no-out                           Stream JSONL to stdout without writing a file
  --env-file <path>                  Load additional .env file(s) before resolving defaults (repeatable)
  --no-env-files                     Skip auto-loading .env and .local/e2e-renewal/e2e-account.env

Required env (auto-loaded from .env / .local/e2e-renewal/e2e-account.env when present):
  DATABASE_URL, MEMWAL_PRIVATE_KEY, MEMWAL_ACCOUNT_ID
Optional env:
  E2E_OWNER_ADDRESS                  Default --owner when flag is omitted
  MEMWAL_SERVER_URL                  Default: https://relayer.dev.memwal.ai
  MEMWAL_OWNER_BEARER_TOKEN
  MEMWAL_NO_DOTENV=1                 Disable automatic .env loading
`);
}

export interface ParsedE2eConfig {
  help: boolean;
  phase: Phase;
  owner: string;
  writersFile: string;
  optOutOwner?: string;
  runTag: string;
  stateDir: string;
  outPath: string | null;
  bulkCount: number;
  stopAfter: number;
  renewalEpochs: number;
  concurrencyMaxPerMinute: number;
  expirySweepTimeoutSec: number;
  deleteOldBlobCli: boolean;
  databaseUrl: string;
  delegatePrivateKey: string;
  accountId: string;
  serverUrl: string;
  ownerBearerToken: string;
  loadedEnvFiles: string[];
}

export function resolveE2eRunConfig(
  argv: string[],
  options: { env?: NodeJS.ProcessEnv; startDirs?: string[] } = {},
): ParsedE2eConfig {
  const { values } = parseArgs({
    args: argv,
    options: {
      phase: { type: 'string', default: 'all' },
      owner: { type: 'string' },
      'writers-file': { type: 'string' },
      'opt-out-owner': { type: 'string' },
      'run-tag': { type: 'string' },
      'state-dir': { type: 'string' },
      'bulk-count': { type: 'string' },
      'stop-after': { type: 'string' },
      'renewal-epochs': { type: 'string' },
      'concurrency-max-per-minute': { type: 'string' },
      'expiry-sweep-timeout-sec': { type: 'string' },
      'delete-old-blob': { type: 'boolean', default: false },
      out: { type: 'string' },
      'no-out': { type: 'boolean', default: false },
      'env-file': { type: 'string', multiple: true },
      'no-env-files': { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });

  if (values.help) {
    return { help: true } as ParsedE2eConfig;
  }

  const phase = values.phase as Phase;
  const validPhases: Phase[] = [
    'all',
    'preflight',
    'seed',
    'stop-resume',
    'concurrency',
    'expiry-verify',
    'cleanup',
  ];
  if (!validPhases.includes(phase)) {
    throw new Error(`Invalid --phase ${JSON.stringify(phase)}`);
  }

  const env = options.env ?? process.env;
  const defaults = resolveE2eDefaults({
    env,
    startDirs: options.startDirs,
    explicitEnvFiles: values['env-file'] ?? [],
    noEnvFiles: Boolean(values['no-env-files']),
  });

  const rawOwner = values.owner?.trim() || defaults.defaultOwner;
  if (!rawOwner) {
    throw new Error('--owner <0x...> is required (or set E2E_OWNER_ADDRESS in env / .local/e2e-renewal/e2e-account.env)');
  }
  const rawWritersFile = values['writers-file']?.trim() || defaults.defaultWritersFile;
  if (!rawWritersFile) {
    throw new Error('--writers-file <path> is required (default .local/e2e-renewal/writers.testnet.json not found)');
  }

  const bulkCount = parsePosInt(values['bulk-count'], 100, '--bulk-count');
  const stopAfter = parsePosInt(values['stop-after'], 35, '--stop-after');
  const renewalEpochs = parsePosInt(values['renewal-epochs'], 6, '--renewal-epochs');
  const concurrencyMaxPerMinute = parsePosInt(
    values['concurrency-max-per-minute'],
    30,
    '--concurrency-max-per-minute',
  );
  const expirySweepTimeoutSec = parsePosInt(
    values['expiry-sweep-timeout-sec'],
    420,
    '--expiry-sweep-timeout-sec',
  );
  validateStopAfterBounds(phase, bulkCount, stopAfter);

  const databaseUrl = env.DATABASE_URL?.trim();
  const delegatePrivateKey = env.MEMWAL_PRIVATE_KEY?.trim();
  const accountId = env.MEMWAL_ACCOUNT_ID?.trim();
  const serverUrl = env.MEMWAL_SERVER_URL?.trim() || 'https://relayer.dev.memwal.ai';
  if (!databaseUrl) throw new Error('DATABASE_URL env var is required (set in env or repo .env)');
  if (!delegatePrivateKey) throw new Error('MEMWAL_PRIVATE_KEY env var is required (set in env or .local/e2e-renewal/e2e-account.env)');
  if (!accountId) throw new Error('MEMWAL_ACCOUNT_ID env var is required (set in env or .local/e2e-renewal/e2e-account.env)');

  const runTag = values['run-tag']?.trim() || randomUUID().replaceAll('-', '').slice(0, 8);
  const stateBaseDir = path.resolve(values['state-dir']?.trim() || defaults.defaultStateBaseDir);
  const stateDir = path.join(stateBaseDir, runTag);

  let outPath: string | null = null;
  if (!values['no-out']) {
    outPath = values.out?.trim()
      ? path.resolve(values.out.trim())
      : path.join(
          defaults.defaultOutDir,
          `evidence-${sanitizeTagSegment(runTag)}-${sanitizeTagSegment(phase)}.jsonl`,
        );
  }

  return {
    help: false,
    phase,
    owner: normalizeSuiAddress(rawOwner),
    writersFile: path.resolve(rawWritersFile),
    optOutOwner: values['opt-out-owner'] ? normalizeSuiAddress(values['opt-out-owner'].trim()) : undefined,
    runTag,
    stateDir,
    outPath,
    bulkCount,
    stopAfter,
    renewalEpochs,
    concurrencyMaxPerMinute,
    expirySweepTimeoutSec,
    deleteOldBlobCli: Boolean(values['delete-old-blob']),
    databaseUrl,
    delegatePrivateKey,
    accountId,
    serverUrl,
    ownerBearerToken: env.MEMWAL_OWNER_BEARER_TOKEN?.trim() || '',
    loadedEnvFiles: defaults.loadedEnvFiles,
  };
}

export interface JsonlSink {
  emit: (event: string, data?: Record<string, unknown>) => void;
}

export function createJsonlSink(options: {
  outPath: string | null;
  stream?: { write(chunk: string): boolean | void };
  forbiddenTokens: string[];
}): JsonlSink {
  const stream = options.stream ?? process.stdout;
  if (options.outPath) {
    mkdirSync(path.dirname(options.outPath), { recursive: true, mode: 0o700 });
    writeFileSync(options.outPath, '', { mode: 0o600 });
  }
  return {
    emit(event: string, data: Record<string, unknown> = {}) {
      const rawLine = `${jsonStable({ at: new Date().toISOString(), event, ...data })}\n`;
      const scrubbedLine = scrubSecrets(rawLine, options.forbiddenTokens);
      stream.write(scrubbedLine);
      if (options.outPath) {
        appendFileSync(options.outPath, scrubbedLine, { mode: 0o600 });
      }
    },
  };
}

let activeJsonlSink: JsonlSink | null = null;

async function main(): Promise<void> {
  const cfg = resolveE2eRunConfig(process.argv.slice(2));
  if (cfg.help) {
    printUsage();
    return;
  }

  const {
    phase,
    owner,
    writersFile,
    optOutOwner,
    runTag,
    stateDir,
    outPath,
    bulkCount,
    stopAfter,
    renewalEpochs,
    concurrencyMaxPerMinute,
    expirySweepTimeoutSec,
    deleteOldBlobCli,
    databaseUrl,
    delegatePrivateKey,
    accountId,
    serverUrl,
    ownerBearerToken,
  } = cfg;

  activeForbiddenTokens.push(
    delegatePrivateKey,
    ...extractDatabasePasswordTokens(databaseUrl),
    ownerBearerToken,
    `e2e-sentinel-${runTag}`,
  );

  const client = new E2eMemWalClient({
    serverUrl,
    delegatePrivateKey,
    accountId,
    ownerBearerToken,
  });
  activeForbiddenTokens.push(client.seedHex);

  const sink = createJsonlSink({
    outPath,
    forbiddenTokens: activeForbiddenTokens,
  });
  activeJsonlSink = sink;

  const db = new E2eDb(databaseUrl);
  const runAbort = new AbortController();
  const onSignal = (sig: NodeJS.Signals) => {
    sink.emit('e2e_signal', { signal: sig });
    runAbort.abort(new Error(`Received ${sig}`));
  };
  process.on('SIGINT', onSignal);
  process.on('SIGTERM', onSignal);

  const startedAtMs = Date.now();
  const sqlitePath = path.join(stateDir, 'renewal-state', 'renewal.sqlite');
  let currentStep = 'preflight';
  const outDisplay = outPath ? path.relative(process.cwd(), outPath) || outPath : 'stdout-only';
  process.stderr.write(`[e2e 00:00] starting phase=${phase} runTag=${runTag} out=${outDisplay}\n`);
  sink.emit('e2e_started', {
    runTag,
    phase,
    network: 'testnet',
    serverUrl,
    owner,
    writersFile,
    stateDir,
    outPath,
  });

  const ticker = setInterval(() => {
    const elapsedMs = Date.now() - startedAtMs;
    const elapsed = formatElapsed(elapsedMs);
    const snap = readRenewalProgress(sqlitePath);
    sink.emit('e2e_progress', {
      elapsedMs,
      phase: currentStep,
      ...(snap ? { renewal: snap } : {}),
    });
    if (snap && snap.total > 0) {
      const failedPart = snap.failedAfterPayment > 0 ? ` inFlightOrFailed=${snap.failedAfterPayment}` : '';
      const skippedPart = snap.skipped > 0 ? ` skipped=${snap.skipped}` : '';
      process.stderr.write(
        `[e2e ${elapsed}] step=${currentStep} run=${snap.shortId} status=${snap.status} migrated=${snap.migrated}/${snap.total} remaining=${snap.seeded}${skippedPart}${failedPart}\n`,
      );
    } else if (snap) {
      process.stderr.write(
        `[e2e ${elapsed}] step=${currentStep} run=${snap.shortId} status=${snap.status} preparing cohort...\n`,
      );
    } else {
      process.stderr.write(
        `[e2e ${elapsed}] step=${currentStep} runTag=${runTag} running...\n`,
      );
    }
  }, 5_000);
  ticker.unref?.();

  let succeeded = false;
  try {
    // Guard every phase up front against mainnet/production relayer, GraphQL, or DB targets.
    const guard = await assertSafeTestnetTarget({
      serverUrl,
      databaseUrl,
      writersFile,
      owner,
      statsNamespace: e2eNamespaces(runTag).live,
      client,
      signal: runAbort.signal,
    });

    await mkdir(stateDir, { recursive: true, mode: 0o700 });

    const ctx: E2eLiveContext = {
      runTag,
      network: 'testnet',
      owner,
      optOutOwner,
      writersFile,
      stateDir,
      databaseUrl,
      serverUrl: guard.serverBaseUrl,
      client,
      db,
      bulkCount,
      stopAfter,
      renewalEpochs,
      concurrencyMaxPerMinute,
      expirySweepTimeoutSec,
      deleteOldBlobCli,
      signal: runAbort.signal,
      onProgress: (event, data) => sink.emit(event, data),
    };

    const evidence: Record<string, unknown> = {
      runTag,
      network: ctx.network,
      serverUrl: guard.serverBaseUrl,
      owner: ctx.owner,
      startedAt: new Date().toISOString(),
      phases: {} as Record<string, unknown>,
    };
    const phases = evidence.phases as Record<string, unknown>;

    const runPhase = async (
      name: string,
      key: string,
      fn: () => Promise<Record<string, unknown>>,
    ) => {
      currentStep = name;
      sink.emit('phase_started', { phase: name });
      const result = await fn();
      phases[key] = result;
      sink.emit('phase_completed', { phase: name, result });
    };

    if (phase === 'all' || phase === 'preflight') {
      await runPhase('preflight', 'preflight', () => runPreflightPhase(ctx, guard));
    }
    if (phase === 'all' || phase === 'seed') {
      await runPhase('seed', 'seed', () => runSeedPhase(ctx));
    }
    if (phase === 'all' || phase === 'stop-resume') {
      await runPhase('stop-resume', 'stopResume', () => runStopResumePhase(ctx, activeForbiddenTokens));
    }
    if (phase === 'all' || phase === 'concurrency') {
      await runPhase('concurrency', 'concurrency', () =>
        runConcurrencyPhase(ctx, guard, activeForbiddenTokens),
      );
    }
    if (phase === 'expiry-verify') {
      await runPhase('expiry-verify', 'expiryVerify', () => runExpiryVerifyPhase(ctx));
    }
    if (phase === 'cleanup') {
      await runPhase('cleanup', 'cleanup', () => runCleanupPhase(ctx));
    }

    evidence.completedAt = new Date().toISOString();
    await assertNoSecretOrPlaintextLeak(
      [
        { label: 'evidence.json', content: jsonStable(evidence) },
        ...(outPath ? [{ label: path.basename(outPath), filePath: outPath }] : []),
      ],
      activeForbiddenTokens,
    );
    sink.emit('e2e_completed', evidence);
    succeeded = true;
  } finally {
    clearInterval(ticker);
    const elapsed = formatElapsed(Date.now() - startedAtMs);
    process.stderr.write(
      `[e2e ${elapsed}] ${succeeded ? 'finished' : 'failed'} phase=${phase} -> ${outDisplay}\n`,
    );
    process.off('SIGINT', onSignal);
    process.off('SIGTERM', onSignal);
    client.destroy();
    await db.close();
  }
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  main().catch((error) => {
    const scrubbed = scrubSecrets(cleanError(error), activeForbiddenTokens);
    if (activeJsonlSink) {
      activeJsonlSink.emit('e2e_fatal', { error: scrubbed });
    }
    console.error(jsonStable({ at: new Date().toISOString(), event: 'e2e_fatal', error: scrubbed }));
    process.exit(1);
  });
}
