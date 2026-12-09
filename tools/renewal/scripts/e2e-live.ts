#!/usr/bin/env node
import { randomUUID } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { normalizeSuiAddress } from '@mysten/sui/utils';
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

function printUsage(): void {
  console.log(`Usage: npm --prefix tools/renewal run e2e:live -- [options]

Options:
  --phase <all|preflight|seed|stop-resume|concurrency|expiry-verify|cleanup>  (default: all)
  --owner <0x...>                    Dedicated E2E test account owner address (required)
  --writers-file <path>              Public writers JSON with >=2 testnet writers (required)
  --opt-out-owner <0x...>            Optional second owner for --opt-out-file skip check
  --run-tag <tag>                    Namespace tag (reuse across seed -> expiry-verify)
  --state-dir <dir>                  Scratch SQLite/report directory (default: /tmp/memwal-renewal-e2e)
  --bulk-count <N>                   Stop/resume bulk memory count (default: 100)
  --stop-after <N>                   Intentional SIGINT trigger count (default: 35, must be < --bulk-count)
  --renewal-epochs <N>               Target testnet epochs (default: 6)
  --concurrency-max-per-minute <N>   Rate cap during concurrency phase (default: 30)
  --expiry-sweep-timeout-sec <N>     Max wait for 5-min relayer expiry sweep in expiry-verify (default: 420)
  --delete-old-blob                  Run walrus delete --object-id on 1 renewed short-lease blob
  --out <path>                       Write sanitized JSON evidence artifact

Required env (never written to disk or artifacts):
  DATABASE_URL, SIDECAR_URL, MEMWAL_PRIVATE_KEY, MEMWAL_ACCOUNT_ID
Optional env:
  MEMWAL_SERVER_URL (default: https://relayer.dev.memwal.ai)
  SIDECAR_AUTH_TOKEN, MEMWAL_OWNER_BEARER_TOKEN
`);
}

async function main(): Promise<void> {
  const { values } = parseArgs({
    args: process.argv.slice(2),
    options: {
      phase: { type: 'string', default: 'all' },
      owner: { type: 'string' },
      'writers-file': { type: 'string' },
      'opt-out-owner': { type: 'string' },
      'run-tag': { type: 'string' },
      'state-dir': { type: 'string', default: '/tmp/memwal-renewal-e2e' },
      'bulk-count': { type: 'string' },
      'stop-after': { type: 'string' },
      'renewal-epochs': { type: 'string' },
      'concurrency-max-per-minute': { type: 'string' },
      'expiry-sweep-timeout-sec': { type: 'string' },
      'delete-old-blob': { type: 'boolean', default: false },
      out: { type: 'string' },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });

  if (values.help) {
    printUsage();
    return;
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
  if (!values.owner) throw new Error('--owner <0x...> is required');
  if (!values['writers-file']) throw new Error('--writers-file <path> is required');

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

  const databaseUrl = process.env.DATABASE_URL?.trim();
  const sidecarUrl = process.env.SIDECAR_URL?.trim();
  const delegatePrivateKey = process.env.MEMWAL_PRIVATE_KEY?.trim();
  const accountId = process.env.MEMWAL_ACCOUNT_ID?.trim();
  const serverUrl = process.env.MEMWAL_SERVER_URL?.trim() || 'https://relayer.dev.memwal.ai';
  if (!databaseUrl) throw new Error('DATABASE_URL env var is required');
  if (!sidecarUrl) throw new Error('SIDECAR_URL env var is required');
  if (!delegatePrivateKey) throw new Error('MEMWAL_PRIVATE_KEY env var is required');
  if (!accountId) throw new Error('MEMWAL_ACCOUNT_ID env var is required');

  const runTag = values['run-tag']?.trim() || randomUUID().replaceAll('-', '').slice(0, 8);
  activeForbiddenTokens.push(
    delegatePrivateKey,
    ...extractDatabasePasswordTokens(databaseUrl),
    process.env.SIDECAR_AUTH_TOKEN ?? '',
    process.env.MEMWAL_OWNER_BEARER_TOKEN ?? '',
    `e2e-sentinel-${runTag}`,
  );

  const client = new E2eMemWalClient({
    serverUrl,
    delegatePrivateKey,
    accountId,
    ownerBearerToken: process.env.MEMWAL_OWNER_BEARER_TOKEN,
  });
  activeForbiddenTokens.push(client.seedHex);

  const db = new E2eDb(databaseUrl);
  const runAbort = new AbortController();
  const onSignal = (sig: NodeJS.Signals) => runAbort.abort(new Error(`Received ${sig}`));
  process.on('SIGINT', onSignal);
  process.on('SIGTERM', onSignal);

  try {
    const owner = normalizeSuiAddress(values.owner.trim());
    const writersFile = path.resolve(values['writers-file']);

    // Guard every phase up front against mainnet/production relayer, sidecar, or DB targets.
    const guard = await assertSafeTestnetTarget({
      serverUrl,
      sidecarUrl,
      databaseUrl,
      writersFile,
      owner,
      statsNamespace: e2eNamespaces(runTag).live,
      client,
    });

    const stateDir = path.resolve(values['state-dir']!, runTag);
    await mkdir(stateDir, { recursive: true, mode: 0o700 });

    const ctx: E2eLiveContext = {
      runTag,
      network: 'testnet',
      owner,
      optOutOwner: values['opt-out-owner'] ? normalizeSuiAddress(values['opt-out-owner'].trim()) : undefined,
      writersFile,
      stateDir,
      databaseUrl,
      sidecarUrl: guard.sidecarBaseUrl,
      sidecarAuthToken: process.env.SIDECAR_AUTH_TOKEN?.trim() || undefined,
      client,
      db,
      bulkCount,
      stopAfter,
      renewalEpochs,
      concurrencyMaxPerMinute,
      expirySweepTimeoutSec,
      deleteOldBlobCli: Boolean(values['delete-old-blob']),
      signal: runAbort.signal,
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

    if (phase === 'all' || phase === 'preflight') phases.preflight = await runPreflightPhase(ctx, guard);
    if (phase === 'all' || phase === 'seed') phases.seed = await runSeedPhase(ctx);
    if (phase === 'all' || phase === 'stop-resume') {
      phases.stopResume = await runStopResumePhase(ctx, activeForbiddenTokens);
    }
    if (phase === 'all' || phase === 'concurrency') {
      phases.concurrency = await runConcurrencyPhase(ctx, guard, activeForbiddenTokens);
    }
    if (phase === 'expiry-verify') phases.expiryVerify = await runExpiryVerifyPhase(ctx);
    if (phase === 'cleanup') phases.cleanup = await runCleanupPhase(ctx);

    evidence.completedAt = new Date().toISOString();
    const rendered = jsonStable(evidence) + '\n';
    await assertNoSecretOrPlaintextLeak(
      [{ label: 'evidence.json', content: rendered }],
      activeForbiddenTokens,
    );
    if (values.out) {
      await writeFile(path.resolve(values.out), rendered, { mode: 0o600 });
    }
    console.log(rendered);
  } finally {
    process.off('SIGINT', onSignal);
    process.off('SIGTERM', onSignal);
    client.destroy();
    await db.close();
  }
}

main().catch((error) => {
  const scrubbed = scrubSecrets(cleanError(error), activeForbiddenTokens);
  console.error(jsonStable({ at: new Date().toISOString(), event: 'e2e_fatal', error: scrubbed }));
  process.exit(1);
});
