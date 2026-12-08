#!/usr/bin/env node
import { randomUUID } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { normalizeSuiAddress } from '@mysten/sui/utils';
import { E2eMemWalClient } from '../src/e2e/client.js';
import {
  runCleanupPhase,
  runExpiryVerifyPhase,
  runPreflightPhase,
  runSeedPhase,
  runWalm984Phase,
  type E2eLiveContext,
} from '../src/e2e/phases.js';
import { runWalm988Phase } from '../src/e2e/walm988.js';
import { cleanError } from '../src/retry.js';
import { jsonStable } from '../src/store.js';

type Phase = 'all' | 'preflight' | 'seed' | 'walm-984' | 'walm-988' | 'expiry-verify' | 'cleanup';

function parsePosInt(raw: string | undefined, fallback: number, label: string): number {
  if (!raw) return fallback;
  const n = Number(raw.trim());
  if (!Number.isInteger(n) || n < 1) throw new Error(`${label} must be a positive integer`);
  return n;
}

function printUsage(): void {
  console.log(`Usage: npm --prefix tools/renewal run e2e:live -- [options]

Options:
  --phase <all|preflight|seed|walm-984|walm-988|expiry-verify|cleanup>  (default: all)
  --owner <0x...>              Dedicated E2E test account owner address (required)
  --writers-file <path>        Public writers JSON with >=2 testnet writers (required)
  --opt-out-owner <0x...>      Optional second owner for --opt-out-file skip check
  --run-tag <tag>              Namespace tag (reuse across seed -> expiry-verify)
  --state-dir <dir>            Scratch SQLite/report directory (default: /tmp/memwal-renewal-e2e)
  --bulk-count <N>             WALM-984 memory count (default: 100)
  --stop-after <N>             WALM-984 SIGINT trigger count (default: 35)
  --renewal-epochs <N>         Target testnet epochs (default: 6)
  --walm-988-max-per-minute <N> Rate cap during WALM-988 to widen concurrency window (default: 30)
  --delete-old-blob            Run walrus delete --object-id on 1 renewed short-lease blob
  --out <path>                 Write sanitized JSON evidence artifact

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
      'walm-988-max-per-minute': { type: 'string' },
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
  const validPhases: Phase[] = ['all', 'preflight', 'seed', 'walm-984', 'walm-988', 'expiry-verify', 'cleanup'];
  if (!validPhases.includes(phase)) {
    throw new Error(`Invalid --phase ${JSON.stringify(phase)}`);
  }
  if (!values.owner) throw new Error('--owner <0x...> is required');
  if (!values['writers-file']) throw new Error('--writers-file <path> is required');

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
  const stateDir = path.resolve(values['state-dir']!, runTag);
  await mkdir(stateDir, { recursive: true, mode: 0o700 });

  const client = new E2eMemWalClient({
    serverUrl,
    delegatePrivateKey,
    accountId,
    ownerBearerToken: process.env.MEMWAL_OWNER_BEARER_TOKEN,
  });

  const ctx: E2eLiveContext = {
    runTag,
    network: 'testnet',
    owner: normalizeSuiAddress(values.owner.trim()),
    optOutOwner: values['opt-out-owner'] ? normalizeSuiAddress(values['opt-out-owner'].trim()) : undefined,
    writersFile: path.resolve(values['writers-file']),
    stateDir,
    databaseUrl,
    sidecarUrl,
    sidecarAuthToken: process.env.SIDECAR_AUTH_TOKEN?.trim() || undefined,
    client,
    bulkCount: parsePosInt(values['bulk-count'], 100, '--bulk-count'),
    stopAfter: parsePosInt(values['stop-after'], 35, '--stop-after'),
    renewalEpochs: parsePosInt(values['renewal-epochs'], 6, '--renewal-epochs'),
    walm988MaxPerMinute: parsePosInt(values['walm-988-max-per-minute'], 30, '--walm-988-max-per-minute'),
    deleteOldBlobCli: Boolean(values['delete-old-blob']),
  };

  const forbiddenTokens = [
    delegatePrivateKey,
    client.seedHex,
    process.env.SIDECAR_AUTH_TOKEN ?? '',
    process.env.MEMWAL_OWNER_BEARER_TOKEN ?? '',
    `e2e-sentinel-${runTag}`,
  ];

  const evidence: Record<string, unknown> = {
    runTag,
    network: ctx.network,
    serverUrl,
    owner: ctx.owner,
    startedAt: new Date().toISOString(),
    phases: {} as Record<string, unknown>,
  };
  const phases = evidence.phases as Record<string, unknown>;

  if (phase === 'all' || phase === 'preflight') phases.preflight = await runPreflightPhase(ctx);
  if (phase === 'all' || phase === 'seed') phases.seed = await runSeedPhase(ctx);
  if (phase === 'all' || phase === 'walm-984') phases.walm984 = await runWalm984Phase(ctx, forbiddenTokens);
  if (phase === 'all' || phase === 'walm-988') phases.walm988 = await runWalm988Phase(ctx, forbiddenTokens);
  if (phase === 'expiry-verify') phases.expiryVerify = await runExpiryVerifyPhase(ctx);
  if (phase === 'cleanup') phases.cleanup = await runCleanupPhase(ctx);

  evidence.completedAt = new Date().toISOString();
  const rendered = jsonStable(evidence) + '\n';
  if (values.out) {
    await writeFile(path.resolve(values.out), rendered, { mode: 0o600 });
  }
  console.log(rendered);
}

main().catch((error) => {
  console.error(jsonStable({ at: new Date().toISOString(), event: 'e2e_fatal', error: cleanError(error) }));
  process.exit(1);
});
