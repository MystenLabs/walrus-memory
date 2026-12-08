import assert from 'node:assert/strict';
import { normalizeSuiAddress } from '@mysten/sui/utils';
import { LiveChainClient, type SidecarReadiness } from '../../src/chain.js';
import { assertDatabaseHostAllowed, resolveNetworkConfig } from '../../src/network.js';
import { loadWritersFromFile, type WriterSpec } from '../../src/writers.js';
import type { E2eMemWalClient, RelayerConfig } from './client.js';

const PROD_TOKEN_RE = /(^|[-_.])(prod|production|mainnet)($|[-_.])/i;
const PRODUCTION_RELAYER_HOSTS = new Set(['relayer.memwal.ai', 'relayer.memory.walrus.xyz']);

export function assertSafeTestnetServerUrl(serverUrl: string): void {
  const parsed = new URL(serverUrl);
  const host = parsed.hostname.toLowerCase();
  if (PRODUCTION_RELAYER_HOSTS.has(host) || PROD_TOKEN_RE.test(host)) {
    throw new Error(
      `Refusing to run live E2E harness against production/mainnet relayer host ${JSON.stringify(host)}`,
    );
  }
}

export function assertSafeTestnetSidecarUrl(sidecarUrl: string): void {
  const parsed = new URL(sidecarUrl);
  const host = parsed.hostname.toLowerCase();
  if (PROD_TOKEN_RE.test(host)) {
    throw new Error(
      `Refusing to run live E2E harness against production/mainnet sidecar host ${JSON.stringify(host)}`,
    );
  }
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

export function assertSafeRelayerConfig(config: RelayerConfig): void {
  const network = String(config.network ?? '').trim().toLowerCase();
  if (network !== 'testnet') {
    throw new Error(
      `Refusing to run live E2E harness: relayer GET /config reported network=${JSON.stringify(config.network)}, expected "testnet"`,
    );
  }
}

export function assertSafeSidecarReadiness(ready: SidecarReadiness): void {
  const network = String(ready.suiNetwork ?? '').trim().toLowerCase();
  if (network !== 'testnet') {
    throw new Error(
      `Refusing to run live E2E harness: sidecar reported suiNetwork=${JSON.stringify(ready.suiNetwork)}, expected "testnet"`,
    );
  }
}

export function countTrustedUploaders(ready: SidecarReadiness): number {
  const union = new Set(
    [...ready.serverKeyAddresses, ...(ready.trustedBlobUploaderAddresses ?? [])].map((addr) =>
      normalizeSuiAddress(addr),
    ),
  );
  return union.size;
}

export interface TestnetGuardResult {
  relayerConfig: RelayerConfig;
  sidecarReadiness: SidecarReadiness;
  writers: WriterSpec[];
  trustedUploaderCount: number;
  chain: LiveChainClient;
}

/**
 * Upfront safety verification executed before ANY phase writes blobs, mutates Postgres,
 * calls `/api/forget`, or spawns `tools/renewal` with `--allow-production`.
 */
export async function assertSafeTestnetTarget(params: {
  serverUrl: string;
  sidecarUrl: string;
  databaseUrl: string;
  writersFile: string;
  owner: string;
  statsNamespace: string;
  client: E2eMemWalClient;
}): Promise<TestnetGuardResult> {
  assertSafeTestnetServerUrl(params.serverUrl);
  assertSafeTestnetSidecarUrl(params.sidecarUrl);
  assertSafeTestnetDatabaseUrl(params.databaseUrl);

  const relayerConfig = await params.client.config();
  assertSafeRelayerConfig(relayerConfig);

  const writers = await loadWritersFromFile(params.writersFile, { requireMultiple: true });
  const chain = new LiveChainClient(resolveNetworkConfig('testnet'));
  const sidecarReadiness = await chain.checkSidecarReadiness(
    params.sidecarUrl,
    writers.map((w) => w.fundingAddress),
  );
  assertSafeSidecarReadiness(sidecarReadiness);

  const stats = await params.client.stats(params.statsNamespace);
  assert.equal(
    normalizeSuiAddress(stats.owner),
    normalizeSuiAddress(params.owner),
    'Delegate key resolved owner does not match --owner',
  );

  return {
    relayerConfig,
    sidecarReadiness,
    writers,
    trustedUploaderCount: countTrustedUploaders(sidecarReadiness),
    chain,
  };
}
