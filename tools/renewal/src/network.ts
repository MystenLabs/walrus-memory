import assert from 'node:assert/strict';
import { fromBase58, normalizeStructTag, normalizeSuiAddress } from '@mysten/sui/utils';

export type NetworkName = 'mainnet' | 'testnet';

export interface NetworkConfig {
  readonly network: NetworkName;
  readonly chainId: string;
  readonly shortChainId: string;
  readonly relayerUrl: string;
  readonly suiGrpcUrl: string;
  readonly suiGraphqlUrl: string;
  readonly walrusPackageId: string;
  readonly walCoinType: string;
  readonly relayUrl: string;
  readonly walrusAggregatorUrl: string;
}

export const SUI_COIN_TYPE = normalizeStructTag('0x2::sui::SUI');
export const MAX_WALRUS_EPOCHS = 53;

export const NETWORK_DEFAULTS: Readonly<Record<NetworkName, NetworkConfig>> = {
  mainnet: {
    network: 'mainnet',
    chainId: '4btiuiMPvEENsttpZC7CZ53DruC3MAgfznDbASZ7DR6S',
    shortChainId: '35834a8a',
    relayerUrl: 'https://relayer.memory.walrus.xyz',
    suiGrpcUrl: 'https://fullnode.mainnet.sui.io:443',
    suiGraphqlUrl: 'https://graphql.mainnet.sui.io/graphql',
    walrusPackageId: '0xfdc88f7d7cf30afab2f82e8380d11ee8f70efb90e863d1de8616fae1bb09ea77',
    walCoinType: normalizeStructTag(
      '0x356a26eb9e012a68958082340d4c4116e7f55615cf27affcff209cf0ae544f59::wal::WAL',
    ),
    relayUrl: 'https://upload-relay.mainnet.walrus.space',
    walrusAggregatorUrl: 'https://aggregator.walrus-mainnet.walrus.space',
  },
  testnet: {
    network: 'testnet',
    chainId: '69WiPg3DAQiwdxfncX6wYQ2siKwAe6L9BZthQea3JNMD',
    shortChainId: '4c78adac',
    relayerUrl: 'https://relayer.dev.memwal.ai',
    suiGrpcUrl: 'https://fullnode.testnet.sui.io:443',
    suiGraphqlUrl: 'https://graphql.testnet.sui.io/graphql',
    walrusPackageId: '0xd84704c17fc870b8764832c535aa6b11f21a95cd6f5bb38a9b07d2cf42220c66',
    walCoinType: normalizeStructTag(
      '0x8270feb7375eee355e64fdb69c50abb6b5f9393a722883c1cf45f8e26048810a::wal::WAL',
    ),
    relayUrl: 'https://upload-relay.testnet.walrus.space',
    walrusAggregatorUrl: 'https://aggregator.walrus-testnet.walrus.space',
  },
};

export interface NetworkOverrides {
  relayerUrl?: string;
  suiGrpcUrl?: string;
  suiGraphqlUrl?: string;
  walrusPackageId?: string;
  walCoinType?: string;
  relayUrl?: string;
  walrusAggregatorUrl?: string;
}

const OTHER_NETWORK_HOST_PATTERNS: Readonly<Record<NetworkName, RegExp>> = {
  mainnet: /(^|[.-])(testnet|devnet|localnet)([.-]|$)|walrus-testnet/i,
  testnet: /(^|[.-])(mainnet|devnet|localnet)([.-]|$)|walrus-mainnet/i,
};

const FORBIDDEN_SERVICE_HOST_PATTERN = /enoki|openai|openrouter/i;

const OPPOSITE_DEFAULT_RELAYER_HOSTS: Readonly<Record<NetworkName, string>> = {
  mainnet: new URL(NETWORK_DEFAULTS.testnet.relayerUrl).hostname.toLowerCase(),
  testnet: new URL(NETWORK_DEFAULTS.mainnet.relayerUrl).hostname.toLowerCase(),
};

function isOppositeDefaultRelayerHost(hostname: string, network: NetworkName): boolean {
  return hostname.toLowerCase().replace(/\.+$/, '') === OPPOSITE_DEFAULT_RELAYER_HOSTS[network];
}

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);

function isLoopbackHost(hostname: string): boolean {
  return LOOPBACK_HOSTS.has(hostname.trim().toLowerCase());
}

function stripTrailingSlash(url: string): string {
  return url.replace(/\/+$/, '');
}

function validateEndpointUrl(
  label: string,
  raw: string,
  network: NetworkName,
  options: { requireHttpsOnMainnet?: boolean } = {},
): string {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error(`${label} must be a valid http(s) URL, got ${JSON.stringify(raw)}`);
  }
  assert.ok(
    parsed.protocol === 'https:' || parsed.protocol === 'http:',
    `${label} must use http or https protocol`,
  );
  if (
    OTHER_NETWORK_HOST_PATTERNS[network].test(parsed.hostname) ||
    isOppositeDefaultRelayerHost(parsed.hostname, network)
  ) {
    throw new Error(`${label} (${parsed.origin}) conflicts with --network ${network}`);
  }
  if (
    options.requireHttpsOnMainnet &&
    network === 'mainnet' &&
    parsed.protocol !== 'https:' &&
    !isLoopbackHost(parsed.hostname)
  ) {
    throw new Error(`${label} must use https on --network mainnet (got ${parsed.origin})`);
  }
  return stripTrailingSlash(parsed.href);
}

export function resolveNetworkConfig(
  network: string,
  overrides: NetworkOverrides = {},
): NetworkConfig {
  if (network !== 'mainnet' && network !== 'testnet') {
    throw new Error(`Unsupported --network ${JSON.stringify(network)}; expected mainnet or testnet`);
  }
  const base = NETWORK_DEFAULTS[network];
  const opposite = NETWORK_DEFAULTS[network === 'mainnet' ? 'testnet' : 'mainnet'];

  const walCoinType = overrides.walCoinType
    ? normalizeStructTag(overrides.walCoinType)
    : base.walCoinType;
  if (walCoinType === opposite.walCoinType) {
    throw new Error(`WAL coin type conflicts with --network ${network}`);
  }

  let walrusPackageId = base.walrusPackageId;
  if (overrides.walrusPackageId) {
    const trimmedPkg = overrides.walrusPackageId.trim();
    if (!/^0x[0-9a-fA-F]{1,64}$/.test(trimmedPkg)) {
      throw new Error(
        `Invalid walrusPackageId ${JSON.stringify(overrides.walrusPackageId)}; expected 0x-prefixed hex address`,
      );
    }
    walrusPackageId = normalizeSuiAddress(trimmedPkg);
  }
  if (walrusPackageId === normalizeSuiAddress(opposite.walrusPackageId)) {
    throw new Error(`walrusPackageId conflicts with --network ${network}`);
  }

  const relayerUrl = validateEndpointUrl(
    'relayerUrl',
    overrides.relayerUrl || base.relayerUrl,
    network,
    { requireHttpsOnMainnet: true },
  );

  return {
    ...base,
    relayerUrl,
    suiGrpcUrl: validateEndpointUrl('suiGrpcUrl', overrides.suiGrpcUrl || base.suiGrpcUrl, network),
    suiGraphqlUrl: validateEndpointUrl(
      'suiGraphqlUrl',
      overrides.suiGraphqlUrl || base.suiGraphqlUrl,
      network,
    ),
    walrusPackageId,
    walCoinType,
    relayUrl: validateEndpointUrl('relayUrl', overrides.relayUrl || base.relayUrl, network),
    walrusAggregatorUrl: validateEndpointUrl(
      'walrusAggregatorUrl',
      overrides.walrusAggregatorUrl || base.walrusAggregatorUrl,
      network,
    ),
  };
}

export function shortChainIdFromBase58(chainIdentifier: string): string {
  return Buffer.from(fromBase58(chainIdentifier)).subarray(0, 4).toString('hex');
}

export function assertChainIdentity(
  actualChainId: string,
  expected: NetworkConfig,
): { chainIdentifier: string; shortChainId: string } {
  const shortChainId = shortChainIdFromBase58(actualChainId);
  if (actualChainId !== expected.chainId || shortChainId !== expected.shortChainId) {
    throw new Error(
      `Chain identifier mismatch for ${expected.network}: expected ${expected.chainId} (${expected.shortChainId}), got ${actualChainId} (${shortChainId})`,
    );
  }
  return { chainIdentifier: actualChainId, shortChainId };
}

export function isForbiddenFetchUrl(rawUrl: string, network: NetworkName): boolean {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return true;
  }
  return (
    FORBIDDEN_SERVICE_HOST_PATTERN.test(parsed.hostname) ||
    isOppositeDefaultRelayerHost(parsed.hostname, network) ||
    OTHER_NETWORK_HOST_PATTERNS[network].test(parsed.hostname)
  );
}

export function parseDatabaseUrl(databaseUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(databaseUrl);
  } catch {
    throw new Error('DATABASE_URL must be a valid postgres:// or postgresql:// URL');
  }
  if (parsed.protocol !== 'postgres:' && parsed.protocol !== 'postgresql:') {
    throw new Error('DATABASE_URL must use postgres:// or postgresql:// scheme');
  }
  return parsed;
}

/**
 * Derive a canonical, non-secret database identity (`postgresql://<host>:<port>/<db>`)
 * from `DATABASE_URL` (matching `postgres` env fallback for `PGHOST`, `PGPORT`, and
 * `PGDATABASE`) so resumed runs verify they target the same database without storing or
 * printing credentials, usernames, or query parameters.
 */
export function formatDatabaseIdentity(
  databaseUrl: string,
  env: NodeJS.ProcessEnv = process.env,
): string {
  const parsed = parseDatabaseUrl(databaseUrl.trim());

  let decodedUrlHost = parsed.hostname.trim();
  if (decodedUrlHost.includes('%')) {
    try {
      decodedUrlHost = decodeURIComponent(decodedUrlHost).trim();
    } catch {
      throw new Error('DATABASE_URL contains an invalid percent-encoded host');
    }
  }
  const effectiveHostRaw = decodedUrlHost || env.PGHOST?.trim() || 'localhost';
  if (/[@\x00-\x1f\x7f]/.test(effectiveHostRaw)) {
    throw new Error('DATABASE_URL host contains invalid characters');
  }
  const hostPart = effectiveHostRaw.includes('/')
    ? `socket(${effectiveHostRaw.replace(/\/+$/, '') || '/'})`
    : effectiveHostRaw.toLowerCase().replace(/\.+$/, '');

  const portRaw = parsed.port.trim() || env.PGPORT?.trim() || '5432';
  const portNum = Number(portRaw);
  if (!/^\d+$/.test(portRaw) || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    throw new Error('DATABASE_URL port (or PGPORT) must be a valid TCP port (1-65535)');
  }

  const strippedPath = parsed.pathname.startsWith('/') ? parsed.pathname.slice(1) : parsed.pathname;
  if (/[/@\x00-\x1f\x7f]/.test(strippedPath)) {
    throw new Error(
      'DATABASE_URL must specify a valid single-segment database name without "/" or "@" (percent-encode special characters in passwords)',
    );
  }
  let urlDbName = strippedPath;
  if (urlDbName.includes('%')) {
    try {
      urlDbName = decodeURIComponent(urlDbName);
    } catch {
      throw new Error('DATABASE_URL contains an invalid percent-encoded database name');
    }
  }
  const dbName = urlDbName.trim() || env.PGDATABASE?.trim() || '';
  if (!dbName) {
    throw new Error(
      'DATABASE_URL must specify an explicit database name (or set PGDATABASE) so resumed runs bind unambiguously to one database',
    );
  }
  if (/[/@\x00-\x1f\x7f]/.test(dbName)) {
    throw new Error(
      'DATABASE_URL must specify a valid single-segment database name without "/" or "@" (percent-encode special characters in passwords)',
    );
  }

  return `postgresql://${hostPart}:${portNum}/${dbName}`;
}

export function isLocalDatabaseHost(hostname: string): boolean {
  const host = hostname.trim().toLowerCase();
  return host === '' || LOOPBACK_HOSTS.has(host);
}

export function isPooledDatabaseHost(hostname: string): boolean {
  return /-pooler\b/i.test(hostname);
}

export function assertDatabaseHostAllowed(
  databaseUrl: string,
  allowProduction: boolean,
  requireDirectForAdvisoryLock: boolean,
): { hostname: string; isLocal: boolean; isPooled: boolean } {
  const parsed = parseDatabaseUrl(databaseUrl);
  const hostname = parsed.hostname;
  const isLocal = isLocalDatabaseHost(hostname);
  const isPooled = isPooledDatabaseHost(hostname);
  if (!isLocal && !allowProduction) {
    throw new Error(
      `Refusing non-local database host ${JSON.stringify(hostname)} without --allow-production`,
    );
  }
  if (requireDirectForAdvisoryLock && isPooled) {
    throw new Error(
      `Database host ${JSON.stringify(hostname)} looks like a connection pooler (-pooler); Postgres session advisory locks require a direct connection URL (or pass --no-advisory-lock explicitly)`,
    );
  }
  return { hostname, isLocal, isPooled };
}
