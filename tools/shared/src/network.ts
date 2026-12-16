import assert from 'node:assert/strict';
import {
  LOOPBACK_HOSTS,
  assertDatabaseHostAllowed,
  formatDatabaseIdentity,
  isLocalDatabaseHost,
  isPooledDatabaseHost,
  parseDatabaseUrl,
  resolveDatabaseConnectionTarget,
  resolveEffectiveDatabaseHosts,
  type DatabaseConnectionOptions,
  type ResolvedDatabaseHosts,
  type ResolvedDatabaseTarget,
} from './db-url.js';
import {
  decodeBase58,
  normalizeMoveStructTag,
  normalizeSuiAddressStrict,
  parseOwnerAddresses,
} from './sui-addr.js';

export {
  assertDatabaseHostAllowed,
  formatDatabaseIdentity,
  isLocalDatabaseHost,
  isPooledDatabaseHost,
  normalizeMoveStructTag,
  normalizeSuiAddressStrict,
  parseDatabaseUrl,
  parseOwnerAddresses,
  resolveDatabaseConnectionTarget,
  resolveEffectiveDatabaseHosts,
  type DatabaseConnectionOptions,
  type ResolvedDatabaseHosts,
  type ResolvedDatabaseTarget,
};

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

export interface NetworkOverrides {
  relayerUrl?: string;
  suiGrpcUrl?: string;
  suiGraphqlUrl?: string;
  walrusPackageId?: string;
  walCoinType?: string;
  relayUrl?: string;
  walrusAggregatorUrl?: string;
}

export const SUI_COIN_TYPE = normalizeMoveStructTag('0x2::sui::SUI');
export const MAX_WALRUS_EPOCHS = 53;
export const DEFAULT_FETCH_TIMEOUT_MS = 60_000;

export const NETWORK_DEFAULTS: Readonly<Record<NetworkName, NetworkConfig>> = {
  mainnet: {
    network: 'mainnet',
    chainId: '4btiuiMPvEENsttpZC7CZ53DruC3MAgfznDbASZ7DR6S',
    shortChainId: '35834a8a',
    relayerUrl: 'https://relayer.memory.walrus.xyz',
    suiGrpcUrl: 'https://fullnode.mainnet.sui.io:443',
    suiGraphqlUrl: 'https://graphql.mainnet.sui.io/graphql',
    walrusPackageId: '0xfdc88f7d7cf30afab2f82e8380d11ee8f70efb90e863d1de8616fae1bb09ea77',
    walCoinType: normalizeMoveStructTag(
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
    walCoinType: normalizeMoveStructTag(
      '0x8270feb7375eee355e64fdb69c50abb6b5f9393a722883c1cf45f8e26048810a::wal::WAL',
    ),
    relayUrl: 'https://upload-relay.testnet.walrus.space',
    walrusAggregatorUrl: 'https://aggregator.walrus-testnet.walrus.space',
  },
};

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
    !LOOPBACK_HOSTS.has(parsed.hostname.trim().toLowerCase())
  ) {
    throw new Error(`${label} must use https on --network mainnet (got ${parsed.origin})`);
  }
  return parsed.href.replace(/\/+$/, '');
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
    ? normalizeMoveStructTag(overrides.walCoinType)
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
    walrusPackageId = normalizeSuiAddressStrict(trimmedPkg);
  }
  if (walrusPackageId === normalizeSuiAddressStrict(opposite.walrusPackageId)) {
    throw new Error(`walrusPackageId conflicts with --network ${network}`);
  }

  return {
    ...base,
    relayerUrl: validateEndpointUrl('relayerUrl', overrides.relayerUrl || base.relayerUrl, network, {
      requireHttpsOnMainnet: true,
    }),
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
  return Buffer.from(decodeBase58(chainIdentifier)).subarray(0, 4).toString('hex');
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

export function createGuardedFetch(
  nativeFetch: typeof fetch,
  network: NetworkName,
  defaultTimeoutMs = DEFAULT_FETCH_TIMEOUT_MS,
): typeof fetch {
  return (async (input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) => {
    const rawUrl = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    if (isForbiddenFetchUrl(rawUrl, network)) {
      throw new Error(`Forbidden service or cross-network request blocked: ${rawUrl}`);
    }
    if (init?.signal != null) return nativeFetch(input, init);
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
