import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import postgres from 'postgres';
import {
  classifyGraphqlErrors,
  fetchSuiGraphqlChainId,
  querySuiGraphql,
} from '../src/graphql.js';
import {
  NETWORK_DEFAULTS,
  SUI_COIN_TYPE,
  assertChainIdentity,
  assertDatabaseHostAllowed,
  createGuardedFetch,
  formatDatabaseIdentity,
  isForbiddenFetchUrl,
  isLocalDatabaseHost,
  isPooledDatabaseHost,
  normalizeMoveStructTag,
  normalizeSuiAddressStrict,
  parseDatabaseUrl,
  parseOwnerAddresses,
  resolveDatabaseConnectionTarget,
  resolveNetworkConfig,
  shortChainIdFromBase58,
} from '../src/network.js';
import { SystemicRunError, TransientExhaustedError } from '../src/retry.js';

describe('network, Sui address, and DB host guards', () => {
  it('normalizes Sui addresses, Move struct tags, and deduplicated owner lists', () => {
    assert.equal(
      normalizeSuiAddressStrict('0x2'),
      '0x0000000000000000000000000000000000000000000000000000000000000002',
    );
    assert.throws(() => normalizeSuiAddressStrict('2'), /Invalid Sui address/);
    assert.equal(
      normalizeSuiAddressStrict('AbC', { allowMissingPrefix: true }),
      '0x0000000000000000000000000000000000000000000000000000000000000abc',
    );
    assert.equal(
      SUI_COIN_TYPE,
      '0x0000000000000000000000000000000000000000000000000000000000000002::sui::SUI',
    );
    assert.equal(
      normalizeMoveStructTag('0x2::coin::Coin<0x2::sui::SUI>'),
      '0x0000000000000000000000000000000000000000000000000000000000000002::coin::Coin<0x0000000000000000000000000000000000000000000000000000000000000002::sui::SUI>',
    );
    assert.deepEqual(parseOwnerAddresses(['0x1, 0x01', '2'], 'owners', 2), [
      normalizeSuiAddressStrict('0x1'),
      normalizeSuiAddressStrict('0x2'),
    ]);
    assert.throws(() => parseOwnerAddresses(['0x1,0x2,0x3'], 'owners', 2), /At most 2/);
    assert.throws(() => parseOwnerAddresses(['not-hex'], 'owners', 2), /Invalid Sui owner address/);
  });

  it('resolves network config, verifies Base58 chain identity, and rejects cross-network overrides', () => {
    const mainnet = resolveNetworkConfig('mainnet');
    const testnet = resolveNetworkConfig('testnet');
    assert.equal(shortChainIdFromBase58(mainnet.chainId), '35834a8a');
    assert.equal(shortChainIdFromBase58(testnet.chainId), '4c78adac');
    assert.equal(assertChainIdentity(mainnet.chainId, mainnet).shortChainId, '35834a8a');
    assert.equal(assertChainIdentity(testnet.chainId, testnet).shortChainId, '4c78adac');
    assert.throws(() => assertChainIdentity(testnet.chainId, mainnet), /Chain identifier mismatch/);
    assert.throws(() => resolveNetworkConfig('devnet'), /Unsupported --network/);

    assert.throws(
      () => resolveNetworkConfig('mainnet', { suiGraphqlUrl: 'https://graphql.testnet.sui.io/graphql' }),
      /conflicts with --network mainnet/,
    );
    assert.throws(
      () => resolveNetworkConfig('mainnet', { relayerUrl: NETWORK_DEFAULTS.testnet.relayerUrl }),
      /conflicts with --network mainnet/,
    );
    assert.throws(
      () => resolveNetworkConfig('mainnet', { relayerUrl: 'http://relayer.example.com' }),
      /must use https on --network mainnet/,
    );
    assert.equal(
      resolveNetworkConfig('mainnet', { relayerUrl: 'http://127.0.0.1:8000/' }).relayerUrl,
      'http://127.0.0.1:8000',
    );
    assert.throws(
      () => resolveNetworkConfig('mainnet', { walCoinType: NETWORK_DEFAULTS.testnet.walCoinType }),
      /WAL coin type conflicts/,
    );
    assert.throws(
      () => resolveNetworkConfig('testnet', { walrusPackageId: NETWORK_DEFAULTS.mainnet.walrusPackageId }),
      /walrusPackageId conflicts/,
    );
  });

  it('guards fetch URLs and preserves explicit/Request AbortSignals', async () => {
    assert.equal(isForbiddenFetchUrl('https://api.openai.com/v1/x', 'mainnet'), true);
    assert.equal(isForbiddenFetchUrl('https://api.enoki.mystenlabs.com/v1', 'testnet'), true);
    assert.equal(isForbiddenFetchUrl('https://fullnode.testnet.sui.io:443', 'mainnet'), true);
    assert.equal(isForbiddenFetchUrl('https://graphql.mainnet.sui.io/graphql', 'mainnet'), false);
    assert.equal(isForbiddenFetchUrl('not-a-url', 'mainnet'), true);

    const seen: Array<{ input: Parameters<typeof fetch>[0]; init?: RequestInit }> = [];
    const fakeFetch = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
      seen.push({ input, init });
      return new Response('ok', { status: 200 });
    }) as typeof fetch;
    const guarded = createGuardedFetch(fakeFetch, 'mainnet', 5_000);

    await guarded('https://graphql.mainnet.sui.io/graphql', { signal: null } as unknown as RequestInit);
    assert.ok(seen[0].init?.signal instanceof AbortSignal);

    const ac = new AbortController();
    await guarded('https://graphql.mainnet.sui.io/graphql', { signal: ac.signal });
    assert.equal(seen[1].init?.signal, ac.signal);

    const reqAc = new AbortController();
    const req = new Request('https://graphql.mainnet.sui.io/graphql', { signal: reqAc.signal });
    await guarded(req, { signal: null } as unknown as RequestInit);
    assert.equal(seen[2].input, req);
    assert.equal(Boolean(seen[2].init && 'signal' in seen[2].init), false);

    await assert.rejects(
      () => guarded('https://graphql.testnet.sui.io/graphql'),
      /Forbidden service or cross-network request blocked/,
    );
  });

  it('validates Postgres URLs, canonical DB identities, and host/pooler guards', async () => {
    assert.throws(() => parseDatabaseUrl('http://localhost/db'), /postgres:\/\/ or postgresql:\/\//);
    assert.equal(
      formatDatabaseIdentity('postgres://user:secret@DB.Example.COM.:5433/memwal?sslmode=require'),
      'postgresql://db.example.com:5433/memwal',
    );
    assert.equal(
      formatDatabaseIdentity('postgresql:///', { PGHOST: '127.0.0.1', PGPORT: '5434', PGDATABASE: 'dev' }),
      'postgresql://127.0.0.1:5434/dev',
    );
    assert.throws(() => formatDatabaseIdentity('postgresql://localhost:5432/', {}), /explicit database name/);
    assert.throws(() => formatDatabaseIdentity('postgresql://localhost:5432/a/b', {}), /single-segment/);

    assert.equal(isLocalDatabaseHost('localhost'), true);
    assert.equal(isLocalDatabaseHost('127.0.0.1'), true);
    assert.equal(isLocalDatabaseHost('/var/run/postgresql'), true);
    assert.equal(isLocalDatabaseHost(''), false);
    assert.equal(isLocalDatabaseHost('db.neon.tech'), false);
    assert.equal(isPooledDatabaseHost('ep-foo-pooler.aws.neon.tech'), true);

    assert.throws(
      () => assertDatabaseHostAllowed('postgresql://u:p@db.neon.tech/app', false, true),
      /--allow-production/,
    );
    assert.throws(
      () => assertDatabaseHostAllowed('postgresql://u:p@ep-foo-pooler.aws.neon.tech/app', true, true),
      /pooler/,
    );
    assert.throws(
      () => assertDatabaseHostAllowed('postgres:///memwal', false, false, '--allow-production', { PGHOST: 'example-pooler.invalid' }),
      /--allow-production/,
    );
    assert.throws(
      () => assertDatabaseHostAllowed('postgres:///memwal', true, true, '--allow-production', { PGHOST: 'example-pooler.invalid' }),
      /pooler/,
    );
    assert.throws(
      () => assertDatabaseHostAllowed('postgres://u:p@localhost:5432,example-pooler.invalid:5432/memwal', false, false),
      /--allow-production/,
    );
    assert.throws(
      () => assertDatabaseHostAllowed('postgres://u:p@localhost:5432,example-pooler.invalid:5432/memwal', true, true),
      /pooler/,
    );
    assert.throws(
      () => assertDatabaseHostAllowed('postgres://u:p@localhost:5432/memwal?host=example-pooler.invalid', true, true),
      /\?host=/,
    );
    const pooledReadOnly = assertDatabaseHostAllowed('postgresql://u:p@ep-foo-pooler.aws.neon.tech/app', true, false);
    assert.equal(pooledReadOnly.hostname, 'ep-foo-pooler.aws.neon.tech');
    assert.equal(pooledReadOnly.isLocal, false);
    assert.equal(pooledReadOnly.isPooled, true);
    assert.equal(pooledReadOnly.urlHostEmpty, false);
    const localImplicit = assertDatabaseHostAllowed('postgres:///memwal', false, true, '--allow-production', {});
    assert.equal(localImplicit.hostname, 'localhost');
    assert.equal(localImplicit.isLocal, true);
    assert.equal(localImplicit.urlHostEmpty, true);

    const target = resolveDatabaseConnectionTarget('postgres:///memwal', { PGPORT: '41003' });
    assert.equal(target.identity, 'postgresql://localhost:41003/memwal');
    assert.deepEqual(target.connectionOptions, { host: 'localhost', port: 41003 });
    const realClient = postgres('postgres:///memwal', { ...target.connectionOptions, max: 1 });
    assert.deepEqual(realClient.options.host, ['localhost']);
    assert.deepEqual(realClient.options.port, [41003]);
    assert.equal(realClient.options.database, 'memwal');
    await realClient.end({ timeout: 1 });

    const dbFallback = resolveDatabaseConnectionTarget('postgresql://u:p@localhost/', {
      PGPORT: '41009',
      PGDATABASE: 'alt_db',
    });
    assert.equal(dbFallback.identity, 'postgresql://localhost:41009/alt_db');
    assert.deepEqual(dbFallback.connectionOptions, { port: 41009, database: 'alt_db' });
  });
});

describe('Sui GraphQL helper', () => {
  it('retries transient HTTP/GraphQL errors, fails closed on permanent errors, and fetches chainId', async () => {
    const transientErr = classifyGraphqlErrors([{ message: 'Rate limit exceeded' }]);
    assert.equal((transientErr as { status?: number }).status, 503);
    const permanentErr = classifyGraphqlErrors([{ message: 'Unknown field foo' }]);
    assert.ok(permanentErr instanceof SystemicRunError);

    let calls = 0;
    const chainId = await fetchSuiGraphqlChainId({
      url: NETWORK_DEFAULTS.mainnet.suiGraphqlUrl,
      sleep: async () => {},
      fetchImpl: (async () => {
        calls += 1;
        if (calls === 1) return new Response('busy', { status: 503 });
        if (calls === 2) {
          return new Response(JSON.stringify({ errors: [{ message: 'service unavailable' }] }), { status: 200 });
        }
        return new Response(
          JSON.stringify({ data: { chainIdentifier: NETWORK_DEFAULTS.mainnet.chainId } }),
          { status: 200 },
        );
      }) as typeof fetch,
    });
    assert.equal(calls, 3);
    assert.equal(chainId, NETWORK_DEFAULTS.mainnet.chainId);
    assert.equal(assertChainIdentity(chainId, NETWORK_DEFAULTS.mainnet).shortChainId, '35834a8a');

    // Permanent GraphQL error must not retry.
    let permCalls = 0;
    await assert.rejects(
      () =>
        querySuiGraphql({
          url: NETWORK_DEFAULTS.mainnet.suiGraphqlUrl,
          query: 'query { bad }',
          sleep: async () => {},
          fetchImpl: (async () => {
            permCalls += 1;
            return new Response(JSON.stringify({ errors: [{ message: 'syntax error' }] }), { status: 200 });
          }) as typeof fetch,
        }),
      SystemicRunError,
    );
    assert.equal(permCalls, 1);

    // Exhausted 429 throws TransientExhaustedError.
    let rateCalls = 0;
    await assert.rejects(
      () =>
        querySuiGraphql({
          url: NETWORK_DEFAULTS.mainnet.suiGraphqlUrl,
          query: 'query { x }',
          maxAttempts: 2,
          sleep: async () => {},
          fetchImpl: (async () => {
            rateCalls += 1;
            return new Response('slow down', { status: 429 });
          }) as typeof fetch,
        }),
      TransientExhaustedError,
    );
    assert.equal(rateCalls, 2);
  });
});
