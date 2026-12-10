import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { describe, it } from 'node:test';
import { Transaction, coinWithBalance } from '@mysten/sui/transactions';
import { normalizeSuiAddress } from '@mysten/sui/utils';
import { blobIdFromInt, blobIdToInt } from '@mysten/walrus';
import { blobIdFromU256 } from '../../../services/server/scripts/sidecar/walrus-leases.js';
import {
  LiveChainClient,
  assertRelayerProvenance,
  reduceBlobLeases,
  withRpcTimeout,
} from '../src/chain.js';
import { createGuardedFetch } from '../src/cli.js';
import { DELETE_TRACKING_SKIP_STATES, PostgresAdvisoryLock } from '../src/db.js';
import {
  NETWORK_DEFAULTS,
  SUI_COIN_TYPE,
  assertChainIdentity,
  assertDatabaseHostAllowed,
  isForbiddenFetchUrl,
  resolveNetworkConfig,
} from '../src/network.js';
import { isSystemicError } from '../src/renew.js';
import {
  SystemicRunError,
  TransientExhaustedError,
  isConfirmedNotFoundError,
  isDefaultRetryableError,
  withBackoffRetry,
} from '../src/retry.js';
import {
  AddressBalanceLedger,
  enforceAddressBalanceCoinIntents,
  validateWriters,
  writersFingerprint,
} from '../src/writers.js';
import { makeOfflineResolveSuiClient, makeWriter } from './helpers.js';

describe('network config and safety guards', () => {
  it('resolves distinct mainnet and testnet defaults with matching chain IDs', () => {
    const mainnet = resolveNetworkConfig('mainnet');
    const testnet = resolveNetworkConfig('testnet');
    assert.notEqual(mainnet.chainId, testnet.chainId);
    assert.notEqual(mainnet.walCoinType, testnet.walCoinType);
    assert.notEqual(mainnet.walrusPackageId, testnet.walrusPackageId);
    assert.notEqual(mainnet.walrusAggregatorUrl, testnet.walrusAggregatorUrl);
    assert.equal(mainnet.relayerUrl, 'https://relayer.memory.walrus.xyz');
    assert.equal(testnet.relayerUrl, 'https://relayer.dev.memwal.ai');
    assert.equal(assertChainIdentity(mainnet.chainId, mainnet).shortChainId, '35834a8a');
    assert.equal(assertChainIdentity(testnet.chainId, testnet).shortChainId, '4c78adac');
    assert.throws(() => assertChainIdentity(testnet.chainId, mainnet), /Chain identifier mismatch/);
    assert.throws(() => assertChainIdentity(mainnet.chainId, testnet), /Chain identifier mismatch/);
  });

  it('rejects cross-network endpoint URLs, WAL coin types, and invalid/opposite walrusPackageId overrides', () => {
    assert.throws(
      () => resolveNetworkConfig('mainnet', { suiGrpcUrl: 'https://fullnode.testnet.sui.io:443' }),
      /conflicts with --network mainnet/,
    );
    assert.throws(
      () => resolveNetworkConfig('mainnet', { walCoinType: NETWORK_DEFAULTS.testnet.walCoinType }),
      /conflicts with --network mainnet/,
    );
    assert.throws(
      () =>
        resolveNetworkConfig('mainnet', {
          walrusPackageId: NETWORK_DEFAULTS.testnet.walrusPackageId,
        }),
      /walrusPackageId conflicts with --network mainnet/,
    );
    assert.throws(
      () => resolveNetworkConfig('mainnet', { walrusPackageId: 'not-a-hex-package-id' }),
      /Invalid walrusPackageId/,
    );
    assert.throws(
      () => resolveNetworkConfig('testnet', { relayUrl: 'https://upload-relay.mainnet.walrus.space' }),
      /conflicts with --network testnet/,
    );
    assert.throws(
      () => resolveNetworkConfig('mainnet', { relayerUrl: NETWORK_DEFAULTS.testnet.relayerUrl }),
      /relayerUrl .* conflicts with --network mainnet/,
    );
    assert.throws(
      () => resolveNetworkConfig('mainnet', { relayerUrl: 'http://relayer.dev.memwal.ai' }),
      /relayerUrl .* conflicts with --network mainnet/,
    );
    assert.throws(
      () => resolveNetworkConfig('mainnet', { relayerUrl: 'https://relayer.dev.memwal.ai:8443' }),
      /relayerUrl .* conflicts with --network mainnet/,
    );
    assert.throws(
      () => resolveNetworkConfig('testnet', { relayerUrl: NETWORK_DEFAULTS.mainnet.relayerUrl }),
      /relayerUrl .* conflicts with --network testnet/,
    );
    assert.throws(
      () => resolveNetworkConfig('testnet', { relayerUrl: 'http://relayer.memory.walrus.xyz' }),
      /relayerUrl .* conflicts with --network testnet/,
    );
    assert.throws(
      () => resolveNetworkConfig('testnet', { relayerUrl: 'https://relayer.memory.walrus.xyz:8443' }),
      /relayerUrl .* conflicts with --network testnet/,
    );
    assert.equal(
      resolveNetworkConfig('testnet', { relayerUrl: 'http://127.0.0.1:8000/' }).relayerUrl,
      'http://127.0.0.1:8000',
    );
    // Mainnet requires https: for non-loopback relayerUrl, while still allowing loopback http:.
    assert.throws(
      () => resolveNetworkConfig('mainnet', { relayerUrl: 'http://relayer.example.com' }),
      /relayerUrl must use https on --network mainnet/,
    );
    assert.equal(
      resolveNetworkConfig('mainnet', { relayerUrl: 'https://relayer.example.com/' }).relayerUrl,
      'https://relayer.example.com',
    );
    assert.equal(
      resolveNetworkConfig('mainnet', { relayerUrl: 'http://127.0.0.1:8000/' }).relayerUrl,
      'http://127.0.0.1:8000',
    );
    assert.equal(
      resolveNetworkConfig('mainnet', { relayerUrl: 'http://localhost:8000/' }).relayerUrl,
      'http://localhost:8000',
    );
    assert.equal(
      resolveNetworkConfig('mainnet', { relayerUrl: 'http://[::1]:8000/' }).relayerUrl,
      'http://[::1]:8000',
    );
    assert.equal(
      resolveNetworkConfig('testnet', { relayerUrl: 'http://relayer.example.com/' }).relayerUrl,
      'http://relayer.example.com',
    );
  });

  it('checks hostnames in isForbiddenFetchUrl across forbidden services and opposite networks', () => {
    const relayerOrigin = 'https://relayer.example.com';
    assert.equal(isForbiddenFetchUrl(`${relayerOrigin}/config`, 'mainnet'), false);
    assert.equal(
      isForbiddenFetchUrl('https://aggregator.example.com/v1/blobs/testnet-id', 'mainnet'),
      false,
    );
    assert.equal(isForbiddenFetchUrl('https://api.enoki.mystenlabs.com/v1/foo', 'mainnet'), true);
    assert.equal(isForbiddenFetchUrl('https://api.openai.com/v1/embeddings', 'testnet'), true);
    assert.equal(
      isForbiddenFetchUrl('https://aggregator.walrus-testnet.walrus.space/v1/blobs/x', 'mainnet'),
      true,
    );
    assert.equal(
      isForbiddenFetchUrl('https://aggregator.walrus-mainnet.walrus.space/v1/blobs/x', 'testnet'),
      true,
    );
    // Opposite network default relayer hosts are blocked across schemes, ports, and trailing dots.
    assert.equal(isForbiddenFetchUrl(`${NETWORK_DEFAULTS.testnet.relayerUrl}/config`, 'mainnet'), true);
    assert.equal(isForbiddenFetchUrl('http://relayer.dev.memwal.ai:8443/config', 'mainnet'), true);
    assert.equal(isForbiddenFetchUrl('https://relayer.dev.memwal.ai./config', 'mainnet'), true);
    assert.equal(isForbiddenFetchUrl(`${NETWORK_DEFAULTS.mainnet.relayerUrl}/config`, 'testnet'), true);
    assert.equal(isForbiddenFetchUrl('http://relayer.memory.walrus.xyz:8443/config', 'testnet'), true);
    assert.equal(isForbiddenFetchUrl(`${NETWORK_DEFAULTS.mainnet.relayerUrl}/config`, 'mainnet'), false);
    assert.equal(isForbiddenFetchUrl(`${NETWORK_DEFAULTS.testnet.relayerUrl}/config`, 'testnet'), false);
  });

  it('createGuardedFetch attaches a timeout when init.signal is null/undefined while preserving explicit and Request signals', async () => {
    const seen: Array<{ input: unknown; init: Record<string, unknown> | undefined }> = [];
    const fakeNativeFetch = (async (input: unknown, init?: Record<string, unknown>) => {
      seen.push({ input, init });
      return new Response('ok', { status: 200 });
    }) as unknown as typeof fetch;

    const relayerOrigin = 'https://relayer.example.com';
    const guarded = createGuardedFetch(fakeNativeFetch, 'mainnet', 5_000);

    // 1. @protobuf-ts/grpcweb-transport passes `signal: null` -> must attach a live AbortSignal timeout.
    await guarded('https://fullnode.mainnet.sui.io:443/sui.rpc.v2.LedgerService/GetObject', {
      method: 'POST',
      signal: null,
    } as RequestInit);
    assert.ok(seen[0].init?.signal instanceof AbortSignal, 'signal: null must receive an AbortSignal timeout');

    // 2. Omitted init/signal -> must attach a live AbortSignal timeout.
    await guarded(`${relayerOrigin}/config`);
    assert.ok(seen[1].init?.signal instanceof AbortSignal, 'omitted signal must receive an AbortSignal timeout');

    // 3. Explicit caller AbortSignal (e.g. @mysten/walrus 120s upload relay) -> must be preserved untouched.
    const explicitController = new AbortController();
    await guarded('https://upload-relay.mainnet.walrus.space/v1/blob-upload-relay', {
      method: 'POST',
      signal: explicitController.signal,
    });
    assert.equal(seen[2].init?.signal, explicitController.signal);

    // 4. Request with its own signal (even if init also passes signal: null) -> must preserve Request.signal.
    const reqController = new AbortController();
    const req = new Request('https://upload-relay.mainnet.walrus.space/v1/tip-config', {
      signal: reqController.signal,
    });
    await guarded(req, { signal: null } as RequestInit);
    assert.equal(seen[3].input, req);
    assert.equal(seen[3].init && 'signal' in seen[3].init, false);
    assert.equal(req.signal.aborted, false);
    reqController.abort();
    assert.equal(req.signal.aborted, true);

    // 5. Forbidden host / cross-network host is still rejected even when signal is null.
    await assert.rejects(
      () => guarded('https://api.enoki.mystenlabs.com/v1/foo', { signal: null } as RequestInit),
      /Forbidden service or cross-network request blocked/,
    );
    await assert.rejects(
      () => guarded('https://fullnode.testnet.sui.io:443', { signal: null } as RequestInit),
      /Forbidden service or cross-network request blocked/,
    );
  });

  it('withRpcTimeout and LiveChainClient enforce per-read timeouts and immediate AbortSignal cancellation', async () => {
    // Direct withRpcTimeout: times out with TimeoutError and aborts immediately on signal.
    let lateReject!: (err: Error) => void;
    const stalledWithLateRejection = new Promise<never>((_res, rej) => {
      lateReject = rej;
    });
    await assert.rejects(
      () => withRpcTimeout('test.timeout', stalledWithLateRejection, 15),
      (err: unknown) => err instanceof Error && err.name === 'TimeoutError' && /timed out after 15ms/.test(err.message),
    );
    // Late rejection after timeout must NOT cause an unhandledRejection.
    lateReject(new Error('late transport failure'));

    const acDirect = new AbortController();
    setTimeout(() => acDirect.abort(new Error('SIGINT shutdown')), 15);
    const directStart = Date.now();
    await assert.rejects(
      () => withRpcTimeout('test.abort', new Promise<never>(() => {}), 10_000, acDirect.signal),
      /SIGINT shutdown/,
    );
    assert.ok(Date.now() - directStart < 1_000, 'withRpcTimeout must abort immediately on signal');

    // LiveChainClient read timeout enforcement across getObject, fetchBlobMetadata, and getTransactionOrNull.
    const mainnet = resolveNetworkConfig('mainnet');
    const timeoutClient = new LiveChainClient(mainnet, globalThis.fetch, 60_000, 15);
    (timeoutClient.sui.core as any).getObject = () => new Promise(() => {});
    (timeoutClient.sui as any).getDynamicField = () => new Promise(() => {});
    (timeoutClient.sui.core as any).getTransaction = () => new Promise(() => {});

    await Promise.all([
      assert.rejects(() => timeoutClient.getObject('0x1'), TransientExhaustedError),
      assert.rejects(() => timeoutClient.fetchBlobMetadata('0x1'), TransientExhaustedError),
      assert.rejects(
        () => timeoutClient.getTransactionOrNull('digest-timeout', { confirmNotFoundAttempts: 1 }),
        SystemicRunError,
      ),
    ]);

    // LiveChainClient immediate AbortSignal cancellation even when rpcReadTimeoutMs is large.
    const abortClient = new LiveChainClient(mainnet, globalThis.fetch, 60_000, 10_000);
    let getObjectCalls = 0;
    let getDynamicFieldCalls = 0;
    let getTransactionCalls = 0;
    (abortClient.sui.core as any).getObject = () => {
      getObjectCalls += 1;
      return new Promise(() => {});
    };
    (abortClient.sui as any).getDynamicField = () => {
      getDynamicFieldCalls += 1;
      return new Promise(() => {});
    };
    (abortClient.sui.core as any).getTransaction = () => {
      getTransactionCalls += 1;
      return new Promise(() => {});
    };

    const ac = new AbortController();
    setTimeout(() => ac.abort(new Error('operator SIGINT')), 20);
    const abortStart = Date.now();
    await Promise.all([
      assert.rejects(() => abortClient.getObject('0x2', { signal: ac.signal }), /operator SIGINT/),
      assert.rejects(() => abortClient.fetchBlobMetadata('0x2', { signal: ac.signal }), /operator SIGINT/),
      assert.rejects(
        () => abortClient.getTransactionOrNull('digest-abort', { signal: ac.signal }),
        /operator SIGINT/,
      ),
    ]);
    assert.ok(Date.now() - abortStart < 1_000, 'LiveChainClient reads must cancel immediately on signal');
    assert.equal(getObjectCalls, 1, 'aborted getObject must not retry');
    assert.equal(getDynamicFieldCalls, 1, 'aborted fetchBlobMetadata must not retry');
    assert.equal(getTransactionCalls, 1, 'aborted getTransactionOrNull must not retry');
  });

  it('refuses any non-localhost DB host without --allow-production and rejects pooler hosts for advisory locks', () => {
    assert.throws(
      () => assertDatabaseHostAllowed('postgresql://u:p@ep-quiet-flower-1234.aws.neon.tech/db', false, true),
      /--allow-production/,
    );
    assert.equal(
      assertDatabaseHostAllowed('postgresql://u:p@localhost:5432/db', false, true).isLocal,
      true,
    );
    assert.equal(
      assertDatabaseHostAllowed('postgresql://u:p@ep-quiet-flower-1234.aws.neon.tech/db', true, true).isPooled,
      false,
    );
    assert.throws(
      () =>
        assertDatabaseHostAllowed(
          'postgresql://u:p@ep-quiet-flower-pooler.us-east-2.aws.neon.tech/db',
          true,
          true,
        ),
      /pooler/,
    );
    assert.equal(
      assertDatabaseHostAllowed(
        'postgresql://u:p@ep-quiet-flower-pooler.us-east-2.aws.neon.tech/db',
        true,
        false,
      ).isPooled,
      true,
    );
  });

  it('restricts DELETE_TRACKING_SKIP_STATES to deleting/deleted/deleted_external only', () => {
    assert.deepEqual([...DELETE_TRACKING_SKIP_STATES], ['deleting', 'deleted', 'deleted_external']);
  });
});

describe('retry, gRPC code, and NOT_FOUND classification', () => {
  it('retries @protobuf-ts string gRPC codes and HTTP status texts, and aborts immediately on signal', async () => {
    for (const code of [
      'UNAVAILABLE',
      'DEADLINE_EXCEEDED',
      'RESOURCE_EXHAUSTED',
      'INTERNAL',
      'ABORTED',
      'DATA_LOSS',
      'CANCELLED',
      'UNKNOWN',
    ]) {
      assert.equal(
        isDefaultRetryableError(Object.assign(new Error('Too Many Requests'), { code })),
        true,
        `Expected gRPC code ${code} to be retryable`,
      );
    }
    for (const text of [
      'Too Many Requests',
      'Bad Gateway',
      'Service Unavailable',
      'Gateway Timeout',
      'Internal Server Error',
    ]) {
      assert.equal(
        isDefaultRetryableError(new Error(text)),
        true,
        `Expected HTTP status text "${text}" to be retryable`,
      );
    }

    let attempts = 0;
    await assert.rejects(
      () =>
        withBackoffRetry(
          'test.rpc',
          async () => {
            attempts += 1;
            throw Object.assign(new Error('Too Many Requests'), { code: 'RESOURCE_EXHAUSTED' });
          },
          { maxAttempts: 3, baseDelayMs: 1, sleep: async () => {} },
        ),
      TransientExhaustedError,
    );
    assert.equal(attempts, 3);

    // Operator AbortSignal must NOT retry or wait out backoff sleep.
    const ac = new AbortController();
    let abortAttempts = 0;
    await assert.rejects(
      () =>
        withBackoffRetry(
          'test.aborted',
          async () => {
            abortAttempts += 1;
            ac.abort(new Error('operator cancelled'));
            throw Object.assign(new Error('The operation was aborted'), { name: 'AbortError' });
          },
          { maxAttempts: 4, baseDelayMs: 5_000, signal: ac.signal },
        ),
      /aborted/,
    );
    assert.equal(abortAttempts, 1);

    // Non-retryable error rethrows immediately on attempt 1.
    let nonRetryAttempts = 0;
    await assert.rejects(
      () =>
        withBackoffRetry(
          'test.bad',
          async () => {
            nonRetryAttempts += 1;
            throw new Error('Invalid argument');
          },
          { maxAttempts: 3, baseDelayMs: 1, sleep: async () => {} },
        ),
      /Invalid argument/,
    );
    assert.equal(nonRetryAttempts, 1);
  });

  it('distinguishes confirmed NOT_FOUND from TransientExhaustedError and non-NOT_FOUND RpcErrors', () => {
    assert.equal(isConfirmedNotFoundError(Object.assign(new Error('missing'), { code: 5 })), true);
    assert.equal(isConfirmedNotFoundError(Object.assign(new Error('missing'), { code: 'NOT_FOUND' })), true);
    assert.equal(isConfirmedNotFoundError(Object.assign(new Error('missing'), { code: 'notExists' })), true);
    assert.equal(
      isConfirmedNotFoundError(Object.assign(new Error('missing'), { code: 'dynamicFieldNotFound' })),
      true,
    );
    assert.equal(isConfirmedNotFoundError(new Error('Transaction 0xabc not found')), true);

    // Must NEVER classify TransientExhaustedError or non-NOT_FOUND RpcError as confirmed NOT_FOUND.
    assert.equal(
      isConfirmedNotFoundError(new TransientExhaustedError('object not found after 4 attempts')),
      false,
    );
    assert.equal(
      isConfirmedNotFoundError(
        Object.assign(new Error('upstream object not found'), { code: 'RESOURCE_EXHAUSTED' }),
      ),
      false,
    );
    assert.equal(
      isConfirmedNotFoundError(
        Object.assign(new Error('does not exist'), { code: 'INTERNAL' }),
      ),
      false,
    );
    assert.equal(
      isConfirmedNotFoundError(
        Object.assign(new Error('not found'), { status: 503 }),
      ),
      false,
    );
    assert.equal(isConfirmedNotFoundError(new Error('503 UNAVAILABLE')), false);
    assert.equal(isConfirmedNotFoundError(new Error('DEADLINE_EXCEEDED: object not found')), false);

    // PostgresError objects (severity + SQLSTATE code) classify as systemic.
    assert.equal(
      isSystemicError(
        Object.assign(new Error('terminating connection due to administrator command'), {
          severity: 'FATAL',
          code: '57P01',
        }),
      ),
      true,
    );
  });
});

describe('multi-writer validation, address-balance guards, provenance, and advisory locks', () => {
  it('rejects duplicate writer aliases, duplicate addresses, and single-writer live runs', () => {
    const w1 = makeWriter('writer-1');
    const w2 = makeWriter('writer-2');
    assert.throws(() => validateWriters([w1]), /at least 2 distinct writer/);
    assert.throws(() => validateWriters([w1, w1]), /Duplicate writer fundingAlias/);
    assert.throws(
      () => validateWriters([w1, { ...w1, fundingAlias: 'writer-1-dup' }]),
      /Duplicate writer fundingAddress/,
    );
    assert.throws(
      () => validateWriters([w1, { ...w2, fundingAddress: w1.fundingAddress }]),
      /does not match derived address/,
    );
    const valid = validateWriters([w1, w2]);
    assert.equal(valid.length, 2);
    assert.equal(writersFingerprint([w1, w2]), writersFingerprint([w2, w1]));
  });

  it('enforceAddressBalanceCoinIntents rejects GasCoin resolution, owned coin fallback, and low balance', async () => {
    const sender = makeWriter('w1').fundingAddress;

    // 1. Transient SUI drop between pre-check and real @mysten/sui resolveCoinBalance -> GasCoin fallback MUST be rejected.
    let gasRaceCalls = 0;
    const txGasCoin = new Transaction();
    txGasCoin.setSender(sender);
    txGasCoin.setGasPayment([]);
    txGasCoin.add(coinWithBalance({ type: SUI_COIN_TYPE, balance: 1_000n }));
    enforceAddressBalanceCoinIntents(txGasCoin);
    await assert.rejects(
      () =>
        txGasCoin.build({
          client: makeOfflineResolveSuiClient(new Map(), {
            getBalanceOverride: async () => {
              gasRaceCalls += 1;
              return gasRaceCalls === 1 ? 10_000n : 0n;
            },
          }) as any,
        }),
      /GasCoin/,
    );

    // 2. Transient drop on WAL coin -> real @mysten/sui resolveCoinBalance owned coin fallback MUST be rejected.
    let ownedRaceCalls = 0;
    const txOwnedCoin = new Transaction();
    txOwnedCoin.setSender(sender);
    txOwnedCoin.setGasPayment([]);
    txOwnedCoin.add(
      coinWithBalance({
        type: NETWORK_DEFAULTS.mainnet.walCoinType,
        balance: 1_000n,
      }),
    );
    enforceAddressBalanceCoinIntents(txOwnedCoin);
    await assert.rejects(
      () =>
        txOwnedCoin.build({
          client: makeOfflineResolveSuiClient(new Map(), {
            getBalanceOverride: async () => {
              ownedRaceCalls += 1;
              return ownedRaceCalls === 1
                ? { addressBalance: 10_000n, coinBalance: 5_000n }
                : { addressBalance: 0n, coinBalance: 5_000n };
            },
            listCoinsOverride: async () => [
              {
                objectId: normalizeSuiAddress('0xdeadbeef'),
                version: '1',
                digest: '11111111111111111111111111111111',
                balance: '5000',
              },
            ],
          }) as any,
        }),
      /owned coin objects/,
    );

    // 3. Insufficient address balance must be rejected before resolution.
    const txLow = new Transaction();
    txLow.setSender(sender);
    txLow.setGasPayment([]);
    txLow.add(coinWithBalance({ type: SUI_COIN_TYPE, balance: 500_000n }));
    enforceAddressBalanceCoinIntents(txLow);
    await assert.rejects(
      () =>
        txLow.build({
          client: makeOfflineResolveSuiClient(
            new Map([[`${sender}|${SUI_COIN_TYPE}`, 100n]]),
          ) as any,
        }),
      /Insufficient .* address balance/,
    );
  });

  it('keys balance reservations by (sender, coinType) so writers do not block each other', async () => {
    const w1 = makeWriter('w1');
    const w2 = makeWriter('w2');
    const balances = new Map<string, bigint>([
      [`${w1.fundingAddress}|${SUI_COIN_TYPE}`, 100n],
      [`${w2.fundingAddress}|${SUI_COIN_TYPE}`, 100n],
    ]);
    const ledger = new AddressBalanceLedger(new Set([w1.fundingAddress, w2.fundingAddress]), {
      async getAddressBalance(owner, coinType) {
        return balances.get(`${normalizeSuiAddress(owner)}|${coinType}`) ?? 0n;
      },
    });

    const release1 = await ledger.reserveForTransaction({
      sender: w1.fundingAddress,
      gasData: { owner: w1.fundingAddress, payment: [], budget: 80n },
      inputs: [],
    });
    const release2 = await ledger.reserveForTransaction({
      sender: w2.fundingAddress,
      gasData: { owner: w2.fundingAddress, payment: [], budget: 80n },
      inputs: [],
    });
    await assert.rejects(
      () =>
        ledger.reserveForTransaction({
          sender: w1.fundingAddress,
          gasData: { owner: w1.fundingAddress, payment: [], budget: 30n },
          inputs: [],
        }),
      /Insufficient settled/,
    );
    release1();
    release2();
    assert.equal(ledger.outstanding(w1.fundingAddress, SUI_COIN_TYPE), 0n);
    assert.equal(ledger.outstanding(w2.fundingAddress, SUI_COIN_TYPE), 0n);
  });

  it('fails closed on relayer /config provenance, checks trustedBlobUploaderAddresses, reduces max(storageEndEpoch), and matches Walrus blobId encoding', async () => {
    const mainnet = resolveNetworkConfig('mainnet');
    const w1 = makeWriter('w1');
    const w2 = makeWriter('w2');
    const w3 = makeWriter('w3');

    assert.throws(
      () =>
        assertRelayerProvenance(
          {
            network: 'testnet',
            trustedBlobUploaderAddresses: [w1.fundingAddress, w2.fundingAddress],
          },
          mainnet,
          [w1.fundingAddress, w2.fundingAddress],
        ),
      /does not match --network mainnet/,
    );

    assert.throws(
      () =>
        assertRelayerProvenance(
          {
            network: 'mainnet',
            trustedBlobUploaderAddresses: [],
          },
          mainnet,
          [w1.fundingAddress, w2.fundingAddress],
        ),
      /empty trustedBlobUploaderAddresses/,
    );

    assert.throws(
      () =>
        assertRelayerProvenance(
          {
            network: 'mainnet',
            trustedBlobUploaderAddresses: ['not-a-sui-address'],
          },
          mainnet,
          [w1.fundingAddress],
        ),
      /invalid Sui address/,
    );

    assert.throws(
      () =>
        assertRelayerProvenance(
          {
            network: 'mainnet',
            trustedBlobUploaderAddresses: [w1.fundingAddress, w2.fundingAddress],
          },
          mainnet,
          [w1.fundingAddress, w3.fundingAddress],
        ),
      /TRUSTED_BLOB_UPLOADER_ADDRESSES/,
    );

    assert.throws(
      () =>
        assertRelayerProvenance(
          {
            network: 'mainnet',
            trustedBlobUploaderAddresses: [w1.fundingAddress, w2.fundingAddress],
            suiGrpcUrl: 'https://fullnode.testnet.sui.io:443',
          },
          mainnet,
          [w1.fundingAddress, w2.fundingAddress],
        ),
      /suiGrpcUrl=.*conflicts with --network mainnet/,
    );

    const trusted = assertRelayerProvenance(
      {
        network: 'mainnet',
        trustedBlobUploaderAddresses: [w1.fundingAddress, w2.fundingAddress],
        suiGrpcUrl: 'https://fullnode.mainnet.sui.io:443',
      },
      mainnet,
      [w1.fundingAddress, w2.fundingAddress],
    );
    assert.equal(trusted.has(w1.fundingAddress), true);
    assert.equal(trusted.has(w2.fundingAddress), true);

    // LiveChainClient.checkRelayerConfig strips trailing slashes, sets redirect:'error', retries transient HTTP 503, and returns canonical deduplicated addresses.
    let configCalls = 0;
    const client = new LiveChainClient(mainnet, async (input, init) => {
      assert.equal(String(input), `${mainnet.relayerUrl}/config`);
      assert.equal(init?.redirect, 'error');
      configCalls += 1;
      if (configCalls === 1) {
        return new Response('warming', { status: 503 });
      }
      return new Response(
        JSON.stringify({
          network: 'mainnet',
          trustedBlobUploaderAddresses: [
            `  0x${w1.fundingAddress.slice(2).toUpperCase()}  `,
            ` ${w2.fundingAddress} `,
            w1.fundingAddress,
          ],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    });
    const cfg = await client.checkRelayerConfig(`${mainnet.relayerUrl}///`, [
      w1.fundingAddress,
      w2.fundingAddress,
    ]);
    assert.equal(configCalls, 2);
    assert.deepEqual(cfg.trustedBlobUploaderAddresses, [w1.fundingAddress, w2.fundingAddress]);
    assert.deepEqual(
      cfg.trustedBlobUploaderAddresses.map((addr) => normalizeSuiAddress(addr)),
      [w1.fundingAddress, w2.fundingAddress],
    );

    // LiveChainClient.checkRelayerConfig refuses HTTP 3xx redirects without following or retrying them.
    let redirectHits = 0;
    let targetHits = 0;
    const server = createServer((req, res) => {
      if (req.url === '/config') {
        redirectHits += 1;
        res.writeHead(302, { location: '/redirected-config' });
        res.end();
        return;
      }
      targetHits += 1;
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          network: 'mainnet',
          trustedBlobUploaderAddresses: [w1.fundingAddress],
        }),
      );
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    try {
      const addr = server.address();
      assert.ok(addr && typeof addr !== 'string');
      const localClient = new LiveChainClient(mainnet, globalThis.fetch);
      await assert.rejects(
        () => localClient.checkRelayerConfig(`http://127.0.0.1:${addr.port}/`, [w1.fundingAddress]),
      );
      assert.equal(redirectHits, 1, 'redirect must fail fast on attempt 1 without retrying');
      assert.equal(targetHits, 0, 'redirect target must never be followed');
    } finally {
      await new Promise<void>((resolve, reject) => server.close((e) => (e ? reject(e) : resolve())));
    }

    // LiveChainClient.checkRelayerConfig rejects non-object JSON bodies (null, []).
    for (const invalidBody of [null, []]) {
      let calls = 0;
      const badBodyClient = new LiveChainClient(mainnet, async () => {
        calls += 1;
        return new Response(JSON.stringify(invalidBody), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      });
      await assert.rejects(
        () => badBodyClient.checkRelayerConfig(mainnet.relayerUrl, [w1.fundingAddress]),
        /JSON object/,
      );
      assert.equal(calls, 1);
    }

    const objNew = normalizeSuiAddress('0x2');
    const objOld = normalizeSuiAddress('0x1');
    const reduced = reduceBlobLeases([
      { blobId: 'blob-dup', objectId: '0x2', storageEndEpoch: 65 },
      { blobId: 'blob-dup', objectId: '0x1', storageEndEpoch: 51 },
    ]);
    assert.equal(reduced.get('blob-dup')?.objectId, objNew);
    assert.equal(reduced.get('blob-dup')?.storageEndEpoch, 65);
    assert.notEqual(objNew, objOld);

    // Shared zero-dependency blobIdFromU256 matches @mysten/walrus blobIdFromInt across small & 256-bit IDs.
    for (const sample of [
      0n,
      2001n,
      (1n << 255n) + 0x123456789abcdef0123456789abcdef0n,
      (1n << 256n) - 1n,
    ]) {
      const walrusId = blobIdFromInt(sample);
      assert.equal(blobIdFromU256(blobIdToInt(walrusId).toString()), walrusId);
    }
    assert.throws(() => blobIdFromU256('-1'), RangeError);
    assert.throws(() => blobIdFromU256((1n << 256n).toString()), RangeError);
  });

  it('PostgresAdvisoryLock handles onclose without touching dead socket, skips unlock when unacquired, and times out blackholed heartbeats', async () => {
    // Case 1: Unexpected socket close -> release() MUST NOT query or release dead reserved handle.
    let onCloseCallback: (() => void) | undefined;
    let queriesAfterClose = 0;
    let closed = false;
    let endedCount = 0;
    let sawObjsubidCheck = false;

    const fakeFactory1: any = (_url: string, opts: any) => {
      onCloseCallback = opts.onclose;
      const reserved: any = (strings: TemplateStringsArray) => {
        const sqlText = strings.join(' ');
        if (closed) {
          queriesAfterClose += 1;
          throw new TypeError("Cannot read properties of null (reading 'write')");
        }
        if (sqlText.includes('pg_try_advisory_lock')) return Promise.resolve([{ acquired: true }]);
        if (sqlText.includes('pg_locks')) {
          if (sqlText.includes('objsubid = 1')) sawObjsubidCheck = true;
          return Promise.resolve([{ held: true }]);
        }
        return Promise.resolve([]);
      };
      reserved.release = () => {
        if (closed) queriesAfterClose += 1;
      };
      return {
        reserve: async () => reserved,
        end: async () => {
          endedCount += 1;
        },
      };
    };

    const lossReasons1: string[] = [];
    const lock1 = new PostgresAdvisoryLock(
      'postgresql://localhost:5432/test',
      (r) => lossReasons1.push(r),
      { heartbeatMs: 15, heartbeatTimeoutMs: 50, sqlFactory: fakeFactory1 },
    );
    await lock1.acquire();
    await new Promise((r) => setTimeout(r, 35));
    assert.equal(sawObjsubidCheck, true, 'heartbeat query must filter objsubid = 1');

    closed = true;
    onCloseCallback?.();
    assert.equal(lock1.isLost, true);
    assert.equal(lossReasons1.length, 1);
    await lock1.release();
    assert.equal(queriesAfterClose, 0, 'release() must never query/release a lost reserved handle');
    assert.equal(endedCount, 1);

    // Case 2: pg_try_advisory_lock returns false -> release() MUST NOT call pg_advisory_unlock.
    let sawUnlockWhenUnacquired = false;
    const fakeFactory2: any = () => {
      const reserved: any = (strings: TemplateStringsArray) => {
        const sqlText = strings.join(' ');
        if (sqlText.includes('pg_try_advisory_lock')) return Promise.resolve([{ acquired: false }]);
        if (sqlText.includes('pg_advisory_unlock')) sawUnlockWhenUnacquired = true;
        return Promise.resolve([]);
      };
      reserved.release = () => {};
      return { reserve: async () => reserved, end: async () => {} };
    };
    const lock2 = new PostgresAdvisoryLock('postgresql://localhost:5432/test', undefined, {
      sqlFactory: fakeFactory2,
    });
    await assert.rejects(() => lock2.acquire(), /Another renewal run holds/);
    assert.equal(sawUnlockWhenUnacquired, false, 'must not call pg_advisory_unlock when lock was not acquired');

    // Case 3: Blackholed heartbeat query -> times out promptly, triggers onLoss, and release() does not hang.
    const lossReasons3: string[] = [];
    let endCount3 = 0;
    const fakeFactory3: any = () => {
      const reserved: any = (strings: TemplateStringsArray) => {
        const sqlText = strings.join(' ');
        if (sqlText.includes('pg_try_advisory_lock')) return Promise.resolve([{ acquired: true }]);
        // Blackholed socket: never resolves!
        return new Promise(() => {});
      };
      reserved.release = () => {};
      return {
        reserve: async () => reserved,
        end: async () => {
          endCount3 += 1;
        },
      };
    };
    const lock3 = new PostgresAdvisoryLock(
      'postgresql://localhost:5432/test',
      (r) => lossReasons3.push(r),
      { heartbeatMs: 10, heartbeatTimeoutMs: 30, unlockTimeoutMs: 30, sqlFactory: fakeFactory3 },
    );
    await lock3.acquire();
    await new Promise((r) => setTimeout(r, 90));
    assert.equal(lock3.isLost, true);
    assert.match(lossReasons3[0] ?? '', /timed out/);
    await lock3.release();
    assert.ok(endCount3 >= 1);
  });
});
