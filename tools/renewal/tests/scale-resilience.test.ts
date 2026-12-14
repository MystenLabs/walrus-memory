import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { bcs } from '@mysten/sui/bcs';
import { Transaction } from '@mysten/sui/transactions';
import { SUI_ADDRESS_LENGTH, normalizeSuiAddress } from '@mysten/sui/utils';
import { blobIdFromInt, blobIdToInt } from '@mysten/walrus';
import { LiveChainClient } from '../src/chain.js';
import { parseCliArgs, resolveNetworkOverridesFromEnv } from '../src/cli.js';
import { prepareLiveCohort, scanEligibleAccounts, scanEligibleCohort } from '../src/cohort.js';
import type { VectorCandidateRow } from '../src/db.js';
import { MetadataWorkerPool } from '../src/metadata.js';
import { SUI_COIN_TYPE, resolveNetworkConfig } from '../src/network.js';
import { migrateCohort } from '../src/renew.js';
import {
  SystemicRunError,
  TransientExhaustedError,
  cleanError,
  isDefaultRetryableError,
  isRateLimitError,
} from '../src/retry.js';
import { RenewalStore } from '../src/store.js';
import { verifyRun } from '../src/verify.js';
import { AddressBalanceLedger, writersFingerprint } from '../src/writers.js';
import {
  makeGraphqlTransactionPayload,
  makeOfflineResolveSuiClient,
  makeSigner,
  makeStubChain,
  makeStubDb,
  makeStubMetadataPool,
  makeWriter,
} from './helpers.js';

function makeMetadataDfContent(entries: Array<[string, string]>): Uint8Array {
  const metaStruct = bcs.struct('Metadata', { metadata: bcs.map(bcs.string(), bcs.string()) });
  const nameBcs = bcs.vector(bcs.u8()).serialize(Array.from(Buffer.from('metadata'))).toBytes();
  const valBcs = metaStruct.serialize({ metadata: new Map(entries) }).toBytes();
  const dfContent = new Uint8Array(SUI_ADDRESS_LENGTH + nameBcs.length + valBcs.length);
  dfContent.set(nameBcs, SUI_ADDRESS_LENGTH);
  dfContent.set(valBcs, SUI_ADDRESS_LENGTH + nameBcs.length);
  return dfContent;
}

describe('scale fixes: cached chain state, provenance lease scan, batched verify, and safety guards', () => {
  it('caches getCurrentSuiEpoch, getSystemState, and getEpochSchedule with in-flight dedup and invalidation', async () => {
    const net = resolveNetworkConfig('testnet');
    const client = new LiveChainClient(net, globalThis.fetch, 60_000, 10_000, 60_000);

    let suiEpochCalls = 0;
    let walrusSysCalls = 0;
    let walrusStakingCalls = 0;
    (client.sui as any).core = {
      getCurrentSystemState: async () => {
        suiEpochCalls += 1;
        await new Promise((r) => setTimeout(r, 10));
        return { systemState: { epoch: String(100 + suiEpochCalls) } };
      },
    };
    const fakeWalrus = {
      systemState: async () => {
        walrusSysCalls += 1;
        await new Promise((r) => setTimeout(r, 10));
        return { committee: { epoch: 45 + walrusSysCalls, n_shards: 1000 } };
      },
      stakingState: async () => {
        walrusStakingCalls += 1;
        await new Promise((r) => setTimeout(r, 10));
        return { epoch_duration: 86_400_000 };
      },
    };
    (client as any).getWalrusClient = () => fakeWalrus;

    const [e1, e2, e3] = await Promise.all([
      client.getCurrentSuiEpoch(),
      client.getCurrentSuiEpoch(),
      client.getCurrentSuiEpoch(),
    ]);
    assert.equal(suiEpochCalls, 1, 'concurrent getCurrentSuiEpoch calls must deduplicate');
    assert.equal(e1, 101n);
    assert.equal(e2, 101n);
    assert.equal(e3, 101n);
    assert.equal(await client.getCurrentSuiEpoch(), 101n);
    assert.equal(suiEpochCalls, 1, 'cached getCurrentSuiEpoch must not hit RPC again within TTL');

    const [s1, s2] = await Promise.all([client.getSystemState(), client.getSystemState()]);
    assert.equal(walrusSysCalls, 1, 'concurrent getSystemState calls must deduplicate');
    assert.equal(s1.epoch, s2.epoch);

    const [sch1, sch2] = await Promise.all([client.getEpochSchedule(), client.getEpochSchedule()]);
    assert.equal(walrusStakingCalls, 1, 'concurrent getEpochSchedule calls must deduplicate');
    assert.equal(sch1.durationMs, sch2.durationMs);

    client.invalidateWalrusClient();
    const eAfter = await client.getCurrentSuiEpoch();
    assert.equal(suiEpochCalls, 2);
    assert.equal(eAfter, 102n);
  });

  it('LiveChainClient.invalidateWalrusClient and TTL rotation reset WalrusClient and clear @mysten/walrus entries on sui.cache', async () => {
    const net = resolveNetworkConfig('testnet');
    const client = new LiveChainClient(net, globalThis.fetch, 60, 10_000, 60_000);
    const walrusScope = client.sui.cache.scope('@mysten/walrus');
    const otherScope = client.sui.cache.scope('@other/scope');

    // 1. invalidateWalrusClient() clears @mysten/walrus cache even when walrusInstance is still null.
    let tipVersion = 0;
    const loadTip = () => walrusScope.read(['upload-relay-tip-config'], async () => `tip-v${++tipVersion}`);
    const loadOther = () => otherScope.read(['keep'], async () => 'preserved');
    assert.equal(await loadTip(), 'tip-v1');
    assert.equal(await loadTip(), 'tip-v1', 'cached value must be reused before invalidation');
    assert.equal(await loadOther(), 'preserved');

    client.invalidateWalrusClient();
    assert.equal(
      await loadTip(),
      'tip-v2',
      'invalidateWalrusClient must clear @mysten/walrus cache entries even when walrusInstance is null',
    );
    assert.equal(
      await otherScope.read(['keep'], async () => 'reloaded'),
      'preserved',
      'unrelated cache scopes must survive @mysten/walrus eviction',
    );

    // 2. invalidateWalrusClient() calls reset() on the active WalrusClient and evicts scoped entries.
    const w1 = client.getWalrusClient();
    let w1ResetCalls = 0;
    const origW1Reset = w1.reset.bind(w1);
    w1.reset = () => {
      w1ResetCalls += 1;
      origW1Reset();
    };

    let pkgVersion = 0;
    let committeeVersion = 0;
    let walTypeVersion = 0;
    let blobTypeVersion = 0;
    const loadPkg = () => walrusScope.read(['getSystemPackageId'], async () => `0xpkg${++pkgVersion}`);
    const loadCommittee = () =>
      walrusScope.read(['getActiveCommittee', 'https'], async () => `committee-${++committeeVersion}`);
    const loadWalType = () => walrusScope.read(['walType'], async () => `0xwal${++walTypeVersion}::wal::WAL`);
    const loadBlobType = () => walrusScope.read(['getBlobType'], async () => `0xpkg${++blobTypeVersion}::blob::Blob`);

    assert.equal(await loadPkg(), '0xpkg1');
    assert.equal(await loadCommittee(), 'committee-1');
    assert.equal(await loadWalType(), '0xwal1::wal::WAL');
    assert.equal(await loadBlobType(), '0xpkg1::blob::Blob');
    assert.equal(await loadTip(), 'tip-v3');

    // Confirm cache hits before invalidation.
    assert.equal(await loadPkg(), '0xpkg1');
    assert.equal(await loadTip(), 'tip-v3');

    client.invalidateWalrusClient();
    assert.equal(w1ResetCalls, 1, 'invalidateWalrusClient must call reset() on active WalrusClient');
    assert.equal(await loadPkg(), '0xpkg2', 'getSystemPackageId must reload after invalidation');
    assert.equal(await loadCommittee(), 'committee-2', 'getActiveCommittee must reload after invalidation');
    assert.equal(await loadWalType(), '0xwal2::wal::WAL', 'walType must reload after invalidation');
    assert.equal(await loadBlobType(), '0xpkg2::blob::Blob', 'getBlobType must reload after invalidation');
    assert.equal(await loadTip(), 'tip-v4', 'upload-relay-tip-config must reload after invalidation');

    // 3. TTL rotation in getWalrusClient() calls reset() on active WalrusClient and clears sui.cache.
    const w2 = client.getWalrusClient();
    assert.notEqual(w2, w1);
    assert.equal(client.getWalrusClient(), w2, 'getWalrusClient must reuse instance within TTL');

    let w2ResetCalls = 0;
    // Stub reset() without forwarding to prove getWalrusClient() also clears sui.cache directly.
    w2.reset = () => {
      w2ResetCalls += 1;
    };
    assert.equal(await loadPkg(), '0xpkg3');
    assert.equal(await loadTip(), 'tip-v5');
    assert.equal(await loadPkg(), '0xpkg3');

    await new Promise((r) => setTimeout(r, 80));
    const w3 = client.getWalrusClient();
    assert.notEqual(w3, w2, 'getWalrusClient must rotate after walrusMaxAgeMs');
    assert.equal(w2ResetCalls, 1, 'TTL rotation must call reset() on the expired WalrusClient');
    assert.equal(await loadPkg(), '0xpkg4', 'TTL rotation must evict @mysten/walrus getSystemPackageId');
    assert.equal(await loadTip(), 'tip-v6', 'TTL rotation must evict @mysten/walrus upload-relay-tip-config');
    assert.equal(
      await otherScope.read(['keep'], async () => 'reloaded'),
      'preserved',
      'TTL rotation must not clear unrelated sui.cache scopes',
    );
  });

  it('LiveChainClient.listOwnerLeases verifies archival GraphQL creation provenance, rejects HTTP 200 GraphQL errors & wrong owners, enforces mainnet trustedUploaders, and throws on abort', async () => {
    const net = resolveNetworkConfig('testnet');
    const owner = normalizeSuiAddress('0xaa');
    const otherOwner = normalizeSuiAddress('0xbb');
    const trustedSender = normalizeSuiAddress('0x1111');
    const untrustedSender = normalizeSuiAddress('0x9999');
    const blobA = blobIdFromInt(2001n);
    const blobB = blobIdFromInt(2002n);

    const objOld = normalizeSuiAddress('0x0a01');
    const objNew = normalizeSuiAddress('0x0a02');
    const objSpoofed = normalizeSuiAddress('0x0a03');
    const objNonDeletable = normalizeSuiAddress('0x0a04');
    const objWrongOwner = normalizeSuiAddress('0x0a06');
    const objB = normalizeSuiAddress('0x0b01');

    const creationDigestByObj: Record<string, string> = {
      [objOld]: 'tx-create-old',
      [objNew]: 'tx-create-new',
      [objSpoofed]: 'tx-create-spoofed',
      [objB]: 'tx-create-b',
    };
    const txPayloadByDigest: Record<string, any> = {
      'tx-create-old': makeGraphqlTransactionPayload({
        digest: 'tx-create-old',
        sender: trustedSender,
        createdObjectId: objOld,
        owner,
      }),
      'tx-create-new': makeGraphqlTransactionPayload({
        digest: 'tx-create-new',
        sender: trustedSender,
        createdObjectId: objNew,
        owner,
      }),
      'tx-create-spoofed': makeGraphqlTransactionPayload({
        digest: 'tx-create-spoofed',
        sender: untrustedSender,
        createdObjectId: objSpoofed,
        owner,
      }),
      'tx-create-b': makeGraphqlTransactionPayload({
        digest: 'tx-create-b',
        sender: trustedSender,
        createdObjectId: objB,
        owner,
      }),
    };

    let graphqlErrorMode: 'none' | 'permanent' | 'missing_tx_once' | 'missing_tx_always' = 'none';
    let missingTxCount = 0;
    let graphqlTxCalls = 0;
    const mockFetch: typeof fetch = async (input, init) => {
      assert.equal(String(input), net.suiGraphqlUrl);
      const body = JSON.parse(String(init?.body ?? '{}'));
      const query = String(body.query ?? '');
      if (graphqlErrorMode === 'permanent') {
        return new Response(
          JSON.stringify({ data: null, errors: [{ message: 'Invalid GraphQL query schema' }] }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (query.includes('checkpoint(sequenceNumber: 0)')) {
        return new Response(
          JSON.stringify({ data: { checkpoint: { digest: net.chainId } } }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (query.includes('objectVersionsBefore')) {
        const objectId = normalizeSuiAddress(body.variables.objectId);
        const digest = creationDigestByObj[objectId] ?? null;
        return new Response(
          JSON.stringify({
            data: {
              object: {
                objectVersionsBefore: {
                  nodes: digest ? [{ previousTransaction: { digest } }] : [],
                },
              },
            },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (query.includes('transaction(digest:')) {
        graphqlTxCalls += 1;
        const digest = String(body.variables.digest);
        if (digest === 'tx-create-new') {
          if (graphqlErrorMode === 'missing_tx_always') {
            return new Response(
              JSON.stringify({ data: { transaction: null } }),
              { status: 200, headers: { 'content-type': 'application/json' } },
            );
          }
          if (graphqlErrorMode === 'missing_tx_once' && missingTxCount === 0) {
            missingTxCount += 1;
            return new Response(
              JSON.stringify({ data: { transaction: null } }),
              { status: 200, headers: { 'content-type': 'application/json' } },
            );
          }
        }
        return new Response(
          JSON.stringify({ data: { transaction: txPayloadByDigest[digest] ?? null } }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      throw new Error(`Unexpected GraphQL query: ${query}`);
    };

    const client = new LiveChainClient(net, mockFetch, 60_000, 10_000, 60_000);
    assert.equal(await client.getGraphqlChainIdentifier(), net.chainId);

    let pages = 0;
    let seenListLimit = 0;
    let sysStateCalls = 0;
    let grpcGetTxCalls = 0;
    (client.sui as any).core = {
      listOwnedObjects: async ({ cursor, limit }: { cursor: string | null; limit: number }) => {
        pages += 1;
        seenListLimit = limit;
        if (!cursor) {
          return {
            hasNextPage: true,
            cursor: 'page-2',
            objects: [
              {
                objectId: objOld,
                owner: { AddressOwner: owner },
                json: {
                  blob_id: blobIdToInt(blobA).toString(),
                  deletable: true,
                  certified_epoch: 40,
                  storage: { end_epoch: 51 },
                },
              },
              {
                objectId: objNonDeletable,
                owner: { AddressOwner: owner },
                json: {
                  blob_id: blobIdToInt(blobA).toString(),
                  deletable: false,
                  certified_epoch: 40,
                  storage: { end_epoch: 99 },
                },
              },
              {
                objectId: objWrongOwner,
                owner: { AddressOwner: otherOwner },
                json: {
                  blob_id: blobIdToInt(blobA).toString(),
                  deletable: true,
                  certified_epoch: 40,
                  storage: { end_epoch: 99 },
                },
              },
              {
                objectId: normalizeSuiAddress('0x0a05'),
                owner: { AddressOwner: owner },
                json: {
                  blob_id: blobIdToInt(blobA).toString(),
                  deletable: true,
                  certified_epoch: null,
                  storage: { end_epoch: 99 },
                },
              },
            ],
          };
        }
        return {
          hasNextPage: false,
          cursor: null,
          objects: [
            {
              // Spoofed high-end_epoch Blob from untrusted uploader must be rejected.
              objectId: objSpoofed,
              owner: { AddressOwner: owner },
              json: {
                blob_id: blobIdToInt(blobA).toString(),
                deletable: true,
                certified_epoch: 46,
                storage: { end_epoch: 88 },
              },
            },
            {
              objectId: objNew,
              owner: { AddressOwner: owner },
              json: {
                blob_id: blobIdToInt(blobA).toString(),
                deletable: true,
                certified_epoch: 45,
                storage: { end_epoch: 60 },
              },
            },
            {
              objectId: objB,
              owner: { AddressOwner: owner },
              json: {
                blob_id: blobIdToInt(blobB).toString(),
                deletable: true,
                certified_epoch: 44,
                storage: { end_epoch: 53 },
              },
            },
          ],
        };
      },
      // Simulate a pruned gRPC fullnode where historical creation txs return NOT_FOUND.
      getTransaction: async () => {
        grpcGetTxCalls += 1;
        throw Object.assign(new Error('pruned'), { code: 'NOT_FOUND' });
      },
    };
    (client as any).getWalrusClient = () => ({
      systemState: async () => {
        sysStateCalls += 1;
        return { committee: { epoch: 50, n_shards: 1000 } };
      },
    });

    const res = await client.listOwnerLeases({
      owner,
      trustedUploaders: new Set([trustedSender]),
    });
    assert.equal(pages, 2);
    assert.equal(grpcGetTxCalls, 0, 'creation provenance must query archival GraphQL, not pruned gRPC');
    assert.equal(graphqlTxCalls, 4, 'only valid deletable owned candidates should hit archival getTransaction');
    assert.equal(res.currentEpoch, 50);
    assert.equal(res.leasesByBlobId.get(blobA)?.objectId, objNew);
    assert.equal(res.leasesByBlobId.get(blobA)?.storageEndEpoch, 60);
    assert.equal(res.leasesByBlobId.get(blobB)?.objectId, objB);

    // Passing blobIds narrows candidates before archival GraphQL provenance checks.
    const graphqlBeforeFiltered = graphqlTxCalls;
    const filteredRes = await client.listOwnerLeases({
      owner,
      blobIds: [blobB],
      trustedUploaders: new Set([trustedSender]),
    });
    assert.equal(graphqlTxCalls - graphqlBeforeFiltered, 1, 'blobIds filter must limit GraphQL calls');
    assert.equal(filteredRes.leasesByBlobId.size, 1);
    assert.equal(filteredRes.leasesByBlobId.get(blobB)?.objectId, objB);

    // Transient archival transaction-index lag ({ data: { transaction: null } } -> Missing response data) retries and recovers the newer lease.
    graphqlErrorMode = 'missing_tx_once';
    missingTxCount = 0;
    const recoveredLagRes = await client.listOwnerLeases({
      owner,
      blobIds: [blobA],
      trustedUploaders: new Set([trustedSender]),
    });
    assert.equal(missingTxCount, 1);
    assert.equal(recoveredLagRes.leasesByBlobId.get(blobA)?.objectId, objNew);
    assert.equal(recoveredLagRes.leasesByBlobId.get(blobA)?.storageEndEpoch, 60);

    // Persistent missing transaction data for an already-resolved creation digest fails closed (never falls back to older endEpoch).
    graphqlErrorMode = 'missing_tx_always';
    await assert.rejects(
      () => client.listOwnerLeases({ owner, blobIds: [blobA], trustedUploaders: new Set([trustedSender]) }),
      TransientExhaustedError,
    );

    // HTTP 200 GraphQL errors[] must fail closed (never silently return null / drop blobs).
    graphqlErrorMode = 'permanent';
    await assert.rejects(
      () => client.listOwnerLeases({ owner, trustedUploaders: new Set([trustedSender]) }),
      SystemicRunError,
    );
    graphqlErrorMode = 'none';

    // Defense-in-depth: mainnet listOwnerLeases refuses omitted or empty trustedUploaders.
    const mainnetClient = new LiveChainClient(resolveNetworkConfig('mainnet'), mockFetch);
    await assert.rejects(
      () => mainnetClient.listOwnerLeases({ owner }),
      /requires non-empty trustedUploaders on mainnet/,
    );
    await assert.rejects(
      () => mainnetClient.listOwnerLeases({ owner, trustedUploaders: new Set() }),
      /requires non-empty trustedUploaders on mainnet/,
    );

    // Aborted signal must throw and never call getSystemState().
    const sysCallsBeforeAbort = sysStateCalls;
    const ac = new AbortController();
    ac.abort(new Error('operator cancelled'));
    await assert.rejects(
      () => client.listOwnerLeases({ owner, signal: ac.signal }),
      /operator cancelled/,
    );
    assert.equal(sysStateCalls, sysCallsBeforeAbort, 'must not call getSystemState() after abort');
    assert.equal(seenListLimit, 1_000, 'LiveChainClient.listOwnerLeases must request 1000-object gRPC pages');
  });

  it('caches per-owner leases across DB pages so heavy owners are scanned only once', async () => {
    const whale = normalizeSuiAddress('0x1001');
    const small = normalizeSuiAddress('0x1002');
    const rows: VectorCandidateRow[] = [
      { id: '01', owner: whale, namespace: 'ns', blob_id: 'w1', end_epoch: 52, blob_size_bytes: 500 },
      { id: '02', owner: small, namespace: 'ns', blob_id: 's1', end_epoch: 52, blob_size_bytes: 500 },
      { id: '03', owner: whale, namespace: 'ns', blob_id: 'w2', end_epoch: 52, blob_size_bytes: 500 },
      { id: '04', owner: whale, namespace: 'ns', blob_id: 'w3', end_epoch: 52, blob_size_bytes: 500 },
    ];

    const listCallsByOwner = new Map<string, number>();
    let seenTrusted: ReadonlySet<string> | undefined;
    const chain = makeStubChain({
      currentEpoch: 50,
      overrides: {
        async listOwnerLeases({ owner, trustedUploaders }) {
          seenTrusted = trustedUploaders;
          listCallsByOwner.set(owner, (listCallsByOwner.get(owner) ?? 0) + 1);
          const map = new Map<string, { blobId: string; objectId: string; storageEndEpoch: number }>();
          if (owner === whale) {
            map.set('w1', { blobId: 'w1', objectId: '0xw1', storageEndEpoch: 52 });
            map.set('w2', { blobId: 'w2', objectId: '0xw2', storageEndEpoch: 52 });
            map.set('w3', { blobId: 'w3', objectId: '0xw3', storageEndEpoch: 52 });
          } else {
            map.set('s1', { blobId: 's1', objectId: '0xs1', storageEndEpoch: 52 });
          }
          return { leasesByBlobId: map, currentEpoch: 50 };
        },
      },
    });

    const trusted = new Set([normalizeSuiAddress('0x5555')]);
    const scan = await scanEligibleCohort({
      db: makeStubDb(rows),
      chain,
      trustedUploaders: trusted,
      limit: 10,
      renewalEpochs: 5,
      maxEndEpoch: 60,
      optOutOwners: new Set(),
      pageSize: 2,
    });

    assert.equal(scan.eligible.length, 4);
    assert.equal(scan.uniqueOwnersScanned, 2);
    assert.equal(seenTrusted, trusted, 'trustedUploaders must forward into listOwnerLeases');
    assert.equal(listCallsByOwner.get(whale), 1, 'whale owner must be scanned at most once across DB pages');
    assert.equal(listCallsByOwner.get(small), 1);
  });

  it('filters listOwnerLeases by owner Postgres candidate blobIds across single-page, multi-page, and delta writes', async () => {
    const ownerSingle = normalizeSuiAddress('0x2001');
    const ownerMulti = normalizeSuiAddress('0x2002');

    // 1. Single-page / final-page scan (batch.length < pageSize): passes exact batch blobIds with zero extra DB queries.
    const singleCalls: Array<{ owner: string; blobIds?: readonly string[] }> = [];
    let extraDbBlobQueries = 0;
    const singleDb = {
      ...makeStubDb([
        { id: '01', owner: ownerSingle, namespace: 'ns', blob_id: 'only-blob', end_epoch: 52, blob_size_bytes: 500 },
      ]),
      async fetchOwnerCandidateBlobIds() {
        extraDbBlobQueries += 1;
        return ['only-blob'];
      },
    };
    const singleChain = makeStubChain({
      currentEpoch: 50,
      overrides: {
        async listOwnerLeases({ owner, blobIds }) {
          singleCalls.push({ owner, blobIds });
          const map = new Map();
          if (!blobIds || blobIds.includes('only-blob')) {
            map.set('only-blob', { blobId: 'only-blob', objectId: '0xonly', storageEndEpoch: 52 });
          }
          return { leasesByBlobId: map, currentEpoch: 50 };
        },
      },
    });
    const singleScan = await scanEligibleCohort({
      db: singleDb,
      chain: singleChain,
      limit: 10,
      renewalEpochs: 5,
      maxEndEpoch: 60,
      optOutOwners: new Set(),
      pageSize: 50,
    });
    assert.equal(singleScan.eligible.length, 1);
    assert.equal(extraDbBlobQueries, 0, 'Final/single DB page must not issue an extra fetchOwnerCandidateBlobIds query');
    assert.deepEqual(singleCalls, [{ owner: ownerSingle, blobIds: ['only-blob'] }]);

    // 2. Multi-page scan with fetchOwnerCandidateBlobIds: fetches owner blobIds once on page 1,
    // reuses cache on page 2, and performs a targeted delta lookup if a newly inserted blob_id appears later.
    const multiRows: VectorCandidateRow[] = [
      { id: '01', owner: ownerMulti, namespace: 'ns', blob_id: 'm1', end_epoch: 52, blob_size_bytes: 500 },
      { id: '02', owner: ownerMulti, namespace: 'ns', blob_id: 'm2', end_epoch: 52, blob_size_bytes: 500 },
      { id: '03', owner: ownerMulti, namespace: 'ns', blob_id: 'm3-late', end_epoch: 52, blob_size_bytes: 500 },
    ];
    let ownerBlobIdFetches = 0;
    const multiCalls: Array<{ owner: string; blobIds?: readonly string[] }> = [];
    const multiDb = {
      ...makeStubDb(multiRows),
      async fetchOwnerCandidateBlobIds() {
        ownerBlobIdFetches += 1;
        // Simulate m3-late being inserted concurrently after page 1's snapshot.
        return ['m1', 'm2'];
      },
    };
    const multiChain = makeStubChain({
      currentEpoch: 50,
      overrides: {
        async listOwnerLeases({ owner, blobIds }) {
          multiCalls.push({ owner, blobIds });
          const filter = blobIds ? new Set(blobIds) : null;
          const map = new Map();
          for (const bid of ['m1', 'm2', 'm3-late']) {
            if (!filter || filter.has(bid)) {
              map.set(bid, { blobId: bid, objectId: `0x${bid}`, storageEndEpoch: 52 });
            }
          }
          return { leasesByBlobId: map, currentEpoch: 50 };
        },
      },
    });
    const multiScan = await scanEligibleCohort({
      db: multiDb,
      chain: multiChain,
      limit: 10,
      renewalEpochs: 5,
      maxEndEpoch: 60,
      optOutOwners: new Set(),
      pageSize: 2,
    });
    assert.equal(multiScan.eligible.length, 3);
    assert.equal(ownerBlobIdFetches, 1, 'Multi-page scan should fetch owner candidate blobIds once');
    assert.equal(multiCalls.length, 2, 'Initial owner scan + targeted delta scan for concurrently inserted blob');
    assert.deepEqual([...(multiCalls[0].blobIds ?? [])].sort(), ['m1', 'm2']);
    assert.deepEqual(multiCalls[1].blobIds, ['m3-late']);
  });

  it('verifies provenance on expired-only Blobs, skips provenance on superseded expired Blobs, and parallelizes scanEligibleAccounts safely', async () => {
    const net = resolveNetworkConfig('testnet');
    const owner = normalizeSuiAddress('0x3001');
    const trustedSender = normalizeSuiAddress('0x8888');
    const untrustedSender = normalizeSuiAddress('0x9999');
    const expiredBlob = blobIdFromInt(5001n);
    const activeBlob = blobIdFromInt(5002n);
    const spoofedBlob = blobIdFromInt(5003n);
    const expiredObj = normalizeSuiAddress('0xe001');
    const activeObj = normalizeSuiAddress('0xe002');
    const supersededExpiredObj = normalizeSuiAddress('0xe003');
    const untrustedExpiredObj = normalizeSuiAddress('0xe004');

    const senderByObj = new Map<string, string>([
      [expiredObj, trustedSender],
      [activeObj, trustedSender],
      [supersededExpiredObj, trustedSender],
      [untrustedExpiredObj, untrustedSender],
    ]);

    const queriedProvenanceObjIds: string[] = [];
    const mockFetch = (async (_url: string, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body ?? '{}'));
      const objectId = body?.variables?.objectId;
      if (objectId) {
        queriedProvenanceObjIds.push(normalizeSuiAddress(objectId));
        return new Response(
          JSON.stringify({
            data: {
              object: {
                previousTransaction: { digest: `tx-${objectId}`, effects: { timestamp: '2026-04-01T00:00:00Z' } },
                objectVersionsBefore: { nodes: [] },
              },
            },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      const digest = String(body?.variables?.digest ?? '');
      const createdId = normalizeSuiAddress(digest.replace(/^tx-/, ''));
      return new Response(
        JSON.stringify({
          data: {
            transaction: makeGraphqlTransactionPayload({
              digest,
              sender: senderByObj.get(createdId) ?? untrustedSender,
              createdObjectId: createdId,
              owner,
            }),
          },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }) as typeof fetch;

    const client = new LiveChainClient(net, mockFetch);
    (client.sui as any).core = {
      listOwnedObjects: async () => ({
        hasNextPage: false,
        cursor: null,
        objects: [
          {
            objectId: expiredObj,
            owner: { AddressOwner: owner },
            json: {
              blob_id: blobIdToInt(expiredBlob).toString(),
              deletable: true,
              certified_epoch: 40,
              storage: { end_epoch: 50 },
            },
          },
          {
            objectId: supersededExpiredObj,
            owner: { AddressOwner: owner },
            json: {
              blob_id: blobIdToInt(activeBlob).toString(),
              deletable: true,
              certified_epoch: 38,
              storage: { end_epoch: 48 },
            },
          },
          {
            objectId: activeObj,
            owner: { AddressOwner: owner },
            json: {
              blob_id: blobIdToInt(activeBlob).toString(),
              deletable: true,
              certified_epoch: 45,
              storage: { end_epoch: 55 },
            },
          },
          {
            objectId: untrustedExpiredObj,
            owner: { AddressOwner: owner },
            json: {
              blob_id: blobIdToInt(spoofedBlob).toString(),
              deletable: true,
              certified_epoch: 40,
              storage: { end_epoch: 50 },
            },
          },
        ],
      }),
    };
    (client as any).getWalrusClient = () => ({
      systemState: async () => ({ committee: { epoch: 50, n_shards: 1000 } }),
    });

    const leaseRes = await client.listOwnerLeases({
      owner,
      blobIds: [expiredBlob, activeBlob, spoofedBlob],
      minStorageEndEpoch: 51,
      trustedUploaders: new Set([trustedSender]),
    });
    assert.ok(
      !queriedProvenanceObjIds.includes(supersededExpiredObj),
      'GraphQL provenance must skip expired Blobs whose blobId already has a verified active lease',
    );
    assert.ok(queriedProvenanceObjIds.includes(activeObj));
    assert.ok(queriedProvenanceObjIds.includes(expiredObj));
    assert.ok(queriedProvenanceObjIds.includes(untrustedExpiredObj));
    assert.equal(leaseRes.leasesByBlobId.size, 1);
    assert.equal(leaseRes.leasesByBlobId.get(activeBlob)?.objectId, activeObj);
    assert.equal(leaseRes.expiredMaxEndEpochByBlobId?.get(expiredBlob), 50);
    assert.equal(
      leaseRes.expiredMaxEndEpochByBlobId?.has(spoofedBlob) ?? false,
      false,
      'Untrusted expired Blob must be rejected by trustedUploaders provenance',
    );

    // scanEligibleCohort classifies trusted expired Blob as `expired` and untrusted expired spoof as `missing_object`.
    const scanWithExpired = await scanEligibleCohort({
      db: makeStubDb([
        { id: '01', owner, namespace: 'ns', blob_id: expiredBlob, end_epoch: 50, blob_size_bytes: 500 },
        { id: '02', owner, namespace: 'ns', blob_id: activeBlob, end_epoch: 55, blob_size_bytes: 500 },
        { id: '03', owner, namespace: 'ns', blob_id: spoofedBlob, end_epoch: 50, blob_size_bytes: 500 },
      ]),
      chain: client,
      trustedUploaders: new Set([trustedSender]),
      limit: 10,
      renewalEpochs: 5,
      maxEndEpoch: null,
      optOutOwners: new Set(),
    });
    assert.equal(scanWithExpired.eligible.length, 1);
    assert.equal(scanWithExpired.eligible[0].blobId, activeBlob);
    const skipByBlob = new Map(scanWithExpired.skips.map((s) => [s.blobId, s.reason]));
    assert.equal(skipByBlob.get(expiredBlob), 'expired');
    assert.equal(skipByBlob.get(spoofedBlob), 'missing_object');

    // Parallel scanEligibleAccounts runs multiple owners concurrently while returning deterministic ascending order.
    const owners = [1, 2, 3, 4, 5, 6].map((n) => normalizeSuiAddress(`0x400${n}`));
    const acctRows: VectorCandidateRow[] = owners.map((o, i) => ({
      id: `row-${i}`,
      owner: o,
      namespace: 'ns',
      blob_id: `blob-${i}`,
      end_epoch: 52,
      blob_size_bytes: 500,
    }));
    let inFlight = 0;
    let maxInFlight = 0;
    const scannedOwnerSet = new Set<string>();
    const parallelChain = makeStubChain({
      currentEpoch: 50,
      overrides: {
        async listOwnerLeases({ owner: o, blobIds }) {
          scannedOwnerSet.add(o);
          inFlight += 1;
          if (inFlight > maxInFlight) maxInFlight = inFlight;
          // Reverse delay so later owners finish before earlier ones, proving deterministic ordering.
          const idx = owners.indexOf(o);
          await new Promise((r) => setTimeout(r, (6 - idx) * 15));
          inFlight -= 1;
          const map = new Map();
          // Make owners[0] and owners[2] expired/ineligible; owners[1], owners[3], owners[4], owners[5] eligible.
          const bid = blobIds?.[0] ?? `blob-${idx}`;
          if (idx !== 0 && idx !== 2) {
            map.set(bid, { blobId: bid, objectId: `0xobj${idx}`, storageEndEpoch: 52 });
          }
          return { leasesByBlobId: map, currentEpoch: 50 };
        },
      },
    });
    const acctScan = await scanEligibleAccounts({
      db: makeStubDb(acctRows),
      chain: parallelChain,
      accountLimit: 3,
      renewalEpochs: 5,
      maxEndEpoch: null,
      optOutOwners: new Set(),
    });
    assert.ok(maxInFlight >= 2, `Expected concurrent account scans (maxInFlight=${maxInFlight})`);
    assert.deepEqual(
      acctScan.accountCohorts.map((c) => c.owner),
      [owners[1], owners[3], owners[4]],
      'Parallel account scan must return first accountLimit eligible owners in deterministic ascending order',
    );
    assert.equal(
      scannedOwnerSet.has(owners[5]),
      false,
      'Must not speculatively scan owners beyond accountLimit once enough potentially eligible tasks exist',
    );

    // Speculative prefetch beyond accountLimit must not run or abort healthy accounts (both limit=2 and limit=1).
    const threeOwners = [1, 2, 3].map((n) => normalizeSuiAddress(`0x410${n}`));
    const threeRows: VectorCandidateRow[] = threeOwners.map((o, i) => ({
      id: `three-${i}`,
      owner: o,
      namespace: 'ns',
      blob_id: `three-blob-${i}`,
      end_epoch: 52,
      blob_size_bytes: 500,
    }));
    const touchedLimit2: string[] = [];
    const limit2Chain = makeStubChain({
      currentEpoch: 50,
      overrides: {
        async listOwnerLeases({ owner: o, blobIds }) {
          touchedLimit2.push(o);
          const idx = threeOwners.indexOf(o);
          if (idx === 2) throw new Error('unexpected scan of owner C beyond accountLimit=2');
          // Owner A is slower than Owner B so Owner B finishes while Owner A is still in flight.
          await new Promise((r) => setTimeout(r, idx === 0 ? 40 : 5));
          const bid = blobIds?.[0] ?? `three-blob-${idx}`;
          return {
            leasesByBlobId: new Map([[bid, { blobId: bid, objectId: `0x3obj${idx}`, storageEndEpoch: 52 }]]),
            currentEpoch: 50,
          };
        },
      },
    });
    const limit2Res = await scanEligibleAccounts({
      db: makeStubDb(threeRows),
      chain: limit2Chain,
      accountLimit: 2,
      renewalEpochs: 5,
      maxEndEpoch: null,
      optOutOwners: new Set(),
    });
    assert.deepEqual(limit2Res.accountCohorts.map((c) => c.owner), [threeOwners[0], threeOwners[1]]);
    assert.deepEqual(touchedLimit2, [threeOwners[0], threeOwners[1]]);

    const touchedLimit1: string[] = [];
    const limit1Chain = makeStubChain({
      currentEpoch: 50,
      overrides: {
        async listOwnerLeases({ owner: o, blobIds }) {
          touchedLimit1.push(o);
          const idx = threeOwners.indexOf(o);
          if (idx > 0) throw new Error('unexpected scan of owner B beyond accountLimit=1');
          const bid = blobIds?.[0] ?? 'three-blob-0';
          return {
            leasesByBlobId: new Map([[bid, { blobId: bid, objectId: '0x1obj0', storageEndEpoch: 52 }]]),
            currentEpoch: 50,
          };
        },
      },
    });
    const limit1Res = await scanEligibleAccounts({
      db: makeStubDb(threeRows),
      chain: limit1Chain,
      accountLimit: 1,
      renewalEpochs: 5,
      maxEndEpoch: null,
      optOutOwners: new Set(),
    });
    assert.deepEqual(limit1Res.accountCohorts.map((c) => c.owner), [threeOwners[0]]);
    assert.deepEqual(touchedLimit1, [threeOwners[0]]);

    // Deferred per-task error surfacing: fast failure on B never aborts slow healthy A and preserves B's root-cause error.
    let ownerACompleted = false;
    const deferredErrChain = makeStubChain({
      currentEpoch: 50,
      overrides: {
        async listOwnerLeases({ owner: o, blobIds, signal }) {
          const idx = threeOwners.indexOf(o);
          if (idx === 1) {
            await new Promise((r) => setTimeout(r, 5));
            throw new Error('root-cause RPC failure on owner B');
          }
          await new Promise((r) => setTimeout(r, 40));
          assert.equal(signal?.aborted ?? false, false, 'Owner A must not be aborted by sibling owner B failure');
          ownerACompleted = true;
          const bid = blobIds?.[0] ?? `three-blob-${idx}`;
          return {
            leasesByBlobId: new Map([[bid, { blobId: bid, objectId: `0xobj${idx}`, storageEndEpoch: 52 }]]),
            currentEpoch: 50,
          };
        },
      },
    });
    await assert.rejects(
      scanEligibleAccounts({
        db: makeStubDb(threeRows),
        chain: deferredErrChain,
        accountLimit: 2,
        renewalEpochs: 5,
        maxEndEpoch: null,
        optOutOwners: new Set(),
      }),
      /root-cause RPC failure on owner B/,
    );
    assert.equal(ownerACompleted, true);

    // Pre-aborted signal (and abort during getSystemState) must issue ZERO Postgres/chain lease calls.
    let preAbortDbCalls = 0;
    let preAbortLeaseCalls = 0;
    const preAbortedAc = new AbortController();
    preAbortedAc.abort(new Error('already aborted'));
    const guardedDb = makeStubDb(threeRows, new Set(), {
      async fetchCandidateOwners() {
        preAbortDbCalls += 1;
        return threeOwners;
      },
      async fetchCandidateBatch() {
        preAbortDbCalls += 1;
        return threeRows;
      },
    });
    const guardedChain = makeStubChain({
      currentEpoch: 50,
      overrides: {
        async listOwnerLeases() {
          preAbortLeaseCalls += 1;
          return { leasesByBlobId: new Map(), currentEpoch: 50 };
        },
      },
    });
    const preAbortRes = await scanEligibleAccounts({
      db: guardedDb,
      chain: guardedChain,
      accountLimit: 2,
      renewalEpochs: 5,
      maxEndEpoch: null,
      optOutOwners: new Set(),
      signal: preAbortedAc.signal,
    });
    assert.equal(preAbortRes.accountCohorts.length, 0);
    assert.equal(preAbortDbCalls, 0);
    assert.equal(preAbortLeaseCalls, 0);

    const midSysAc = new AbortController();
    const midSysChain = makeStubChain({
      currentEpoch: 50,
      overrides: {
        async getSystemState() {
          midSysAc.abort(new Error('aborted during getSystemState'));
          return { epoch: 50, numShards: 1000 };
        },
        async listOwnerLeases() {
          preAbortLeaseCalls += 1;
          return { leasesByBlobId: new Map(), currentEpoch: 50 };
        },
      },
    });
    const midSysRes = await scanEligibleAccounts({
      db: guardedDb,
      chain: midSysChain,
      accountLimit: 2,
      renewalEpochs: 5,
      maxEndEpoch: null,
      optOutOwners: new Set(),
      signal: midSysAc.signal,
    });
    assert.equal(midSysRes.accountCohorts.length, 0);
    assert.equal(preAbortDbCalls, 0);
    assert.equal(preAbortLeaseCalls, 0);
  });

  it('prepareLiveCohort runs concurrently, aborts siblings fast on worker failure, and returns cleanly on SIGINT abort', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-scale-prep-'));
    const store = new RenewalStore(dir);
    try {
      const owner = normalizeSuiAddress('0x33');
      const writers = [makeWriter('w1'), makeWriter('w2'), makeWriter('w3'), makeWriter('w4')];
      store.createOrResumeRun({
        runId: 'scale-1',
        network: 'testnet',
        renewalEpochs: 5,
        maxEndEpoch: 60,
        targetCount: 12,
        writersFingerprint: writersFingerprint(writers),
        writers,
      });

      const rows: VectorCandidateRow[] = Array.from({ length: 12 }, (_, i) => ({
        id: `v-${String(i).padStart(2, '0')}`,
        owner,
        namespace: 'default',
        blob_id: `blob-${i}`,
        end_epoch: 52,
        blob_size_bytes: 1000 + i * 50,
      }));
      const leases = new Map(
        rows.map((r, i) => [
          r.blob_id,
          { objectId: normalizeSuiAddress(`0x${(i + 10).toString(16)}`), storageEndEpoch: 52 },
        ]),
      );

      // 1. Concurrent prepare with bounded concurrency + phase timing summary.
      let inFlight = 0;
      let maxInFlight = 0;
      const chain = makeStubChain({ currentEpoch: 50, leases });
      const res = await prepareLiveCohort({
        db: makeStubDb(rows),
        chain,
        store,
        runId: 'scale-1',
        runDir: path.join(dir, 'runs', 'scale-1'),
        limit: 12,
        renewalEpochs: 5,
        maxEndEpoch: 60,
        optOutOwners: new Set(),
        writers,
        prepareConcurrency: 4,
        retryOptions: {
          fetchImpl: async () => {
            inFlight += 1;
            maxInFlight = Math.max(maxInFlight, inFlight);
            await new Promise((r) => setTimeout(r, 15));
            inFlight -= 1;
            return new Response(new Uint8Array(64).fill(7), { status: 200 });
          },
        },
      });
      assert.equal(res.totalSeeded, 12);
      assert.ok(maxInFlight >= 2 && maxInFlight <= 4, `expected bounded concurrency 2..4, observed ${maxInFlight}`);

      // 2. Sibling abort on worker error: slow sibling must see its fetch signal aborted immediately.
      store.createOrResumeRun({
        runId: 'scale-abort-sibling',
        network: 'testnet',
        renewalEpochs: 5,
        maxEndEpoch: 60,
        targetCount: 4,
        writersFingerprint: writersFingerprint(writers),
        writers,
      });
      let siblingAborted = false;
      const t0 = Date.now();
      await assert.rejects(
        () =>
          prepareLiveCohort({
            db: makeStubDb(rows.slice(0, 4)),
            chain,
            store,
            runId: 'scale-abort-sibling',
            runDir: path.join(dir, 'runs', 'scale-abort-sibling'),
            limit: 4,
            renewalEpochs: 5,
            maxEndEpoch: 60,
            optOutOwners: new Set(),
            writers,
            prepareConcurrency: 4,
            retryOptions: {
              maxAttempts: 1,
              baseDelayMs: 1,
              fetchImpl: async (url, init) => {
                if (String(url).endsWith('/blob-0')) {
                  return new Response('boom', { status: 503 });
                }
                return new Promise<Response>((_, reject) => {
                  init?.signal?.addEventListener('abort', () => {
                    siblingAborted = true;
                    reject(new Error('sibling aborted'));
                  });
                });
              },
            },
          }),
        TransientExhaustedError,
      );
      assert.equal(siblingAborted, true, 'worker error must immediately abort sibling in-flight fetches');
      assert.ok(Date.now() - t0 < 2_000, 'prepareLiveCohort must fail fast without waiting on sibling timeout');
      assert.equal(store.countRunMemories('scale-abort-sibling'), 0);

      // 3. External SIGINT abort returns cleanly with accurate newlySeeded count (not fatal throw).
      store.createOrResumeRun({
        runId: 'scale-sigint',
        network: 'testnet',
        renewalEpochs: 5,
        maxEndEpoch: 60,
        targetCount: 4,
        writersFingerprint: writersFingerprint(writers),
        writers,
      });
      const sigintAc = new AbortController();
      const events: string[] = [];
      const interrupted = await prepareLiveCohort({
        db: makeStubDb(rows.slice(0, 4)),
        chain,
        store,
        runId: 'scale-sigint',
        runDir: path.join(dir, 'runs', 'scale-sigint'),
        limit: 4,
        renewalEpochs: 5,
        maxEndEpoch: 60,
        optOutOwners: new Set(),
        writers,
        prepareConcurrency: 1,
        signal: sigintAc.signal,
        onMetric: (ev) => events.push(ev),
        retryOptions: {
          fetchImpl: async (url) => {
            if (String(url).endsWith('/blob-1')) {
              sigintAc.abort(new Error('Interrupted by SIGINT'));
              throw new Error('aborted');
            }
            return new Response(new Uint8Array(32).fill(3), { status: 200 });
          },
        },
      });
      assert.equal(interrupted.newlySeeded, 1, 'SIGINT must return exact seeded count instead of throwing');
      assert.equal(interrupted.totalSeeded, 1);
      assert.ok(events.includes('prepare_interrupted'));
      assert.ok(!events.includes('prepare_complete'));
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('batched verifyRun audits >50 migrated memories in 50-object chunks, handles deleted blobs & mismatches, records verify timing once, and throws on abort', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-batch-verify-'));
    const store = new RenewalStore(dir);
    try {
      const net = resolveNetworkConfig('testnet');
      const owner = normalizeSuiAddress('0x44');
      const writers = [makeWriter('w1'), makeWriter('w2')];
      const runDir = path.join(dir, 'runs', 'batch-65');
      store.createOrResumeRun({
        runId: 'batch-65',
        network: 'testnet',
        renewalEpochs: 5,
        maxEndEpoch: 60,
        targetCount: 65,
        writersFingerprint: writersFingerprint(writers),
        writers,
      });

      const total = 65;
      const dbRows: Array<{
        id: string;
        owner: string;
        blob_id: string;
        namespace: string;
        end_epoch: number | null;
        expires_at: string | null;
        created_at: string;
      }> = [];
      const newObjMap = new Map<string, any>();
      const metaMap = new Map<string, Record<string, string>>();
      const deletedIdx = 64; // Last memory is concurrently deleted in DB + tombstoned + deleted on-chain.

      for (let i = 0; i < total; i++) {
        const vid = `v-${String(i).padStart(3, '0')}`;
        const blobId = `blob-${i}`;
        const oldObj = normalizeSuiAddress(`0x1${String(i + 1).padStart(4, '0')}`);
        const newObj = normalizeSuiAddress(`0x2${String(i + 1).padStart(4, '0')}`);
        const expectedMeta = { memwal_namespace: 'default', idx: String(i) };
        store.seedMemory({
          runId: 'batch-65',
          seq: i + 1,
          owner,
          blobId,
          vectorEntryIds: [vid],
          namespace: 'default',
          sourceObjectId: oldObj,
          sourceEndEpoch: 52,
          ciphertextSha256: 'ab'.repeat(32),
          ciphertextBytes: 128,
          sourceMetadata: expectedMeta,
          writerAddress: writers[i % 2].fundingAddress,
        });
        store.markMemoryMigrated({
          runId: 'batch-65',
          owner,
          blobId,
          newObjectId: newObj,
          newEndEpoch: 57,
          registerDigest: `reg-${i}`,
          certifyDigest: `cert-${i}`,
          registerGasMist: '1000',
          certifyGasMist: '1000',
          suiTipMist: '500',
          walCostFrost: '2000',
        });

        if (i !== deletedIdx) {
          dbRows.push({
            id: vid,
            owner,
            blob_id: blobId,
            namespace: 'default',
            end_epoch: 57,
            expires_at: '2027-01-01T00:00:00.000Z',
            created_at: '2026-12-01T00:00:00.000Z',
          });
          newObjMap.set(newObj, {
            objectId: newObj,
            type: `${net.walrusPackageId}::blob::Blob`,
            owner: { AddressOwner: owner },
            json: {
              blob_id: blobId,
              size: '128',
              deletable: true,
              certified_epoch: 50,
              storage: { end_epoch: 57 },
            },
          });
          metaMap.set(newObj, expectedMeta);
        } else {
          newObjMap.set(newObj, Object.assign(new Error('Object not found'), { code: 'NOT_FOUND' }));
        }
      }

      const objBatchSizes: number[] = [];
      const metaBatchSizes: number[] = [];
      const chain = makeStubChain({
        network: 'testnet',
        currentEpoch: 50,
        overrides: {
          async getObjectsBatch(objectIds) {
            objBatchSizes.push(objectIds.length);
            return new Map(objectIds.map((id) => [id, newObjMap.get(id)]));
          },
          async fetchBlobMetadataBatch(objectIds) {
            metaBatchSizes.push(objectIds.length);
            return new Map(objectIds.map((id) => [id, metaMap.get(id) ?? {}]));
          },
        },
      });
      const db = makeStubDb([], new Set(), {
        async fetchEntriesByIds() {
          return dbRows;
        },
        async fetchTombstoneIds(ids) {
          return new Set(ids.filter((id) => id === `v-${String(deletedIdx).padStart(3, '0')}`));
        },
      });

      const report = await verifyRun({
        db,
        chain,
        store,
        runId: 'batch-65',
        runDir,
        chainAuditConcurrency: 8,
        recordTiming: true,
      });
      assert.equal(report.passed, true);
      assert.equal(report.dbAudit.checkedVectorEntries, 65);
      assert.equal(report.dbAudit.concurrentDeletesTolerated, 1);
      assert.equal(report.chainAudit.checkedBlobs, 65);
      assert.equal(report.chainAudit.deletedBlobsTolerated, 1);
      assert.deepEqual(objBatchSizes.sort((a, b) => b - a), [50, 15], '65 blobs must batch as [50, 15]');
      assert.deepEqual(metaBatchSizes.sort((a, b) => b - a), [50, 14], 'deleted blob skipped before metadata batch');
      assert.equal(report.performance.segments.filter((s) => s.phase === 'verify').length, 1);
      const written = JSON.parse(await readFile(path.join(runDir, 'report.json'), 'utf8'));
      assert.equal(written.performance.segments.length, 1);

      // Metadata mismatch must fail batched verify cleanly.
      const tamperedObj = normalizeSuiAddress('0x20001');
      metaMap.set(tamperedObj, { memwal_namespace: 'wrong' });
      const failedReport = await verifyRun({ db, chain, store, runId: 'batch-65', runDir });
      assert.equal(failedReport.passed, false);
      assert.equal(failedReport.chainAudit.failures.length, 1);
      assert.match(failedReport.chainAudit.failures[0].error, /metadata does not match/);

      // Aborted signal must throw SystemicRunError instead of writing truncated report.
      const ac = new AbortController();
      ac.abort(new Error('cancelled'));
      await assert.rejects(
        () => verifyRun({ db, chain, store, runId: 'batch-65', runDir, signal: ac.signal }),
        SystemicRunError,
      );
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('supports CLI scale concurrency flags, --relayer-url, and --sui-graphql-url without sidecar flags', () => {
    const parsed = parseCliArgs([
      'run',
      '--network',
      'testnet',
      '--count',
      '10000',
      '--workers',
      '32',
      '--chain-concurrency',
      '16',
      '--metadata-threads',
      '12',
      '--verify-concurrency',
      '16',
      '--relayer-url',
      'https://relayer.dev.memwal.ai',
      '--sui-graphql-url',
      'https://graphql.testnet.sui.io/graphql',
      '--execute',
    ]);
    assert.equal(parsed.workers, 32);
    assert.equal(parsed.chainConcurrency, 16);
    assert.equal(parsed.metadataThreads, 12);
    assert.equal(parsed.verifyConcurrency, 16);
    assert.equal(parsed.relayerUrl, 'https://relayer.dev.memwal.ai');
    assert.equal(parsed.suiGraphqlUrl, 'https://graphql.testnet.sui.io/graphql');

    assert.throws(
      () => parseCliArgs(['plan', '--lease-source', 'sidecar']),
      /Unknown option '--lease-source'/,
    );

    // MetadataWorkerPool cap parity with CLI --metadata-threads 1..16.
    const pool16 = new MetadataWorkerPool(16);
    assert.equal(pool16.threads, 16);
    assert.throws(() => new MetadataWorkerPool(17), /between 1 and 16/);

    // Env-var fallback precedence: CLI flag wins over env var; env var fills omitted CLI flag.
    const fromEnv = resolveNetworkOverridesFromEnv(
      {},
      {
        MEMWAL_SERVER_URL: 'https://relayer.dev.memwal.ai',
        SUI_GRPC_URL: 'https://grpc.testnet.example.com',
        SUI_GRAPHQL_URL: 'https://gql.testnet.example.com',
        WALRUS_RELAY_URL: 'https://relay.testnet.example.com',
        WALRUS_AGGREGATOR_URL: 'https://agg.testnet.example.com',
      },
    );
    assert.equal(fromEnv.relayerUrl, 'https://relayer.dev.memwal.ai');
    assert.equal(fromEnv.suiGrpcUrl, 'https://grpc.testnet.example.com');
    assert.equal(fromEnv.suiGraphqlUrl, 'https://gql.testnet.example.com');
    assert.equal(fromEnv.relayUrl, 'https://relay.testnet.example.com');
    assert.equal(fromEnv.walrusAggregatorUrl, 'https://agg.testnet.example.com');

    const cliWins = resolveNetworkOverridesFromEnv(
      {
        relayerUrl: 'http://127.0.0.1:8000',
        suiGrpcUrl: 'https://cli-grpc.testnet.example.com',
      },
      {
        MEMWAL_SERVER_URL: 'https://relayer.dev.memwal.ai',
        SUI_GRPC_URL: 'https://env-grpc.testnet.example.com',
      },
    );
    assert.equal(cliWins.relayerUrl, 'http://127.0.0.1:8000');
    assert.equal(cliWins.suiGrpcUrl, 'https://cli-grpc.testnet.example.com');
  });

  it('LiveChainClient enforces executeTransaction rate-limit-only retries, invalidates balanceCache post-spend, and guards in-flight cache races', async () => {
    const net = resolveNetworkConfig('testnet');
    const client = new LiveChainClient(net, globalThis.fetch, 60_000, 10_000, 60_000);
    const owner = normalizeSuiAddress('0x77');

    // 1. In-flight generation guard: invalidation while getBalance is in-flight prevents stale write-back.
    let resolveSlowBal!: (v: any) => void;
    let balCalls = 0;
    let execCalls = 0;
    let execMode: 'rate_limit_then_ok' | 'timeout' | 'http_503' = 'rate_limit_then_ok';

    (client.sui as any).core = {
      getBalance: async () => {
        balCalls += 1;
        if (balCalls === 1) {
          return new Promise((resolve) => {
            resolveSlowBal = resolve;
          });
        }
        return { balance: { balance: String(200 + balCalls), coinBalance: '0', addressBalance: String(200 + balCalls) } };
      },
      listCoins: async () => ({ objects: [], hasNextPage: false, cursor: null }),
      getObjects: async () => ({ objects: [] }),
      getCurrentSystemState: async () => ({ systemState: { epoch: '10', referenceGasPrice: '1000' } }),
      executeTransaction: async () => {
        execCalls += 1;
        if (execMode === 'rate_limit_then_ok') {
          if (execCalls === 1) {
            throw Object.assign(new Error(''), { code: 'RESOURCE_EXHAUSTED' });
          }
          if (execCalls === 2) {
            throw new Error('HTTP 429 Too Many Requests');
          }
          return { Transaction: { status: { success: true } } };
        }
        if (execMode === 'timeout') {
          const err = new Error('timed out');
          err.name = 'TimeoutError';
          throw err;
        }
        throw new Error('HTTP 503 Service Unavailable');
      },
    };
    (client as any).installResilientCoreReadWrappers();

    const slowPromise = client.getAddressBalance(owner, SUI_COIN_TYPE);
    await new Promise((r) => setTimeout(r, 10));
    client.invalidateBalanceCache(owner);
    resolveSlowBal({ balance: { balance: '999', coinBalance: '0', addressBalance: '999' } });
    assert.equal(await slowPromise, 999n);
    // Next read MUST NOT see stale 999n written back by pre-invalidation RPC!
    assert.equal(await client.getAddressBalance(owner, SUI_COIN_TYPE), 202n);
    assert.equal(balCalls, 2);
    // Cached hit within TTL:
    assert.equal(await client.getAddressBalance(owner, SUI_COIN_TYPE), 202n);
    assert.equal(balCalls, 2);

    // 2. executeTransaction retries RESOURCE_EXHAUSTED + HTTP 429 and invalidates sender's balanceCache.
    const execRes = await client.executeTransaction(new Uint8Array([1]), 'sig', owner);
    assert.equal(execRes.Transaction.status.success, true);
    assert.equal(execCalls, 3, 'executeTransaction must retry RESOURCE_EXHAUSTED and HTTP 429');
    assert.equal(
      await client.getAddressBalance(owner, SUI_COIN_TYPE),
      203n,
      'executeTransaction must invalidate sender balanceCache post-spend',
    );

    // 3. executeTransaction MUST NOT retry TimeoutError or HTTP 503 (ambiguous submission).
    execCalls = 0;
    execMode = 'timeout';
    await assert.rejects(() => client.executeTransaction(new Uint8Array([1]), 'sig', owner), /timed out/);
    assert.equal(execCalls, 1, 'TimeoutError must not be retried by executeTransaction');

    execCalls = 0;
    execMode = 'http_503';
    await assert.rejects(() => client.executeTransaction(new Uint8Array([1]), 'sig', owner), /503/);
    assert.equal(execCalls, 1, 'HTTP 503 must not be retried by executeTransaction');

    // 4. Error classification: cause unwrapping, tightened 429, and cleanError numeric code formatting.
    const wrappedRateLimit = new Error('Simulation failed', {
      cause: Object.assign(new Error(''), { code: 'RESOURCE_EXHAUSTED' }),
    });
    assert.equal(isDefaultRetryableError(wrappedRateLimit), true);
    assert.equal(isRateLimitError(wrappedRateLimit), true);
    assert.equal(isRateLimitError(new Error('Object 0x429 failed')), false, 'bare 429 must not match');
    assert.equal(isRateLimitError(new Error('status=429 rate limited')), true);
    assert.match(cleanError(Object.assign(new Error('failed at step 8'), { code: 8 })), /\[code=8\]/);
    assert.equal(isDefaultRetryableError(new TransientExhaustedError('RESOURCE_EXHAUSTED')), false);

    // 5. AddressBalanceLedger invalidates stale-low cache and retries once before failing.
    let staleBal = 10_000_000n;
    let invalidations = 0;
    const ledger = new AddressBalanceLedger(new Set([owner]), {
      async getAddressBalance() {
        return staleBal;
      },
      invalidateBalanceCache() {
        invalidations += 1;
        staleBal = 50_000_000n;
      },
    });
    const release = await ledger.reserveForTransaction({
      sender: owner,
      gasData: { owner, payment: [], budget: '20000000' },
      inputs: [],
    });
    assert.equal(invalidations, 1, 'ledger must invalidate stale-low balance and re-read once');
    release();

    // 6. Per-key generation isolation: invalidating writer B must NOT discard writer A's concurrent cache fill.
    const writerA = normalizeSuiAddress('0x78');
    const writerB = normalizeSuiAddress('0x79');
    let balCallsA = 0;
    let resolveA!: (v: any) => void;
    const prevGetBal = (client.sui as any).core.getBalance;
    (client.sui as any).core.getBalance = async (opts: { owner: string; coinType?: string }) => {
      if (normalizeSuiAddress(opts.owner) === writerA) {
        balCallsA += 1;
        if (balCallsA === 1) {
          return new Promise((r) => {
            resolveA = r;
          });
        }
        return { balance: { balance: '888', coinBalance: '0', addressBalance: '888' } };
      }
      return prevGetBal(opts);
    };
    (client as any).installResilientCoreReadWrappers();
    const pendingA = client.getAddressBalance(writerA, SUI_COIN_TYPE);
    await new Promise((r) => setTimeout(r, 10));
    client.invalidateBalanceCache(writerB);
    resolveA({ balance: { balance: '777', coinBalance: '0', addressBalance: '777' } });
    assert.equal(await pendingA, 777n);
    assert.equal(
      await client.getAddressBalance(writerA, SUI_COIN_TYPE),
      777n,
      'invalidating writer B must preserve writer A cache fill',
    );
    assert.equal(balCallsA, 1);
  });

  it('LiveChainClient.getObject and fetchBlobMetadata retry per-item BatchGetObjects transient errors on native SuiGrpcClient without amplifying transport exhaustion', async () => {
    const net = resolveNetworkConfig('testnet');
    const client = new LiveChainClient(net, globalThis.fetch, 60_000, 2_000, 60_000, 2);
    const dfContent = makeMetadataDfContent([['memwal_namespace', 'ok']]);
    const targetId = normalizeSuiAddress('0xcc01');

    let objCalls = 0;
    let dfCalls = 0;
    let inFlight = 0;
    let maxInFlight = 0;

    // Keep native CoreClient.getObject / getDynamicField delegation into core.getObjects,
    // replacing ONLY the underlying core.getObjects transport leaf.
    const origCore = client.sui.core as any;
    origCore.getObjects = async ({ objectIds, include }: { objectIds: string[]; include?: any }) => {
      inFlight += 1;
      maxInFlight = Math.max(maxInFlight, inFlight);
      await new Promise((r) => setTimeout(r, 10));
      inFlight -= 1;
      if (include?.content) {
        dfCalls += 1;
        if (dfCalls === 1) {
          return {
            objects: [Object.assign(new Error('per-item rate limit'), { code: 'RESOURCE_EXHAUSTED' })],
          };
        }
        return {
          objects: [
            {
              objectId: objectIds[0],
              type: `0x2::dynamic_field::Field<vector<u8>, ${net.walrusPackageId}::metadata::Metadata>`,
              content: dfContent,
            },
          ],
        };
      }
      objCalls += 1;
      if (objectIds[0] === normalizeSuiAddress('0xdead')) {
        throw new TransientExhaustedError('transport retries already exhausted');
      }
      if (objCalls === 1 && objectIds[0] === targetId) {
        // Real SuiGrpcClient returns per-item gRPC errors inside res.objects[]!
        return {
          objects: [Object.assign(new Error('per-item unavailable'), { code: 'UNAVAILABLE' })],
        };
      }
      return {
        objects: objectIds.map((id) => ({
          objectId: id,
          type: `${net.walrusPackageId}::blob::Blob`,
          json: { size: '100', deletable: true, certified_epoch: 1, storage: { end_epoch: 5 } },
        })),
      };
    };
    (client as any).installResilientCoreReadWrappers();

    // 1. Native getObject recovers from per-item BatchGetObjects UNAVAILABLE error on retry.
    const obj = await client.getObject(targetId);
    assert.equal(obj.objectId, targetId);
    assert.equal(objCalls, 2, 'native getObject must retry per-item transient error');

    // 2. Native fetchBlobMetadata recovers from per-item BatchGetObjects RESOURCE_EXHAUSTED error on retry.
    const meta = await client.fetchBlobMetadata(targetId);
    assert.deepEqual(meta, { memwal_namespace: 'ok' });
    assert.equal(dfCalls, 2, 'native fetchBlobMetadata must retry per-item transient error');

    // 3. Transport-level TransientExhaustedError is NEVER amplified by outer withBackoffRetry.
    const beforeExhaust = objCalls;
    await assert.rejects(() => client.getObject(normalizeSuiAddress('0xdead')), TransientExhaustedError);
    assert.equal(objCalls - beforeExhaust, 1, 'TransientExhaustedError must not retry again');

    // 4. Concurrent getObject calls still never deadlock rpcReadSem.
    const ids = Array.from({ length: 8 }, (_, i) => normalizeSuiAddress(`0x${(i + 1).toString(16)}`));
    const results = await Promise.all(ids.map((id) => client.getObject(id)));
    assert.equal(results.length, 8);
    assert.ok(maxInFlight <= 2, `expected leaf RPC concurrency <= 2, observed ${maxInFlight}`);
  });

  it('LiveChainClient.getObjectsBatch and fetchBlobMetadataBatch chunk >50 IDs, retry transient per-item errors, and throw on abort', async () => {
    const net = resolveNetworkConfig('testnet');
    const client = new LiveChainClient(net, globalThis.fetch, 60_000, 10_000, 60_000, 4);
    const dfContent = makeMetadataDfContent([
      ['memwal_owner', '0x1'],
      ['memwal_namespace', 'ns'],
    ]);

    const ids = Array.from({ length: 65 }, (_, i) =>
      normalizeSuiAddress(`0xaa${String(i + 1).padStart(4, '0')}`),
    );
    const transientId = ids[3];
    const notFoundId = ids[5];

    const objCallSizes: number[] = [];
    const metaCallSizes: number[] = [];
    let transientObjAttempts = 0;

    (client.sui as any).core = {
      getBalance: async () => ({ balance: { balance: '0', coinBalance: '0', addressBalance: '0' } }),
      listCoins: async () => ({ objects: [], hasNextPage: false, cursor: null }),
      getObjects: async ({ objectIds, include }: { objectIds: string[]; include?: any }) => {
        if (include?.content) {
          metaCallSizes.push(objectIds.length);
          return {
            objects: objectIds.map((id, idx) =>
              idx === 0 && objectIds.length === 50
                ? Object.assign(new Error('Object not found'), { code: 'NOT_FOUND' })
                : { objectId: id, content: dfContent },
            ),
          };
        }
        objCallSizes.push(objectIds.length);
        return {
          objects: objectIds.map((id) => {
            if (id === notFoundId) {
              return Object.assign(new Error('Object not found'), { code: 'NOT_FOUND' });
            }
            if (id === transientId && transientObjAttempts === 0) {
              transientObjAttempts += 1;
              return Object.assign(new Error('rate limited'), { code: 'RESOURCE_EXHAUSTED' });
            }
            return { objectId: id, json: { size: '42' } };
          }),
        };
      },
      getCurrentSystemState: async () => ({ systemState: { epoch: '10', referenceGasPrice: '1000' } }),
    };
    (client as any).installResilientCoreReadWrappers();

    const objs = await client.getObjectsBatch(ids);
    assert.deepEqual(objCallSizes, [50, 1, 15], 'must chunk 50 + retry only the 1 transient ID + chunk 15');
    assert.equal((objs.get(transientId) as any).json.size, '42', 'transient per-item error must recover');
    assert.ok(objs.get(notFoundId) instanceof Error, 'NOT_FOUND must not retry');
    assert.equal((objs.get(ids[64]) as any).json.size, '42');

    const metas = await client.fetchBlobMetadataBatch(ids);
    assert.deepEqual(metaCallSizes, [50, 15], '65 metadata DFs must chunk as [50, 15]');
    assert.deepEqual(metas.get(ids[0]), {});
    assert.deepEqual(metas.get(ids[1]), { memwal_owner: '0x1', memwal_namespace: 'ns' });
    assert.deepEqual(metas.get(ids[64]), { memwal_owner: '0x1', memwal_namespace: 'ns' });

    const ac = new AbortController();
    ac.abort(new Error('batch aborted'));
    await assert.rejects(() => client.getObjectsBatch(ids, { signal: ac.signal }), /batch aborted/);
    await assert.rejects(() => client.fetchBlobMetadataBatch(ids, { signal: ac.signal }), /batch aborted/);
  });

  it('submitTx constructs a fresh Transaction per retry on SimulationError(cause=RESOURCE_EXHAUSTED) and refreshes epoch on TransactionExpired', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-txbuild-retry-'));
    const store = new RenewalStore(dir);
    try {
      const owner = normalizeSuiAddress('0x88');
      const w1 = makeSigner('w1');
      const w2 = makeSigner('w2');
      const writers = [w1.spec, w2.spec];
      const runDir = path.join(dir, 'runs', 'tx-retry');
      store.createOrResumeRun({
        runId: 'tx-retry',
        network: 'testnet',
        renewalEpochs: 5,
        maxEndEpoch: 60,
        targetCount: 1,
        writersFingerprint: writersFingerprint(writers),
        writers,
      });

      const cipher = new Uint8Array(64).fill(9);
      const cipherSha = createHash('sha256').update(cipher).digest('hex');
      const oldObj = normalizeSuiAddress('0x5001');
      const newObj = normalizeSuiAddress('0x5002');
      store.seedMemory({
        runId: 'tx-retry',
        seq: 1,
        owner,
        blobId: 'blob-retry',
        vectorEntryIds: ['v-1'],
        namespace: 'default',
        sourceObjectId: oldObj,
        sourceEndEpoch: 52,
        ciphertextSha256: cipherSha,
        ciphertextBytes: cipher.length,
        sourceMetadata: { memwal_namespace: 'default' },
        writerAddress: w1.spec.fundingAddress,
      });

      let regBuildCalls = 0;
      let suiEpoch = 100n;
      let invalidations = 0;
      let seenExpirations: string[] = [];
      let executedSenders: Array<string | undefined> = [];

      const suiClient = makeOfflineResolveSuiClient(new Map(), {
        onBuild(txData, buildOpts) {
          if (buildOpts.onlyTransactionKind) return;
          const minEp = txData.expiration?.ValidDuring?.minEpoch;
          if (minEp) seenExpirations.push(String(minEp));
          if (regBuildCalls === 1) {
            throw new Error('SimulationError: transport failed', {
              cause: Object.assign(new Error(''), { code: 'RESOURCE_EXHAUSTED' }),
            });
          }
          if (regBuildCalls === 2) {
            throw new Error('SimulationError: TransactionExpired at epoch boundary');
          }
        },
      });

      const net = resolveNetworkConfig('testnet');
      const chain = makeStubChain({
        network: 'testnet',
        currentEpoch: 50,
        overrides: {
          sui: suiClient as any,
          invalidateWalrusClient() {
            invalidations += 1;
            suiEpoch = 101n;
          },
          async getCurrentSuiEpoch() {
            return suiEpoch;
          },
          getWalrusClient() {
            return {
              sendUploadRelayTip: () => () => {},
              registerBlob: () => (tx: Transaction) => {
                regBuildCalls += 1;
                return tx.object(oldObj);
              },
              writeBlobToUploadRelay: async ({ blobId }: { blobId: string }) => ({
                blobId,
                certificate: {
                  signers: [0],
                  serializedMessage: new Uint8Array([1, 2, 3]),
                  signature: new Uint8Array([4, 5, 6]),
                },
              }),
              certifyBlobTransaction: () => new Transaction(),
            } as any;
          },
          async getObject(objectId) {
            const isNew = objectId === newObj;
            return {
              objectId,
              type: `${net.walrusPackageId}::blob::Blob`,
              owner: { AddressOwner: owner },
              json: {
                blob_id: 'blob-retry',
                size: String(cipher.length),
                deletable: true,
                certified_epoch: 50,
                storage: { end_epoch: isNew ? 56 : 52 },
              },
            };
          },
          async executeTransaction(_bytes, _sig, sender) {
            executedSenders.push(sender);
            const isReg = executedSenders.length === 1;
            return {
              Transaction: {
                status: { success: true },
                effects: {
                  status: { success: true },
                  gasUsed: { computationCost: '100', storageCost: '50', storageRebate: '10' },
                  changedObjects: isReg
                    ? [{ objectId: newObj, idOperation: 'Created', outputState: 'ObjectWrite' }]
                    : [],
                },
                objectTypes: isReg ? { [newObj]: `${net.walrusPackageId}::blob::Blob` } : {},
              },
            };
          },
          async waitForTransaction() {
            const isReg = executedSenders.length === 1;
            return {
              Transaction: {
                status: { success: true },
                effects: {
                  status: { success: true },
                  gasUsed: { computationCost: '100', storageCost: '50', storageRebate: '10' },
                  changedObjects: isReg
                    ? [{ objectId: newObj, idOperation: 'Created', outputState: 'ObjectWrite' }]
                    : [],
                },
                objectTypes: isReg ? { [newObj]: `${net.walrusPackageId}::blob::Blob` } : {},
              },
            };
          },
        },
      });

      const db = makeStubDb([], new Set(), {
        async updateRenewedEntries({ vectorEntryIds }) {
          return { updatedIds: vectorEntryIds, missingIds: [], mismatchedIds: [] };
        },
      });
      const signers = new Map([
        [w1.spec.fundingAddress, w1.signer],
        [w2.spec.fundingAddress, w2.signer],
      ]);
      const ledger = new AddressBalanceLedger(new Set(writers.map((w) => w.fundingAddress)), chain);

      const summary = await migrateCohort({
        db,
        chain,
        store,
        metadataPool: makeStubMetadataPool(),
        signers,
        ledger,
        runId: 'tx-retry',
        runDir,
        renewalEpochs: 5,
        workers: 1,
        chainConcurrency: 1,
        execute: true,
        retryOptions: {
          fetchImpl: async () => new Response(cipher, { status: 200 }),
        },
      });

      assert.equal(summary.migrated, 1);
      assert.equal(summary.stoppedBySystemicError, null);
      assert.equal(
        regBuildCalls,
        3,
        'registerBlob must construct a fresh Transaction on RESOURCE_EXHAUSTED retry AND TransactionExpired rebuild',
      );
      assert.equal(invalidations, 1, 'TransactionExpired must invalidate cached Walrus/Sui epoch state');
      assert.deepEqual(
        seenExpirations.slice(0, 3),
        ['100', '100', '101'],
        'expiration must refresh from stale epoch 100 to fresh epoch 101 after TransactionExpired',
      );
      assert.deepEqual(
        executedSenders,
        [w1.spec.fundingAddress, w1.spec.fundingAddress],
        'submitTx must pass sender to executeTransaction for post-spend balanceCache invalidation',
      );
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });
});
