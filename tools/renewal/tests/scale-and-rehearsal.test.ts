import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { bcs } from '@mysten/sui/bcs';
import { SUI_ADDRESS_LENGTH, normalizeSuiAddress } from '@mysten/sui/utils';
import { blobIdFromInt, blobIdToInt } from '@mysten/walrus';
import { LiveChainClient } from '../src/chain.js';
import { parseCliArgs } from '../src/cli.js';
import { prepareLiveCohort, scanEligibleCohort } from '../src/cohort.js';
import type { VectorCandidateRow } from '../src/db.js';
import { resolveNetworkConfig } from '../src/network.js';
import {
  buildRehearsalCohortPlan,
  generateDeterministicCiphertext,
} from '../src/rehearsal-seed.js';
import {
  TransientExhaustedError,
  cleanError,
  isDefaultRetryableError,
  isRateLimitError,
} from '../src/retry.js';
import { RenewalStore } from '../src/store.js';
import { verifyRun } from '../src/verify.js';
import { writersFingerprint } from '../src/writers.js';
import { makeStubChain, makeStubDb, makeWriter } from './helpers.js';

describe('scale fixes: cached chain state, per-owner lease scan, concurrent prepare, and telemetry', () => {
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

    // invalidateWalrusClient clears all cached epoch/system/schedule entries.
    client.invalidateWalrusClient();
    const eAfter = await client.getCurrentSuiEpoch();
    assert.equal(suiEpochCalls, 2);
    assert.equal(eAfter, 102n);
  });

  it('LiveChainClient.listOwnerLeases paginates once, skips uncertified blobs, and reduces max end_epoch', async () => {
    const net = resolveNetworkConfig('testnet');
    const client = new LiveChainClient(net, globalThis.fetch, 60_000, 10_000, 60_000);
    const owner = normalizeSuiAddress('0xaa');
    const blobA = blobIdFromInt(2001n);
    const blobB = blobIdFromInt(2002n);

    let pages = 0;
    (client.sui as any).core = {
      listOwnedObjects: async ({ cursor }: { cursor: string | null }) => {
        pages += 1;
        if (!cursor) {
          return {
            hasNextPage: true,
            cursor: 'page-2',
            objects: [
              {
                objectId: '0xold',
                json: {
                  blob_id: blobIdToInt(blobA).toString(),
                  certified_epoch: 40,
                  storage: { end_epoch: 51 },
                },
              },
              {
                objectId: '0xuncertified',
                json: {
                  blob_id: blobIdToInt(blobA).toString(),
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
              objectId: '0xnew',
              json: {
                blob_id: blobIdToInt(blobA).toString(),
                certified_epoch: 45,
                storage: { end_epoch: 60 },
              },
            },
            {
              objectId: '0xobjB',
              json: {
                blob_id: blobIdToInt(blobB).toString(),
                certified_epoch: 44,
                storage: { end_epoch: 53 },
              },
            },
          ],
        };
      },
    };
    (client as any).getWalrusClient = () => ({
      systemState: async () => ({ committee: { epoch: 50, n_shards: 1000 } }),
    });

    const res = await client.listOwnerLeases({ owner });
    assert.equal(pages, 2);
    assert.equal(res.currentEpoch, 50);
    assert.equal(res.leasesByBlobId.get(blobA)?.objectId, '0xnew');
    assert.equal(res.leasesByBlobId.get(blobA)?.storageEndEpoch, 60);
    assert.equal(res.leasesByBlobId.get(blobB)?.objectId, '0xobjB');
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
    const chain = makeStubChain({
      currentEpoch: 50,
      overrides: {
        async listOwnerLeases({ owner }) {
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

    const scan = await scanEligibleCohort({
      db: makeStubDb(rows),
      chain,
      sidecarBaseUrl: 'https://sidecar.example.com',
      leaseSource: 'grpc',
      limit: 10,
      renewalEpochs: 5,
      maxEndEpoch: 60,
      optOutOwners: new Set(),
      pageSize: 2, // Force whale rows across multiple DB pages.
    });

    assert.equal(scan.eligible.length, 4);
    assert.equal(scan.uniqueOwnersScanned, 2);
    assert.equal(listCallsByOwner.get(whale), 1, 'whale owner must be scanned at most once across DB pages');
    assert.equal(listCallsByOwner.get(small), 1);
  });

  it('prepareLiveCohort runs concurrently while respecting prepareConcurrency and persists phase timings in verifyRun', async () => {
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
        rows.map((r, i) => [r.blob_id, { objectId: normalizeSuiAddress(`0x${(i + 10).toString(16)}`), storageEndEpoch: 52 }]),
      );

      let inFlight = 0;
      let maxInFlight = 0;
      const chain = makeStubChain({ currentEpoch: 50, leases });
      const res = await prepareLiveCohort({
        db: makeStubDb(rows),
        chain,
        store,
        runId: 'scale-1',
        runDir: path.join(dir, 'runs', 'scale-1'),
        sidecarBaseUrl: 'https://sidecar.example.com',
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

      store.recordPhaseTiming({
        runId: 'scale-1',
        phase: 'prepare',
        startedAt: '2026-12-08T00:00:00.000Z',
        endedAt: '2026-12-08T00:00:10.000Z',
        durationMs: 10_000,
        itemsProcessed: 12,
      });
      store.recordPhaseTiming({
        runId: 'scale-1',
        phase: 'migrate',
        startedAt: '2026-12-08T00:00:10.000Z',
        endedAt: '2026-12-08T00:00:40.000Z',
        durationMs: 30_000,
        itemsProcessed: 12,
      });

      const report = await verifyRun({
        db: makeStubDb(rows),
        chain,
        store,
        runId: 'scale-1',
        runDir: path.join(dir, 'runs', 'scale-1'),
        chainAuditConcurrency: 6,
      });
      assert.equal(report.performance.phaseDurationsMs.prepare, 10_000);
      assert.equal(report.performance.phaseDurationsMs.migrate, 30_000);
      assert.equal(report.performance.phaseDurationsMs.totalActive, 40_000);
      assert.equal(report.performance.segments.length, 2);
      assert.equal(report.performance.sizeMix.count, 12);
      assert.equal(report.performance.sizeMix.avgBytes, 64);
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('supports expanded scale CLI concurrency flags and --lease-source validation', () => {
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
      '--lease-source',
      'grpc',
      '--execute',
    ]);
    assert.equal(parsed.workers, 32);
    assert.equal(parsed.chainConcurrency, 16);
    assert.equal(parsed.metadataThreads, 12);
    assert.equal(parsed.verifyConcurrency, 16);
    assert.equal(parsed.leaseSource, 'grpc');

    assert.throws(
      () => parseCliArgs(['plan', '--lease-source', 'invalid']),
      /--lease-source must be grpc or sidecar/,
    );
  });

  it('rehearsal cohort generator reproduces production size distribution and skewed owner shape', () => {
    const plan = buildRehearsalCohortPlan({
      count: 10_000,
      ownerCount: 100,
      seedTag: 'test-10k',
    });
    assert.equal(plan.count, 10_000);
    assert.equal(plan.ownerCount, 100);
    assert.equal(plan.whaleOwnerBlobs, 2_000);
    assert.ok(plan.avgBytes >= 1_400 && plan.avgBytes <= 2_100, `avgBytes ${plan.avgBytes} should track prod ~1705B`);
    assert.ok(plan.p50Bytes >= 500 && plan.p50Bytes <= 900, `p50Bytes ${plan.p50Bytes} should track prod ~646B`);
    assert.ok(plan.p99Bytes >= 10_000 && plan.p99Bytes <= 35_000, `p99Bytes ${plan.p99Bytes} should track prod ~16.9KB`);
    assert.ok(plan.minBytes >= 292);
    assert.ok(plan.maxBytes <= 855_325);

    const a = generateDeterministicCiphertext('test-10k', 0, 512);
    const b = generateDeterministicCiphertext('test-10k', 1, 512);
    assert.equal(a.length, 512);
    assert.notDeepEqual(a, b, 'distinct items must produce distinct opaque ciphertext bytes');
  });

  it('LiveChainClient wraps sui.core.getBalance with RESOURCE_EXHAUSTED retry and in-flight deduplication', async () => {
    const net = resolveNetworkConfig('testnet');
    const client = new LiveChainClient(net, globalThis.fetch, 60_000, 10_000, 60_000);
    // Replace underlying transport method behind the installed wrapper by re-installing on a stubbed core.
    let rawCalls = 0;
    const owner = normalizeSuiAddress('0x77');
    (client.sui as any).core = {
      getBalance: async () => {
        rawCalls += 1;
        if (rawCalls === 1) {
          throw Object.assign(new Error('RESOURCE_EXHAUSTED'), { code: 'RESOURCE_EXHAUSTED' });
        }
        return { balance: { balance: '100', coinBalance: '0', addressBalance: '100' } };
      },
      listCoins: async () => ({ objects: [], hasNextPage: false, cursor: null }),
      getObjects: async () => ({ objects: [] }),
      simulateTransaction: async () => ({}),
      getCurrentSystemState: async () => ({ systemState: { epoch: '10', referenceGasPrice: '1000' } }),
      getChainIdentifier: async () => ({ chainIdentifier: net.chainId }),
      getReferenceGasPrice: async () => ({ referenceGasPrice: '1000' }),
    };
    (client as any).installResilientCoreReadWrappers();

    const [r1, r2] = await Promise.all([
      client.sui.core.getBalance({ owner }),
      client.sui.core.getBalance({ owner }),
    ]);
    assert.equal(r1.balance.addressBalance, '100');
    assert.equal(r2.balance.addressBalance, '100');
    assert.equal(rawCalls, 2, '1 initial RESOURCE_EXHAUSTED + 1 retry shared across both concurrent callers');

    const emptyRpcErr = Object.assign(new Error(''), {
      name: 'RpcError',
      code: 'RESOURCE_EXHAUSTED',
      serviceName: 'sui.rpc.v2.TransactionExecutionService',
      methodName: 'ExecuteTransaction',
    });
    const formatted = cleanError(emptyRpcErr);
    assert.match(formatted, /RESOURCE_EXHAUSTED/);
    assert.match(formatted, /ExecuteTransaction/);
    assert.equal(isRateLimitError(emptyRpcErr), true);
    assert.equal(isRateLimitError(Object.assign(new Error('timed out'), { name: 'TimeoutError' })), false);
    assert.equal(isDefaultRetryableError(new TransientExhaustedError('RESOURCE_EXHAUSTED')), false);
  });

  it('LiveChainClient.getObject never deadlocks rpcReadSem when CoreClient.getObject delegates to core.getObjects', async () => {
    const net = resolveNetworkConfig('testnet');
    // Small concurrency limit (2) with 8 simultaneous getObject calls reproduces the
    // CoreClient.getObject -> this.getObjects delegation path under contention.
    const client = new LiveChainClient(net, globalThis.fetch, 60_000, 2_000, 60_000, 2);
    let inFlight = 0;
    let maxInFlight = 0;
    const stubCore: Record<string, any> = {
      getBalance: async () => ({ balance: { balance: '0', coinBalance: '0', addressBalance: '0' } }),
      listCoins: async () => ({ objects: [], hasNextPage: false, cursor: null }),
      getObjects: async ({ objectIds }: { objectIds: string[] }) => {
        inFlight += 1;
        maxInFlight = Math.max(maxInFlight, inFlight);
        await new Promise((r) => setTimeout(r, 20));
        inFlight -= 1;
        return {
          objects: objectIds.map((id) => ({
            objectId: id,
            type: `${net.walrusPackageId}::blob::Blob`,
            json: { size: '100', deletable: true, certified_epoch: 1, storage: { end_epoch: 5 } },
          })),
        };
      },
      async getObject(options: { objectId: string; include?: any }) {
        const { objects } = await this.getObjects({ objectIds: [options.objectId], include: options.include });
        return { object: objects[0] };
      },
      simulateTransaction: async () => ({}),
      getCurrentSystemState: async () => ({ systemState: { epoch: '10', referenceGasPrice: '1000' } }),
      getChainIdentifier: async () => ({ chainIdentifier: net.chainId }),
      getReferenceGasPrice: async () => ({ referenceGasPrice: '1000' }),
    };
    (client.sui as any).core = stubCore;
    (client as any).installResilientCoreReadWrappers();

    const ids = Array.from({ length: 8 }, (_, i) => normalizeSuiAddress(`0x${(i + 1).toString(16)}`));
    const results = await Promise.all(ids.map((id) => client.getObject(id)));
    assert.equal(results.length, 8);
    assert.ok(maxInFlight <= 2, `expected leaf RPC concurrency <= 2, observed ${maxInFlight}`);
  });

  it('LiveChainClient.getObjectsBatch and fetchBlobMetadataBatch chunk by 50 and parse BCS metadata maps', async () => {
    const net = resolveNetworkConfig('testnet');
    const client = new LiveChainClient(net, globalThis.fetch, 60_000, 10_000, 60_000, 4);
    const metaStruct = bcs.struct('Metadata', { metadata: bcs.map(bcs.string(), bcs.string()) });
    const nameBcs = bcs.vector(bcs.u8()).serialize(Array.from(Buffer.from('metadata'))).toBytes();
    const valBcs = metaStruct
      .serialize({ metadata: new Map([['memwal_owner', '0x1'], ['memwal_namespace', 'ns']]) })
      .toBytes();
    const dfContent = new Uint8Array(SUI_ADDRESS_LENGTH + nameBcs.length + valBcs.length);
    dfContent.set(nameBcs, SUI_ADDRESS_LENGTH);
    dfContent.set(valBcs, SUI_ADDRESS_LENGTH + nameBcs.length);

    let batchCalls = 0;
    const objA = normalizeSuiAddress('0xaa01');
    const objB = normalizeSuiAddress('0xaa02');
    (client.sui as any).core = {
      getBalance: async () => ({ balance: { balance: '0', coinBalance: '0', addressBalance: '0' } }),
      listCoins: async () => ({ objects: [], hasNextPage: false, cursor: null }),
      getObjects: async ({ objectIds, include }: { objectIds: string[]; include?: any }) => {
        batchCalls += 1;
        if (include?.content) {
          return {
            objects: [
              { objectId: objectIds[0], content: dfContent },
              Object.assign(new Error('Object not found'), { code: 'NOT_FOUND' }),
            ],
          };
        }
        return {
          objects: [
            { objectId: objA, json: { size: '42' } },
            Object.assign(new Error('Object not found'), { code: 'NOT_FOUND' }),
          ],
        };
      },
      simulateTransaction: async () => ({}),
      getCurrentSystemState: async () => ({ systemState: { epoch: '10', referenceGasPrice: '1000' } }),
      getChainIdentifier: async () => ({ chainIdentifier: net.chainId }),
      getReferenceGasPrice: async () => ({ referenceGasPrice: '1000' }),
    };
    (client as any).installResilientCoreReadWrappers();

    const objs = await client.getObjectsBatch([objA, objB]);
    assert.equal((objs.get(objA) as any).json.size, '42');
    assert.ok(objs.get(objB) instanceof Error);

    const metas = await client.fetchBlobMetadataBatch([objA, objB]);
    assert.deepEqual(metas.get(objA), { memwal_owner: '0x1', memwal_namespace: 'ns' });
    assert.deepEqual(metas.get(objB), {});
    assert.equal(batchCalls, 2, '2 objects fetched in 1 batch for objects + 1 batch for metadata');
  });
});
