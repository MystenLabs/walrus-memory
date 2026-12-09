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
import { parseCliArgs } from '../src/cli.js';
import { prepareLiveCohort, scanEligibleCohort } from '../src/cohort.js';
import type { VectorCandidateRow } from '../src/db.js';
import { SUI_COIN_TYPE, resolveNetworkConfig } from '../src/network.js';
import {
  assertNotMainnetDatabase,
  assignSkewedOwnerIndex,
  buildRehearsalCohortPlan,
  generateDeterministicCiphertext,
  type SqlQueryable,
} from '../src/rehearsal-seed.js';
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

  it('LiveChainClient.listOwnerLeases enforces deletable, verifies gRPC+GraphQL creation provenance, and throws on abort', async () => {
    const net = resolveNetworkConfig('testnet');
    const owner = normalizeSuiAddress('0xaa');
    const trustedSender = normalizeSuiAddress('0x1111');
    const untrustedSender = normalizeSuiAddress('0x9999');
    const blobA = blobIdFromInt(2001n);
    const blobB = blobIdFromInt(2002n);

    const objOld = normalizeSuiAddress('0x0a01');
    const objNew = normalizeSuiAddress('0x0a02');
    const objSpoofed = normalizeSuiAddress('0x0a03');
    const objNonDeletable = normalizeSuiAddress('0x0a04');
    const objB = normalizeSuiAddress('0x0b01');

    let graphqlCalls = 0;
    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      assert.equal(url, net.suiGraphqlUrl);
      graphqlCalls += 1;
      const body = JSON.parse(String(init?.body ?? '{}'));
      const objectId = normalizeSuiAddress(body.variables.objectId);
      // objNew was mutated by cert tx; archival GraphQL returns its original creation tx digest.
      const digest = objectId === objNew ? 'tx-create-new' : null;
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
    };

    const client = new LiveChainClient(net, mockFetch, 60_000, 10_000, 60_000);
    let pages = 0;
    let sysStateCalls = 0;
    (client.sui as any).core = {
      listOwnedObjects: async ({ cursor }: { cursor: string | null }) => {
        pages += 1;
        if (!cursor) {
          return {
            hasNextPage: true,
            cursor: 'page-2',
            objects: [
              {
                objectId: objOld,
                previousTransaction: 'tx-create-old',
                json: {
                  blob_id: blobIdToInt(blobA).toString(),
                  deletable: true,
                  certified_epoch: 40,
                  storage: { end_epoch: 51 },
                },
              },
              {
                objectId: objNonDeletable,
                previousTransaction: 'tx-create-nondeletable',
                json: {
                  blob_id: blobIdToInt(blobA).toString(),
                  deletable: false,
                  certified_epoch: 40,
                  storage: { end_epoch: 99 },
                },
              },
              {
                objectId: normalizeSuiAddress('0x0a05'),
                previousTransaction: 'tx-create-uncert',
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
              // Spoofed high-end_epoch Blob from an untrusted uploader must be rejected!
              objectId: objSpoofed,
              previousTransaction: 'tx-create-spoofed',
              json: {
                blob_id: blobIdToInt(blobA).toString(),
                deletable: true,
                certified_epoch: 46,
                storage: { end_epoch: 88 },
              },
            },
            {
              // Mutated after creation -> previousTransaction is certify tx -> GraphQL fallback resolves creator.
              objectId: objNew,
              previousTransaction: 'tx-certify-new',
              json: {
                blob_id: blobIdToInt(blobA).toString(),
                deletable: true,
                certified_epoch: 45,
                storage: { end_epoch: 60 },
              },
            },
            {
              objectId: objB,
              previousTransaction: 'tx-create-b',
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
      getTransaction: async ({ digest }: { digest: string }) => {
        const makeTx = (sender: string, createdId?: string) => ({
          Transaction: {
            transaction: { sender },
            effects: {
              status: { success: true },
              changedObjects: createdId
                ? [{ objectId: createdId, idOperation: 'Created' }]
                : [{ objectId: objNew, idOperation: 'None' }],
            },
          },
        });
        if (digest === 'tx-create-old') return makeTx(trustedSender, objOld);
        if (digest === 'tx-create-spoofed') return makeTx(untrustedSender, objSpoofed);
        if (digest === 'tx-certify-new') return makeTx(trustedSender);
        if (digest === 'tx-create-new') return makeTx(trustedSender, objNew);
        if (digest === 'tx-create-b') return makeTx(trustedSender, objB);
        throw Object.assign(new Error('not found'), { code: 'NOT_FOUND' });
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
    assert.equal(graphqlCalls, 1, 'only mutated objNew should hit archival GraphQL fallback');
    assert.equal(res.currentEpoch, 50);
    assert.equal(res.leasesByBlobId.get(blobA)?.objectId, objNew, 'untrusted spoof & non-deletable rejected');
    assert.equal(res.leasesByBlobId.get(blobA)?.storageEndEpoch, 60);
    assert.equal(res.leasesByBlobId.get(blobB)?.objectId, objB);

    // Aborted signal must throw and never call getSystemState().
    const sysCallsBeforeAbort = sysStateCalls;
    const ac = new AbortController();
    ac.abort(new Error('operator cancelled'));
    await assert.rejects(
      () => client.listOwnerLeases({ owner, signal: ac.signal }),
      /operator cancelled/,
    );
    assert.equal(sysStateCalls, sysCallsBeforeAbort, 'must not call getSystemState() after abort');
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
      sidecarBaseUrl: 'https://sidecar.example.com',
      leaseSource: 'grpc',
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
            sidecarBaseUrl: 'https://sidecar.example.com',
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
        sidecarBaseUrl: 'https://sidecar.example.com',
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

  it('supports CLI scale concurrency flags, sidecar default --lease-source, and --sui-graphql-url', () => {
    const defaultParsed = parseCliArgs(['plan']);
    assert.equal(defaultParsed.leaseSource, 'sidecar', 'default --lease-source must be sidecar');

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
      '--sui-graphql-url',
      'https://graphql.testnet.sui.io/graphql',
      '--execute',
    ]);
    assert.equal(parsed.workers, 32);
    assert.equal(parsed.chainConcurrency, 16);
    assert.equal(parsed.metadataThreads, 12);
    assert.equal(parsed.verifyConcurrency, 16);
    assert.equal(parsed.leaseSource, 'grpc');
    assert.equal(parsed.suiGraphqlUrl, 'https://graphql.testnet.sui.io/graphql');

    assert.throws(
      () => parseCliArgs(['plan', '--lease-source', 'invalid']),
      /--lease-source must be grpc or sidecar/,
    );
  });

  it('rehearsal cohort generator, skewed owner assignment (including ownerCount=6), and fail-closed DB guard', async () => {
    const plan = buildRehearsalCohortPlan({
      count: 10_000,
      ownerCount: 100,
      seedTag: 'test-10k',
    });
    assert.equal(plan.count, 10_000);
    assert.equal(plan.ownerCount, 100);
    assert.equal(plan.whaleOwnerBlobs, 2_000);
    assert.ok(plan.avgBytes >= 1_400 && plan.avgBytes <= 2_300, `unexpected avgBytes ${plan.avgBytes}`);
    assert.ok(plan.p50Bytes >= 500 && plan.p50Bytes <= 900, `unexpected p50Bytes ${plan.p50Bytes}`);
    assert.ok(plan.p99Bytes >= 10_000 && plan.p99Bytes <= 40_000, `unexpected p99Bytes ${plan.p99Bytes}`);
    assert.ok(plan.minBytes >= 256);
    assert.ok(plan.maxBytes <= 786_432);

    // Exhaustively check ownerCount edge cases including ownerCount === 6 (previously divided by % 0 -> NaN).
    for (const ownerCount of [1, 2, 5, 6, 7, 100]) {
      for (let seq = 0; seq < 100; seq++) {
        const idx = assignSkewedOwnerIndex(seq, 100, ownerCount);
        assert.ok(
          Number.isInteger(idx) && idx >= 0 && idx < ownerCount,
          `ownerCount=${ownerCount} seq=${seq} produced invalid index ${idx}`,
        );
      }
    }

    const a = generateDeterministicCiphertext('test-10k', 0, 512);
    const b = generateDeterministicCiphertext('test-10k', 1, 512);
    assert.equal(a.length, 512);
    assert.notDeepEqual(a, b, 'distinct items must produce distinct opaque ciphertext bytes');

    // assertNotMainnetDatabase fail-closed checks:
    const makeMockSql = (opts: {
      hasWatermarks: boolean;
      watermarks?: string[];
      nonRehearsalVectors?: number;
      hasTombstones?: boolean;
      nonRehearsalTombstones?: number;
    }): SqlQueryable => {
      return async (strings) => {
        const query = strings.join(' ');
        if (query.includes("to_regclass('watermarks')")) return [{ exists: opts.hasWatermarks }];
        if (query.includes('FROM watermarks')) {
          return (opts.watermarks ?? []).map((hex_chain_id) => ({ hex_chain_id }));
        }
        if (query.includes('FROM vector_entries')) return [{ cnt: opts.nonRehearsalVectors ?? 0 }];
        if (query.includes("to_regclass('memory_tombstones')")) {
          return [{ exists: opts.hasTombstones ?? true }];
        }
        if (query.includes('FROM memory_tombstones')) {
          return [{ cnt: opts.nonRehearsalTombstones ?? 0 }];
        }
        return [];
      };
    };

    await assert.rejects(
      () => assertNotMainnetDatabase(makeMockSql({ hasWatermarks: true, watermarks: ['35834a8a01'] })),
      /MAINNET/,
    );
    await assert.rejects(
      () => assertNotMainnetDatabase(makeMockSql({ hasWatermarks: true, watermarks: ['deadbeef01'] })),
      /non-testnet/,
    );
    await assert.rejects(
      () => assertNotMainnetDatabase(makeMockSql({ hasWatermarks: false, nonRehearsalVectors: 42 })),
      /non-rehearsal vector_entries/,
    );
    await assert.rejects(
      () =>
        assertNotMainnetDatabase(
          makeMockSql({ hasWatermarks: false, nonRehearsalVectors: 0, nonRehearsalTombstones: 3 }),
        ),
      /non-rehearsal memory_tombstones/,
    );
    // Clean empty/rehearsal-only testnet DB passes.
    await assertNotMainnetDatabase(
      makeMockSql({ hasWatermarks: true, watermarks: ['4c78adac00'], nonRehearsalVectors: 0 }),
    );
    await assertNotMainnetDatabase(makeMockSql({ hasWatermarks: false, nonRehearsalVectors: 0 }));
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
  });

  it('LiveChainClient.getObject never deadlocks rpcReadSem when CoreClient.getObject delegates to core.getObjects', async () => {
    const net = resolveNetworkConfig('testnet');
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
      getCurrentSystemState: async () => ({ systemState: { epoch: '10', referenceGasPrice: '1000' } }),
    };
    (client.sui as any).core = stubCore;
    (client as any).installResilientCoreReadWrappers();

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
