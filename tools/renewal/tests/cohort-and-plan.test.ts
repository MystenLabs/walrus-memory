import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { Ed25519Keypair } from '@mysten/sui/keypairs/ed25519';
import { normalizeSuiAddress } from '@mysten/sui/utils';
import type { ChainClient } from '../src/chain.js';
import { buildLivePlan, loadOptOutOwners, prepareLiveCohort } from '../src/cohort.js';
import type { RenewalDb, VectorCandidateRow } from '../src/db.js';
import { ownerBlobKey } from '../src/db.js';
import { resolveNetworkConfig } from '../src/network.js';
import { TransientExhaustedError, fetchBlobWithRetry } from '../src/retry.js';
import { RenewalStore } from '../src/store.js';
import { writersFingerprint } from '../src/writers.js';

function makeWriter(alias: string) {
  const kp = Ed25519Keypair.generate();
  const flagged = Buffer.concat([Buffer.from([0]), kp.getPublicKey().toRawBytes()]).toString('base64');
  return {
    fundingAlias: alias,
    fundingPublicKey: flagged,
    fundingAddress: normalizeSuiAddress(kp.toSuiAddress()),
  };
}

function makeStubDb(rows: VectorCandidateRow[], deleteTracking: Set<string> = new Set()): RenewalDb {
  return {
    async serverVersion() {
      return 'PostgreSQL 17.0 stub';
    },
    async fetchDeleteTrackedKeys(pairs) {
      const out = new Set<string>();
      for (const p of pairs) {
        const k = ownerBlobKey(p.owner, p.blobId);
        if (deleteTracking.has(k)) out.add(k);
      }
      return out;
    },
    async fetchCandidateBatch({ afterId, limit, maxEndEpoch }) {
      return rows
        .filter((r) => afterId === null || r.id > afterId)
        .filter((r) => maxEndEpoch === null || r.end_epoch === null || r.end_epoch <= maxEndEpoch)
        .slice(0, limit);
    },
    async updateRenewedEntries() {
      return { updatedIds: [], missingIds: [], mismatchedIds: [] };
    },
    async fetchEntriesByIds() {
      return [];
    },
    async fetchTombstoneIds() {
      return new Set();
    },
    async close() {},
  };
}

function makeStubChain(params: {
  network?: 'mainnet' | 'testnet';
  currentEpoch: number;
  leases: Map<string, { objectId: string; storageEndEpoch: number }>;
}): ChainClient {
  const net = resolveNetworkConfig(params.network ?? 'testnet');
  return {
    network: net,
    sui: {} as any,
    getWalrusClient() {
      return {} as any;
    },
    invalidateWalrusClient() {},
    async getChainIdentifier() {
      return net.chainId;
    },
    async getCurrentSuiEpoch() {
      return 100n;
    },
    async getEpochSchedule() {
      return { epoch: params.currentEpoch, durationMs: 86_400_000, observedAt: new Date() };
    },
    async getSystemState() {
      return { epoch: params.currentEpoch, numShards: 1000 };
    },
    async estimateStorageCost(sizeBytes, epochs) {
      const storageCost = BigInt(sizeBytes) * BigInt(epochs) * 100n;
      const writeCost = 500_000n;
      return { storageCost, writeCost, totalCost: storageCost + writeCost };
    },
    async getAddressBalance() {
      return 10_000_000_000n;
    },
    async getWriterBalances() {
      return {};
    },
    async getObject() {
      return {};
    },
    async fetchBlobMetadata() {
      return { memwal_namespace: 'default' };
    },
    async getTransactionOrNull() {
      return null;
    },
    async executeTransaction() {
      return null;
    },
    async waitForTransaction() {
      return null;
    },
    async checkSidecarReadiness() {
      return {
        suiNetwork: net.network,
        serverKeyAddresses: [],
        chainIdentifier: net.chainId,
        walrusPackageId: net.walrusPackageId,
      };
    },
    async querySidecarLeases({ blobIds }) {
      const map = new Map();
      for (const bid of blobIds) {
        const lease = params.leases.get(bid);
        if (lease) map.set(bid, { blobId: bid, ...lease });
      }
      return { leasesByBlobId: map, currentEpoch: params.currentEpoch };
    },
  };
}

describe('opt-out loader, read-only SQLite, and aggregator retry behavior', () => {
  it('loads opt-out addresses from both newline text and JSON files', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-optout-'));
    try {
      const txtPath = path.join(dir, 'optout.txt');
      await writeFile(txtPath, '# comment\n0x1\n  0x02 # inline comment\n\n');
      const txtSet = await loadOptOutOwners(txtPath);
      assert.equal(txtSet.has(normalizeSuiAddress('0x1')), true);
      assert.equal(txtSet.has(normalizeSuiAddress('0x2')), true);

      const jsonPath = path.join(dir, 'optout.json');
      await writeFile(jsonPath, JSON.stringify(['0x3', { owner: '0x4' }]));
      const jsonSet = await loadOptOutOwners(jsonPath);
      assert.equal(jsonSet.has(normalizeSuiAddress('0x3')), true);
      assert.equal(jsonSet.has(normalizeSuiAddress('0x4')), true);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('does not create SQLite files when opened read-only for plan/status/verify', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-ro-'));
    const subDir = path.join(dir, 'fresh-state');
    try {
      const roStore = new RenewalStore(subDir, { readOnly: true });
      assert.equal(roStore.getLatestRun('mainnet'), null);
      assert.equal(existsSync(subDir), false, 'read-only store must not create state directory');
      assert.equal(existsSync(roStore.dbPath), false, 'read-only store must not create renewal.sqlite');
      roStore.close();
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('enforces matching maxEndEpoch, targetCount, and incomplete status on resume', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-resume-check-'));
    const store = new RenewalStore(dir);
    try {
      const writers = [makeWriter('w1'), makeWriter('w2')];
      const fp = writersFingerprint(writers);
      store.createOrResumeRun({
        runId: 'r1',
        network: 'mainnet',
        renewalEpochs: 15,
        maxEndEpoch: 55,
        targetCount: 100,
        writersFingerprint: fp,
        writers,
      });

      assert.throws(
        () =>
          store.createOrResumeRun({
            runId: 'r1',
            network: 'mainnet',
            renewalEpochs: 15,
            maxEndEpoch: null,
            targetCount: 100,
            writersFingerprint: fp,
            writers,
          }),
        /maxEndEpoch/,
      );
      assert.throws(
        () =>
          store.createOrResumeRun({
            runId: 'r1',
            network: 'mainnet',
            renewalEpochs: 15,
            maxEndEpoch: 55,
            targetCount: 50,
            writersFingerprint: fp,
            writers,
          }),
        /count=100/,
      );

      store.markRunStatus('r1', 'complete', null);
      assert.throws(
        () =>
          store.createOrResumeRun({
            runId: 'r1',
            network: 'mainnet',
            renewalEpochs: 15,
            maxEndEpoch: 55,
            targetCount: 100,
            writersFingerprint: fp,
            writers,
          }),
        /already complete/,
      );
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('retries 429/5xx/network errors and only returns not_found on verified 404/410', async () => {
    let calls = 0;
    const recovered = await fetchBlobWithRetry('https://example.invalid/v1/blobs/ok', {
      maxAttempts: 4,
      baseDelayMs: 1,
      sleep: async () => {},
      fetchImpl: async () => {
        calls += 1;
        if (calls === 1) return new Response('rate limit', { status: 429 });
        if (calls === 2) return new Response('server err', { status: 503 });
        return new Response(new Uint8Array([1, 2, 3]), { status: 200 });
      },
    });
    assert.equal(recovered.status, 'ok');
    assert.equal(recovered.attempts, 3);
    assert.deepEqual([...recovered.bytes], [1, 2, 3]);

    const missing = await fetchBlobWithRetry('https://example.invalid/v1/blobs/missing', {
      maxAttempts: 4,
      baseDelayMs: 1,
      sleep: async () => {},
      fetchImpl: async () => new Response('not found', { status: 404 }),
    });
    assert.equal(missing.status, 'not_found');
    assert.equal(missing.attempts, 1);

    await assert.rejects(
      () =>
        fetchBlobWithRetry('https://example.invalid/v1/blobs/flaky', {
          maxAttempts: 3,
          baseDelayMs: 1,
          sleep: async () => {},
          fetchImpl: async () => new Response('unavailable', { status: 503 }),
        }),
      TransientExhaustedError,
    );
  });
});

describe('live plan and resume-safe cohort preparation', () => {
  it('computes live plan from real cohort, skip reasons, live WAL pricing, and resolved writers', async () => {
    const ownerA = normalizeSuiAddress('0x11');
    const ownerOptOut = normalizeSuiAddress('0x22');
    const writers = [makeWriter('w1'), makeWriter('w2'), makeWriter('w3')];

    const rows: VectorCandidateRow[] = [
      // Two vector_entries sharing (ownerA, blob-1) -> deduplicated to 1 unique blob
      { id: 'm1', owner: ownerA, namespace: 'ns', blob_id: 'blob-1', end_epoch: 52, blob_size_bytes: 2000 },
      { id: 'm2', owner: ownerA, namespace: 'ns', blob_id: 'blob-1', end_epoch: 52, blob_size_bytes: 2000 },
      // Second eligible unique blob (DB end_epoch lags behind chainEnd=53 -> trusted from chain)
      { id: 'm3', owner: ownerA, namespace: 'ns', blob_id: 'blob-2', end_epoch: 51, blob_size_bytes: 6000 },
      // Opted-out owner
      { id: 'm4', owner: ownerOptOut, namespace: 'ns', blob_id: 'blob-opt', end_epoch: 52, blob_size_bytes: 1000 },
      // Actively deleting in delete_blobs_tracking
      { id: 'm5', owner: ownerA, namespace: 'ns', blob_id: 'blob-del', end_epoch: 52, blob_size_bytes: 1000 },
      // Expired on chain
      { id: 'm6', owner: ownerA, namespace: 'ns', blob_id: 'blob-exp', end_epoch: 49, blob_size_bytes: 1000 },
      // At max horizon (chainEnd = 103, current = 50 -> requestedEpochs = 54 > 53)
      { id: 'm7', owner: ownerA, namespace: 'ns', blob_id: 'blob-max', end_epoch: 103, blob_size_bytes: 1000 },
    ];

    const db = makeStubDb(rows, new Set([ownerBlobKey(ownerA, 'blob-del')]));
    const chain = makeStubChain({
      network: 'mainnet',
      currentEpoch: 50,
      leases: new Map([
        ['blob-1', { objectId: '0xobj1', storageEndEpoch: 52 }],
        ['blob-2', { objectId: '0xobj2', storageEndEpoch: 53 }],
        ['blob-exp', { objectId: '0xobjexp', storageEndEpoch: 49 }],
        ['blob-max', { objectId: '0xobjmax', storageEndEpoch: 103 }],
      ]),
    });

    const plan = await buildLivePlan({
      db,
      chain,
      sidecarBaseUrl: 'https://sidecar.example.com',
      limit: 10,
      renewalEpochs: 15,
      maxEndEpoch: null,
      optOutOwners: new Set([ownerOptOut]),
      writers,
      workers: 8,
      chainConcurrency: 4,
    });

    assert.equal(plan.eligibleUniqueBlobs, 2);
    assert.equal(plan.eligibleVectorEntries, 3);
    assert.equal(plan.avgCiphertextBytes, 4000);
    assert.equal(plan.writerCount, 3);
    assert.ok(BigInt(plan.estimatedWalFrost) > 0n, 'live plan must compute non-zero WAL cost');
    assert.equal(plan.skipsByReason.opted_out, 1);
    assert.equal(plan.skipsByReason.delete_blobs_tracking, 1);
    assert.equal(plan.skipsByReason.expired, 1);
    assert.equal(plan.skipsByReason.at_max_horizon, 1);
  });

  it('resumes prepare without resetting seeded count, skips already-skipped 404s on resume, and stops on 503', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-prep-'));
    const store = new RenewalStore(dir);
    try {
      const ownerA = normalizeSuiAddress('0x11');
      const writers = [makeWriter('w1'), makeWriter('w2')];
      store.createOrResumeRun({
        runId: 'run-1',
        network: 'testnet',
        renewalEpochs: 5,
        maxEndEpoch: 60,
        targetCount: 10,
        writersFingerprint: writersFingerprint(writers),
        writers,
      });

      const rows: VectorCandidateRow[] = [
        { id: 'v1', owner: ownerA, namespace: 'ns', blob_id: 'b1', end_epoch: 52, blob_size_bytes: 4 },
        { id: 'v2', owner: ownerA, namespace: 'ns', blob_id: 'b2', end_epoch: 52, blob_size_bytes: 4 },
        { id: 'v3', owner: ownerA, namespace: 'ns', blob_id: 'b3', end_epoch: 52, blob_size_bytes: 4 },
      ];
      const db = makeStubDb(rows);
      const chain = makeStubChain({
        currentEpoch: 50,
        leases: new Map([
          ['b1', { objectId: '0xo1', storageEndEpoch: 52 }],
          ['b2', { objectId: '0xo2', storageEndEpoch: 52 }],
          ['b3', { objectId: '0xo3', storageEndEpoch: 52 }],
        ]),
      });

      // Pass 1: b1 succeeds, b2 gets persistent 503 -> throws TransientExhaustedError (not permanent skip!).
      await assert.rejects(
        () =>
          prepareLiveCohort({
            db,
            chain,
            store,
            runId: 'run-1',
            runDir: path.join(dir, 'runs', 'run-1'),
            sidecarBaseUrl: 'https://sidecar.example.com',
            limit: 10,
            renewalEpochs: 5,
            maxEndEpoch: 60,
            optOutOwners: new Set(),
            writers,
            retryOptions: {
              maxAttempts: 2,
              baseDelayMs: 1,
              sleep: async () => {},
              fetchImpl: async (url) => {
                if (String(url).endsWith('/b1')) return new Response(new Uint8Array([1, 2, 3, 4]), { status: 200 });
                return new Response('rate limited', { status: 503 });
              },
            },
          }),
        TransientExhaustedError,
      );
      assert.equal(store.countRunMemories('run-1'), 1);
      assert.equal(store.listSkips('run-1').length, 0, '503 must not create permanent skip');

      // Pass 2: b2 recovers, b3 returns 404 -> b2 seeded, b3 skipped.
      let b3Fetches = 0;
      const resumed = await prepareLiveCohort({
        db,
        chain,
        store,
        runId: 'run-1',
        runDir: path.join(dir, 'runs', 'run-1'),
        sidecarBaseUrl: 'https://sidecar.example.com',
        limit: 10,
        renewalEpochs: 5,
        maxEndEpoch: 60,
        optOutOwners: new Set(),
        writers,
        retryOptions: {
          maxAttempts: 2,
          baseDelayMs: 1,
          sleep: async () => {},
          fetchImpl: async (url) => {
            if (String(url).endsWith('/b3')) {
              b3Fetches += 1;
              return new Response('missing', { status: 404 });
            }
            return new Response(new Uint8Array([5, 6, 7, 8]), { status: 200 });
          },
        },
      });
      assert.equal(resumed.totalSeeded, 2);
      assert.equal(resumed.newlySeeded, 1);
      assert.equal(b3Fetches, 1);
      assert.equal(store.listSkips('run-1').map((s) => s.reason).join(','), 'unavailable');

      // Pass 3 (another resume): b3 is already in skips, so it is NOT re-fetched!
      await prepareLiveCohort({
        db,
        chain,
        store,
        runId: 'run-1',
        runDir: path.join(dir, 'runs', 'run-1'),
        sidecarBaseUrl: 'https://sidecar.example.com',
        limit: 10,
        renewalEpochs: 5,
        maxEndEpoch: 60,
        optOutOwners: new Set(),
        writers,
        retryOptions: {
          maxAttempts: 2,
          baseDelayMs: 1,
          sleep: async () => {},
          fetchImpl: async (url) => {
            if (String(url).endsWith('/b3')) b3Fetches += 1;
            return new Response(new Uint8Array([9]), { status: 200 });
          },
        },
      });
      assert.equal(b3Fetches, 1, 'already-skipped 404 must not be re-fetched on resume');
    } finally {
      store.close();
      await rm(dir, { recursive: true, force: true });
    }
  });
});
