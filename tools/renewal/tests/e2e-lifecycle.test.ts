import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { Ed25519Keypair } from '@mysten/sui/keypairs/ed25519';
import { normalizeSuiAddress } from '@mysten/sui/utils';
import { blobIdFromInt } from '@mysten/walrus';
import { assertSidecarProvenance } from '../src/chain.js';
import { parseCliArgs } from '../src/cli.js';
import { buildLivePlan, loadTargetOwners, prepareLiveCohort, scanEligibleCohort } from '../src/cohort.js';
import { ownerBlobKey } from '../src/db.js';
import { parseEd25519Seed } from '../src/e2e/client.js';
import { assertExactlyOnceRenewalJournal, assertNoSecretOrPlaintextLeak } from '../src/e2e/runner.js';
import { resolveNetworkConfig } from '../src/network.js';
import { migrateCohort, reconcilePending } from '../src/renew.js';
import { RenewalStore } from '../src/store.js';
import { verifyRun } from '../src/verify.js';
import { AddressBalanceLedger, writersFingerprint } from '../src/writers.js';
import { makeFlowChain } from './flow-chain.js';
import { makeSigner, makeStubChain, makeStubDb, makeStubMetadataPool, makeWriter } from './helpers.js';

const OWNER_A = normalizeSuiAddress('0xaaaa');
const OWNER_B = normalizeSuiAddress('0xbbbb');
const OWNER_OUT = normalizeSuiAddress('0xcccc');

test('CI-1: --owner and --owners-file isolate cohort in read-only plan without creating SQLite', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'memwal-e2e-ci1-'));
  try {
    const ownersPath = path.join(dir, 'owners.txt');
    await writeFile(ownersPath, `# target owners\n0xAAAA\n`);
    const opts = parseCliArgs(['plan', '--network', 'testnet', '--owner', OWNER_B, '--owners-file', ownersPath, '--state-dir', dir]);
    assert.deepEqual(await loadTargetOwners(opts.owners, opts.ownersFile), [OWNER_A, OWNER_B]);

    const rows = [
      { id: 'v1', owner: OWNER_A, namespace: 'live', blob_id: 'blob-a', end_epoch: 52, blob_size_bytes: 120 },
      { id: 'v2', owner: OWNER_B, namespace: 'live', blob_id: 'blob-b', end_epoch: 52, blob_size_bytes: 120 },
      { id: 'v3', owner: OWNER_OUT, namespace: 'live', blob_id: 'blob-out', end_epoch: 52, blob_size_bytes: 120 },
    ];
    const store = new RenewalStore(dir, { readOnly: true });
    try {
      const plan = await buildLivePlan({
        db: makeStubDb(rows),
        chain: makeStubChain({
          currentEpoch: 50,
          leases: new Map([
            ['blob-a', { objectId: '0xobjA', storageEndEpoch: 52 }],
            ['blob-b', { objectId: '0xobjB', storageEndEpoch: 52 }],
            ['blob-out', { objectId: '0xobjOut', storageEndEpoch: 52 }],
          ]),
        }),
        store,
        sidecarBaseUrl: 'http://127.0.0.1:8080',
        limit: 10,
        renewalEpochs: 5,
        maxEndEpoch: 55,
        targetOwners: [OWNER_A],
        optOutOwners: new Set(),
        writers: [makeWriter('w1'), makeWriter('w2')],
        workers: 2,
        chainConcurrency: 2,
      });
      assert.equal(plan.eligibleUniqueBlobs, 1);
      assert.equal(plan.targetOwnersCount, 1);
      assert.equal(existsSync(path.join(dir, 'renewal.sqlite')), false);
    } finally {
      store.close();
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('CI-2 & CI-3: stop/resume renews exactly once, guards owner filter, and tolerates concurrent mutations', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'memwal-e2e-ci2-'));
  const origFetch = globalThis.fetch;
  try {
    const w1 = makeSigner('w1');
    const w2 = makeSigner('w2');
    const writers = [w1.spec, w2.spec];
    const fp = writersFingerprint(writers);
    const runId = 'e2e-stop-resume';
    const runDir = path.join(dir, 'runs', runId);

    const payloadBytes = new Map<string, Uint8Array>();
    const rows = Array.from({ length: 6 }, (_, i) => {
      const blobId = blobIdFromInt(BigInt(9001 + i));
      const bytes = Buffer.from(`ciphertext-${i + 1}`);
      payloadBytes.set(blobId, bytes);
      return { id: `v-${i + 1}`, owner: OWNER_A, namespace: 'bulk', blob_id: blobId, end_epoch: 52, blob_size_bytes: bytes.length };
    });
    const chain = makeFlowChain(
      OWNER_A,
      rows.map((r, i) => ({
        blobId: r.blob_id,
        sourceObj: normalizeSuiAddress(`0x${(100 + i).toString(16)}`),
        size: r.blob_size_bytes,
        namespace: r.namespace,
      })),
    );
    const dbState = new Map(
      rows.map((r) => [r.id, { ...r, expires_at: null as string | null, importance: 0.5, created_at: '2026-12-01T00:00:00Z' }]),
    );
    const tombstones = new Set<string>();
    const db = makeStubDb(rows, new Set(), {
      async updateRenewedEntries({ vectorEntryIds, newEndEpoch, expiresAt }) {
        const updatedIds: string[] = [];
        const missingIds: string[] = [];
        for (const id of vectorEntryIds) {
          // Simulate concurrent importance update on v-3 and concurrent forget on v-5.
          if (id === 'v-3') dbState.get(id)!.importance = 0.92;
          if (id === 'v-5') {
            dbState.delete(id);
            tombstones.add(id);
            missingIds.push(id);
            continue;
          }
          const row = dbState.get(id);
          if (row) {
            row.end_epoch = newEndEpoch;
            row.expires_at = expiresAt.toISOString();
            updatedIds.push(id);
          }
        }
        return { updatedIds, missingIds, mismatchedIds: [] };
      },
      async fetchEntriesByIds(ids) {
        return ids.flatMap((id) => {
          const r = dbState.get(id);
          return r ? [{ id: r.id, owner: r.owner, namespace: r.namespace, blob_id: r.blob_id, end_epoch: r.end_epoch, expires_at: r.expires_at, created_at: r.created_at }] : [];
        });
      },
      async fetchTombstoneIds(ids) {
        return new Set(ids.filter((id) => tombstones.has(id)));
      },
    });

    globalThis.fetch = (async (input: any) => {
      const id = String(input).split('/v1/blobs/')[1];
      const bytes = payloadBytes.get(id);
      return bytes ? new Response(Buffer.from(bytes), { status: 200 }) : new Response('not found', { status: 404 });
    }) as typeof fetch;

    const store = new RenewalStore(dir, { readOnly: false });
    try {
      store.createOrResumeRun({ runId, network: 'testnet', renewalEpochs: 5, maxEndEpoch: 55, targetCount: 6, targetOwners: [OWNER_A], writersFingerprint: fp, writers });
      assert.throws(
        () => store.createOrResumeRun({ runId, network: 'testnet', renewalEpochs: 5, maxEndEpoch: 55, targetCount: 6, targetOwners: [], writersFingerprint: fp, writers }),
        /targetOwners/,
      );

      await prepareLiveCohort({ db, chain, store, runId, runDir, sidecarBaseUrl: 'http://127.0.0.1:8080', limit: 6, renewalEpochs: 5, maxEndEpoch: 55, targetOwners: [OWNER_A], optOutOwners: new Set(), writers });

      const signers = new Map([[w1.spec.fundingAddress, w1.signer], [w2.spec.fundingAddress, w2.signer]]);
      const abort = new AbortController();
      let seen = 0;
      const pass1 = await migrateCohort({
        db, chain, store, metadataPool: makeStubMetadataPool(), signers,
        ledger: new AddressBalanceLedger(new Set(writers.map((w) => w.fundingAddress)), chain),
        runId, runDir, renewalEpochs: 5, workers: 1, chainConcurrency: 1, execute: true, signal: abort.signal,
        onMetric: (ev) => { if (ev === 'migrated' && ++seen >= 2) abort.abort(new Error('SIGINT')); },
      });
      assert.equal(pass1.migrated, 2);

      const resumed = store.createOrResumeRun({ runId, network: 'testnet', renewalEpochs: 5, maxEndEpoch: 55, targetCount: 6, targetOwners: [OWNER_A], writersFingerprint: fp, writers });
      assert.equal(resumed.resumed, true);
      const deps = {
        db, chain, store, metadataPool: makeStubMetadataPool(), signers,
        ledger: new AddressBalanceLedger(new Set(writers.map((w) => w.fundingAddress)), chain),
        runId, runDir, renewalEpochs: 5, workers: 2, chainConcurrency: 2, execute: true,
      };
      await reconcilePending(deps);
      const pass2 = await migrateCohort(deps);
      assert.equal(pass2.migrated, 6);
      assert.equal(pass2.alreadyMigrated, 2);

      const report = await verifyRun({ db, chain, store, runId, runDir });
      assert.equal(report.passed, true);
      assert.equal(report.dbAudit.concurrentDeletesTolerated, 1);
      assert.equal(dbState.get('v-3')?.importance, 0.92);
      assert.equal(dbState.has('v-5'), false);

      // Cross-run dedup in shared stateDir skips all 6 already-renewed blobs on a subsequent run.
      const followUp = await scanEligibleCohort({
        db,
        chain,
        store,
        runId: 'e2e-followup-run',
        sidecarBaseUrl: 'http://127.0.0.1:8080',
        limit: 10,
        renewalEpochs: 5,
        maxEndEpoch: null,
        targetOwners: [OWNER_A],
        optOutOwners: new Set(),
      });
      assert.equal(followUp.eligible.length, 0);
      assert.equal(followUp.skips.filter((s) => s.reason === 'already_renewed').length, 6);
    } finally {
      store.close();
    }

    assert.deepEqual(assertExactlyOnceRenewalJournal(dir, runId), { migrated: 6, finalizedRegisters: 6, finalizedCertifies: 6 });
  } finally {
    globalThis.fetch = origFetch;
    await rm(dir, { recursive: true, force: true });
  }
});

test('CI-4: skip matrix, trustedBlobUploaderAddresses provenance, key parsing, and leak sanitizer', async () => {
  const net = resolveNetworkConfig('testnet');
  const poolAddr = makeWriter('pool').fundingAddress;
  const renewalAddr = makeWriter('renewal').fundingAddress;
  const unknownAddr = makeWriter('unknown').fundingAddress;

  assert.doesNotThrow(() =>
    assertSidecarProvenance(
      { suiNetwork: 'testnet', serverKeyAddresses: [poolAddr], trustedBlobUploaderAddresses: [poolAddr, renewalAddr], chainIdentifier: net.chainId, walrusPackageId: net.walrusPackageId },
      net,
      [renewalAddr],
    ),
  );
  assert.throws(
    () =>
      assertSidecarProvenance(
        { suiNetwork: 'testnet', serverKeyAddresses: [poolAddr], trustedBlobUploaderAddresses: [poolAddr], chainIdentifier: net.chainId, walrusPackageId: net.walrusPackageId },
        net,
        [unknownAddr],
      ),
    /TRUSTED_BLOB_UPLOADER_ADDRESSES/,
  );

  const rows = [
    { id: 's1', owner: OWNER_OUT, namespace: 'n', blob_id: 'b-opt', end_epoch: 52, blob_size_bytes: 10 },
    { id: 's2', owner: OWNER_A, namespace: 'n', blob_id: 'b-del', end_epoch: 52, blob_size_bytes: 10 },
    { id: 's3', owner: OWNER_A, namespace: 'n', blob_id: 'b-miss', end_epoch: 52, blob_size_bytes: 10 },
    { id: 's4', owner: OWNER_A, namespace: 'n', blob_id: 'b-exp', end_epoch: 48, blob_size_bytes: 10 },
    { id: 's5', owner: OWNER_A, namespace: 'n', blob_id: 'b-ok', end_epoch: 52, blob_size_bytes: 10 },
  ];
  const scan = await scanEligibleCohort({
    db: makeStubDb(rows, new Set([ownerBlobKey(OWNER_A, 'b-del')])),
    chain: makeStubChain({ currentEpoch: 50, leases: new Map([['b-exp', { objectId: '0xexp', storageEndEpoch: 48 }], ['b-ok', { objectId: '0xok', storageEndEpoch: 52 }]]) }),
    sidecarBaseUrl: 'http://127.0.0.1:8080',
    limit: 10,
    renewalEpochs: 5,
    maxEndEpoch: 55,
    optOutOwners: new Set([OWNER_OUT]),
  });
  assert.deepEqual(scan.eligible.map((e) => e.blobId), ['b-ok']);
  assert.deepEqual(scan.skips.map((s) => s.reason).sort(), ['delete_blobs_tracking', 'expired', 'missing_object', 'opted_out']);

  const kp = new Ed25519Keypair();
  const parsed = parseEd25519Seed(kp.getSecretKey());
  assert.equal(parsed.seedHex.length, 64);
  assert.equal(parsed.publicKeyHex.length, 64);
  await assert.rejects(() => assertNoSecretOrPlaintextLeak([{ label: 'log', content: `leak ${kp.getSecretKey()}` }], []), /Secret pattern/);
  await assert.rejects(() => assertNoSecretOrPlaintextLeak([{ label: 'log', content: 'e2e-sentinel-xyz' }], ['e2e-sentinel-xyz']), /Sensitive\/plaintext/);
});
