import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { normalizeSuiAddress } from '@mysten/sui/utils';
import { LiveChainClient } from '../chain.js';
import { resolveNetworkConfig } from '../network.js';
import { loadWritersFromFile } from '../writers.js';
import { E2eMemWalClient } from './client.js';
import {
  assertExactlyOnceRenewalJournal,
  assertNoSecretOrPlaintextLeak,
  fetchVectorChecksums,
  isRenewalAdvisoryLockHeld,
  resetExpirySyncedAt,
  spawnRenewalCli,
} from './runner.js';

export interface E2eLiveContext {
  runTag: string;
  network: 'testnet';
  owner: string;
  optOutOwner?: string;
  writersFile: string;
  stateDir: string;
  databaseUrl: string;
  sidecarUrl: string;
  sidecarAuthToken?: string;
  client: E2eMemWalClient;
  bulkCount: number;
  stopAfter: number;
  renewalEpochs: number;
  walm988MaxPerMinute: number;
  deleteOldBlobCli: boolean;
}

export interface E2eNamespaces {
  bulk: string;
  live: string;
  forget: string;
  restore: string;
  short: string;
}

export function e2eNamespaces(runTag: string): E2eNamespaces {
  const prefix = `renew-e2e-${runTag}`;
  return {
    bulk: `${prefix}-bulk`,
    live: `${prefix}-live`,
    forget: `${prefix}-forget`,
    restore: `${prefix}-restore`,
    short: `${prefix}-short`,
  };
}

export function sharedRenewalStateDir(stateDir: string): string {
  return path.join(stateDir, 'renewal-state');
}

export async function seedNamespace(
  ctx: E2eLiveContext,
  namespace: string,
  count: number,
  label: string,
): Promise<number> {
  const jobIds: string[] = [];
  for (let offset = 0; offset < count; offset += 20) {
    const batchSize = Math.min(20, count - offset);
    const items = Array.from({ length: batchSize }, (_, i) => {
      const idx = offset + i + 1;
      return {
        text: `e2e-sentinel-${ctx.runTag}-${label}-${idx}: verified memory payload #${idx}`,
        importance: 0.5,
      };
    });
    const ids = await ctx.client.rememberBulk(namespace, items);
    jobIds.push(...ids);
  }
  const blobs = await ctx.client.waitForBulkJobs(jobIds);
  return blobs.size;
}

export async function runPreflightPhase(ctx: E2eLiveContext): Promise<Record<string, unknown>> {
  const health = await ctx.client.health();
  assert.equal(health.status, 'ok', `Relayer /health not ok: ${JSON.stringify(health)}`);
  assert.equal(health.write_ready, true, `Relayer write_ready is false: ${JSON.stringify(health)}`);

  const writers = await loadWritersFromFile(ctx.writersFile, { requireMultiple: true });
  const chain = new LiveChainClient(resolveNetworkConfig(ctx.network));
  const ready = await chain.checkSidecarReadiness(
    ctx.sidecarUrl,
    writers.map((w) => w.fundingAddress),
  );
  const lockHeld = await isRenewalAdvisoryLockHeld(ctx.databaseUrl);
  assert.equal(lockHeld, false, 'Postgres renewal advisory lock is already held');
  const balances = await chain.getWriterBalances(writers.map((w) => w.fundingAddress));
  const stats = await ctx.client.stats(e2eNamespaces(ctx.runTag).live);
  assert.equal(
    normalizeSuiAddress(stats.owner),
    normalizeSuiAddress(ctx.owner),
    'Delegate key resolved owner does not match --owner',
  );
  return {
    relayerVersion: health.version ?? null,
    sidecarNetwork: ready.suiNetwork,
    writerCount: writers.length,
    trustedUploaderCount: (ready.trustedBlobUploaderAddresses ?? ready.serverKeyAddresses).length,
    balances,
  };
}

export async function runSeedPhase(ctx: E2eLiveContext): Promise<Record<string, unknown>> {
  const ns = e2eNamespaces(ctx.runTag);
  const bulk = await seedNamespace(ctx, ns.bulk, ctx.bulkCount, 'bulk');
  return { namespaces: ns, seeded: { bulk } };
}

export async function runWalm984Phase(
  ctx: E2eLiveContext,
  forbiddenTokens: string[],
): Promise<Record<string, unknown>> {
  const ns = e2eNamespaces(ctx.runTag);
  const planStateDir = path.join(ctx.stateDir, 'walm-984-plan-check');
  const runStateDir = sharedRenewalStateDir(ctx.stateDir);
  const optOutPath = path.join(ctx.stateDir, 'opt-out.txt');
  await writeFile(optOutPath, ctx.optOutOwner ? `${normalizeSuiAddress(ctx.optOutOwner)}\n` : '', { mode: 0o600 });

  const owners = [normalizeSuiAddress(ctx.owner)];
  if (ctx.optOutOwner) owners.push(normalizeSuiAddress(ctx.optOutOwner));
  const ownerFlags = owners.flatMap((o) => ['--owner', o]);
  const common = [
    '--network', ctx.network,
    '--count', String(ctx.bulkCount),
    '--renewal-epochs', String(ctx.renewalEpochs),
    '--writers-file', ctx.writersFile,
    '--opt-out-file', optOutPath,
    '--allow-production',
    ...ownerFlags,
  ];
  const beforeChecksums = await fetchVectorChecksums(ctx.databaseUrl, normalizeSuiAddress(ctx.owner), [ns.bulk]);
  assert.ok(beforeChecksums.size >= ctx.bulkCount, `Expected >=${ctx.bulkCount} seeded rows in ${ns.bulk}`);

  // 1. Read-only plan must not create SQLite or mutate Postgres.
  const planRes = await spawnRenewalCli({ args: ['plan', ...common, '--state-dir', planStateDir] });
  assert.equal(planRes.exitCode, 0, `plan failed: ${planRes.stderr}`);
  assert.equal(existsSync(path.join(planStateDir, 'renewal.sqlite')), false, 'plan created renewal.sqlite');
  const planSummary = planRes.events.find((e) => typeof e.eligibleUniqueBlobs === 'number');
  assert.ok(planSummary, 'plan did not emit summary JSON');

  // 2. Intentional stop mid-run via SIGINT.
  const stoppedRes = await spawnRenewalCli({
    args: ['run', ...common, '--state-dir', runStateDir, '--workers', '8', '--chain-concurrency', '4', '--execute'],
    stopAfterMigrated: ctx.stopAfter,
    stopSignal: 'SIGINT',
  });
  assert.notEqual(stoppedRes.exitCode, 0, 'Expected non-zero exit after intentional SIGINT stop');
  assert.equal(await isRenewalAdvisoryLockHeld(ctx.databaseUrl), false, 'Advisory lock still held after SIGINT');

  const statusMid = await spawnRenewalCli({
    args: ['status', '--network', ctx.network, '--state-dir', runStateDir],
  });
  assert.equal(statusMid.exitCode, 0, `status failed: ${statusMid.stderr}`);
  const midJson = statusMid.events.at(-1) as Record<string, any>;
  assert.ok(midJson?.runId, 'status missing runId');
  assert.ok(midJson.counts.migrated >= ctx.stopAfter && midJson.counts.migrated < ctx.bulkCount);

  // 3. Resume same run -> finish cleanly, renew every eligible memory exactly once.
  const resumedRes = await spawnRenewalCli({
    args: ['run', ...common, '--state-dir', runStateDir, '--workers', '8', '--chain-concurrency', '4', '--execute'],
  });
  assert.equal(resumedRes.exitCode, 0, `resumed run failed: ${resumedRes.stderr}`);
  const preflight = resumedRes.events.find((e) => e.event === 'preflight_complete');
  assert.equal(preflight?.resumed, true, 'Second run did not resume incomplete run');

  const runId = String(midJson.runId);
  const exactlyOnce = assertExactlyOnceRenewalJournal(runStateDir, runId);
  const reportPath = path.join(runStateDir, 'runs', runId, 'report.json');
  const skipsPath = path.join(runStateDir, 'runs', runId, 'skips.json');
  const report = JSON.parse(await readFile(reportPath, 'utf8')) as Record<string, any>;
  assert.equal(report.passed, true, 'WALM-984 verification report failed');

  // 4. Verify vectors/embeddings/blob_ids unchanged on bulk namespace.
  const afterChecksums = await fetchVectorChecksums(ctx.databaseUrl, normalizeSuiAddress(ctx.owner), [ns.bulk]);
  for (const [id, before] of beforeChecksums) {
    const after = afterChecksums.get(id);
    assert.ok(after, `Bulk vector ${id} missing after renewal`);
    assert.equal(after.blobId, before.blobId, `blob_id drifted for ${id}`);
    assert.equal(after.embeddingMd5, before.embeddingMd5, `embedding drifted for ${id}`);
    assert.ok(after.endEpoch !== null && (before.endEpoch === null || after.endEpoch >= before.endEpoch));
  }

  await assertNoSecretOrPlaintextLeak(
    [
      { label: 'plan.stdout', content: planRes.stdout },
      { label: 'stopped.stdout', content: stoppedRes.stdout },
      { label: 'resumed.stdout', content: resumedRes.stdout },
      { label: 'report.json', filePath: reportPath },
      { label: 'skips.json', filePath: skipsPath },
    ],
    forbiddenTokens,
  );
  return { runId, planSummary, midCounts: midJson.counts, exactlyOnce, costAudit: report.costAudit, skipsByReason: report.skipsByReason };
}

export async function runExpiryVerifyPhase(ctx: E2eLiveContext): Promise<Record<string, unknown>> {
  const ns = e2eNamespaces(ctx.runTag);
  const normOwner = normalizeSuiAddress(ctx.owner);
  const rows = await fetchVectorChecksums(ctx.databaseUrl, normOwner, [ns.short]);
  const ids = [...rows.keys()];
  assert.ok(ids.length > 0, `No rows found in ${ns.short} for expiry-verify`);

  // Force relayer expiry sweep on short-lease test rows and confirm end_epoch never regresses.
  await resetExpirySyncedAt(ctx.databaseUrl, ids);
  const recall = await ctx.client.recall(ns.short, `e2e-sentinel-${ctx.runTag}-short`, { limit: 10 });
  assert.ok(recall.results.length > 0, 'Renewed memory missing from recall after old object expiry');
  assert.equal(recall.dropped_count ?? recall.dropped ?? 0, 0, 'Recall dropped expired-old-object memory');

  const listing = await ctx.client.listAllMemories(normOwner);
  const shortItems = listing.memories.filter((m) => m.namespace_id === ns.short);
  assert.ok(shortItems.length > 0, 'Short-lease renewed memories missing from Read API');
  for (const item of shortItems) {
    assert.equal(item.status, 'active', `Memory ${item.memory_id} flipped to ${item.status}`);
    assert.ok(item.end_epoch !== null && item.expires_at !== null, `Missing expiry on ${item.memory_id}`);
  }
  return {
    checkedCount: shortItems.length,
    recalledCount: recall.results.length,
    statuses: shortItems.map((i) => ({ id: i.memory_id, end_epoch: i.end_epoch, status: i.status })),
  };
}

export async function runCleanupPhase(ctx: E2eLiveContext): Promise<Record<string, unknown>> {
  const ns = e2eNamespaces(ctx.runTag);
  const deleted: Record<string, number> = {};
  for (const [key, name] of Object.entries(ns)) {
    const res = await ctx.client.forget(name);
    deleted[key] = res.deleted;
  }
  return { deleted };
}
