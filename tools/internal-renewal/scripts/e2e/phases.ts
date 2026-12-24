import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { normalizeSuiAddress } from '@mysten/sui/utils';
import { RENEWAL_BIN_PREFIX, buildE2eCleanupCommand, shellQuote } from '../../src/cli-modes.js';
import { sleepWithSignal } from '../../src/retry.js';
import { shortIdentifier } from '../../src/ui.js';
import { withRateLimitRetry, type E2eMemWalClient } from './client.js';
import {
  assertExactlyOnceRenewalJournal,
  assertNoSecretOrPlaintextLeak,
  spawnRenewalCli,
  type E2eDb,
  type E2eDbNamespaceRow,
  type TestnetGuardResult,
} from './runner.js';

export interface E2eLiveContext {
  runTag: string;
  network: 'testnet';
  owner: string;
  optOutOwner?: string;
  explicitOwners?: string[];
  explicitEnvFiles?: string[];
  writersFile: string;
  stateDir: string;
  databaseUrl: string;
  serverUrl: string;
  client: E2eMemWalClient;
  db: E2eDb;
  bulkCount: number;
  stopAfter: number;
  renewalEpochs: number;
  concurrencyMaxPerMinute: number;
  expirySweepTimeoutSec: number;
  deleteOldBlobCli: boolean;
  signal: AbortSignal;
  onProgress?: (event: string, data?: Record<string, unknown>) => void;
}

interface E2eNamespaces {
  bulk: string;
  live: string;
  forget: string;
  restore: string;
  short: string;
}

const E2E_NAMESPACE_RE = /^renew-e2e-(.+)-(bulk|live|forget|restore|short)$/;

export function parseE2eNamespace(namespace: string): { runTag: string; suffix: string } | null {
  const m = E2E_NAMESPACE_RE.exec(namespace.trim());
  if (!m) return null;
  return { runTag: m[1], suffix: m[2] };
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

export interface StaleE2eSessionSummary {
  staleNamespaces: E2eDbNamespaceRow[];
  staleRunTags: string[];
  totalStaleRows: number;
}

export function findStaleE2eNamespaces(
  rows: E2eDbNamespaceRow[],
  currentRunTag: string,
): StaleE2eSessionSummary {
  const ownNamespaces = new Set(Object.values(e2eNamespaces(currentRunTag)));
  const staleNamespaces = rows.filter(
    (row) => row.rowCount > 0 && !ownNamespaces.has(row.namespace),
  );
  const tagSet = new Set<string>();
  let totalStaleRows = 0;
  for (const row of staleNamespaces) {
    totalStaleRows += row.rowCount;
    const parsed = parseE2eNamespace(row.namespace);
    if (parsed && parsed.runTag !== currentRunTag) {
      tagSet.add(parsed.runTag);
    }
  }
  return {
    staleNamespaces,
    staleRunTags: [...tagSet],
    totalStaleRows,
  };
}

export class StaleE2eSessionsError extends Error {
  readonly staleNamespaces: E2eDbNamespaceRow[];
  readonly staleRunTags: string[];
  readonly totalStaleRows: number;
  readonly cleanupCommand: string;

  constructor(params: {
    owner: string;
    currentRunTag: string;
    staleNamespaces: E2eDbNamespaceRow[];
    staleRunTags: string[];
    totalStaleRows: number;
    explicitOwners?: string[];
    explicitEnvFiles?: string[];
  }) {
    let cleanupCommand: string;
    if (params.staleRunTags.length > 0) {
      cleanupCommand = buildE2eCleanupCommand({
        runTags: params.staleRunTags,
        owners: params.explicitOwners,
        envFiles: params.explicitEnvFiles,
      });
    } else {
      const fallbackParts = [`${RENEWAL_BIN_PREFIX} -- e2e-cleanup`];
      for (const owner of params.explicitOwners ?? []) {
        fallbackParts.push('--owner', shellQuote(owner));
      }
      for (const envFile of params.explicitEnvFiles ?? []) {
        fallbackParts.push('--env-file', shellQuote(envFile));
      }
      cleanupCommand = fallbackParts.join(' ');
    }
    const shown = params.staleNamespaces.slice(0, 8);
    const extraCount = params.staleNamespaces.length - shown.length;
    const nsDetails =
      shown.map((r) => `${r.namespace} (${r.rowCount})`).join(', ') +
      (extraCount > 0 ? `, +${extraCount} more` : '');
    const ownerShort = shortIdentifier(normalizeSuiAddress(params.owner), 10, 6);
    const tagSummary =
      params.staleRunTags.length > 0 ? `tags: ${params.staleRunTags.join(', ')}` : 'untagged';
    super(
      `Found ${params.totalStaleRows} stale E2E row(s) in ${params.staleNamespaces.length} namespace(s) for ${ownerShort} ` +
        `(${tagSummary}; excluding runTag=${params.currentRunTag}): ${nsDetails}. ` +
        `Stale sessions consume --count slots during stop-resume and concurrency. ` +
        `Clean them up first: ${cleanupCommand}`,
    );
    this.name = 'StaleE2eSessionsError';
    this.staleNamespaces = params.staleNamespaces;
    this.staleRunTags = params.staleRunTags;
    this.totalStaleRows = params.totalStaleRows;
    this.cleanupCommand = cleanupCommand;
  }
}

export async function assertNoStaleE2eSessions(
  db: Pick<E2eDb, 'listE2eNamespaces'>,
  owner: string,
  currentRunTag: string,
  options: { explicitOwners?: string[]; explicitEnvFiles?: string[] } = {},
): Promise<void> {
  const rows = await db.listE2eNamespaces(owner);
  const { staleNamespaces, staleRunTags, totalStaleRows } = findStaleE2eNamespaces(
    rows,
    currentRunTag,
  );
  if (staleNamespaces.length === 0) return;
  throw new StaleE2eSessionsError({
    owner,
    currentRunTag,
    staleNamespaces,
    staleRunTags,
    totalStaleRows,
    explicitOwners: options.explicitOwners,
    explicitEnvFiles: options.explicitEnvFiles,
  });
}

export function sharedRenewalStateDir(stateDir: string): string {
  return path.join(stateDir, 'renewal-state');
}

async function seedNamespace(
  ctx: E2eLiveContext,
  namespace: string,
  count: number,
  label: string,
): Promise<number> {
  const items = Array.from({ length: count }, (_, i) => {
    const idx = i + 1;
    return {
      text: `e2e-sentinel-${ctx.runTag}-${label}-${idx}: verified memory payload #${idx}`,
    };
  });
  const blobIds = await ctx.client.rememberBulkAndWait(
    namespace,
    items,
    180_000,
    ctx.signal,
    (info) => {
      ctx.onProgress?.('seed_batch', {
        owner: ctx.owner,
        accountId: ctx.client.accountId,
        namespace,
        ...info,
      });
    },
  );
  return blobIds.length;
}

export async function runPreflightPhase(
  ctx: E2eLiveContext,
  guard: TestnetGuardResult,
): Promise<Record<string, unknown>> {
  ctx.onProgress?.('preflight_step', { step: 'health', detail: 'checking relayer /health & write_ready...' });
  const health = await ctx.client.sdk.health();
  assert.equal(health.status, 'ok', `Relayer /health not ok: ${JSON.stringify(health)}`);
  assert.equal(health.write_ready, true, `Relayer write_ready is false: ${JSON.stringify(health)}`);

  ctx.onProgress?.('preflight_step', { step: 'advisory_lock', detail: 'checking Postgres renewal advisory lock...' });
  const lockHeld = await ctx.db.isRenewalAdvisoryLockHeld();
  assert.equal(lockHeld, false, 'Postgres renewal advisory lock is already held');

  ctx.onProgress?.('preflight_step', { step: 'stale_sessions', detail: 'checking Postgres for stale renew-e2e-* sessions...' });
  await assertNoStaleE2eSessions(ctx.db, ctx.owner, ctx.runTag, {
    explicitOwners: ctx.explicitOwners,
    explicitEnvFiles: ctx.explicitEnvFiles,
  });

  ctx.onProgress?.('preflight_step', {
    step: 'writer_balances',
    detail: `fetching Sui/WAL balances for ${guard.writers.length} testnet writer(s)...`,
  });
  const balances = await guard.chain.getWriterBalances(guard.writers.map((w) => w.fundingAddress));
  const result = {
    relayerVersion: health.version ?? null,
    relayerNetwork: guard.relayerConfig.network,
    graphqlShortChainId: guard.graphqlShortChainId,
    writerCount: guard.writers.length,
    trustedUploaderCount: guard.trustedUploaderCount,
    balances,
  };
  ctx.onProgress?.('preflight_ready', result);
  return result;
}

export async function runSeedPhase(ctx: E2eLiveContext): Promise<Record<string, unknown>> {
  const ns = e2eNamespaces(ctx.runTag);
  ctx.onProgress?.('seed_started', { namespace: ns.bulk, count: ctx.bulkCount });
  const bulk = await seedNamespace(ctx, ns.bulk, ctx.bulkCount, 'bulk');
  ctx.onProgress?.('seed_done', { namespace: ns.bulk, seeded: bulk });
  return { namespaces: ns, seeded: { bulk } };
}

export async function runStopResumePhase(
  ctx: E2eLiveContext,
  forbiddenTokens: string[],
): Promise<Record<string, unknown>> {
  await assertNoStaleE2eSessions(ctx.db, ctx.owner, ctx.runTag, {
    explicitOwners: ctx.explicitOwners,
    explicitEnvFiles: ctx.explicitEnvFiles,
  });
  const ns = e2eNamespaces(ctx.runTag);
  const planStateDir = path.join(ctx.stateDir, 'stop-resume-plan-check');
  const runStateDir = sharedRenewalStateDir(ctx.stateDir);
  const optOutPath = path.join(ctx.stateDir, 'opt-out.txt');
  await writeFile(optOutPath, ctx.optOutOwner ? `${normalizeSuiAddress(ctx.optOutOwner)}\n` : '', { mode: 0o600 });

  const owners = [normalizeSuiAddress(ctx.owner)];
  if (ctx.optOutOwner) owners.push(normalizeSuiAddress(ctx.optOutOwner));
  const ownerFlags = owners.flatMap((o) => ['--owner', o]);
  const common = [
    '--network', ctx.network,
    '--relayer-url', ctx.serverUrl,
    '--count', String(ctx.bulkCount),
    '--renewal-epochs', String(ctx.renewalEpochs),
    '--writers-file', ctx.writersFile,
    '--opt-out-file', optOutPath,
    '--allow-production',
    ...ownerFlags,
  ];
  const beforeChecksums = await ctx.db.fetchVectorChecksums(normalizeSuiAddress(ctx.owner), [ns.bulk]);
  assert.ok(beforeChecksums.size >= ctx.bulkCount, `Expected >=${ctx.bulkCount} seeded rows in ${ns.bulk}`);

  const emitChildEvent = (step: string, ev: Record<string, unknown>) => {
    const { at: childAt, event: childEvent, ...rest } = ev;
    ctx.onProgress?.('renewal_event', {
      phase: 'stop-resume',
      step,
      ...(childEvent !== undefined ? { childEvent } : {}),
      ...(childAt !== undefined ? { childAt } : {}),
      ...rest,
    });
  };

  // 1. Read-only plan must not create SQLite or mutate Postgres.
  ctx.onProgress?.('stop_resume_step', { step: 'plan', status: 'started' });
  const childEnv = { TOOLS_RENEWAL_DATABASE_URL: ctx.databaseUrl };
  const planRes = await spawnRenewalCli({
    args: ['plan', ...common, '--state-dir', planStateDir],
    env: childEnv,
    onEvent: (ev) => emitChildEvent('plan', ev),
    signal: ctx.signal,
  });
  assert.equal(planRes.exitCode, 0, `plan failed: ${planRes.stderr}`);
  assert.equal(existsSync(path.join(planStateDir, 'renewal.sqlite')), false, 'plan created renewal.sqlite');
  const planSummary = planRes.events.find((e) => typeof e.eligibleUniqueBlobs === 'number');
  assert.ok(planSummary, 'plan did not emit summary JSON');
  ctx.onProgress?.('stop_resume_step', {
    step: 'plan',
    status: 'completed',
    eligibleUniqueBlobs: planSummary.eligibleUniqueBlobs,
    estimatedWal: planSummary.estimatedWal,
    skipsTotal: planSummary.skipsTotal,
  });

  // 2. Intentional stop mid-run via SIGINT.
  ctx.onProgress?.('stop_resume_step', { step: 'stop', status: 'started', stopAfter: ctx.stopAfter });
  const stoppedRes = await spawnRenewalCli({
    args: ['run', ...common, '--state-dir', runStateDir, '--workers', '8', '--chain-concurrency', '4', '--execute'],
    env: childEnv,
    stopAfterMigrated: ctx.stopAfter,
    stopSignal: 'SIGINT',
    onEvent: (ev) => emitChildEvent('stop', ev),
    signal: ctx.signal,
  });
  assert.notEqual(stoppedRes.exitCode, 0, 'Expected non-zero exit after intentional SIGINT stop');
  assert.equal(await ctx.db.isRenewalAdvisoryLockHeld(), false, 'Advisory lock still held after SIGINT');
  ctx.onProgress?.('stop_resume_step', { step: 'stop', status: 'completed' });

  const statusMid = await spawnRenewalCli({
    args: ['status', '--network', ctx.network, '--state-dir', runStateDir],
    signal: ctx.signal,
  });
  assert.equal(statusMid.exitCode, 0, `status failed: ${statusMid.stderr}`);
  const midJson = statusMid.events.at(-1) as Record<string, any>;
  assert.ok(midJson?.runId, 'status missing runId');
  assert.ok(midJson.counts.migrated >= ctx.stopAfter && midJson.counts.migrated < ctx.bulkCount);
  ctx.onProgress?.('stop_resume_step', {
    step: 'status',
    status: 'completed',
    runId: midJson.runId,
    counts: midJson.counts,
  });

  // 3. Resume same run -> finish cleanly, renew every eligible memory exactly once.
  ctx.onProgress?.('stop_resume_step', { step: 'resume', status: 'started', runId: midJson.runId });
  const resumedRes = await spawnRenewalCli({
    args: ['run', ...common, '--state-dir', runStateDir, '--workers', '8', '--chain-concurrency', '4', '--execute'],
    env: childEnv,
    onEvent: (ev) => emitChildEvent('resume', ev),
    signal: ctx.signal,
  });
  assert.equal(resumedRes.exitCode, 0, `resumed run failed: ${resumedRes.stderr}`);
  const preflight = resumedRes.events.find((e) => e.event === 'preflight_complete');
  assert.equal(preflight?.resumed, true, 'Second run did not resume incomplete run');
  ctx.onProgress?.('stop_resume_step', { step: 'resume', status: 'completed', runId: midJson.runId });

  ctx.onProgress?.('stop_resume_step', { step: 'verify_checksums', status: 'started' });
  const runId = String(midJson.runId);
  const exactlyOnce = assertExactlyOnceRenewalJournal(runStateDir, runId);
  const reportPath = path.join(runStateDir, 'runs', runId, 'report.json');
  const skipsPath = path.join(runStateDir, 'runs', runId, 'skips.json');
  const report = JSON.parse(await readFile(reportPath, 'utf8')) as Record<string, any>;
  assert.equal(report.passed, true, 'Stop/resume verification report failed');

  // 4. Verify vectors/embeddings/blob_ids unchanged on bulk namespace.
  const afterChecksums = await ctx.db.fetchVectorChecksums(normalizeSuiAddress(ctx.owner), [ns.bulk]);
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
      { label: 'plan.stderr', content: planRes.stderr },
      { label: 'stopped.stdout', content: stoppedRes.stdout },
      { label: 'stopped.stderr', content: stoppedRes.stderr },
      { label: 'status.stdout', content: statusMid.stdout },
      { label: 'status.stderr', content: statusMid.stderr },
      { label: 'resumed.stdout', content: resumedRes.stdout },
      { label: 'resumed.stderr', content: resumedRes.stderr },
      { label: 'report.json', filePath: reportPath },
      { label: 'skips.json', filePath: skipsPath },
    ],
    forbiddenTokens,
  );
  return {
    runId,
    planSummary,
    midCounts: midJson.counts,
    exactlyOnce,
    costAudit: report.costAudit,
    skipsByReason: report.skipsByReason,
  };
}

export async function runExpiryVerifyPhase(
  ctx: Pick<E2eLiveContext, 'runTag' | 'owner' | 'db' | 'client' | 'expirySweepTimeoutSec' | 'signal'> & {
    onProgress?: E2eLiveContext['onProgress'];
  },
  pollIntervalMs = 5_000,
): Promise<Record<string, unknown>> {
  const ns = e2eNamespaces(ctx.runTag);
  const normOwner = normalizeSuiAddress(ctx.owner);
  const beforeRows = await ctx.db.fetchVectorChecksums(normOwner, [ns.short]);
  const ids = [...beforeRows.keys()];
  assert.ok(ids.length > 0, `No rows found in ${ns.short} for expiry-verify`);

  // Clear expiry_synced_at + expires_at and wait for the relayer's 5-minute sweep to complete
  // query_blob_storage_leases + set_memory_expiry (which repopulates expires_at only when
  // end_epoch <= storage_end_epoch, proving write-back completed without provenance failure).
  ctx.onProgress?.('expiry_step', {
    step: 'reset_expiry',
    namespace: ns.short,
    detail: `resetting expiry_synced_at & expires_at on ${ids.length} row(s) in ${ns.short}...`,
  });
  await ctx.db.resetExpiryForSweep(ids);
  const timeoutMs = ctx.expirySweepTimeoutSec * 1_000;
  const deadline = Date.now() + timeoutMs;
  const waitStartedAt = Date.now();
  let afterRows = await ctx.db.fetchVectorChecksums(normOwner, [ns.short]);

  while (!ids.every((id) => {
    const row = afterRows.get(id);
    return Boolean(row?.expirySyncedAt && row?.expiresAt);
  })) {
    let syncedCount = 0;
    let expiresAtCount = 0;
    let pendingCount = 0;
    let minEndEpoch: number | null = null;
    let maxEndEpoch: number | null = null;
    for (const id of ids) {
      const row = afterRows.get(id);
      if (row?.expirySyncedAt) syncedCount += 1;
      if (row?.expiresAt) expiresAtCount += 1;
      if (!row?.expirySyncedAt || !row?.expiresAt) pendingCount += 1;
      if (row?.endEpoch !== null && row?.endEpoch !== undefined) {
        minEndEpoch = minEndEpoch === null ? row.endEpoch : Math.min(minEndEpoch, row.endEpoch);
        maxEndEpoch = maxEndEpoch === null ? row.endEpoch : Math.max(maxEndEpoch, row.endEpoch);
      }
    }
    ctx.onProgress?.('expiry_poll', {
      namespace: ns.short,
      total: ids.length,
      pending: pendingCount,
      syncedCount,
      expiresAtCount,
      minEndEpoch,
      maxEndEpoch,
      elapsedMs: Date.now() - waitStartedAt,
    });
    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      throw new Error(
        `Timed out after ${ctx.expirySweepTimeoutSec}s waiting for relayer expiry sweep write-back (${pendingCount}/${ids.length} rows still pending in ${ns.short})`,
      );
    }
    await sleepWithSignal(Math.min(pollIntervalMs, remaining), ctx.signal);
    afterRows = await ctx.db.fetchVectorChecksums(normOwner, [ns.short]);
  }
  const sweepWaitMs = Date.now() - waitStartedAt;

  ctx.onProgress?.('expiry_step', {
    step: 'recall_check',
    namespace: ns.short,
    detail: `sweep complete (${ids.length} rows synced) · verifying SDK recall on ${ns.short}...`,
  });
  for (const [id, before] of beforeRows) {
    const after = afterRows.get(id);
    assert.ok(after, `Short-lease vector ${id} missing after expiry sweep`);
    assert.ok(after.expirySyncedAt !== null, `Vector ${id} still has NULL expiry_synced_at`);
    assert.ok(after.expiresAt !== null, `Vector ${id} still has NULL expires_at after expiry sweep`);
    assert.ok(after.endEpoch !== null, `Vector ${id} has NULL end_epoch after expiry sweep`);
    if (before.endEpoch !== null) {
      assert.ok(
        after.endEpoch >= before.endEpoch,
        `Vector ${id} end_epoch regressed during expiry sweep: ${before.endEpoch} -> ${after.endEpoch}`,
      );
    }
  }

  const recall = await withRateLimitRetry(
    () =>
      ctx.client.sdk.recall({
        query: `e2e-sentinel-${ctx.runTag}-short`,
        namespace: ns.short,
        limit: 10,
      }),
    { signal: ctx.signal },
  );
  assert.ok(recall.results.length > 0, 'Renewed memory missing from recall after old object expiry');
  assert.equal(recall.dropped_count ?? 0, 0, 'Recall dropped expired-old-object memory');

  ctx.onProgress?.('expiry_step', {
    step: 'read_api_check',
    namespace: ns.short,
    detail: `recall ok (${recall.results.length} hits) · verifying Read API statuses for ${ns.short}...`,
  });

  const listing = await ctx.client.listAllMemories(normOwner);
  const shortItems = listing.memories.filter((m) => m.namespace_id === ns.short);
  assert.ok(
    shortItems.length >= beforeRows.size,
    `Short-lease renewed memories missing from Read API (${shortItems.length}/${beforeRows.size})`,
  );
  for (const item of shortItems) {
    assert.equal(item.status, 'active', `Memory ${item.memory_id} flipped to ${item.status}`);
    assert.ok(item.end_epoch !== null && item.expires_at !== null, `Missing expiry on ${item.memory_id}`);
    const before = beforeRows.get(item.memory_id);
    if (before?.endEpoch !== null && before?.endEpoch !== undefined) {
      assert.ok(
        item.end_epoch >= before.endEpoch,
        `Read API end_epoch regressed for ${item.memory_id}: ${before.endEpoch} -> ${item.end_epoch}`,
      );
    }
  }
  return {
    checkedCount: shortItems.length,
    recalledCount: recall.results.length,
    sweepWaitMs,
    statuses: shortItems.map((i) => ({ id: i.memory_id, end_epoch: i.end_epoch, status: i.status })),
  };
}

export async function runCleanupPhase(
  ctx: Pick<E2eLiveContext, 'runTag' | 'client' | 'signal' | 'onProgress'>,
): Promise<{ deleted: Record<string, number>; totalDeleted: number }> {
  const ns = e2eNamespaces(ctx.runTag);
  const entries = Object.entries(ns);
  const deleted: Record<string, number> = {};
  let totalDeleted = 0;
  for (let idx = 0; idx < entries.length; idx++) {
    const [key, name] = entries[idx];
    ctx.onProgress?.('cleanup_namespace_start', {
      key,
      namespace: name,
      index: idx + 1,
      total: entries.length,
      totalDeleted,
    });
    const res = await ctx.client.forget(name, ctx.signal);
    deleted[key] = res.deleted;
    totalDeleted += res.deleted;
    ctx.onProgress?.('cleanup_namespace', {
      key,
      namespace: name,
      deleted: res.deleted,
      index: idx + 1,
      total: entries.length,
      totalDeleted,
    });
  }
  return { deleted, totalDeleted };
}
