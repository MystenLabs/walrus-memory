import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import { normalizeSuiAddress } from '@mysten/sui/utils';
import { sleepWithSignal } from '../../src/retry.js';
import { assertMcpRecallHealthy, rememberViaMcpAndWait, withRateLimitRetry } from './client.js';
import {
  assertNoStaleE2eSessions,
  e2eNamespaces,
  sharedRenewalStateDir,
  type E2eLiveContext,
} from './phases.js';
import {
  assertNoSecretOrPlaintextLeak,
  buildSanitizedChildEnv,
  spawnRenewalCli,
  type CliRunResult,
  type TestnetGuardResult,
} from './runner.js';

const exec = promisify(execFile);

/** Attach a no-op rejection observer so an early throw in the main loop never emits UnhandledPromiseRejection. */
function observeBackground<T>(promise: Promise<T>): Promise<T> {
  promise.catch(() => {});
  return promise;
}

export async function runConcurrencyPhase(
  ctx: E2eLiveContext,
  guard: TestnetGuardResult,
  forbiddenTokens: string[],
): Promise<Record<string, unknown>> {
  await assertNoStaleE2eSessions(ctx.db, ctx.owner, ctx.runTag, {
    explicitOwners: ctx.explicitOwners,
    explicitEnvFiles: ctx.explicitEnvFiles,
  });
  const ns = e2eNamespaces(ctx.runTag);
  const normOwner = normalizeSuiAddress(ctx.owner);
  const runStateDir = sharedRenewalStateDir(ctx.stateDir);

  // Seed concurrency namespaces right before the run (idempotent if already present),
  // batching across namespaces into <=20-item `/api/remember/bulk` calls to stay within
  // per-delegate-key weighted rate limits.
  const existing = await ctx.db.fetchVectorChecksums(normOwner, [ns.live, ns.forget, ns.restore, ns.short]);
  const countIn = (name: string) => [...existing.values()].filter((r) => r.namespace === name).length;
  const targets = [
    { key: 'live', namespace: ns.live, target: 15 },
    { key: 'forget', namespace: ns.forget, target: 5 },
    { key: 'restore', namespace: ns.restore, target: 5 },
    { key: 'short', namespace: ns.short, target: 3 },
  ] as const;
  const restoreSeededHere = countIn(ns.restore) < 5;
  const seedItems: Array<{ namespace: string; text: string }> = [];
  const seeded: Record<'live' | 'forget' | 'restore' | 'short', number> = {
    live: countIn(ns.live),
    forget: countIn(ns.forget),
    restore: countIn(ns.restore),
    short: countIn(ns.short),
  };
  for (const spec of targets) {
    if (seeded[spec.key] < spec.target) {
      for (let i = 1; i <= spec.target; i++) {
        seedItems.push({
          namespace: spec.namespace,
          text: `e2e-sentinel-${ctx.runTag}-${spec.key}-${i}: verified memory payload #${i}`,
        });
      }
      seeded[spec.key] = spec.target;
    }
  }
  if (seedItems.length > 0) {
    ctx.onProgress?.('concurrency_seed', {
      owner: normOwner,
      accountId: ctx.client.accountId,
      count: seedItems.length,
      seeded,
    });
    await ctx.client.rememberBulkItemsAndWait(seedItems, {
      signal: ctx.signal,
      onBatchProgress: (info) => {
        ctx.onProgress?.('concurrency_seed_batch', {
          owner: normOwner,
          accountId: ctx.client.accountId,
          ...info,
        });
      },
    });
  }

  const baseline = await ctx.client.listAllMemories(normOwner, { signal: ctx.signal });
  assert.ok(baseline.cursor, 'Expected non-null baseline Read API cursor');

  const liveRows = await ctx.db.fetchVectorChecksums(normOwner, [ns.live]);
  const importanceTargetIds = [...liveRows.keys()].slice(0, 2);
  assert.ok(importanceTargetIds.length > 0, `No rows found in ${ns.live} for importance update check`);

  const mcp = await ctx.client.mcpSession();
  const phaseAbort = new AbortController();
  const forwardAbort = () => phaseAbort.abort(ctx.signal.reason ?? new Error('Run aborted'));
  if (ctx.signal.aborted) {
    forwardAbort();
  } else {
    ctx.signal.addEventListener('abort', forwardAbort, { once: true });
  }

  let recallSamples = 0;
  let mcpRecallSamples = 0;
  let forgotDuringRun = false;
  let updatedImportanceDuringRun = false;
  let renewalDone = false;
  let settledRenewal: Promise<CliRunResult> | null = null;
  const backgroundTasks: Array<Promise<unknown>> = [];
  const concurrentOps: Array<Promise<unknown>> = [];

  try {
    // Sharing `renewal-state` skips already-renewed `ns.bulk` blobs via `already_renewed`
    // and renews all 28 concurrency-test memories inside the rate-capped window.
    const renewalPromise = observeBackground(
      spawnRenewalCli({
        args: [
          'run', '--network', ctx.network, '--relayer-url', ctx.serverUrl, '--owner', normOwner,
          '--count', '50', '--renewal-epochs', String(ctx.renewalEpochs),
          '--writers-file', ctx.writersFile, '--state-dir', runStateDir,
          '--workers', '4', '--chain-concurrency', '2',
          '--max-per-minute', String(ctx.concurrencyMaxPerMinute),
          '--allow-production', '--new-run', '--execute',
        ],
        env: { TOOLS_RENEWAL_DATABASE_URL: ctx.databaseUrl },
        signal: phaseAbort.signal,
        onEvent: (ev) => {
          const { at: childAt, event: childEvent, ...rest } = ev;
          ctx.onProgress?.('renewal_event', {
            phase: 'concurrency',
            step: 'run',
            ...(childEvent !== undefined ? { childEvent } : {}),
            ...(childAt !== undefined ? { childAt } : {}),
            ...rest,
          });
          if (phaseAbort.signal.aborted) return;
          if ((ev.event === 'prepare_complete' || ev.event === 'cohort_scanned') && !forgotDuringRun) {
            forgotDuringRun = true;
            ctx.onProgress?.('concurrency_forget', { namespace: ns.forget });
            const op = observeBackground(ctx.client.forget(ns.forget, phaseAbort.signal));
            concurrentOps.push(op);
            backgroundTasks.push(op);
          }
          if (ev.event === 'migrated' && !updatedImportanceDuringRun) {
            updatedImportanceDuringRun = true;
            ctx.onProgress?.('concurrency_importance', { rows: importanceTargetIds.length });
            const op = observeBackground(ctx.db.updateVectorImportance(importanceTargetIds, 0.92));
            concurrentOps.push(op);
            backgroundTasks.push(op);
          }
        },
      }),
    );
    settledRenewal = observeBackground(
      renewalPromise.finally(() => {
        renewalDone = true;
      }),
    );

    const concurrentWrite = observeBackground(
      ctx.client
        .rememberAndWait(
          ns.live,
          `e2e-sentinel-${ctx.runTag}-concurrent-write: switched editor to Helix`,
          { signal: phaseAbort.signal },
        )
        .then((res) => {
          ctx.onProgress?.('concurrency_memory_created', {
            source: 'sdk',
            owner: normOwner,
            accountId: ctx.client.accountId,
            namespace: ns.live,
            blobId: res.blobId,
            jobId: res.jobId,
          });
          return res;
        }),
    );
    backgroundTasks.push(concurrentWrite);

    const mcpWrite = observeBackground(
      rememberViaMcpAndWait(mcp, {
        namespace: ns.live,
        text: `e2e-sentinel-${ctx.runTag}-mcp-write: prefers dark mode terminal`,
        signal: phaseAbort.signal,
      }).then((res) => {
        ctx.onProgress?.('concurrency_memory_created', {
          source: 'mcp',
          owner: normOwner,
          accountId: ctx.client.accountId,
          namespace: ns.live,
          blobId: res.blobId,
          jobId: res.jobId,
        });
        return res;
      }),
    );
    backgroundTasks.push(mcpWrite);

    const liveSentinelPrefix = `e2e-sentinel-${ctx.runTag}-live`;
    while (!renewalDone) {
      if (phaseAbort.signal.aborted) {
        throw new Error('Concurrency phase aborted');
      }
      const sdkRecall = await withRateLimitRetry(
        () =>
          ctx.client.sdk.recall({
            query: liveSentinelPrefix,
            namespace: ns.live,
            limit: 15,
          }),
        { signal: phaseAbort.signal },
      );
      assert.ok(sdkRecall.results.length > 0, 'SDK recall returned 0 results during renewal');
      assert.equal(sdkRecall.dropped_count ?? 0, 0, 'SDK recall dropped hits during renewal');
      recallSamples += 1;

      const mcpRecall = await withRateLimitRetry(
        () =>
          mcp.callTool(
            'memwal_recall',
            { namespace: ns.live, query: liveSentinelPrefix, limit: 5 },
            phaseAbort.signal,
          ),
        { signal: phaseAbort.signal },
      );
      assertMcpRecallHealthy(mcpRecall, liveSentinelPrefix);
      mcpRecallSamples += 1;
      ctx.onProgress?.('concurrency_sample', {
        recallSamples,
        mcpRecallSamples,
        renewalDone,
      });

      if (!renewalDone) {
        await Promise.race([
          sleepWithSignal(6_000, phaseAbort.signal),
          settledRenewal.then(() => undefined, () => undefined),
        ]);
      }
    }

    ctx.onProgress?.('concurrency_step', {
      step: 'wait_background',
      detail: 'waiting for renewal, SDK/MCP writes, and concurrent ops to settle...',
    });
    const [renewRes, wroteSdk, wroteMcp] = await Promise.all([settledRenewal, concurrentWrite, mcpWrite]);
    await Promise.all(concurrentOps);
    assert.equal(renewRes.exitCode, 0, `Concurrency renewal failed: ${renewRes.stderr}`);
    assert.equal(forgotDuringRun, true, 'Concurrent forget did not trigger during renewal');
    assert.equal(updatedImportanceDuringRun, true, 'Concurrent importance update did not trigger during renewal');
    assert.ok(wroteMcp.blobId, 'MCP remember did not confirm blob_id');

    // Verify concurrent importance update survived renewal commit.
    ctx.onProgress?.('concurrency_step', {
      step: 'verify_post_ops',
      detail: `verifying importance survival (${importanceTargetIds.length} rows) & forgotten ${ns.forget}...`,
    });
    const postLiveRows = await ctx.db.fetchVectorChecksums(normOwner, [ns.live]);
    for (const id of importanceTargetIds) {
      assert.equal(postLiveRows.get(id)?.importance, 0.92, `importance update lost on ${id}`);
    }

    // Verify forgotten namespace stays deleted (0 hits) and surfaces tombstones in Read API.
    const forgetRecall = await withRateLimitRetry(
      () =>
        ctx.client.sdk.recall({
          query: `e2e-sentinel-${ctx.runTag}-forget`,
          namespace: ns.forget,
          limit: 10,
        }),
      { signal: ctx.signal },
    );
    assert.equal(forgetRecall.results.length, 0, 'Forgotten namespace still recalled after renewal');

    // Console incremental Read API check (Ed25519 + optional owner bearer token).
    ctx.onProgress?.('concurrency_step', {
      step: 'read_api_incremental',
      detail: 'verifying Read API incremental cursor & deleted tombstones...',
    });
    const incSigned = await ctx.client.listAllMemories(normOwner, {
      cursor: baseline.cursor,
      signal: ctx.signal,
    });
    assert.equal(incSigned.mustResync, false, 'Read API forced must_resync unexpectedly');
    assert.ok(incSigned.memories.some((m) => m.namespace_id === ns.live && m.status === 'active' && m.end_epoch !== null));
    assert.ok(incSigned.deleted.some((d) => d.namespace_id === ns.forget), 'Forgotten tombstones missing from deleted[]');
    let bearerChecked = false;
    if (ctx.client.ownerBearerToken) {
      ctx.onProgress?.('concurrency_step', {
        step: 'read_api_bearer',
        detail: 'verifying Read API incremental cursor with owner bearer token...',
      });
      const incBearer = await ctx.client.listAllMemories(normOwner, {
        cursor: baseline.cursor,
        useBearerToken: true,
        signal: ctx.signal,
      });
      assert.ok(incBearer.memories.some((m) => m.namespace_id === ns.live && m.status === 'active'));
      bearerChecked = true;
    }

    const completeEv = renewRes.events.find((e) => e.event === 'run_complete');
    const runId = String(completeEv?.runId ?? '');
    const reportPath = path.join(runStateDir, 'runs', runId, 'report.json');
    const skipsPath = path.join(runStateDir, 'runs', runId, 'skips.json');
    const report = JSON.parse(await readFile(reportPath, 'utf8')) as Record<string, any>;
    const migratedRecords = Array.isArray(report.records)
      ? report.records.filter((r: any) => r.stage === 'migrated')
      : [];
    const migratedByBlob = new Map<string, any>(migratedRecords.map((r: any) => [String(r.blobId), r]));

    // Restore provenance check: query on-chain leases by exact blobIds via Sui gRPC +
    // archival GraphQL (unbounded by /api/restore's 100-object owner-wide scan cap) to
    // prove renewed objects pass trusted-uploader provenance, then exercise /api/restore
    // end-to-end and assert full count when uncapped.
    const restoreRows = await ctx.db.fetchVectorChecksums(normOwner, [ns.restore]);
    const restoreBlobIds = [...new Set([...restoreRows.values()].map((r) => r.blobId))];
    assert.ok(restoreBlobIds.length >= 5, `Expected >=5 rows in ${ns.restore}, got ${restoreBlobIds.length}`);

    ctx.onProgress?.('concurrency_step', {
      step: 'restore_provenance',
      detail: `checking on-chain provenance for ${restoreBlobIds.length} restore blob(s) via Sui gRPC & GraphQL...`,
    });
    const ownerLeases = await guard.chain.listOwnerLeases({
      owner: normOwner,
      blobIds: restoreBlobIds,
      trustedUploaders: guard.trustedUploaders,
      signal: ctx.signal,
      onProgress: (lp) => {
        ctx.onProgress?.('concurrency_step', {
          step: 'restore_provenance',
          detail: `restore provenance (${restoreBlobIds.length} blobs): gRPC p${lp.pages} (${lp.objectsSeen} objs) · GraphQL prov ${lp.provenanceChecked}`,
          quietLog: true,
        });
      },
    });
    for (const blobId of restoreBlobIds) {
      const lease = ownerLeases.leasesByBlobId.get(blobId);
      assert.ok(lease, `Provenance lease check rejected renewed blob ${blobId}`);
      const row = [...restoreRows.values()].find((r) => r.blobId === blobId);
      const rec = migratedByBlob.get(blobId);
      if (restoreSeededHere) {
        assert.ok(
          rec?.newObjectId && typeof rec?.newEndEpoch === 'number',
          `Freshly seeded restore blob ${blobId} was not migrated in concurrency run`,
        );
        assert.ok(
          rec.newEndEpoch > rec.oldEndEpoch,
          `Renewed restore blob ${blobId} did not advance endEpoch (${rec.oldEndEpoch} -> ${rec.newEndEpoch})`,
        );
      }
      const minExpectedEpoch = Math.max(row?.endEpoch ?? 0, Number(rec?.newEndEpoch ?? 0));
      if (minExpectedEpoch > 0) {
        assert.ok(
          lease.storageEndEpoch >= minExpectedEpoch,
          `On-chain lease for ${blobId} regressed: got ${lease.storageEndEpoch}, expected >= ${minExpectedEpoch}`,
        );
      }
      if (rec?.newObjectId && Number(rec.newEndEpoch) === lease.storageEndEpoch) {
        assert.equal(
          normalizeSuiAddress(lease.objectId),
          normalizeSuiAddress(rec.newObjectId),
          `On-chain lease query did not surface renewed objectId ${rec.newObjectId} for ${blobId} (got ${lease.objectId})`,
        );
      }
    }

    ctx.onProgress?.('concurrency_step', {
      step: 'restore_api',
      detail: `forgetting & restoring ${ns.restore} via /api/restore (${restoreBlobIds.length} blobs)...`,
    });
    await ctx.client.forget(ns.restore, ctx.signal);
    const restored = await withRateLimitRetry(
      () => ctx.client.sdk.restore(ns.restore, 20),
      { signal: ctx.signal },
    );
    assert.equal(restored.failed, 0, `Restore reported permanent failures: ${JSON.stringify(restored)}`);
    assert.equal(
      restored.restored,
      Math.min(restored.total, 20),
      `Restore dropped or transiently failed discovered blobs: ${JSON.stringify(restored)}`,
    );
    if (restored.total < 20) {
      assert.equal(restored.truncated, false, `Restore reported unexpected truncation: ${JSON.stringify(restored)}`);
    }
    if (!restored.source_capped) {
      assert.ok(
        restored.restored >= restoreBlobIds.length,
        `Expected >=${restoreBlobIds.length} restored blobs when uncapped, got ${JSON.stringify(restored)}`,
      );
    }

    // Optional fast old-object burn survival check when local walrus CLI owns the test account.
    let deletedOldObjectId: string | null = null;
    if (ctx.deleteOldBlobCli) {
      const shortRows = await ctx.db.fetchVectorChecksums(normOwner, [ns.short]);
      const shortBlobIds = new Set([...shortRows.values()].map((r) => r.blobId));
      const sample = migratedRecords.find((r: any) => shortBlobIds.has(r.blobId) && r.oldObjectId);
      assert.ok(
        sample?.oldObjectId,
        `--delete-old-blob requested but no migrated record with oldObjectId found for ${ns.short}`,
      );
      ctx.onProgress?.('concurrency_step', {
        step: 'delete_old_blob_cli',
        detail: `deleting pre-renewal Blob object ${String(sample.oldObjectId).slice(0, 12)}... via walrus CLI`,
      });
      await exec(
        'walrus',
        ['delete', '--object-id', sample.oldObjectId, '--context', 'testnet', '--yes'],
        { env: buildSanitizedChildEnv(), signal: ctx.signal, timeout: 120_000 },
      );
      deletedOldObjectId = String(sample.oldObjectId);
      const postDeleteRecall = await withRateLimitRetry(
        () =>
          ctx.client.sdk.recall({
            query: `e2e-sentinel-${ctx.runTag}-short`,
            namespace: ns.short,
            limit: 10,
          }),
        { signal: ctx.signal },
      );
      assert.equal(postDeleteRecall.dropped_count ?? 0, 0, 'Recall dropped hit after deleting oldObjectId');
      assert.ok(
        postDeleteRecall.results.some((r) => r.blob_id === sample.blobId),
        `Renewed blob ${sample.blobId} missing from recall after deleting oldObjectId ${sample.oldObjectId}`,
      );
    }

    ctx.onProgress?.('concurrency_step', {
      step: 'leak_audit',
      detail: 'scanning logs, report.json, and skips.json for secret/plaintext leaks...',
    });

    await assertNoSecretOrPlaintextLeak(
      [
        { label: 'concurrency.stdout', content: renewRes.stdout },
        { label: 'concurrency.stderr', content: renewRes.stderr },
        { label: 'concurrency.report', filePath: reportPath },
        { label: 'concurrency.skips', filePath: skipsPath },
      ],
      forbiddenTokens,
    );
    return {
      runId,
      seeded,
      recallSamples,
      mcpRecallSamples,
      concurrentSdkBlobId: wroteSdk.blobId,
      concurrentMcpBlobId: wroteMcp.blobId,
      importancePreservedIds: importanceTargetIds,
      incrementalUpdatedCount: incSigned.memories.length,
      incrementalDeletedCount: incSigned.deleted.length,
      bearerChecked,
      restoreProvenanceVerified: restoreBlobIds.length,
      restored,
      deletedOldObjectId,
    };
  } finally {
    ctx.signal.removeEventListener('abort', forwardAbort);
    if (!phaseAbort.signal.aborted) {
      phaseAbort.abort(new Error('Concurrency phase teardown'));
    }
    await mcp.close();
    if (settledRenewal) {
      await Promise.allSettled([settledRenewal]);
    }
    await Promise.allSettled(backgroundTasks);
  }
}
