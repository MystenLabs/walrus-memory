import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import { normalizeSuiAddress } from '@mysten/sui/utils';
import {
  e2eNamespaces,
  seedNamespace,
  sharedRenewalStateDir,
  type E2eLiveContext,
} from './phases.js';
import {
  assertNoSecretOrPlaintextLeak,
  fetchVectorChecksums,
  spawnRenewalCli,
  updateVectorImportance,
} from './runner.js';

const exec = promisify(execFile);

export async function runWalm988Phase(
  ctx: E2eLiveContext,
  forbiddenTokens: string[],
): Promise<Record<string, unknown>> {
  const ns = e2eNamespaces(ctx.runTag);
  const normOwner = normalizeSuiAddress(ctx.owner);
  const runStateDir = sharedRenewalStateDir(ctx.stateDir);

  // Seed WALM-988 namespaces right before concurrency run (idempotent if already present).
  const existing = await fetchVectorChecksums(ctx.databaseUrl, normOwner, [ns.live, ns.forget, ns.restore, ns.short]);
  const countIn = (name: string) => [...existing.values()].filter((r) => r.namespace === name).length;
  const seeded = {
    live: countIn(ns.live) >= 15 ? countIn(ns.live) : await seedNamespace(ctx, ns.live, 15, 'live'),
    forget: countIn(ns.forget) >= 5 ? countIn(ns.forget) : await seedNamespace(ctx, ns.forget, 5, 'forget'),
    restore: countIn(ns.restore) >= 5 ? countIn(ns.restore) : await seedNamespace(ctx, ns.restore, 5, 'restore'),
    short: countIn(ns.short) >= 3 ? countIn(ns.short) : await seedNamespace(ctx, ns.short, 3, 'short'),
  };

  const baseline = await ctx.client.listAllMemories(normOwner);
  assert.ok(baseline.cursor, 'Expected non-null baseline Read API cursor');

  const liveRows = await fetchVectorChecksums(ctx.databaseUrl, normOwner, [ns.live]);
  const importanceTargetIds = [...liveRows.keys()].slice(0, 2);
  assert.ok(importanceTargetIds.length > 0, `No rows found in ${ns.live} for importance update check`);

  const mcp = await ctx.client.mcpSession();
  let recallSamples = 0;
  let mcpRecallSamples = 0;
  let forgotDuringRun = false;
  let updatedImportanceDuringRun = false;
  const concurrentOps: Array<Promise<unknown>> = [];

  try {
    // Sharing `renewal-state` skips already-renewed WALM-984 `ns.bulk` blobs via `already_renewed`
    // and renews all 28 WALM-988 memories inside the rate-capped concurrency window.
    const renewalPromise = spawnRenewalCli({
      args: [
        'run', '--network', ctx.network, '--owner', normOwner,
        '--count', '50', '--renewal-epochs', String(ctx.renewalEpochs),
        '--writers-file', ctx.writersFile, '--state-dir', runStateDir,
        '--workers', '4', '--chain-concurrency', '2',
        '--max-per-minute', String(ctx.walm988MaxPerMinute),
        '--allow-production', '--new-run', '--execute',
      ],
      onEvent: (ev) => {
        if (ev.event === 'prepare_complete' && !forgotDuringRun) {
          forgotDuringRun = true;
          concurrentOps.push(ctx.client.forget(ns.forget));
        }
        if (ev.event === 'migrated' && !updatedImportanceDuringRun) {
          updatedImportanceDuringRun = true;
          concurrentOps.push(updateVectorImportance(ctx.databaseUrl, importanceTargetIds, 0.92));
        }
      },
    });

    let renewalDone = false;
    const settled = renewalPromise.finally(() => { renewalDone = true; });
    const concurrentWrite = ctx.client.rememberAndWait(
      ns.live,
      `e2e-sentinel-${ctx.runTag}-concurrent-write: switched editor to Helix`,
    );
    const mcpWrite = mcp.callTool('memwal_remember', {
      namespace: ns.live,
      text: `e2e-sentinel-${ctx.runTag}-mcp-write: prefers dark mode terminal`,
    });

    while (!renewalDone) {
      const sdkRecall = await ctx.client.recall(ns.live, `e2e-sentinel-${ctx.runTag}-live`, { limit: 15 });
      assert.ok(sdkRecall.results.length > 0, 'SDK recall returned 0 results during renewal');
      assert.equal(sdkRecall.dropped_count ?? sdkRecall.dropped ?? 0, 0, 'SDK recall dropped hits during renewal');
      recallSamples += 1;

      const mcpRecall = await mcp.callTool('memwal_recall', {
        namespace: ns.live,
        query: `e2e-sentinel-${ctx.runTag}-live`,
        limit: 5,
      });
      assert.equal(mcpRecall.isError, false, `MCP recall error during renewal: ${mcpRecall.text}`);
      mcpRecallSamples += 1;
      await new Promise((r) => setTimeout(r, 3_000));
    }

    const [renewRes, wroteSdk, wroteMcp] = await Promise.all([settled, concurrentWrite, mcpWrite]);
    await Promise.all(concurrentOps);
    assert.equal(renewRes.exitCode, 0, `WALM-988 renewal failed: ${renewRes.stderr}`);
    assert.equal(forgotDuringRun, true, 'Concurrent forget did not trigger during renewal');
    assert.equal(updatedImportanceDuringRun, true, 'Concurrent importance update did not trigger during renewal');
    assert.equal(wroteMcp.isError, false, `MCP remember failed: ${wroteMcp.text}`);
    const mcpJobId = /job_id=([0-9a-f-]+)/.exec(wroteMcp.text)?.[1];
    assert.ok(mcpJobId, `MCP remember missing job_id: ${wroteMcp.text}`);
    const mcpStatus = await mcp.callTool('memwal_remember_status', { job_id: mcpJobId, waitMs: 45_000 });
    assert.equal(mcpStatus.isError, false, `MCP remember_status error: ${mcpStatus.text}`);

    // Verify concurrent importance update survived renewal commit.
    const postLiveRows = await fetchVectorChecksums(ctx.databaseUrl, normOwner, [ns.live]);
    for (const id of importanceTargetIds) {
      assert.equal(postLiveRows.get(id)?.importance, 0.92, `importance update lost on ${id}`);
    }

    // Verify forgotten namespace stays deleted (0 hits) and surfaces tombstones in Read API.
    const forgetRecall = await ctx.client.recall(ns.forget, `e2e-sentinel-${ctx.runTag}-forget`, { limit: 10 });
    assert.equal(forgetRecall.results.length, 0, 'Forgotten namespace still recalled after renewal');

    // Console incremental Read API check (Ed25519 + optional owner bearer token).
    const incSigned = await ctx.client.listAllMemories(normOwner, { cursor: baseline.cursor });
    assert.equal(incSigned.mustResync, false, 'Read API forced must_resync unexpectedly');
    assert.ok(incSigned.memories.some((m) => m.namespace_id === ns.live && m.status === 'active' && m.end_epoch !== null));
    assert.ok(incSigned.deleted.some((d) => d.namespace_id === ns.forget), 'Forgotten tombstones missing from deleted[]');
    let bearerChecked = false;
    if (ctx.client.ownerBearerToken) {
      const incBearer = await ctx.client.listAllMemories(normOwner, { cursor: baseline.cursor, useBearerToken: true });
      assert.ok(incBearer.memories.some((m) => m.namespace_id === ns.live && m.status === 'active'));
      bearerChecked = true;
    }

    // Restore provenance check on renewed namespace.
    await ctx.client.forget(ns.restore);
    const restored = await ctx.client.restore(ns.restore, 20);
    assert.ok(restored.restored >= 5, `Expected >=5 restored renewed blobs, got ${JSON.stringify(restored)}`);

    // Optional fast old-object burn survival check when local walrus CLI owns the test account.
    const completeEv = renewRes.events.find((e) => e.event === 'run_complete');
    const runId = String(completeEv?.runId ?? '');
    const reportPath = path.join(runStateDir, 'runs', runId, 'report.json');
    const report = JSON.parse(await readFile(reportPath, 'utf8')) as Record<string, any>;
    let deletedOldObjectId: string | null = null;
    if (ctx.deleteOldBlobCli && Array.isArray(report.records)) {
      const shortRows = await fetchVectorChecksums(ctx.databaseUrl, normOwner, [ns.short]);
      const shortBlobIds = new Set([...shortRows.values()].map((r) => r.blobId));
      const sample = report.records.find((r: any) => shortBlobIds.has(r.blobId) && r.oldObjectId);
      if (sample?.oldObjectId) {
        await exec('walrus', ['delete', '--object-id', sample.oldObjectId, '--context', 'testnet', '--yes']);
        deletedOldObjectId = String(sample.oldObjectId);
        const postDeleteRecall = await ctx.client.recall(ns.short, `e2e-sentinel-${ctx.runTag}-short`, { limit: 5 });
        assert.ok(postDeleteRecall.results.length > 0, 'Renewed blob unreadable after deleting oldObjectId');
      }
    }

    await assertNoSecretOrPlaintextLeak(
      [{ label: 'walm988.stdout', content: renewRes.stdout }, { label: 'walm988.report', filePath: reportPath }],
      forbiddenTokens,
    );
    return {
      runId,
      seeded,
      recallSamples,
      mcpRecallSamples,
      concurrentSdkBlobId: wroteSdk.blobId,
      importancePreservedIds: importanceTargetIds,
      incrementalUpdatedCount: incSigned.memories.length,
      incrementalDeletedCount: incSigned.deleted.length,
      bearerChecked,
      restored,
      deletedOldObjectId,
    };
  } finally {
    await mcp.close();
  }
}
