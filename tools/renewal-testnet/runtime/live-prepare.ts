import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import type postgres from 'postgres';

type LiveConfig = {
  runId: string;
  count: number;
  sourceOffset?: number;
  walrusAggregatorUrl?: string;
  sidecarUrl?: string;
  sidecarAuthToken?: string;
  scratch: string;
  immutablePackageId: string;
  optOutUndefined?: boolean;
};

type LiveHelpers = {
  fetchAttrs: (objectId: string) => Promise<Record<string, string>>;
};

const sha = (bytes: Uint8Array | string) =>
  createHash('sha256').update(bytes).digest('hex');

export async function prepareLiveCohort(
  sql: ReturnType<typeof postgres>,
  config: LiveConfig,
  limit: number,
  offset: number,
  metric: (event: string, data: Record<string, unknown>) => void,
  helpers: LiveHelpers,
) {
  const baseOffset = (config.sourceOffset ?? 0) + offset;
  const pageSize = Math.max(limit * 3, limit + 50);
  const skips: Record<string, unknown>[] = [];
  await mkdir(path.join(config.scratch, 'ciphertext'), { recursive: true });
  await mkdir(path.join(config.scratch, 'downloads'), { recursive: true });
  await mkdir(path.join(config.scratch, 'skips'), { recursive: true });

  const deleteRows = await sql`
    SELECT owner, blob_id FROM delete_blobs_tracking
    WHERE state IN ('pending', 'claimed', 'in_progress')`;
  const deleteSet = new Set(
    deleteRows.map((r: { owner: string; blob_id: string }) => `${r.owner}\0${r.blob_id}`),
  );

  const aggregator = (config.walrusAggregatorUrl ?? '').replace(/\/$/, '');
  assert.ok(aggregator, 'walrusAggregatorUrl is required for live cohort download');
  assert.ok(config.sidecarUrl, 'SIDECAR_URL (sidecarUrl in config) is required for live object resolution');

  let seeded = 0;
  let scanned = 0;
  let cursor = baseOffset;
  let currentEpoch: number | null = null;

  while (seeded < limit) {
    const batch = await sql`
      SELECT v.id, v.owner, v.namespace, v.blob_id, v.end_epoch,
             COALESCE(v.blob_size_bytes, 0)::int AS ciphertext_bytes, a.account_id
      FROM vector_entries v
      LEFT JOIN accounts a ON a.owner = v.owner
      LEFT JOIN memory_tombstones t ON t.memory_id = v.id
      WHERE t.memory_id IS NULL
      ORDER BY v.id
      LIMIT ${pageSize} OFFSET ${cursor}`;
    if (!batch.length) break;
    cursor += batch.length;
    scanned += batch.length;

    const byOwner = new Map<string, Set<string>>();
    for (const row of batch) {
      if (deleteSet.has(`${row.owner}\0${row.blob_id}`)) {
        skips.push({ vectorEntryId: row.id, reason: 'delete_blobs_tracking' });
        continue;
      }
      if (!row.account_id) {
        skips.push({ vectorEntryId: row.id, reason: 'no_account' });
        continue;
      }
      const bucket = byOwner.get(row.owner) ?? new Set<string>();
      bucket.add(row.blob_id);
      byOwner.set(row.owner, bucket);
    }

    const leaseByBlob = new Map<string, { objectId: string; storageEndEpoch: number | null }>();
    for (const [owner, blobIds] of byOwner) {
      const ids = [...blobIds];
      const headers: Record<string, string> = { 'content-type': 'application/json' };
      if (config.sidecarAuthToken) headers.authorization = `Bearer ${config.sidecarAuthToken}`;
      const response = await fetch(`${config.sidecarUrl!.replace(/\/$/, '')}/walrus/query-blobs`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ owner, blobIds: ids, includeStorageLease: true, limit: ids.length }),
        signal: AbortSignal.timeout(120_000),
      });
      assert.equal(response.status, 200, `sidecar query-blobs for ${owner}`);
      const body = (await response.json()) as {
        blobs?: Array<{ blobId: string; objectId: string; storageEndEpoch: number }>;
        nonexistentBlobIds?: string[];
        currentEpoch?: number;
      };
      if (typeof body.currentEpoch === 'number') currentEpoch = body.currentEpoch;
      for (const blob of body.blobs ?? []) {
        leaseByBlob.set(blob.blobId, { objectId: blob.objectId, storageEndEpoch: blob.storageEndEpoch });
      }
      for (const missing of body.nonexistentBlobIds ?? []) {
        leaseByBlob.set(missing, { objectId: '', storageEndEpoch: null });
      }
    }

    for (const row of batch) {
      if (seeded >= limit) break;
      if (deleteSet.has(`${row.owner}\0${row.blob_id}`) || !row.account_id) continue;
      const lease = leaseByBlob.get(row.blob_id);
      if (!lease?.objectId) {
        skips.push({ vectorEntryId: row.id, reason: 'missing_object', blobId: row.blob_id });
        continue;
      }
      const chainEnd = lease.storageEndEpoch;
      if (chainEnd === null || chainEnd === undefined) {
        skips.push({ vectorEntryId: row.id, reason: 'missing_object', detail: 'no_end_epoch' });
        continue;
      }
      if (currentEpoch !== null && currentEpoch >= chainEnd) {
        skips.push({ vectorEntryId: row.id, reason: 'expired', currentEpoch, endEpoch: chainEnd });
        continue;
      }
      if (row.end_epoch !== null && Number(row.end_epoch) !== Number(chainEnd)) {
        skips.push({
          vectorEntryId: row.id,
          reason: 'lease_desync',
          vectorEndEpoch: row.end_epoch,
          chainEndEpoch: chainEnd,
        });
        continue;
      }
      const response = await fetch(`${aggregator}/v1/blobs/${row.blob_id}`, { signal: AbortSignal.timeout(120_000) });
      if (response.status !== 200) {
        skips.push({ vectorEntryId: row.id, reason: 'unavailable', status: response.status });
        continue;
      }
      const bytes = new Uint8Array(await response.arrayBuffer());
      const ciphertextSha = sha(bytes);
      const metadata = await helpers.fetchAttrs(lease.objectId);
      const inserted = await sql`
        INSERT INTO exercise_renewal_memories(
          run_id, memory_id, owner_index, owner, account_id, namespace,
          plaintext_sha256, ciphertext_sha256, plaintext_bytes, ciphertext_bytes,
          source_blob_id, source_object_id, source_end_epoch, current_object_id, current_end_epoch,
          source_metadata, stage, vector_entry_id)
        VALUES(
          ${config.runId}, ${seeded}, ${seeded % 2}, ${row.owner}, ${row.account_id}, ${row.namespace},
          ${'live-unknown'}, ${ciphertextSha}, ${0}, ${bytes.length},
          ${row.blob_id}, ${lease.objectId}, ${chainEnd}, ${lease.objectId}, ${chainEnd},
          ${sql.json(metadata)}, 'seeded', ${row.id})
        ON CONFLICT (run_id, memory_id) DO NOTHING
        RETURNING memory_id`;
      if (inserted.length) {
        await writeFile(path.join(config.scratch, 'ciphertext', `${seeded}.bin`), bytes);
        seeded += 1;
      }
    }
    if (batch.length < pageSize) break;
  }

  const skipPath = path.join(config.scratch, 'skips', 'cohort.json');
  await writeFile(skipPath, JSON.stringify({ skipped: skips, seeded, scanned, currentEpoch }, null, 2));
  metric('live_cohort_prepared', { seeded, skipped: skips.length, scanned, skipPath, currentEpoch });
  assert.ok(seeded > 0, 'Live cohort selection produced no seeded rows');
  return { seeded, skipped: skips.length, skips };
}