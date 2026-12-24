import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { pathToFileURL } from 'node:url';
import { SuiGrpcClient } from '@mysten/sui/grpc';
import { WalrusClient } from '@mysten/walrus';
import { MetadataWorkerPool } from '../src/metadata.js';

describe('MetadataWorkerPool (real WASM and lifecycle)', () => {
  it('computes RS2 metadata matching WalrusClient.computeBlobMetadata across worker threads', async () => {
    const bytes = new Uint8Array(Buffer.from('hello-memwal-renewal-wasm-test-payload'));
    const numShards = 1000;
    const sui = new SuiGrpcClient({ network: 'testnet', baseUrl: 'https://fullnode.testnet.sui.io:443' });
    const walrus = new WalrusClient({ network: 'testnet', suiClient: sui });
    const expected = await walrus.computeBlobMetadata({ bytes, numShards });

    const pool = new MetadataWorkerPool(2);
    try {
      const [r1, r2] = await Promise.all([
        pool.compute({ bytes, numShards, expectedBlobId: expected.blobId }),
        pool.compute({ bytes, numShards, expectedBlobId: expected.blobId }),
      ]);
      assert.equal(r1.blobId, expected.blobId);
      assert.equal(r2.blobId, expected.blobId);
      assert.deepEqual(r1.rootHash, expected.rootHash);
      assert.equal(r1.rootHash.length, 32);
      assert.equal(r1.encodingType, 'RS2');
      assert.equal(r1.unencodedLength, String(bytes.length));

      await assert.rejects(
        () => pool.compute({ bytes, numShards, expectedBlobId: 'wrong-blob-id' }),
        /Computed blobId does not match/,
      );
    } finally {
      await pool.close();
    }
  });

  it('rejects in-flight and queued tasks cleanly on worker crash or close() without hanging', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-worker-'));
    try {
      const slowWorkerPath = path.join(dir, 'slow-worker.mjs');
      const startedFlag = path.join(dir, 'in-flight.flag');
      await writeFile(
        slowWorkerPath,
        `import { writeFileSync } from 'node:fs';
         import { parentPort } from 'node:worker_threads';
         parentPort.postMessage({ type: 'ready' });
         parentPort.on('message', () => { writeFileSync(${JSON.stringify(startedFlag)}, '1'); });`,
      );
      const pool1 = new MetadataWorkerPool(1, { workerUrl: pathToFileURL(slowWorkerPath) });
      const inFlightCheck = assert.rejects(
        pool1.compute({ bytes: new Uint8Array([1, 2, 3]), numShards: 1000, expectedBlobId: 'any' }),
        /MetadataWorkerPool closed/,
      );
      const queuedCheck = assert.rejects(
        pool1.compute({ bytes: new Uint8Array([4, 5, 6]), numShards: 1000, expectedBlobId: 'any' }),
        /MetadataWorkerPool closed/,
      );
      const deadline = Date.now() + 5_000;
      while (!existsSync(startedFlag) && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 10));
      }
      assert.equal(existsSync(startedFlag), true, 'slow worker should have received the in-flight task');
      await pool1.close();
      await Promise.all([inFlightCheck, queuedCheck]);

      const crashWorkerPath = path.join(dir, 'crash-worker.mjs');
      await writeFile(
        crashWorkerPath,
        `import { parentPort } from 'node:worker_threads';
         parentPort.postMessage({ type: 'ready' });
         parentPort.on('message', () => { process.exit(2); });`,
      );
      const pool2 = new MetadataWorkerPool(1, {
        workerUrl: pathToFileURL(crashWorkerPath),
        maxRestarts: 0,
      });
      const c1Check = assert.rejects(
        pool2.compute({ bytes: new Uint8Array([1]), numShards: 1000, expectedBlobId: 'a' }),
        /exited/,
      );
      const c2Check = assert.rejects(
        pool2.compute({ bytes: new Uint8Array([2]), numShards: 1000, expectedBlobId: 'b' }),
        /exited/,
      );
      await Promise.all([c1Check, c2Check]);
      await pool2.close();
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('keeps queued and new compute() tasks alive during active worker respawn and continues pumping after postMessage throws', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-respawn-'));
    try {
      const bootMarker = path.join(dir, 'boot-count.txt');
      const respawnWorkerPath = path.join(dir, 'respawn-worker.mjs');
      await writeFile(
        respawnWorkerPath,
        `import { existsSync, writeFileSync } from 'node:fs';
         import { parentPort } from 'node:worker_threads';
         const marker = ${JSON.stringify(bootMarker)};
         const isFirstBoot = !existsSync(marker);
         if (isFirstBoot) {
           writeFileSync(marker, '1');
           parentPort.postMessage({ type: 'ready' });
         } else {
           // Simulate a noticeable respawn window before the replacement becomes ready.
           setTimeout(() => parentPort.postMessage({ type: 'ready' }), 80);
         }
         parentPort.on('message', (msg) => {
           if (isFirstBoot) {
             process.exit(3);
           }
           parentPort.postMessage({
             type: 'result',
             id: msg.id,
             result: {
               blobId: 'ok-' + msg.bytes[0],
               rootHash: new Uint8Array(32).fill(5),
               unencodedLength: String(msg.bytes.length),
               encodingType: 'RS2',
             },
           });
         });`,
      );

      const pool = new MetadataWorkerPool(1, {
        workerUrl: pathToFileURL(respawnWorkerPath),
        maxRestarts: 2,
      });
      try {
        // Task 1 crashes the initial worker; Task 2 is already queued; Task 3 arrives during respawn window.
        const t1 = assert.rejects(
          pool.compute({ bytes: new Uint8Array([1]), numShards: 1000, expectedBlobId: 'ok-1' }),
          /exited/,
        );
        const t2 = pool.compute({ bytes: new Uint8Array([2]), numShards: 1000, expectedBlobId: 'ok-2' });
        await t1;
        // At this exact moment slots.length === 0 while replacement worker is still booting!
        const t3 = pool.compute({ bytes: new Uint8Array([3]), numShards: 1000, expectedBlobId: 'ok-3' });
        const [r2, r3] = await Promise.all([t2, t3]);
        assert.equal(r2.blobId, 'ok-2');
        assert.equal(r3.blobId, 'ok-3');

        // Force postMessage() to throw on the first queued task; the second queued task must still dispatch!
        const slot = (pool as any).slots[0];
        const origPostMessage = slot.worker.postMessage.bind(slot.worker);
        let failFirst = true;
        slot.worker.postMessage = (payload: any) => {
          if (failFirst) {
            failFirst = false;
            throw new Error('Synthetic postMessage failure');
          }
          return origPostMessage(payload);
        };
        const pBad = assert.rejects(
          pool.compute({ bytes: new Uint8Array([9]), numShards: 1000, expectedBlobId: 'ok-9' }),
          /Synthetic postMessage failure/,
        );
        const pGood = pool.compute({ bytes: new Uint8Array([4]), numShards: 1000, expectedBlobId: 'ok-4' });
        const [, r4] = await Promise.all([pBad, pGood]);
        assert.equal(r4.blobId, 'ok-4');
      } finally {
        await pool.close();
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('cleans up partially spawned workers if ensureInitialized fails', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'renewal-partial-init-'));
    try {
      const counterPath = path.join(dir, 'count.txt');
      const flakyInitWorker = path.join(dir, 'flaky-init.mjs');
      await writeFile(
        flakyInitWorker,
        `import { appendFileSync, readFileSync } from 'node:fs';
         import { parentPort } from 'node:worker_threads';
         const p = ${JSON.stringify(counterPath)};
         appendFileSync(p, 'x');
         const n = readFileSync(p, 'utf8').length;
         if (n === 2) {
           process.exit(9);
         }
         parentPort.postMessage({ type: 'ready' });
         parentPort.on('message', (msg) => {
           parentPort.postMessage({
             type: 'result',
             id: msg.id,
             result: {
               blobId: 'ok',
               rootHash: new Uint8Array(32).fill(1),
               unencodedLength: String(msg.bytes.length),
               encodingType: 'RS2',
             },
           });
         });`,
      );

      const pool = new MetadataWorkerPool(2, {
        workerUrl: pathToFileURL(flakyInitWorker),
        maxRestarts: 2,
      });
      try {
        // First attempt: worker #2 exits before ready -> worker #1 must be cleaned up (slots=0, allWorkers=0).
        await assert.rejects(
          () => pool.compute({ bytes: new Uint8Array([1]), numShards: 1000, expectedBlobId: 'ok' }),
          /exited/,
        );
        assert.equal((pool as any).slots.length, 0);
        assert.equal((pool as any).allWorkers.size, 0);

        // Retry initializes cleanly with exactly `threads` (2) workers!
        const res = await pool.compute({ bytes: new Uint8Array([1]), numShards: 1000, expectedBlobId: 'ok' });
        assert.equal(res.blobId, 'ok');
        assert.equal((pool as any).slots.length, 2);
      } finally {
        await pool.close();
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
