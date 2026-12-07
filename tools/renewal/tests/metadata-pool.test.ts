import assert from 'node:assert/strict';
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
      const { existsSync } = await import('node:fs');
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
});
