import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { SuiGrpcClient } from '@mysten/sui/grpc';
import { WalrusClient } from '@mysten/walrus';
import { MetadataWorkerPool } from '../src/metadata.js';

describe('MetadataWorkerPool (real WASM)', () => {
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
});
