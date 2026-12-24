import { parentPort } from 'node:worker_threads';
import { BlobEncoder } from '@mysten/walrus-wasm';

// Pure local WASM metadata computation — no network access permitted.
globalThis.fetch = async () => {
  throw new Error('Metadata worker network access is disabled');
};

if (!parentPort) {
  throw new Error('Metadata worker requires a parent thread');
}

const encoders = new Map();
function getEncoder(numShards) {
  let enc = encoders.get(numShards);
  if (!enc) {
    enc = new BlobEncoder(numShards);
    encoders.set(numShards, enc);
  }
  return enc;
}

parentPort.postMessage({ type: 'ready' });

parentPort.on('message', ({ id, bytes, numShards }) => {
  try {
    const encoder = getEncoder(numShards);
    const [blobIdBytes, rootHashObj, unencodedLength, encodingType] = encoder.compute_metadata(
      new Uint8Array(bytes),
    );
    const blobId = Buffer.from(blobIdBytes).toString('base64url');
    const rootHash = new Uint8Array(rootHashObj.Digest);
    parentPort.postMessage({
      type: 'result',
      id,
      result: {
        blobId,
        rootHash,
        unencodedLength: String(unencodedLength),
        encodingType: String(encodingType),
      },
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    parentPort.postMessage({
      type: 'error',
      id,
      error: `Walrus metadata computation failed: ${message.slice(0, 300)}`,
    });
  }
});
