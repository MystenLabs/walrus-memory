import assert from 'node:assert/strict';
import { Worker } from 'node:worker_threads';

export interface EncodedMetadata {
  blobId: string;
  rootHash: Uint8Array;
  unencodedLength: string;
  encodingType: string;
}

interface PendingTask {
  id: number;
  bytes: Uint8Array;
  numShards: number;
  resolve: (value: EncodedMetadata) => void;
  reject: (reason: Error) => void;
}

interface WorkerSlot {
  worker: Worker;
  busy: boolean;
  current?: PendingTask;
}

export interface MetadataWorkerPoolOptions {
  workerUrl?: URL;
  maxRestarts?: number;
}

/**
 * Bounded worker-thread pool for Walrus RS2 metadata encoding.
 * Rejects in-flight and queued work cleanly on close() or unrecoverable worker crash.
 */
export class MetadataWorkerPool {
  private readonly slots: WorkerSlot[] = [];
  private readonly allWorkers = new Set<Worker>();
  private readonly suppressedWorkers = new WeakSet<Worker>();
  private readonly queue: PendingTask[] = [];
  private readonly workerUrl: URL;
  private readonly maxRestarts: number;
  private restartsUsed = 0;
  private nextId = 1;
  private closed = false;
  private initPromise?: Promise<void>;

  constructor(
    readonly threads: number,
    options: MetadataWorkerPoolOptions = {},
  ) {
    assert.ok(
      Number.isInteger(threads) && threads >= 1 && threads <= 16,
      `metadataThreads must be an integer between 1 and 16, got ${threads}`,
    );
    this.workerUrl = options.workerUrl ?? new URL('./metadata-worker.mjs', import.meta.url);
    this.maxRestarts = options.maxRestarts ?? threads * 2;
  }

  private async ensureInitialized(): Promise<void> {
    if (this.closed) throw new Error('MetadataWorkerPool is closed');
    if (this.initPromise) return this.initPromise;
    this.initPromise = Promise.all(
      Array.from({ length: this.threads }, () => this.spawnWorker()),
    ).then(() => {});
    try {
      await this.initPromise;
    } catch (error) {
      this.initPromise = undefined;
      // Terminate any partially spawned workers without respawning so a retry cannot exceed `this.threads`.
      const partial = [...this.allWorkers];
      this.slots.splice(0);
      this.allWorkers.clear();
      for (const worker of partial) {
        this.suppressedWorkers.add(worker);
      }
      await Promise.allSettled(partial.map((w) => w.terminate()));
      throw error;
    }
  }

  private spawnWorker(): Promise<void> {
    if (this.closed) return Promise.reject(new Error('MetadataWorkerPool is closed'));
    return new Promise<void>((resolve, reject) => {
      let worker: Worker;
      try {
        worker = new Worker(this.workerUrl);
      } catch (error) {
        reject(error instanceof Error ? error : new Error(String(error)));
        return;
      }
      this.allWorkers.add(worker);
      const slot: WorkerSlot = { worker, busy: false };
      let ready = false;
      let handledFailure = false;

      worker.on('message', (msg: any) => {
        if (msg?.type === 'ready') {
          ready = true;
          if (this.closed || this.suppressedWorkers.has(worker)) {
            void worker.terminate();
            this.allWorkers.delete(worker);
            reject(new Error('MetadataWorkerPool closed during worker initialization'));
            return;
          }
          this.slots.push(slot);
          resolve();
          this.pump();
          return;
        }
        const task = slot.current;
        slot.current = undefined;
        slot.busy = false;
        if (task) {
          if (msg?.type === 'result') {
            task.resolve({
              blobId: String(msg.result.blobId),
              rootHash: new Uint8Array(msg.result.rootHash),
              unencodedLength: String(msg.result.unencodedLength),
              encodingType: String(msg.result.encodingType),
            });
          } else {
            task.reject(new Error(String(msg?.error ?? 'Metadata worker error')));
          }
        }
        this.pump();
      });

      const onFailure = (error: Error) => {
        if (handledFailure) return;
        handledFailure = true;
        this.allWorkers.delete(worker);
        const idx = this.slots.indexOf(slot);
        if (idx >= 0) this.slots.splice(idx, 1);

        const task = slot.current;
        slot.current = undefined;
        slot.busy = false;
        if (task) task.reject(error);
        if (!ready) reject(error);

        if (this.closed || this.suppressedWorkers.has(worker)) return;

        // Bounded respawn when pool is still active; only fail queued tasks when
        // neither live nor booting replacement workers remain.
        if (ready && this.restartsUsed < this.maxRestarts) {
          this.restartsUsed += 1;
          void this.spawnWorker().catch((respawnErr) => {
            if (this.slots.length === 0 && this.allWorkers.size === 0) {
              this.rejectAllQueued(
                respawnErr instanceof Error ? respawnErr : new Error(String(respawnErr)),
              );
            }
          });
          return;
        }

        if (this.slots.length === 0 && this.allWorkers.size === 0) {
          this.rejectAllQueued(error);
        }
      };

      worker.on('error', onFailure);
      worker.on('exit', (code) => {
        onFailure(
          this.closed
            ? new Error('MetadataWorkerPool closed')
            : new Error(`Metadata worker exited (${code})`),
        );
      });
    });
  }

  private rejectAllQueued(error: Error): void {
    for (const task of this.queue.splice(0)) {
      task.reject(error);
    }
  }

  private pump(): void {
    if (this.closed) return;
    for (const slot of this.slots) {
      while (!slot.busy && !this.closed) {
        const next = this.queue.shift();
        if (!next) return;
        slot.busy = true;
        slot.current = next;
        try {
          slot.worker.postMessage({ id: next.id, bytes: next.bytes, numShards: next.numShards });
        } catch (error) {
          slot.busy = false;
          slot.current = undefined;
          next.reject(error instanceof Error ? error : new Error(String(error)));
        }
      }
    }
  }

  private async runCompute(bytes: Uint8Array, numShards: number): Promise<EncodedMetadata> {
    await this.ensureInitialized();
    if (this.closed) throw new Error('MetadataWorkerPool is closed');
    if (this.slots.length === 0 && this.allWorkers.size === 0) {
      throw new Error('MetadataWorkerPool has no live workers');
    }
    const result = await new Promise<EncodedMetadata>((resolve, reject) => {
      this.queue.push({
        id: this.nextId++,
        bytes,
        numShards,
        resolve,
        reject,
      });
      this.pump();
    });
    assert.equal(BigInt(result.unencodedLength), BigInt(bytes.length), 'Computed unencodedLength mismatch');
    assert.equal(result.rootHash.length, 32, 'Computed rootHash must be 32 bytes');
    assert.equal(result.encodingType, 'RS2', 'Unexpected Walrus encodingType');
    return result;
  }

  async compute(params: {
    bytes: Uint8Array;
    numShards: number;
    expectedBlobId: string;
  }): Promise<EncodedMetadata> {
    const result = await this.runCompute(params.bytes, params.numShards);
    assert.equal(result.blobId, params.expectedBlobId, 'Computed blobId does not match source blobId');
    return result;
  }

  /** Compute metadata for newly generated bytes whose blobId is not yet known (e.g. rehearsal seeding). */
  async computeUnverified(params: {
    bytes: Uint8Array;
    numShards: number;
  }): Promise<EncodedMetadata> {
    return this.runCompute(params.bytes, params.numShards);
  }

  async close(): Promise<void> {
    this.closed = true;
    const closedErr = new Error('MetadataWorkerPool closed');
    this.rejectAllQueued(closedErr);
    for (const slot of this.slots.splice(0)) {
      const task = slot.current;
      slot.current = undefined;
      slot.busy = false;
      if (task) task.reject(closedErr);
    }
    const workers = [...this.allWorkers];
    this.allWorkers.clear();
    await Promise.allSettled(workers.map((w) => w.terminate()));
  }
}
