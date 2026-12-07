import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { bcs } from '@mysten/sui/bcs';
import type { Signer } from '@mysten/sui/cryptography';
import { Transaction } from '@mysten/sui/transactions';
import { fromBase64, normalizeStructTag, normalizeSuiAddress } from '@mysten/sui/utils';
import type { ChainClient } from './chain.js';
import {
  addressBalanceExpiration,
  assertValidBlobObject,
  computeExpiryDate,
  extractAddressOwner,
  extractBlobEndEpoch,
  extractBlobId,
} from './chain.js';
import { computeRequestedEpochs } from './cohort.js';
import type { RenewalDb } from './db.js';
import type { MetadataWorkerPool } from './metadata.js';
import { MAX_WALRUS_EPOCHS, SUI_COIN_TYPE } from './network.js';
import {
  PerMemorySkipError,
  SystemicRunError,
  TransientExhaustedError,
  cleanError,
  fetchBlobWithRetry,
  isConfirmedNotFoundError,
  isDefaultRetryableError,
  withBackoffRetry,
  type RetryOptions,
} from './retry.js';
import type { JournalRecord, MemoryRecord, RenewalStore } from './store.js';
import { AddressBalanceLedger, enforceAddressBalanceCoinIntents } from './writers.js';

const RelayCertificate = bcs.struct('Certificate', {
  signers: bcs.vector(bcs.u16()),
  serializedMessage: bcs.byteVector(),
  signature: bcs.byteVector(),
});

export interface RenewEngineDeps {
  db: RenewalDb;
  chain: ChainClient;
  store: RenewalStore;
  metadataPool: MetadataWorkerPool;
  signers: Map<string, Signer>;
  ledger: AddressBalanceLedger;
  runId: string;
  runDir: string;
  renewalEpochs: number;
  workers: number;
  chainConcurrency: number;
  maxPerMinute?: number;
  execute: boolean;
  retryOptions?: RetryOptions;
  signal?: AbortSignal;
  onMetric?: (event: string, data: Record<string, unknown>) => void;
}

export interface ReconcileSummary {
  checked: number;
  finalized: number;
  replayed: number;
  failedOnChain: number;
  expiredUnsubmitted: number;
}

export interface MigrateBatchSummary {
  total: number;
  migrated: number;
  alreadyMigrated: number;
  skipped: number;
  failedAfterPayment: number;
  stoppedBySystemicError: string | null;
}

export function netGasMist(gasUsed: any): bigint {
  if (!gasUsed) return 0n;
  return (
    BigInt(gasUsed.computationCost ?? 0) +
    BigInt(gasUsed.storageCost ?? 0) -
    BigInt(gasUsed.storageRebate ?? 0)
  );
}

export function extractCreatedBlobObjectId(receipt: any, walrusPackageId: string): string {
  assert.equal(receipt?.effects?.status?.success, true, 'Created Blob requires successful finalized effects');
  const expectedType = normalizeStructTag(`${walrusPackageId}::blob::Blob`);
  const matches = (receipt.effects.changedObjects ?? []).filter(
    (change: any) =>
      change.idOperation === 'Created' &&
      change.outputState === 'ObjectWrite' &&
      typeof receipt.objectTypes?.[change.objectId] === 'string' &&
      normalizeStructTag(receipt.objectTypes[change.objectId]) === expectedType,
  );
  assert.equal(matches.length, 1, `Expected exactly one created ${expectedType}, got ${matches.length}`);
  return String(matches[0].objectId);
}

export function extractCoinWithdrawal(txData: any, coinType: string): bigint {
  const target = normalizeStructTag(coinType);
  let total = 0n;
  for (const input of txData?.inputs ?? []) {
    const w = input?.FundsWithdrawal;
    if (!w || w.typeArg?.$kind !== 'Balance') continue;
    if (normalizeStructTag(w.typeArg.Balance) === target) {
      total += BigInt(w.reservation?.MaxAmountU64 ?? 0);
    }
  }
  return total;
}

export function extractWalWithdrawalFrost(txData: any, walCoinType: string): bigint {
  return extractCoinWithdrawal(txData, walCoinType);
}

function transactionOf(result: any): { kind: 'ok'; tx: any } | { kind: 'failed'; status: unknown; gasUsed?: any } {
  if (result?.Transaction?.status?.success === true) return { kind: 'ok', tx: result.Transaction };
  if (result?.FailedTransaction) {
    return {
      kind: 'failed',
      status: result.FailedTransaction.status,
      gasUsed: result.FailedTransaction.effects?.gasUsed,
    };
  }
  if (result?.Transaction?.effects?.status?.success === true) {
    return { kind: 'ok', tx: result.Transaction };
  }
  throw new Error(`Unexpected transaction response shape: ${JSON.stringify(result).slice(0, 300)}`);
}

function shouldInvalidateWalrusOnError(error: unknown): boolean {
  const msg = cleanError(error);
  return /destroy_zero|balance::split|epoch|committee|storage price/i.test(msg);
}

async function isPreparedExpired(data: any, chain: ChainClient): Promise<boolean> {
  const expiration = data?.expiration;
  if (!expiration || expiration.$kind === 'None') return false;
  const currentEpoch = await chain.getCurrentSuiEpoch();
  if (expiration.ValidDuring) {
    const valid = expiration.ValidDuring;
    if (valid.chain && valid.chain !== chain.network.chainId) {
      throw new SystemicRunError(
        `Saved prepared tx chain ${valid.chain} does not match ${chain.network.network} (${chain.network.chainId})`,
      );
    }
    if (currentEpoch > BigInt(valid.maxEpoch)) return true;
    if (valid.maxTimestamp !== null && valid.maxTimestamp !== undefined) {
      if (BigInt(Date.now()) > BigInt(valid.maxTimestamp)) return true;
    }
    return false;
  }
  if (expiration.Epoch !== undefined && expiration.Epoch !== null) {
    return currentEpoch > BigInt(expiration.Epoch);
  }
  throw new SystemicRunError('Unknown saved transaction expiration format; refusing blind replay');
}

export function isSystemicError(error: unknown): boolean {
  if (error instanceof SystemicRunError || error instanceof TransientExhaustedError) return true;
  if (isDefaultRetryableError(error)) return true;
  const msg = cleanError(error);
  return /Insufficient settled|Insufficient .* address balance|keytool|ECONNREFUSED|ECONNRESET|ETIMEDOUT|CONNECTION_CLOSED|CONNECT_TIMEOUT|too many clients|database|postgres|Shard parameters changed|Chain identifier mismatch|Forbidden service|advisory lock/i.test(
    msg,
  );
}

class Semaphore {
  private available: number;
  private readonly waiters: Array<() => void> = [];

  constructor(limit: number) {
    this.available = limit;
  }

  async run<T>(fn: () => Promise<T>): Promise<T> {
    if (this.available > 0) {
      this.available -= 1;
    } else {
      await new Promise<void>((resolve) => this.waiters.push(resolve));
    }
    try {
      return await fn();
    } finally {
      const next = this.waiters.shift();
      if (next) next();
      else this.available += 1;
    }
  }
}

class RateLimiter {
  private readonly minIntervalMs: number;
  private nextSlotMs = 0;
  private queue: Promise<void> = Promise.resolve();

  constructor(maxPerMinute: number) {
    this.minIntervalMs = Math.ceil(60_000 / Math.max(1, maxPerMinute));
  }

  async acquire(): Promise<void> {
    const gate = this.queue.then(async () => {
      const now = Date.now();
      const wait = Math.max(0, this.nextSlotMs - now);
      this.nextSlotMs = Math.max(now, this.nextSlotMs) + this.minIntervalMs;
      if (wait > 0) await new Promise<void>((resolve) => setTimeout(resolve, wait));
    });
    this.queue = gate.catch(() => {});
    await gate;
  }
}

/**
 * Reconcile every unresolved `prepared` journal entry before sending any new transactions.
 * - Retries transient lookup RPC errors and NEVER treats non-NOT_FOUND errors as unsubmitted.
 * - Already finalized on-chain -> journals `finalized`.
 * - Failed on-chain (`FailedTransaction`) -> journals `failed_on_chain` with gas used.
 * - Confirmed NOT_FOUND & expired -> journals `expired_unsubmitted`.
 * - Confirmed NOT_FOUND & still valid -> exact-byte replay when `--execute` is set.
 */
export async function reconcilePending(deps: RenewEngineDeps): Promise<ReconcileSummary> {
  const pending = deps.store.listPendingPrepared(deps.runId);
  const summary: ReconcileSummary = {
    checked: pending.length,
    finalized: 0,
    replayed: 0,
    failedOnChain: 0,
    expiredUnsubmitted: 0,
  };

  for (const entry of pending) {
    if (deps.signal?.aborted) {
      throw new SystemicRunError('Reconciliation interrupted by shutdown signal');
    }

    const digest = entry.digest ?? String(entry.payload.digest ?? '');
    assert.ok(digest, `Prepared journal entry #${entry.id} is missing digest`);

    // Throws SystemicRunError on transient/non-NOT_FOUND RPC errors; returns null ONLY on confirmed NOT_FOUND.
    const result = await deps.chain.getTransactionOrNull(digest);

    if (result?.FailedTransaction) {
      const gas = netGasMist(result.FailedTransaction.effects?.gasUsed);
      deps.store.appendJournal({
        runId: deps.runId,
        owner: entry.owner,
        blobId: entry.blobId,
        phase: entry.phase,
        state: 'failed_on_chain',
        digest,
        payload: {
          digest,
          sender: entry.payload.sender,
          netGasMist: gas.toString(),
          status: result.FailedTransaction.status,
          reconciledAt: new Date().toISOString(),
        },
      });
      deps.store.recordMemoryError(
        deps.runId,
        entry.owner,
        entry.blobId,
        `Reconciled failed on-chain tx ${digest}`,
      );
      summary.failedOnChain += 1;
      deps.onMetric?.('reconcile_failed_on_chain', {
        owner: entry.owner,
        blobId: entry.blobId,
        phase: entry.phase,
        digest,
      });
      continue;
    }

    if (result?.Transaction?.status?.success === true) {
      recordFinalizedFromChain(deps, entry, digest, result.Transaction);
      summary.finalized += 1;
      continue;
    }

    // Confirmed NOT_FOUND on-chain: inspect exact saved BCS bytes and expiration.
    const savedB64 = entry.payload.bytes;
    if (typeof savedB64 !== 'string' || !savedB64) {
      throw new SystemicRunError(
        `Prepared journal entry #${entry.id} (${digest}) has no saved BCS bytes; manual inspection required`,
      );
    }
    const bytes = fromBase64(savedB64);
    const savedTx = Transaction.from(bytes);
    const data = savedTx.getData();
    assert.equal(await savedTx.getDigest(), digest, `Saved BCS bytes/digest mismatch for ${digest}`);

    if (await isPreparedExpired(data, deps.chain)) {
      deps.store.appendJournal({
        runId: deps.runId,
        owner: entry.owner,
        blobId: entry.blobId,
        phase: entry.phase,
        state: 'expired_unsubmitted',
        digest,
        payload: { digest, sender: data.sender, reconciledAt: new Date().toISOString() },
      });
      summary.expiredUnsubmitted += 1;
      deps.onMetric?.('reconcile_expired_unsubmitted', {
        owner: entry.owner,
        blobId: entry.blobId,
        phase: entry.phase,
        digest,
      });
      continue;
    }

    if (!deps.execute) {
      throw new SystemicRunError(
        `Unresolved unexpired prepared transaction ${digest} (${entry.phase}); re-run with --execute to perform exact-byte replay`,
      );
    }

    const sender = normalizeSuiAddress(String(data.sender ?? ''));
    const signer = deps.signers.get(sender);
    if (!signer) {
      throw new SystemicRunError(
        `No configured writer signer matches prepared tx sender ${sender} for digest ${digest}`,
      );
    }

    const release = await deps.ledger.reserveForTransaction(data);
    try {
      const signed = await signer.signTransaction(bytes);
      deps.onMetric?.('reconcile_exact_replay', {
        owner: entry.owner,
        blobId: entry.blobId,
        phase: entry.phase,
        digest,
      });
      const execResult = await deps.chain.executeTransaction(bytes, signed.signature);
      const parsedExec = transactionOf(execResult);
      if (parsedExec.kind === 'failed') {
        deps.store.appendJournal({
          runId: deps.runId,
          owner: entry.owner,
          blobId: entry.blobId,
          phase: entry.phase,
          state: 'failed_on_chain',
          digest,
          payload: {
            digest,
            sender,
            netGasMist: netGasMist(parsedExec.gasUsed).toString(),
            status: parsedExec.status,
            reconciledAt: new Date().toISOString(),
          },
        });
        summary.failedOnChain += 1;
        continue;
      }
      const waited = await deps.chain.waitForTransaction(digest);
      const parsedFinal = transactionOf(waited);
      if (parsedFinal.kind === 'failed') {
        deps.store.appendJournal({
          runId: deps.runId,
          owner: entry.owner,
          blobId: entry.blobId,
          phase: entry.phase,
          state: 'failed_on_chain',
          digest,
          payload: {
            digest,
            sender,
            netGasMist: netGasMist(parsedFinal.gasUsed).toString(),
            status: parsedFinal.status,
            reconciledAt: new Date().toISOString(),
          },
        });
        summary.failedOnChain += 1;
        continue;
      }
      recordFinalizedFromChain(deps, entry, digest, parsedFinal.tx);
      summary.replayed += 1;
    } finally {
      release();
    }
  }

  assert.equal(
    deps.store.listPendingPrepared(deps.runId).length,
    0,
    'Unresolved prepared transactions remain after reconciliation',
  );
  deps.onMetric?.('reconcile_complete', { runId: deps.runId, ...summary });
  return summary;
}

function recordFinalizedFromChain(
  deps: RenewEngineDeps,
  entry: JournalRecord,
  digest: string,
  finalTx: any,
): void {
  deps.store.appendJournal({
    runId: deps.runId,
    owner: entry.owner,
    blobId: entry.blobId,
    phase: entry.phase,
    state: 'finalized',
    digest,
    payload: {
      digest,
      sender: entry.payload.sender,
      walFrost: entry.payload.walFrost ?? '0',
      suiTipMist: entry.payload.suiTipMist ?? '0',
      gasUsed: finalTx.effects?.gasUsed,
      netGasMist: netGasMist(finalTx.effects?.gasUsed).toString(),
      effects: finalTx.effects,
      objectTypes: finalTx.objectTypes,
      events: finalTx.events,
      reconciledAt: new Date().toISOString(),
    },
  });
  deps.onMetric?.('reconciled', {
    owner: entry.owner,
    blobId: entry.blobId,
    phase: entry.phase,
    digest,
  });
}

/**
 * Execute the full renewal loop for all seeded / failed_after_payment memories in a run.
 * - Explicit `PerMemorySkipError` before any registration attempt skips cleanly and continues.
 * - Ambiguous/post-payment failures NEVER mark `skipped` and preserve checkpoints for resume.
 * - Unexpected pre-payment errors (RPC/chain/DB) halt cleanly without permanently skipping healthy memories.
 */
export async function migrateCohort(deps: RenewEngineDeps): Promise<MigrateBatchSummary> {
  assert.ok(deps.execute, 'migrateCohort requires --execute');
  const memories = deps.store.listMemories(deps.runId);
  const workQueue = memories.filter(
    (m) => m.stage === 'seeded' || m.stage === 'failed_after_payment',
  );
  const alreadyMigrated = memories.filter((m) => m.stage === 'migrated').length;
  const initiallySkipped = memories.filter((m) => m.stage === 'skipped').length;

  const chainSem = new Semaphore(deps.chainConcurrency);
  const rateLimiter = deps.maxPerMinute ? new RateLimiter(deps.maxPerMinute) : null;

  let cursor = 0;
  let stopped = false;
  let systemicError: unknown = null;
  let migratedNow = 0;
  let skippedNow = 0;
  let failedAfterPaymentNow = 0;

  const getFinalized = (row: MemoryRecord, phase: string): JournalRecord | undefined => {
    const entries = deps.store.getJournalEntries(deps.runId, row.owner, row.blobId, phase, 'finalized');
    assert.ok(entries.length <= 1, `Multiple finalized ${phase} receipts for ${row.owner}/${row.blobId}`);
    return entries[0];
  };

  const hasRegisterPaidOrAmbiguous = (row: MemoryRecord): boolean => {
    if (getFinalized(row, 'renew.register')) return true;
    return (
      deps.store.listPendingPrepared(deps.runId, {
        owner: row.owner,
        blobId: row.blobId,
        phase: 'renew.register',
      }).length > 0
    );
  };

  const getFlowStep = (row: MemoryRecord, state: 'encoded' | 'registered' | 'uploaded' | 'certified') => {
    const entries = deps.store.getJournalEntries(deps.runId, row.owner, row.blobId, 'renew.flow', state);
    assert.ok(entries.length <= 1, `Multiple ${state} checkpoints for ${row.owner}/${row.blobId}`);
    return entries[0]?.payload;
  };

  const submitTx = async (
    row: MemoryRecord,
    phase: 'renew.register' | 'renew.certify_transfer',
    tx: Transaction,
  ): Promise<{ digest: string; transaction: any; netGas: bigint; walFrost: bigint; suiTipMist: bigint }> => {
    return chainSem.run(async () => {
      if (rateLimiter) await rateLimiter.acquire();
      const pending = deps.store.listPendingPrepared(deps.runId, {
        owner: row.owner,
        blobId: row.blobId,
        phase,
      });
      if (pending.length > 0) {
        throw new SystemicRunError(
          `Unreconciled prepared tx for ${row.owner}/${row.blobId}/${phase}; run reconcile before retry`,
        );
      }

      const signer = deps.signers.get(normalizeSuiAddress(row.writerAddress));
      if (!signer) {
        throw new SystemicRunError(`No writer signer configured for ${row.writerAddress}`);
      }
      const sender = normalizeSuiAddress(signer.toSuiAddress());
      tx.setSenderIfNotSet(sender);
      enforceAddressBalanceCoinIntents(tx);
      tx.setGasPayment([]);

      // Bind deterministic one-epoch ValidDuring expiration required by Sui for
      // address-balance gas (`gasPayment = []`) and `FundsWithdrawal` inputs.
      const priorAttempts = deps.store.getJournalEntries(deps.runId, row.owner, row.blobId, phase, 'prepared');
      const rebuildTag =
        priorAttempts.length > 0 ? `${phase}:retry:${priorAttempts.length}:${priorAttempts.at(-1)?.digest ?? ''}` : '';
      const [suiEpoch, transactionKind] = await Promise.all([
        deps.chain.getCurrentSuiEpoch(),
        tx.build({ client: deps.chain.sui, onlyTransactionKind: true }),
      ]);
      tx.setExpiration(
        addressBalanceExpiration(suiEpoch, transactionKind, deps.chain.network.chainId, rebuildTag),
      );

      const bytes = await tx.build({ client: deps.chain.sui });
      const built = Transaction.from(bytes);
      const digest = await built.getDigest();
      const data = built.getData();
      assert.deepEqual(data.gasData.payment ?? [], [], 'Writer must use address-balance gas');
      assert.equal(
        data.expiration?.$kind,
        'ValidDuring',
        'Address-balance transaction must carry a ValidDuring expiration',
      );
      const walFrost = extractWalWithdrawalFrost(data, deps.chain.network.walCoinType);
      const suiTipMist = extractCoinWithdrawal(data, SUI_COIN_TYPE);

      const release = await deps.ledger.reserveForTransaction(data);
      let submittedToChain = false;
      try {
        deps.store.appendJournal({
          runId: deps.runId,
          owner: row.owner,
          blobId: row.blobId,
          phase,
          state: 'prepared',
          digest,
          payload: {
            digest,
            sender,
            walFrost: walFrost.toString(),
            suiTipMist: suiTipMist.toString(),
            bytes: Buffer.from(bytes).toString('base64'),
            expiration: data.expiration,
          },
        });

        const signed = await signer.signTransaction(bytes);
        submittedToChain = true;
        const execResult = await deps.chain.executeTransaction(bytes, signed.signature);
        const parsedExec = transactionOf(execResult);
        if (parsedExec.kind === 'failed') {
          if (shouldInvalidateWalrusOnError(JSON.stringify(parsedExec.status))) {
            deps.chain.invalidateWalrusClient();
          }
          deps.store.appendJournal({
            runId: deps.runId,
            owner: row.owner,
            blobId: row.blobId,
            phase,
            state: 'failed_on_chain',
            digest,
            payload: {
              digest,
              sender,
              netGasMist: netGasMist(parsedExec.gasUsed).toString(),
              status: parsedExec.status,
            },
          });
          throw new Error(`On-chain ${phase} failed (${digest}): ${JSON.stringify(parsedExec.status)}`);
        }

        const waited = await deps.chain.waitForTransaction(digest);
        const parsedFinal = transactionOf(waited);
        if (parsedFinal.kind === 'failed') {
          if (shouldInvalidateWalrusOnError(JSON.stringify(parsedFinal.status))) {
            deps.chain.invalidateWalrusClient();
          }
          deps.store.appendJournal({
            runId: deps.runId,
            owner: row.owner,
            blobId: row.blobId,
            phase,
            state: 'failed_on_chain',
            digest,
            payload: {
              digest,
              sender,
              netGasMist: netGasMist(parsedFinal.gasUsed).toString(),
              status: parsedFinal.status,
            },
          });
          throw new Error(`Finalized ${phase} failed (${digest}): ${JSON.stringify(parsedFinal.status)}`);
        }

        const gas = netGasMist(parsedFinal.tx.effects?.gasUsed);
        deps.store.appendJournal({
          runId: deps.runId,
          owner: row.owner,
          blobId: row.blobId,
          phase,
          state: 'finalized',
          digest,
          payload: {
            digest,
            sender,
            walFrost: walFrost.toString(),
            suiTipMist: suiTipMist.toString(),
            gasUsed: parsedFinal.tx.effects?.gasUsed,
            netGasMist: gas.toString(),
            effects: parsedFinal.tx.effects,
            objectTypes: parsedFinal.tx.objectTypes,
            events: parsedFinal.tx.events,
          },
        });
        return { digest, transaction: parsedFinal.tx, netGas: gas, walFrost, suiTipMist };
      } catch (error) {
        if (shouldInvalidateWalrusOnError(error)) {
          deps.chain.invalidateWalrusClient();
        }
        if (!submittedToChain) {
          deps.store.appendJournal({
            runId: deps.runId,
            owner: row.owner,
            blobId: row.blobId,
            phase,
            state: 'aborted_before_submit',
            digest,
            payload: { digest, sender, error: cleanError(error) },
          });
        }
        throw error;
      } finally {
        release();
      }
    });
  };

  const migrateOne = async (row: MemoryRecord): Promise<void> => {
    const existingReg = getFinalized(row, 'renew.register');
    const existingCert = getFinalized(row, 'renew.certify_transfer');

    // Load ciphertext from local run scratch; re-fetch if missing or truncated/corrupted on disk.
    const cipherFile = path.join(deps.runDir, 'ciphertext', `${row.seq}.bin`);
    let bytes: Uint8Array | null = null;
    try {
      const candidate = new Uint8Array(await readFile(cipherFile));
      if (createHash('sha256').update(candidate).digest('hex') === row.ciphertextSha256) {
        bytes = candidate;
      }
    } catch {
      // Missing local scratch file; will re-download below.
    }
    if (!bytes) {
      const fetched = await fetchBlobWithRetry(
        `${deps.chain.network.walrusAggregatorUrl}/v1/blobs/${row.blobId}`,
        deps.retryOptions,
      );
      if (fetched.status === 'not_found') {
        if (!existingReg) {
          throw new PerMemorySkipError(
            'unavailable',
            `Source blob ${row.blobId} returned HTTP ${fetched.httpStatus} before registration`,
            { httpStatus: fetched.httpStatus },
          );
        }
        throw new Error(`Ciphertext unavailable after registration for ${row.blobId}`);
      }
      bytes = fetched.bytes;
    }

    const bytesSha = createHash('sha256').update(bytes).digest('hex');
    if (bytesSha !== row.ciphertextSha256) {
      throw new SystemicRunError(
        `Ciphertext SHA-256 mismatch for ${row.owner}/${row.blobId} (expected ${row.ciphertextSha256}, got ${bytesSha})`,
      );
    }

    // Single Walrus systemState read per memory when needed.
    const sysState = !existingReg ? await deps.chain.getSystemState() : null;

    // Re-read authoritative on-chain source object & metadata before any payment.
    let liveSourceEnd = row.sourceEndEpoch;
    let metadata = row.sourceMetadata;
    if (!existingReg) {
      let sourceObject: any;
      try {
        sourceObject = await deps.chain.getObject(row.sourceObjectId);
      } catch (error) {
        if (isConfirmedNotFoundError(error)) {
          throw new PerMemorySkipError(
            'missing_object',
            `Source object ${row.sourceObjectId} disappeared before registration`,
          );
        }
        throw error;
      }
      liveSourceEnd = extractBlobEndEpoch(sourceObject);
      if (sysState!.epoch >= liveSourceEnd) {
        throw new PerMemorySkipError(
          'expired',
          `Source blob ${row.sourceObjectId} expired at epoch ${liveSourceEnd} (current ${sysState!.epoch})`,
          { currentEpoch: sysState!.epoch, sourceEndEpoch: liveSourceEnd },
        );
      }
      const liveOwner = extractAddressOwner(sourceObject);
      if (liveOwner !== normalizeSuiAddress(row.owner)) {
        throw new PerMemorySkipError(
          'missing_object',
          `Source object ${row.sourceObjectId} owner changed before registration`,
        );
      }
      assert.equal(extractBlobId(sourceObject), row.blobId, 'Source object blobId mismatch');
      assert.equal(String(sourceObject.json?.size), String(bytes.length), 'Source object size mismatch');
      const liveMetadata = await deps.chain.fetchBlobMetadata(row.sourceObjectId);
      if (Object.keys(row.sourceMetadata).length > 0 && Object.keys(liveMetadata).length === 0) {
        throw new SystemicRunError(
          `Refusing to wipe non-empty sourceMetadata for ${row.sourceObjectId} with empty dynamic-field read`,
        );
      }
      metadata = liveMetadata;
    }

    // 1. Immutable lease plan (journaled before registration).
    const savedPlans = deps.store.getJournalEntries(
      deps.runId,
      row.owner,
      row.blobId,
      'renew.lease_plan',
      'planned',
    );
    assert.ok(savedPlans.length <= 1, 'Multiple lease plans require inspection');
    let plan = savedPlans[0]?.payload as
      | {
          inputObjectId: string;
          inputEndEpoch: number;
          currentEpoch: number;
          numShards: number;
          requestedEpochs: number;
          targetEndEpoch: number;
        }
      | undefined;

    if (!plan) {
      assert.ok(!existingReg, 'Finalized registration exists without a saved lease plan');
      const requestedEpochs = computeRequestedEpochs(deps.renewalEpochs, liveSourceEnd, sysState!.epoch);
      if (requestedEpochs < 1 || requestedEpochs > MAX_WALRUS_EPOCHS) {
        throw new PerMemorySkipError(
          'at_max_horizon',
          `Requested lease (${requestedEpochs} epochs) exceeds Walrus 1..${MAX_WALRUS_EPOCHS} limit`,
          { currentEpoch: sysState!.epoch, sourceEndEpoch: liveSourceEnd, requestedEpochs },
        );
      }
      plan = {
        inputObjectId: row.sourceObjectId,
        inputEndEpoch: liveSourceEnd,
        currentEpoch: sysState!.epoch,
        numShards: sysState!.numShards,
        requestedEpochs,
        targetEndEpoch: sysState!.epoch + requestedEpochs,
      };
      deps.store.appendJournal({
        runId: deps.runId,
        owner: row.owner,
        blobId: row.blobId,
        phase: 'renew.lease_plan',
        state: 'planned',
        payload: plan,
      });
    }

    // 2. Encode metadata + generate durable nonce (persists exact registered attributes).
    let encoded = getFlowStep(row, 'encoded') as
      | {
          blobId: string;
          rootHash: string;
          nonce: string;
          numShards: number;
          unencodedSize: number;
          ciphertextSha256: string;
          metadata?: Record<string, string>;
        }
      | undefined;

    if (!encoded) {
      assert.ok(!existingReg && !existingCert, 'Paid work exists without encoded checkpoint');
      const computed = await deps.metadataPool.compute({
        bytes,
        numShards: plan.numShards,
        expectedBlobId: row.blobId,
      });
      encoded = {
        blobId: computed.blobId,
        rootHash: Buffer.from(computed.rootHash).toString('base64'),
        nonce: randomBytes(32).toString('base64'),
        numShards: plan.numShards,
        unencodedSize: bytes.length,
        ciphertextSha256: row.ciphertextSha256,
        metadata,
      };
      deps.store.appendJournal({
        runId: deps.runId,
        owner: row.owner,
        blobId: row.blobId,
        phase: 'renew.flow',
        state: 'encoded',
        payload: encoded,
      });
    } else if (encoded.metadata) {
      metadata = encoded.metadata;
    }

    const nonce = fromBase64(encoded.nonce);
    const rootHash = fromBase64(encoded.rootHash);
    assert.equal(nonce.length, 32, 'Saved nonce must be 32 bytes');
    assert.equal(rootHash.length, 32, 'Saved rootHash must be 32 bytes');

    // 3. Register new Blob (owned temporarily by writer until certification + transfer).
    let registered = getFlowStep(row, 'registered') as
      | { blobId: string; blobObjectId: string; txDigest: string; nonce: string }
      | undefined;
    let regReceipt = existingReg;

    if (regReceipt) {
      const createdId = extractCreatedBlobObjectId(regReceipt.payload, deps.chain.network.walrusPackageId);
      assert.notEqual(createdId, row.sourceObjectId, 'Renewal must create a new Blob object');
      if (!registered) {
        registered = {
          blobId: encoded.blobId,
          blobObjectId: createdId,
          txDigest: regReceipt.digest!,
          nonce: encoded.nonce,
        };
        deps.store.appendJournal({
          runId: deps.runId,
          owner: row.owner,
          blobId: row.blobId,
          phase: 'renew.flow',
          state: 'registered',
          digest: regReceipt.digest,
          payload: registered,
        });
      }
    } else {
      if (sysState!.numShards !== encoded.numShards) {
        throw new SystemicRunError(
          `Shard parameters changed (${encoded.numShards} -> ${sysState!.numShards}); preserving checkpoint and stopping`,
        );
      }
      const walrus = deps.chain.getWalrusClient();
      const tx = new Transaction();
      tx.add(
        walrus.sendUploadRelayTip({
          size: bytes.length,
          blobDigest: new Uint8Array(Buffer.from(row.ciphertextSha256, 'hex')),
          nonce,
        }),
      );
      const blob = tx.add(
        walrus.registerBlob({
          size: bytes.length,
          epochs: plan.requestedEpochs,
          blobId: encoded.blobId,
          rootHash,
          deletable: true,
          attributes: metadata,
        }),
      );
      tx.transferObjects([blob], normalizeSuiAddress(row.writerAddress));
      const res = await submitTx(row, 'renew.register', tx);
      const createdId = extractCreatedBlobObjectId(res.transaction, deps.chain.network.walrusPackageId);
      assert.notEqual(createdId, row.sourceObjectId, 'Renewal must create a new Blob object');
      registered = {
        blobId: encoded.blobId,
        blobObjectId: createdId,
        txDigest: res.digest,
        nonce: encoded.nonce,
      };
      deps.store.appendJournal({
        runId: deps.runId,
        owner: row.owner,
        blobId: row.blobId,
        phase: 'renew.flow',
        state: 'registered',
        digest: res.digest,
        payload: registered,
      });
      regReceipt = getFinalized(row, 'renew.register');
    }

    // 4. Upload to Walrus upload relay & certify + transfer to original owner.
    // Note: No seal_encrypt_fence — ciphertext is unchanged, and historical accounts
    // whose access_counter_version rotated would abort with ENoAccess after payment.
    let certified = getFlowStep(row, 'certified') as
      | { blobId: string; blobObjectId: string; certifyDigest: string }
      | undefined;
    let certReceipt = existingCert;

    if (certReceipt) {
      if (!certified) {
        certified = {
          blobId: encoded.blobId,
          blobObjectId: registered.blobObjectId,
          certifyDigest: certReceipt.digest!,
        };
        deps.store.appendJournal({
          runId: deps.runId,
          owner: row.owner,
          blobId: row.blobId,
          phase: 'renew.flow',
          state: 'certified',
          digest: certReceipt.digest,
          payload: certified,
        });
      }
    } else {
      // Before uploading/re-certifying, check if a prior certify+transfer already succeeded on chain.
      const preCertObj = await deps.chain.getObject(registered.blobObjectId, { retryNotFound: true });
      const preCertOwner = extractAddressOwner(preCertObj);
      const isAlreadyTransferredAndCertified =
        preCertOwner === normalizeSuiAddress(row.owner) &&
        preCertObj.json?.certified_epoch !== null &&
        preCertObj.json?.certified_epoch !== undefined;

      if (isAlreadyTransferredAndCertified) {
        const adoptedDigest = String(preCertObj.previousTransaction ?? 'adopted-on-chain');
        certified = {
          blobId: encoded.blobId,
          blobObjectId: registered.blobObjectId,
          certifyDigest: adoptedDigest,
        };
        deps.store.appendJournal({
          runId: deps.runId,
          owner: row.owner,
          blobId: row.blobId,
          phase: 'renew.flow',
          state: 'certified',
          digest: adoptedDigest,
          payload: { ...certified, adoptedFromChain: true },
        });
      } else {
        assert.equal(
          preCertOwner,
          normalizeSuiAddress(row.writerAddress),
          'Registered Blob must still be owned by its assigned writer before certification',
        );
        assert.equal(String(preCertObj.json?.size), String(bytes.length));
        assert.equal(preCertObj.json?.deletable, true);
        assert.equal(extractBlobId(preCertObj), row.blobId);
        assert.ok(
          extractBlobEndEpoch(preCertObj) >= plan.targetEndEpoch &&
            extractBlobEndEpoch(preCertObj) > plan.inputEndEpoch,
          'Registered Blob lease does not meet target end epoch',
        );
        const preCertMeta = await deps.chain.fetchBlobMetadata(registered.blobObjectId, {
          retryNotFound: Object.keys(metadata).length > 0,
        });
        assert.deepEqual(preCertMeta, metadata, 'Registered metadata mismatch before certification');

        let uploaded = getFlowStep(row, 'uploaded') as
          | { blobId: string; blobObjectId: string; txDigest: string; certificate: string; nonce: string }
          | undefined;
        if (!uploaded) {
          const relayResp = await withBackoffRetry(
            `walrus.writeBlobToUploadRelay(${encoded.blobId})`,
            () =>
              deps.chain.getWalrusClient().writeBlobToUploadRelay({
                blobId: encoded!.blobId,
                blob: bytes!,
                nonce,
                txDigest: registered!.txDigest,
                blobObjectId: registered!.blobObjectId,
                deletable: true,
                encodingType: 'RS2',
              }),
            {
              shouldRetry: (error) =>
                isDefaultRetryableError(error) ||
                /not found|indexing|transaction.*unknown|tip/i.test(cleanError(error)),
            },
          );
          assert.equal(relayResp.blobId, encoded.blobId);
          const certificate = RelayCertificate.serialize(relayResp.certificate).toBase64();
          uploaded = {
            blobId: encoded.blobId,
            blobObjectId: registered.blobObjectId,
            txDigest: registered.txDigest,
            certificate,
            nonce: encoded.nonce,
          };
          deps.store.appendJournal({
            runId: deps.runId,
            owner: row.owner,
            blobId: row.blobId,
            phase: 'renew.flow',
            state: 'uploaded',
            payload: uploaded,
          });
        }

        const tx = deps.chain.getWalrusClient().certifyBlobTransaction({
          blobId: encoded.blobId,
          blobObjectId: registered.blobObjectId,
          certificate: uploaded.certificate,
          deletable: true,
        });
        tx.transferObjects([tx.object(registered.blobObjectId)], normalizeSuiAddress(row.owner));
        const res = await submitTx(row, 'renew.certify_transfer', tx);
        certified = {
          blobId: encoded.blobId,
          blobObjectId: registered.blobObjectId,
          certifyDigest: res.digest,
        };
        deps.store.appendJournal({
          runId: deps.runId,
          owner: row.owner,
          blobId: row.blobId,
          phase: 'renew.flow',
          state: 'certified',
          digest: res.digest,
          payload: certified,
        });
        certReceipt = getFinalized(row, 'renew.certify_transfer');
      }
    }

    // 5. Post-certify on-chain + aggregator readback verification.
    const [newObject, newMetadata, schedule, readback] = await Promise.all([
      deps.chain.getObject(certified.blobObjectId, { retryNotFound: true }),
      deps.chain.fetchBlobMetadata(certified.blobObjectId, {
        retryNotFound: Object.keys(metadata).length > 0,
      }),
      deps.chain.getEpochSchedule(),
      fetchBlobWithRetry(
        `${deps.chain.network.walrusAggregatorUrl}/v1/blobs/${row.blobId}`,
        deps.retryOptions,
      ),
    ]);
    const newEndEpoch = assertValidBlobObject(
      newObject,
      {
        objectId: certified.blobObjectId,
        owner: row.owner,
        size: bytes.length,
        blobId: row.blobId,
        walrusPackageId: deps.chain.network.walrusPackageId,
      },
      schedule.epoch,
    );
    assert.ok(newEndEpoch > plan.inputEndEpoch, 'Renewed Blob must have later end_epoch');
    assert.ok(newEndEpoch >= plan.targetEndEpoch, 'Renewed Blob must meet immutable lease plan');
    assert.deepEqual(newMetadata, metadata, 'Renewed Blob metadata must match original');
    assert.equal(readback.status, 'ok', 'Renewed Blob must remain readable from aggregator');
    assert.equal(
      createHash('sha256').update(readback.bytes).digest('hex'),
      row.ciphertextSha256,
      'Aggregator readback SHA-256 mismatch',
    );

    // 6. Safe live Postgres commit (monotonically updates all sibling rows for (owner, blob_id),
    // preserves metadata_synced_at, tolerates concurrent importance updates and deletes).
    const expiresAt = computeExpiryDate(newEndEpoch, schedule);
    const dbResult = await deps.db.updateRenewedEntries({
      vectorEntryIds: row.vectorEntryIds,
      owner: row.owner,
      blobId: row.blobId,
      newEndEpoch,
      expiresAt,
    });

    const regGasMist = String(regReceipt?.payload?.netGasMist ?? '0');
    const certGasMist = String(certReceipt?.payload?.netGasMist ?? '0');
    const suiTipMist = String(regReceipt?.payload?.suiTipMist ?? '0');
    const walFrost = String(regReceipt?.payload?.walFrost ?? '0');

    deps.store.appendJournal({
      runId: deps.runId,
      owner: row.owner,
      blobId: row.blobId,
      phase: 'db_commit',
      state: 'db_committed',
      payload: {
        oldObjectId: row.sourceObjectId,
        newObjectId: certified.blobObjectId,
        oldEndEpoch: plan.inputEndEpoch,
        newEndEpoch,
        expiresAt: expiresAt.toISOString(),
        updatedVectorEntryIds: dbResult.updatedIds,
        concurrentlyDeletedVectorEntryIds: dbResult.missingIds,
      },
    });

    deps.store.markMemoryMigrated({
      runId: deps.runId,
      owner: row.owner,
      blobId: row.blobId,
      newObjectId: certified.blobObjectId,
      newEndEpoch,
      registerDigest: registered.txDigest,
      certifyDigest: certified.certifyDigest,
      registerGasMist: regGasMist,
      certifyGasMist: certGasMist,
      suiTipMist,
      walCostFrost: walFrost,
    });

    deps.onMetric?.('migrated', {
      owner: row.owner,
      blobId: row.blobId,
      oldObjectId: row.sourceObjectId,
      newObjectId: certified.blobObjectId,
      oldEndEpoch: plan.inputEndEpoch,
      newEndEpoch,
      updatedVectorEntries: dbResult.updatedIds.length,
      concurrentDeletes: dbResult.missingIds.length,
      registerDigest: registered.txDigest,
      certifyDigest: certified.certifyDigest,
      writer: row.writerAddress,
    });
  };

  await Promise.all(
    Array.from({ length: Math.min(deps.workers, Math.max(1, workQueue.length)) }, async () => {
      while (!stopped && !deps.signal?.aborted && cursor < workQueue.length) {
        const row = workQueue[cursor++];
        try {
          await migrateOne(row);
          migratedNow += 1;
        } catch (error) {
          const msg = cleanError(error);
          const paidOrAmbiguous = hasRegisterPaidOrAmbiguous(row);
          const hasOpenPrepared =
            deps.store.listPendingPrepared(deps.runId, {
              owner: row.owner,
              blobId: row.blobId,
              phase: 'renew.register',
            }).length > 0 ||
            deps.store.listPendingPrepared(deps.runId, {
              owner: row.owner,
              blobId: row.blobId,
              phase: 'renew.certify_transfer',
            }).length > 0;

          if (error instanceof PerMemorySkipError && !paidOrAmbiguous) {
            deps.store.markMemorySkipped(
              deps.runId,
              row.owner,
              row.blobId,
              error.reason,
              msg,
              row.vectorEntryIds,
              error.detail,
            );
            skippedNow += 1;
            deps.onMetric?.('memory_skipped', {
              owner: row.owner,
              blobId: row.blobId,
              reason: error.reason,
              error: msg,
            });
            continue;
          }

          if (hasOpenPrepared || isSystemicError(error)) {
            stopped = true;
            systemicError ??= error;
            if (paidOrAmbiguous) {
              deps.store.markMemoryFailedAfterPayment(deps.runId, row.owner, row.blobId, msg);
              failedAfterPaymentNow += 1;
            } else {
              deps.store.recordMemoryError(deps.runId, row.owner, row.blobId, msg);
            }
            deps.onMetric?.('systemic_stop', {
              owner: row.owner,
              blobId: row.blobId,
              paidOrAmbiguous,
              hasOpenPrepared,
              error: msg,
            });
            break;
          }

          if (!paidOrAmbiguous) {
            // Unexpected pre-payment failure (not an explicit PerMemorySkipError):
            // stop cleanly instead of permanently skipping a healthy memory.
            stopped = true;
            systemicError ??= error;
            deps.store.recordMemoryError(deps.runId, row.owner, row.blobId, msg);
            deps.onMetric?.('systemic_stop', {
              owner: row.owner,
              blobId: row.blobId,
              paidOrAmbiguous: false,
              error: msg,
            });
            break;
          }

          // Post-payment non-systemic failure: preserve paid checkpoint as failed_after_payment
          // so resume finishes it without double-spending while healthy memories continue.
          deps.store.markMemoryFailedAfterPayment(deps.runId, row.owner, row.blobId, msg);
          failedAfterPaymentNow += 1;
          deps.onMetric?.('memory_failed_after_payment', {
            owner: row.owner,
            blobId: row.blobId,
            error: msg,
          });
        }
      }
    }),
  );

  return {
    total: memories.length,
    migrated: alreadyMigrated + migratedNow,
    alreadyMigrated,
    skipped: initiallySkipped + skippedNow,
    failedAfterPayment: failedAfterPaymentNow,
    stoppedBySystemicError: systemicError ? cleanError(systemicError) : null,
  };
}
