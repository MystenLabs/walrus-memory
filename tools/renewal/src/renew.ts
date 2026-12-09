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
  Semaphore,
  SystemicRunError,
  TransientExhaustedError,
  cleanError,
  fetchBlobWithRetry,
  isConfirmedNotFoundError,
  isDefaultRetryableError,
  sleepWithSignal,
  withBackoffRetry,
  type RetryOptions,
} from './retry.js';
import type { JournalRecord, MemoryRecord, RenewalStore } from './store.js';
import { AddressBalanceLedger, enforceAddressBalanceCoinIntents } from './writers.js';

export const RelayCertificate = bcs.struct('Certificate', {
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
  isAdvisoryLockLost?: () => boolean;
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
  throw new SystemicRunError(
    `Unexpected transaction response shape: ${JSON.stringify(result).slice(0, 300)}`,
  );
}

function sanitizeEffects(effects: any): Record<string, unknown> | undefined {
  if (!effects || typeof effects !== 'object') return undefined;
  const { bcs: _bcs, ...rest } = effects as Record<string, unknown>;
  return rest;
}

function recordFailedOnChain(
  deps: RenewEngineDeps,
  params: {
    owner: string;
    blobId: string;
    phase: string;
    digest: string;
    sender: unknown;
    gasUsed: any;
    status: unknown;
    reconciled?: boolean;
  },
): void {
  deps.store.appendJournal({
    runId: deps.runId,
    owner: params.owner,
    blobId: params.blobId,
    phase: params.phase,
    state: 'failed_on_chain',
    digest: params.digest,
    payload: {
      digest: params.digest,
      sender: params.sender,
      netGasMist: netGasMist(params.gasUsed).toString(),
      status: params.status,
      ...(params.reconciled ? { reconciledAt: new Date().toISOString() } : {}),
    },
  });
}

export function shouldInvalidateWalrusOnError(error: unknown): boolean {
  const execErr =
    error && typeof error === 'object' && 'executionError' in error
      ? JSON.stringify((error as { executionError?: unknown }).executionError ?? '')
      : '';
  const causeMsg =
    error && typeof error === 'object' && 'cause' in error && (error as { cause?: unknown }).cause
      ? cleanError((error as { cause?: unknown }).cause)
      : '';
  const msg = `${cleanError(error)} ${causeMsg} ${execErr}`;
  return /destroy_zero|balance::split|epoch|committee|storage price|TransactionExpired|has expired/i.test(
    msg,
  );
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
    if (valid.maxEpoch === null || valid.maxEpoch === undefined) {
      throw new SystemicRunError(
        'Saved ValidDuring expiration is missing maxEpoch; refusing blind replay',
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
  if (
    error &&
    typeof error === 'object' &&
    'severity' in error &&
    'code' in error &&
    typeof (error as { code?: unknown }).code === 'string'
  ) {
    return true;
  }
  const msg = cleanError(error);
  return /Insufficient settled|Insufficient .* address balance|keytool|ECONNREFUSED|ECONNRESET|ETIMEDOUT|CONNECTION_CLOSED|CONNECT_TIMEOUT|too many clients|database|postgres|Shard parameters changed|Chain identifier mismatch|Forbidden service|advisory lock/i.test(
    msg,
  );
}

class RunAbortedError extends SystemicRunError {
  readonly isRunAborted = true as const;
  constructor(message = 'Renewal run stopped or aborted') {
    super(message);
    this.name = 'RunAbortedError';
  }
}

class RateLimiter {
  private readonly minIntervalMs: number;
  private nextSlotMs = 0;
  private queue: Promise<void> = Promise.resolve();

  constructor(maxPerMinute: number) {
    this.minIntervalMs = Math.ceil(60_000 / Math.max(1, maxPerMinute));
  }

  async acquire(isCancelled?: () => boolean, signal?: AbortSignal): Promise<void> {
    if (isCancelled?.()) throw new RunAbortedError();
    const gate = this.queue.then(async () => {
      if (isCancelled?.()) throw new RunAbortedError();
      const now = Date.now();
      const wait = Math.max(0, this.nextSlotMs - now);
      this.nextSlotMs = Math.max(now, this.nextSlotMs) + this.minIntervalMs;
      if (wait > 0) {
        await sleepWithSignal(wait, signal);
      }
      if (isCancelled?.()) throw new RunAbortedError();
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
    const result = await deps.chain.getTransactionOrNull(digest, { signal: deps.signal });

    if (result !== null) {
      const parsed = transactionOf(result);
      if (parsed.kind === 'failed') {
        recordFailedOnChain(deps, {
          owner: entry.owner,
          blobId: entry.blobId,
          phase: entry.phase,
          digest,
          sender: entry.payload.sender,
          gasUsed: parsed.gasUsed,
          status: parsed.status,
          reconciled: true,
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

      recordFinalizedFromChain(deps, entry, digest, parsed.tx);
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
      const execResult = await deps.chain.executeTransaction(bytes, signed.signature, sender);
      const parsedExec = transactionOf(execResult);
      if (parsedExec.kind === 'failed') {
        recordFailedOnChain(deps, {
          owner: entry.owner,
          blobId: entry.blobId,
          phase: entry.phase,
          digest,
          sender,
          gasUsed: parsedExec.gasUsed,
          status: parsedExec.status,
          reconciled: true,
        });
        summary.failedOnChain += 1;
        continue;
      }
      const waited = await deps.chain.waitForTransaction(digest);
      const parsedFinal = transactionOf(waited);
      if (parsedFinal.kind === 'failed') {
        recordFailedOnChain(deps, {
          owner: entry.owner,
          blobId: entry.blobId,
          phase: entry.phase,
          digest,
          sender,
          gasUsed: parsedFinal.gasUsed,
          status: parsedFinal.status,
          reconciled: true,
        });
        summary.failedOnChain += 1;
        continue;
      }
      recordFinalizedFromChain(deps, entry, digest, parsedFinal.tx);
      summary.replayed += 1;
    } finally {
      deps.chain.invalidateBalanceCache?.(sender);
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
      effects: sanitizeEffects(finalTx.effects),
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
  const runAbort = new AbortController();

  let cursor = 0;
  let stopped = false;
  let systemicError: unknown = null;
  let migratedNow = 0;
  let skippedNow = 0;
  let failedAfterPaymentNow = 0;
  const batchStartedAtMs = Date.now();
  let lastProgressAtMs = batchStartedAtMs;
  const progressEvery = workQueue.length >= 1_000 ? 100 : 25;

  const onExternalAbort = () => {
    if (!runAbort.signal.aborted) {
      runAbort.abort(deps.signal?.reason);
    }
    chainSem.cancelWaiters(new RunAbortedError('Renewal run aborted by signal'));
  };
  if (deps.signal?.aborted) {
    onExternalAbort();
  } else {
    deps.signal?.addEventListener('abort', onExternalAbort, { once: true });
  }

  const triggerStop = (error: unknown) => {
    stopped = true;
    systemicError ??= error;
    if (!runAbort.signal.aborted) {
      runAbort.abort(error);
    }
    chainSem.cancelWaiters(new RunAbortedError('Renewal run stopped after systemic error'));
  };

  const shouldStop = (): boolean =>
    stopped || runAbort.signal.aborted || Boolean(deps.signal?.aborted) || Boolean(deps.isAdvisoryLockLost?.());

  const assertActive = (): void => {
    if (shouldStop()) throw new RunAbortedError();
  };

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
    buildTx: () => Transaction,
  ): Promise<{ digest: string; transaction: any; netGas: bigint; walFrost: bigint; suiTipMist: bigint }> => {
    assertActive();
    return chainSem.run(async () => {
      assertActive();
      if (rateLimiter) await rateLimiter.acquire(shouldStop, runAbort.signal);
      assertActive();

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

      // Build + simulate inside try/catch so stale WalrusClient price/epoch/TransactionExpired
      // errors invalidate the cached client and rebuild once before any payment is submitted.
      // Construct a fresh Transaction (and refresh suiEpoch/expiration) inside every backoff retry
      // attempt so rejected async Walrus thunks cached in Transaction.#pendingPromises are never reused.
      let bytes!: Uint8Array;
      let digest!: string;
      let data!: ReturnType<Transaction['getData']>;
      for (let buildAttempt = 0; buildAttempt < 2; buildAttempt++) {
        assertActive();
        try {
          bytes = await withBackoffRetry(
            `sui.tx.build(${phase})`,
            async () => {
              assertActive();
              const tx = buildTx();
              tx.setSenderIfNotSet(sender);
              enforceAddressBalanceCoinIntents(tx);
              tx.setGasPayment([]);

              // Bind deterministic one-epoch ValidDuring expiration required by Sui for
              // address-balance gas (`gasPayment = []`) and `FundsWithdrawal` inputs.
              // Deriving the deterministic nonce from (runId, owner, blobId, phase, rebuildTag)
              // avoids a redundant `onlyTransactionKind` build pass (saving 5 Sui RPCs per tx).
              const priorAttempts = deps.store.getJournalEntries(
                deps.runId,
                row.owner,
                row.blobId,
                phase,
                'prepared',
              );
              const rebuildTag =
                priorAttempts.length > 0 || buildAttempt > 0
                  ? `${phase}:retry:${priorAttempts.length}:${buildAttempt}:${priorAttempts.at(-1)?.digest ?? ''}`
                  : '';
              const suiEpoch = await deps.chain.getCurrentSuiEpoch();
              const expirationSeed = Buffer.from(`${deps.runId}:${row.owner}:${row.blobId}:${phase}`);
              tx.setExpiration(
                addressBalanceExpiration(suiEpoch, expirationSeed, deps.chain.network.chainId, rebuildTag),
              );

              return tx.build({ client: deps.chain.sui });
            },
            {
              maxAttempts: 6,
              baseDelayMs: 500,
              maxDelayMs: 15_000,
              signal: runAbort.signal,
            },
          );
          const built = Transaction.from(bytes);
          digest = await built.getDigest();
          data = built.getData();
          assert.deepEqual(data.gasData.payment ?? [], [], 'Writer must use address-balance gas');
          assert.equal(
            data.expiration?.$kind,
            'ValidDuring',
            'Address-balance transaction must carry a ValidDuring expiration',
          );
          break;
        } catch (error) {
          if (error instanceof RunAbortedError) throw error;
          if (shouldInvalidateWalrusOnError(error)) {
            deps.chain.invalidateWalrusClient();
            if (buildAttempt === 0 && !shouldStop()) {
              continue;
            }
          }
          throw error;
        }
      }

      assertActive();
      const walFrost = extractWalWithdrawalFrost(data, deps.chain.network.walCoinType);
      const suiTipMist = extractCoinWithdrawal(data, SUI_COIN_TYPE);

      const release = await deps.ledger.reserveForTransaction(data);
      let submittedToChain = false;
      let preparedRecorded = false;
      try {
        assertActive();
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
        preparedRecorded = true;

        const signed = await signer.signTransaction(bytes);
        assertActive();
        submittedToChain = true;
        const execResult = await deps.chain.executeTransaction(bytes, signed.signature, sender);
        const parsedExec = transactionOf(execResult);
        if (parsedExec.kind === 'failed') {
          if (shouldInvalidateWalrusOnError(JSON.stringify(parsedExec.status))) {
            deps.chain.invalidateWalrusClient();
          }
          recordFailedOnChain(deps, {
            owner: row.owner,
            blobId: row.blobId,
            phase,
            digest,
            sender,
            gasUsed: parsedExec.gasUsed,
            status: parsedExec.status,
          });
          throw new Error(`On-chain ${phase} failed (${digest}): ${JSON.stringify(parsedExec.status)}`);
        }

        const waited = await deps.chain.waitForTransaction(digest);
        const parsedFinal = transactionOf(waited);
        if (parsedFinal.kind === 'failed') {
          if (shouldInvalidateWalrusOnError(JSON.stringify(parsedFinal.status))) {
            deps.chain.invalidateWalrusClient();
          }
          recordFailedOnChain(deps, {
            owner: row.owner,
            blobId: row.blobId,
            phase,
            digest,
            sender,
            gasUsed: parsedFinal.gasUsed,
            status: parsedFinal.status,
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
            effects: sanitizeEffects(parsedFinal.tx.effects),
            objectTypes: parsedFinal.tx.objectTypes,
            events: parsedFinal.tx.events,
          },
        });
        return { digest, transaction: parsedFinal.tx, netGas: gas, walFrost, suiTipMist };
      } catch (error) {
        if (shouldInvalidateWalrusOnError(error)) {
          deps.chain.invalidateWalrusClient();
        }
        if (preparedRecorded && !submittedToChain) {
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
        if (submittedToChain) {
          deps.chain.invalidateBalanceCache?.(sender);
        }
        release();
      }
    }, { isCancelled: shouldStop, makeCancelError: () => new RunAbortedError() });
  };

  const migrateOne = async (row: MemoryRecord): Promise<void> => {
    const existingReg = getFinalized(row, 'renew.register');
    const existingCert = getFinalized(row, 'renew.certify_transfer');
    if (!existingReg) assertActive();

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
        { ...deps.retryOptions, signal: runAbort.signal },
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
        sourceObject = await deps.chain.getObject(row.sourceObjectId, { signal: runAbort.signal });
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
      if (Object.keys(row.sourceMetadata).length === 0) {
        metadata = await deps.chain.fetchBlobMetadata(row.sourceObjectId, {
          signal: runAbort.signal,
        });
      } else {
        metadata = row.sourceMetadata;
      }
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
    let justRegistered = false;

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
      const res = await submitTx(row, 'renew.register', () => {
        const walrus = deps.chain.getWalrusClient();
        const tx = new Transaction();
        tx.add(
          walrus.sendUploadRelayTip({
            size: bytes!.length,
            blobDigest: new Uint8Array(Buffer.from(row.ciphertextSha256, 'hex')),
            nonce,
          }),
        );
        const blob = tx.add(
          walrus.registerBlob({
            size: bytes!.length,
            epochs: plan!.requestedEpochs,
            blobId: encoded!.blobId,
            rootHash,
            deletable: true,
            attributes: metadata,
          }),
        );
        tx.transferObjects([blob], normalizeSuiAddress(row.writerAddress));
        return tx;
      });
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
      justRegistered = true;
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
    } else if (!certified) {
      let isAlreadyTransferredAndCertified = false;
      if (!justRegistered) {
        // On resume from an existing `registered` checkpoint, inspect live chain state
        // before uploading/re-certifying in case a prior certify+transfer already succeeded.
        const preCertObj = await deps.chain.getObject(registered.blobObjectId, {
          retryNotFound: true,
          signal: runAbort.signal,
        });
        const preCertOwner = extractAddressOwner(preCertObj);
        isAlreadyTransferredAndCertified =
          preCertOwner === normalizeSuiAddress(row.owner) &&
          preCertObj.json?.certified_epoch !== null &&
          preCertObj.json?.certified_epoch !== undefined;

        if (isAlreadyTransferredAndCertified) {
          // Validate every Blob invariant BEFORE journaling the adopted 'certified' checkpoint.
          const [adoptSchedule, adoptMeta] = await Promise.all([
            deps.chain.getEpochSchedule(),
            deps.chain.fetchBlobMetadata(registered.blobObjectId, {
              retryNotFound: Object.keys(metadata).length > 0,
              signal: runAbort.signal,
            }),
          ]);
          const adoptedEndEpoch = assertValidBlobObject(
            preCertObj,
            {
              objectId: registered.blobObjectId,
              owner: row.owner,
              size: bytes.length,
              blobId: row.blobId,
              walrusPackageId: deps.chain.network.walrusPackageId,
            },
            adoptSchedule.epoch,
          );
          assert.ok(
            adoptedEndEpoch > plan.inputEndEpoch && adoptedEndEpoch >= plan.targetEndEpoch,
            'Adopted Blob lease does not meet immutable lease plan',
          );
          assert.deepEqual(adoptMeta, metadata, 'Adopted Blob metadata mismatch');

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
            signal: runAbort.signal,
          });
          assert.deepEqual(preCertMeta, metadata, 'Registered metadata mismatch before certification');
        }
      }

      if (!isAlreadyTransferredAndCertified) {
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
              signal: runAbort.signal,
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

        const res = await submitTx(row, 'renew.certify_transfer', () => {
          const tx = deps.chain.getWalrusClient().certifyBlobTransaction({
            blobId: encoded!.blobId,
            blobObjectId: registered!.blobObjectId,
            certificate: uploaded!.certificate,
            deletable: true,
          });
          tx.transferObjects([tx.object(registered!.blobObjectId)], normalizeSuiAddress(row.owner));
          return tx;
        });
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

    assert.ok(certified, 'Certified checkpoint missing after certification');

    // 5. Post-certify on-chain + aggregator readback verification.
    const [newObject, newMetadata, schedule, readback] = await Promise.all([
      deps.chain.getObject(certified.blobObjectId, { retryNotFound: true, signal: deps.signal }),
      deps.chain.fetchBlobMetadata(certified.blobObjectId, {
        retryNotFound: Object.keys(metadata).length > 0,
        signal: deps.signal,
      }),
      deps.chain.getEpochSchedule(),
      fetchBlobWithRetry(`${deps.chain.network.walrusAggregatorUrl}/v1/blobs/${row.blobId}`, {
        ...deps.retryOptions,
        signal: deps.signal,
      }),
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
    if (deps.isAdvisoryLockLost?.()) {
      throw new SystemicRunError(
        'Postgres advisory lock lost before db_commit; preserving paid checkpoints for resume',
      );
    }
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

  try {
    await Promise.all(
      Array.from({ length: Math.min(deps.workers, Math.max(1, workQueue.length)) }, async () => {
        while (!shouldStop() && cursor < workQueue.length) {
          const row = workQueue[cursor++];
          try {
            await migrateOne(row);
            migratedNow += 1;
            const nowMs = Date.now();
            if (
              migratedNow % progressEvery === 0 ||
              nowMs - lastProgressAtMs >= 30_000
            ) {
              lastProgressAtMs = nowMs;
              const elapsedMs = Math.max(1, nowMs - batchStartedAtMs);
              deps.onMetric?.('migrate_progress', {
                runId: deps.runId,
                migrated: alreadyMigrated + migratedNow,
                migratedThisAttempt: migratedNow,
                total: memories.length,
                remaining: Math.max(0, workQueue.length - migratedNow - skippedNow - failedAfterPaymentNow),
                skipped: initiallySkipped + skippedNow,
                failedAfterPayment: failedAfterPaymentNow,
                elapsedMs,
                memoriesPerMinute: Math.round((migratedNow / (elapsedMs / 60_000)) * 10) / 10,
              });
            }
          } catch (error) {
            const msg = cleanError(error);
            const paidOrAmbiguous = hasRegisterPaidOrAmbiguous(row);

            if (error instanceof RunAbortedError || (shouldStop() && !paidOrAmbiguous)) {
              if (paidOrAmbiguous) {
                deps.store.markMemoryFailedAfterPayment(deps.runId, row.owner, row.blobId, msg);
                failedAfterPaymentNow += 1;
              }
              break;
            }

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

            if (hasOpenPrepared || isSystemicError(error) || !paidOrAmbiguous) {
              triggerStop(error);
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
  } finally {
    deps.signal?.removeEventListener('abort', onExternalAbort);
  }

  return {
    total: memories.length,
    migrated: alreadyMigrated + migratedNow,
    alreadyMigrated,
    skipped: initiallySkipped + skippedNow,
    failedAfterPayment: failedAfterPaymentNow,
    stoppedBySystemicError: systemicError ? cleanError(systemicError) : null,
  };
}
