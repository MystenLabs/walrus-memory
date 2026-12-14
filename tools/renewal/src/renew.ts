import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { mkdir, readFile } from 'node:fs/promises';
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
import {
  computeRequestedEpochs,
  iterateCandidateOwners,
  recordScanSkips,
  scanEligibleCohort,
  stageCandidateForBlob,
  type EligibleBlobCandidate,
} from './cohort.js';
import { normalizeOwnerKey, type RenewalDb } from './db.js';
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
  isRetryableHttpStatus,
  sleepWithSignal,
  withBackoffRetry,
  type RetryOptions,
} from './retry.js';
import type { JournalRecord, MemoryRecord, RenewalStore } from './store.js';
import { scrubCredentials } from './ui.js';
import { AddressBalanceLedger, enforceAddressBalanceCoinIntents } from './writers.js';

export const RelayCertificate = bcs.struct('Certificate', {
  signers: bcs.vector(bcs.u16()),
  serializedMessage: bcs.byteVector(),
  signature: bcs.byteVector(),
});

export const MAX_STANDALONE_UPLOAD_TIPS_PER_MEMORY = 2;

/**
 * Extract the Walrus epoch from a base64-encoded BCS `RelayCertificate` whose
 * `serializedMessage` is a Walrus `ProtocolMessage<StorageConfirmationBody>`:
 * 3-byte `Intent` (`type=1` BLOB_CERT_MSG, `version=0`, `appId=3`) + u32 LE epoch.
 * Returns `null` cleanly for unrecognized or short synthetic test fixtures.
 */
export function extractCertificateEpoch(certificateBase64: string): number | null {
  if (!certificateBase64) return null;
  try {
    const cert = RelayCertificate.fromBase64(certificateBase64);
    const msg = Uint8Array.from(cert.serializedMessage);
    if (msg.length < 7) return null;
    if (msg[0] !== 1 || msg[1] !== 0 || msg[2] !== 3) return null;
    const view = new DataView(msg.buffer, msg.byteOffset, msg.byteLength);
    return view.getUint32(3, true);
  } catch {
    return null;
  }
}

export type BlobStepName =
  | 'fetch'
  | 'verify_source'
  | 'encode'
  | 'register'
  | 'upload'
  | 'certify'
  | 'verify_db';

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
  scrub?: (text: string) => string;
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

function safeJsonStringify(value: unknown): string {
  try {
    return JSON.stringify(value) ?? '';
  } catch {
    return String(value);
  }
}

function errorTextWithContext(error: unknown): string {
  const execErr =
    error && typeof error === 'object' && 'executionError' in error
      ? safeJsonStringify((error as { executionError?: unknown }).executionError ?? '')
      : '';
  const apiErr =
    error && typeof error === 'object' && 'error' in error && (error as { error?: unknown }).error !== undefined
      ? safeJsonStringify((error as { error?: unknown }).error)
      : '';
  const causeMsg =
    error && typeof error === 'object' && 'cause' in error && (error as { cause?: unknown }).cause
      ? cleanError((error as { cause?: unknown }).cause)
      : '';
  return `${cleanError(error)} ${causeMsg} ${execErr} ${apiErr}`;
}

export function shouldInvalidateWalrusOnError(error: unknown): boolean {
  const msg = errorTextWithContext(error);
  if (/moveabort/i.test(msg) && (/::system::inner_mut/i.test(msg) || /ewrongversion/i.test(msg))) {
    return true;
  }
  return /destroy_zero|balance::split|epoch|committee|storage price|TransactionExpired|has expired|tip.*mismatch|wrong.*tip|invalid.*tip|tip.*amount|tip.*address|tip.*config|insufficient.*tip/i.test(
    msg,
  );
}

function hasTerminalOrExhaustedError(error: unknown, depth = 0): boolean {
  if (!error || depth > 5) return false;
  if (
    error instanceof TransientExhaustedError ||
    error instanceof SystemicRunError ||
    error instanceof PerMemorySkipError
  ) {
    return true;
  }
  if (typeof error === 'object' && 'cause' in error && (error as { cause?: unknown }).cause !== error) {
    return hasTerminalOrExhaustedError((error as { cause?: unknown }).cause, depth + 1);
  }
  return false;
}

function extractHttpStatusFromError(error: unknown, depth = 0): number | undefined {
  if (!error || typeof error !== 'object' || depth > 5) return undefined;
  const err = error as { status?: unknown; statusCode?: unknown; cause?: unknown };
  if (typeof err.status === 'number') return err.status;
  if (typeof err.statusCode === 'number') return err.statusCode;
  if (err.cause && err.cause !== error) {
    return extractHttpStatusFromError(err.cause, depth + 1);
  }
  return undefined;
}

const TLS_ERROR_RE =
  /CERT_HAS_EXPIRED|UNABLE_TO_VERIFY_LEAF_SIGNATURE|UNABLE_TO_GET_ISSUER_CERT_LOCALLY|unable to verify the first certificate|unable to get local issuer certificate|SELF_SIGNED_CERT_IN_CHAIN|DEPTH_ZERO_SELF_SIGNED_CERT|ERR_TLS_|certificate has expired|self[- ]signed certificate/i;

/**
 * Permanent upload-relay tip rejection (stale/expired beyond `tx_freshness_threshold_secs`,
 * wrong tip address/amount/config, or invalid/insufficient tip) that cannot be fixed by
 * retrying the same `txDigest` and instead requires a fresh standalone tip transaction.
 */
export function isUploadRelayTipRejectionError(error: unknown): boolean {
  if (hasTerminalOrExhaustedError(error) || isDefaultRetryableError(error)) {
    return false;
  }
  const httpStatus = extractHttpStatusFromError(error);
  if (
    httpStatus !== undefined &&
    (isRetryableHttpStatus(httpStatus) ||
      httpStatus === 401 ||
      httpStatus === 403 ||
      httpStatus === 404)
  ) {
    return false;
  }
  const msg = errorTextWithContext(error);
  if (
    TLS_ERROR_RE.test(msg) ||
    /\b(?:HTTP(?:\/\d(?:\.\d)?)?|status(?:Code)?)[=:\s]+(?:401|403|404)\b|\b(?:401 Unauthorized|403 Forbidden|404 Not Found)\b/i.test(
      msg,
    ) ||
    /\b(?:not found|not yet indexed|indexing|unknown transaction|transaction.*unknown)\b|timed out|connection error|connection reset|ECONNREFUSED|socket hang up/i.test(
      msg,
    ) ||
    /(?:parse|parsing|load|loading|fetch|fetching|decode|decoding|read|reading)\s+(?:the\s+)?(?:upload[- ]relay\s+)?tip[\s_-]*config|invalid\s+json|unexpected\s+token/i.test(
      msg,
    )
  ) {
    return false;
  }
  // Strip the `/v1/tip-config` endpoint URL/path so transport/parse failures loading tip config
  // cannot match tip-rejection phrases by URL alone.
  const sanitizedMsg = msg
    .replace(/https?:\/\/\S*\/v1\/tip-config\S*/gi, '')
    .replace(/\/v1\/tip-config\b/gi, '');
  return /freshness|(?:stale|expired|too old).*(?:(?<![a-z])tip(?![a-z])|\b(?:tx|transaction)\b)|(?:(?<![a-z])tip(?![a-z])|\b(?:tx|transaction)\b).*(?:stale|expired|too old)|(?<![a-z])tip(?:[\s_-]+(?:tx|transaction|payment))?[\s_-]+(?:(?:is|was)[\s_-]+)?(?:mismatch|amount|address|insufficient|invalid|wrong|missing|rejected|already[\s_-]+used)|(?:invalid|insufficient|wrong|missing|bad|rejected)[\s_-]+tip(?![a-z])|(?<![a-z])tip[\s_-]*config[\s_-]+(?:(?:is|was)[\s_-]+)?(?:mismatch|changed|updated|invalid|wrong|stale|outdated|rejected)|(?:invalid|wrong|stale|outdated|mismatched|changed|bad)[\s_-]+tip[\s_-]*config/i.test(
    sanitizedMsg,
  );
}

/**
 * Transient upload-relay errors safe to retry against the same `txDigest`
 * (network/timeout/5xx/429/408/425 or fullnode indexing lag on a newly-finalized tip tx).
 */
export function isTransientUploadRelayError(error: unknown): boolean {
  if (isUploadRelayTipRejectionError(error)) return false;
  const msg = errorTextWithContext(error);
  return (
    isDefaultRetryableError(error) ||
    /\b(?:not found|not yet indexed|indexing|unknown transaction|transaction.*unknown)\b|timed out|connection error|connection reset|socket hang up/i.test(
      msg,
    )
  );
}

export function isCertifyCertificateStaleError(error: unknown): boolean {
  if (isSystemicError(error)) return false;
  const msg = errorTextWithContext(error);
  if (
    TLS_ERROR_RE.test(msg) ||
    /TransactionExpired|\bkeytool\b|signTransaction|failed to sign|\bsigner\b/i.test(msg)
  ) {
    return false;
  }
  if (
    /verify_certificate|invalid_certificate|EInvalidCertificate|EInvalidSignature|EInvalidEpoch|EWrongEpoch|ENotEnoughStake|BehindCurrentEpoch|signers_bitmap|::messages::|::bls_aggregate::/i.test(
      msg,
    )
  ) {
    return true;
  }
  const hasWalrusCertContext =
    /moveabort|move_abort|::(?:messages|bls_aggregate|committee|system_state_inner)::|::system::certify_blob|(?:On-chain|Finalized) renew\.certify_transfer failed/i.test(
      msg,
    );
  if (!hasWalrusCertContext) return false;
  return /epoch|committee|certificate|signature|bls/i.test(msg);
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
  const causeMsg =
    error && typeof error === 'object' && 'cause' in error && (error as { cause?: unknown }).cause
      ? cleanError((error as { cause?: unknown }).cause)
      : '';
  const msg = causeMsg ? `${cleanError(error)} ${causeMsg}` : cleanError(error);
  if (TLS_ERROR_RE.test(msg)) return true;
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
export interface ReconcileProgressUpdate {
  index: number;
  total: number;
  stage: 'checking_chain' | 'checking_expiry' | 'replaying' | 'waiting_finality' | 'resolved';
  outcome?: 'finalized' | 'replayed' | 'expired_unsubmitted' | 'failed_on_chain';
  owner: string;
  blobId: string;
  phase: string;
  digest: string;
  finalized: number;
  replayed: number;
  expiredUnsubmitted: number;
  failedOnChain: number;
}

function normalizeOptOutSet(optOutOwners?: ReadonlySet<string>): Set<string> {
  const normalized = new Set<string>();
  if (!optOutOwners) return normalized;
  for (const owner of optOutOwners) {
    normalized.add(normalizeOwnerKey(owner));
  }
  return normalized;
}

export async function reconcilePending(
  deps: RenewEngineDeps,
  options: {
    onProgress?: (update: ReconcileProgressUpdate) => void;
    optOutOwners?: ReadonlySet<string>;
  } = {},
): Promise<ReconcileSummary> {
  const pending = deps.store.listPendingPrepared(deps.runId);
  const normalizedOptOut = normalizeOptOutSet(options.optOutOwners);
  const summary: ReconcileSummary = {
    checked: pending.length,
    finalized: 0,
    replayed: 0,
    failedOnChain: 0,
    expiredUnsubmitted: 0,
  };

  for (let i = 0; i < pending.length; i++) {
    const entry = pending[i];
    if (deps.signal?.aborted) {
      throw new SystemicRunError('Reconciliation interrupted by shutdown signal');
    }

    const digest = entry.digest ?? String(entry.payload.digest ?? '');
    assert.ok(digest, `Prepared journal entry #${entry.id} is missing digest`);
    const emitReconcile = (
      stage: ReconcileProgressUpdate['stage'],
      outcome?: ReconcileProgressUpdate['outcome'],
    ) => {
      options.onProgress?.({
        index: i + 1,
        total: pending.length,
        stage,
        outcome,
        owner: entry.owner,
        blobId: entry.blobId,
        phase: entry.phase,
        digest,
        finalized: summary.finalized,
        replayed: summary.replayed,
        expiredUnsubmitted: summary.expiredUnsubmitted,
        failedOnChain: summary.failedOnChain,
      });
    };

    emitReconcile('checking_chain');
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
        emitReconcile('resolved', 'failed_on_chain');
        continue;
      }

      recordFinalizedFromChain(deps, entry, digest, parsed.tx);
      summary.finalized += 1;
      emitReconcile('resolved', 'finalized');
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

    emitReconcile('checking_expiry');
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
      emitReconcile('resolved', 'expired_unsubmitted');
      continue;
    }

    if (
      normalizedOptOut.has(normalizeOwnerKey(entry.owner)) &&
      (entry.phase === 'renew.register' || entry.phase === 'renew.upload_tip')
    ) {
      throw new SystemicRunError(
        `Refusing to replay unsubmitted unexpired ${entry.phase} transaction ${digest} for opted-out owner ${entry.owner}; wait for its ValidDuring epoch to expire before resuming or remove the owner from --opt-out-file`,
      );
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
      emitReconcile('replaying');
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
        emitReconcile('resolved', 'failed_on_chain');
        continue;
      }
      emitReconcile('waiting_finality');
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
        emitReconcile('resolved', 'failed_on_chain');
        continue;
      }
      recordFinalizedFromChain(deps, entry, digest, parsedFinal.tx);
      summary.replayed += 1;
      emitReconcile('resolved', 'replayed');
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
      ...(typeof entry.payload.nonce === 'string' ? { nonce: entry.payload.nonce } : {}),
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
 * Shared execution context for single-memory renewal steps, used by BOTH
 * `migrateCohort` (existing seeded queue) and end-to-end pipelines
 * (`runBlobPipeline` / `runAccountPipeline`).
 */
interface RenewalExecutionContext {
  shouldStop(): boolean;
  triggerStop(error: unknown): void;
  systemicError(): unknown;
  systemicErrorMessage(): string | null;
  cleanup(): void;
  runSingleItem(
    unit:
      | { kind: 'memory'; row: MemoryRecord }
      | { kind: 'candidate'; candidate: EligibleBlobCandidate; allocateSeq: () => number; cipherDir: string; writers: Array<{ fundingAddress: string; fundingAlias: string; fundingPublicKey: string }> },
    meta: { index: number; total: number; ownerIndex?: number; ownerTotal?: number },
  ): Promise<'migrated' | 'skipped' | 'failed_after_payment' | 'aborted'>;
}

function createRenewalExecutionContext(
  deps: RenewEngineDeps,
  optOutOwners?: ReadonlySet<string>,
): RenewalExecutionContext {
  const chainSem = new Semaphore(deps.chainConcurrency);
  const rateLimiter = deps.maxPerMinute ? new RateLimiter(deps.maxPerMinute) : null;
  const runAbort = new AbortController();
  const normalizedOptOut = normalizeOptOutSet(optOutOwners);
  const isOptedOutOwner = (owner: string): boolean => normalizedOptOut.has(normalizeOwnerKey(owner));
  const scrubText = deps.scrub ?? scrubCredentials;

  let stopped = false;
  let systemicError: unknown = null;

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
    if (state === 'uploaded') {
      return entries.at(-1)?.payload;
    }
    assert.ok(entries.length <= 1, `Multiple ${state} checkpoints for ${row.owner}/${row.blobId}`);
    return entries[0]?.payload;
  };

  const getLatestFinalizedUploadTip = (row: MemoryRecord): JournalRecord | undefined => {
    const entries = deps.store.getJournalEntries(
      deps.runId,
      row.owner,
      row.blobId,
      'renew.upload_tip',
      'finalized',
    );
    return entries.at(-1);
  };

  const countStandaloneUploadTipAttempts = (row: MemoryRecord): number => {
    const all = deps.store.getJournalEntries(deps.runId, row.owner, row.blobId, 'renew.upload_tip');
    const unsubmittedDigests = new Set(
      all
        .filter((e) => e.state === 'aborted_before_submit' || e.state === 'expired_unsubmitted')
        .map((e) => e.digest)
        .filter((d): d is string => Boolean(d)),
    );
    const countedDigests = new Set<string>();
    let anonymousCount = 0;
    for (const e of all) {
      if (e.state !== 'prepared' && e.state !== 'finalized' && e.state !== 'failed_on_chain') {
        continue;
      }
      if (e.digest) {
        if (unsubmittedDigests.has(e.digest)) continue;
        countedDigests.add(e.digest);
      } else {
        anonymousCount += 1;
      }
    }
    return countedDigests.size + anonymousCount;
  };

  const submitTx = async (
    row: MemoryRecord,
    phase: 'renew.register' | 'renew.upload_tip' | 'renew.certify_transfer',
    buildTx: () => Transaction,
    extraPayload?: Record<string, unknown>,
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
            ...(extraPayload ?? {}),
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
            ...(extraPayload ?? {}),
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
            payload: { digest, sender, error: scrubText(cleanError(error)) },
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

  const shortAddr = (value: string, head = 6, tail = 4): string =>
    value.length <= head + tail + 2 ? value : `${value.slice(0, head)}..${value.slice(-tail)}`;
  const fmtDelay = (ms: number): string => (ms < 1000 ? `${ms}ms` : `${(ms / 1000).toFixed(1)}s`);
  const relayHost = (() => {
    try {
      return new URL(deps.chain.network.relayUrl).host;
    } catch {
      return deps.chain.network.relayUrl;
    }
  })();

  const runStep = async <T>(
    info: {
      owner: string;
      blobId: string;
      namespace?: string;
      bytes?: number;
      detail?: string;
      objectId?: string;
      relay?: string;
      reusedCheckpoint?: boolean;
      seq: number;
      index: number;
      total: number;
      step: BlobStepName;
    },
    fn: () => Promise<T>,
  ): Promise<T> => {
    const startedMs = Date.now();
    deps.onMetric?.('blob_step', { ...info, status: 'started' });
    try {
      const value = await fn();
      deps.onMetric?.('blob_step', {
        ...info,
        status: 'completed',
        durationMs: Date.now() - startedMs,
      });
      return value;
    } catch (error) {
      deps.onMetric?.('blob_step', {
        ...info,
        status: error instanceof PerMemorySkipError ? 'skipped' : 'failed',
        durationMs: Date.now() - startedMs,
        error: scrubText(cleanError(error)),
      });
      throw error;
    }
  };

  const renewSingleMemory = async (
    row: MemoryRecord,
    meta: { index: number; total: number },
    preloadedBytes?: Uint8Array,
  ): Promise<void> => {
    const baseInfo = {
      owner: row.owner,
      blobId: row.blobId,
      namespace: row.namespace,
      bytes: preloadedBytes?.length ?? (row.ciphertextBytes > 0 ? row.ciphertextBytes : undefined),
      seq: row.seq,
      index: meta.index,
      total: meta.total,
    };
    const existingReg = getFinalized(row, 'renew.register');
    const existingCert = getFinalized(row, 'renew.certify_transfer');
    if (!existingReg) assertActive();
    if (!existingReg && !existingCert && isOptedOutOwner(row.owner)) {
      throw new PerMemorySkipError(
        'opted_out',
        'Owner added to --opt-out-file before registration on resume',
        { resumedBeforePayment: true },
      );
    }

    // Load ciphertext from preloaded bytes (already fetched & timed during candidate staging)
    // or from local run scratch / aggregator when resuming a previously seeded memory.
    const bytes = preloadedBytes
      ? preloadedBytes
      : await runStep({ ...baseInfo, step: 'fetch' }, async () => {
          const cipherFile = path.join(deps.runDir, 'ciphertext', `${row.seq}.bin`);
          let loaded: Uint8Array | null = null;
          try {
            const candidate = new Uint8Array(await readFile(cipherFile));
            if (createHash('sha256').update(candidate).digest('hex') === row.ciphertextSha256) {
              loaded = candidate;
            }
          } catch {
            // Missing local scratch file; will re-download below.
          }
          if (!loaded) {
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
            loaded = fetched.bytes;
          }

          const bytesSha = createHash('sha256').update(loaded).digest('hex');
          if (bytesSha !== row.ciphertextSha256) {
            throw new SystemicRunError(
              `Ciphertext SHA-256 mismatch for ${row.owner}/${row.blobId} (expected ${row.ciphertextSha256}, got ${bytesSha})`,
            );
          }
          return loaded;
        });

    // Step 2: Re-read authoritative on-chain source object & metadata before payment + lease plan.
    let plan!: {
      inputObjectId: string;
      inputEndEpoch: number;
      currentEpoch: number;
      numShards: number;
      requestedEpochs: number;
      targetEndEpoch: number;
    };
    let sysState: { epoch: number; numShards: number } | null = null;
    let metadata = row.sourceMetadata;

    await runStep(
      { ...baseInfo, step: 'verify_source', ...(existingReg ? { reusedCheckpoint: true } : {}) },
      async () => {
      sysState = !existingReg ? await deps.chain.getSystemState() : null;
      let liveSourceEnd = row.sourceEndEpoch;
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
        liveSourceEnd = assertValidBlobObject(
          sourceObject,
          {
            objectId: row.sourceObjectId,
            owner: row.owner,
            size: bytes.length,
            blobId: row.blobId,
            walrusPackageId: deps.chain.network.walrusPackageId,
          },
          sysState!.epoch,
        );
        if (Object.keys(row.sourceMetadata).length === 0) {
          metadata = await deps.chain.fetchBlobMetadata(row.sourceObjectId, {
            signal: runAbort.signal,
          });
        } else {
          metadata = row.sourceMetadata;
        }
      }

      const savedPlans = deps.store.getJournalEntries(
        deps.runId,
        row.owner,
        row.blobId,
        'renew.lease_plan',
        'planned',
      );
      assert.ok(savedPlans.length <= 1, 'Multiple lease plans require inspection');
      const existingPlan = savedPlans[0]?.payload as typeof plan | undefined;
      if (existingPlan) {
        plan = existingPlan;
        return;
      }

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
    });

    // Step 3: Encode metadata + generate durable nonce.
    const hasEncodedCheckpoint = Boolean(getFlowStep(row, 'encoded'));
    const encoded = await runStep(
      {
        ...baseInfo,
        bytes: bytes.length,
        step: 'encode',
        detail: `RS2 (${plan.numShards} shards)`,
        ...(hasEncodedCheckpoint ? { reusedCheckpoint: true } : {}),
      },
      async () => {
      let current = getFlowStep(row, 'encoded') as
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
      if (!current) {
        assert.ok(!existingReg && !existingCert, 'Paid work exists without encoded checkpoint');
        const computed = await deps.metadataPool.compute({
          bytes,
          numShards: plan.numShards,
          expectedBlobId: row.blobId,
        });
        current = {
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
          payload: current,
        });
      } else if (current.metadata) {
        metadata = current.metadata;
      }
      return current;
    });

    const nonce = fromBase64(encoded.nonce);
    const rootHash = fromBase64(encoded.rootHash);
    assert.equal(nonce.length, 32, 'Saved nonce must be 32 bytes');
    assert.equal(rootHash.length, 32, 'Saved rootHash must be 32 bytes');

    // Step 4: Register new Blob (owned temporarily by writer until certification + transfer).
    let regReceipt = existingReg;
    let justRegistered = false;
    const registered = await runStep(
      {
        ...baseInfo,
        bytes: bytes.length,
        step: 'register',
        detail: `writer ${shortAddr(row.writerAddress)} · +${plan.requestedEpochs} ep`,
        ...(regReceipt ? { reusedCheckpoint: true } : {}),
      },
      async () => {
      let current = getFlowStep(row, 'registered') as
        | { blobId: string; blobObjectId: string; txDigest: string; nonce: string }
        | undefined;
      if (regReceipt) {
        const createdId = extractCreatedBlobObjectId(regReceipt.payload, deps.chain.network.walrusPackageId);
        assert.notEqual(createdId, row.sourceObjectId, 'Renewal must create a new Blob object');
        if (!current) {
          current = {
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
            payload: current,
          });
        }
        return current;
      }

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
            ...(Object.keys(metadata).length > 0 ? { attributes: metadata } : {}),
          }),
        );
        tx.transferObjects([blob], normalizeSuiAddress(row.writerAddress));
        return tx;
      });
      const createdId = extractCreatedBlobObjectId(res.transaction, deps.chain.network.walrusPackageId);
      assert.notEqual(createdId, row.sourceObjectId, 'Renewal must create a new Blob object');
      current = {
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
        payload: current,
      });
      regReceipt = getFinalized(row, 'renew.register');
      justRegistered = true;
      return current;
    });

    // Step 5 & 6: Upload to Walrus upload relay & certify + transfer to original owner.
    let certified = getFlowStep(row, 'certified') as
      | { blobId: string; blobObjectId: string; certifyDigest: string }
      | undefined;
    let certReceipt = existingCert;

    if (certReceipt || certified) {
      if (certReceipt && !certified) {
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
      if (getFlowStep(row, 'uploaded')) {
        deps.onMetric?.('blob_step', {
          ...baseInfo,
          bytes: bytes.length,
          objectId: registered.blobObjectId,
          step: 'upload',
          status: 'completed',
          reusedCheckpoint: true,
          durationMs: 0,
        });
      }
      deps.onMetric?.('blob_step', {
        ...baseInfo,
        bytes: bytes.length,
        objectId: registered.blobObjectId,
        step: 'certify',
        status: 'completed',
        reusedCheckpoint: true,
        durationMs: 0,
      });
    } else {
      type UploadedCheckpoint = {
        blobId: string;
        blobObjectId: string;
        txDigest: string;
        certificate: string;
        nonce: string;
        epoch?: number;
      };

      const adoptCertifiedBlob = async (blobObj: any) => {
        const [adoptSchedule, adoptMeta] = await Promise.all([
          deps.chain.getEpochSchedule(),
          deps.chain.fetchBlobMetadata(registered.blobObjectId, {
            retryNotFound: Object.keys(metadata).length > 0,
            signal: runAbort.signal,
          }),
        ]);
        const adoptedEndEpoch = assertValidBlobObject(
          blobObj,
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

        const adoptedDigest = String(blobObj.previousTransaction ?? 'adopted-on-chain');
        const nextCert = {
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
          payload: { ...nextCert, adoptedFromChain: true },
        });
        return nextCert;
      };
      let isAlreadyTransferredAndCertified = false;
      let registeredEndEpoch: number | null = null;
      if (!justRegistered) {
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
          certified = await adoptCertifiedBlob(preCertObj);
        } else {
          assert.equal(
            preCertOwner,
            normalizeSuiAddress(row.writerAddress),
            'Registered Blob must still be owned by its assigned writer before certification',
          );
          assert.equal(String(preCertObj.json?.size), String(bytes.length));
          assert.equal(preCertObj.json?.deletable, true);
          assert.equal(extractBlobId(preCertObj), row.blobId);
          registeredEndEpoch = extractBlobEndEpoch(preCertObj);
          assert.ok(
            registeredEndEpoch >= plan.targetEndEpoch && registeredEndEpoch > plan.inputEndEpoch,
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
        const getCertEpoch = (u: UploadedCheckpoint): number | null =>
          extractCertificateEpoch(u.certificate) ??
          (typeof u.epoch === 'number' && Number.isInteger(u.epoch) ? u.epoch : null);

        const ensureRegisteredBlobUnexpired = async (currentEpoch: number): Promise<void> => {
          let endEpoch = registeredEndEpoch;
          if (endEpoch === null) {
            const obj = await deps.chain.getObject(registered.blobObjectId, {
              retryNotFound: true,
              signal: runAbort.signal,
            });
            endEpoch = extractBlobEndEpoch(obj);
            registeredEndEpoch = endEpoch;
          }
          assert.ok(
            endEpoch > currentEpoch,
            `Registered Blob ${registered.blobObjectId} expired at epoch ${endEpoch} (current ${currentEpoch}); cannot upload or certify`,
          );
        };

        const uploadBlobToRelay = async (
          stepInfo: Parameters<typeof runStep>[0],
        ): Promise<UploadedCheckpoint> => {
          const latestTip = getLatestFinalizedUploadTip(row);
          let activeTipDigest = registered.txDigest;
          let activeNonceB64 = encoded.nonce;
          if (latestTip) {
            assert.ok(latestTip.digest, 'Finalized renew.upload_tip receipt missing digest');
            const tipNonce = latestTip.payload?.nonce;
            assert.ok(
              typeof tipNonce === 'string' && tipNonce.length > 0,
              `Finalized renew.upload_tip receipt ${latestTip.digest} missing nonce`,
            );
            activeTipDigest = latestTip.digest;
            activeNonceB64 = tipNonce;
          }

          const callRelay = async (tipDigest: string, tipNonceB64: string) => {
            const tipNonce = fromBase64(tipNonceB64);
            assert.equal(tipNonce.length, 32, 'Upload-relay tip nonce must be 32 bytes');
            return withBackoffRetry(
              `walrus.writeBlobToUploadRelay(${encoded.blobId})`,
              () =>
                deps.chain.getWalrusClient().writeBlobToUploadRelay({
                  blobId: encoded.blobId,
                  blob: bytes,
                  nonce: tipNonce,
                  txDigest: tipDigest,
                  blobObjectId: registered.blobObjectId,
                  deletable: true,
                  encodingType: 'RS2',
                  signal: runAbort.signal,
                }),
              {
                signal: runAbort.signal,
                ...(deps.retryOptions?.baseDelayMs !== undefined
                  ? { baseDelayMs: deps.retryOptions.baseDelayMs }
                  : {}),
                ...(deps.retryOptions?.maxDelayMs !== undefined
                  ? { maxDelayMs: deps.retryOptions.maxDelayMs }
                  : {}),
                ...(deps.retryOptions?.sleep ? { sleep: deps.retryOptions.sleep } : {}),
                shouldRetry: (error) => isTransientUploadRelayError(error),
                onRetry: ({ attempt, maxAttempts, delayMs, error }) => {
                  deps.onMetric?.('blob_step', {
                    ...stepInfo,
                    status: 'progress',
                    detail: `retry ${attempt + 1}/${maxAttempts} in ${fmtDelay(delayMs)} · obj ${shortAddr(registered.blobObjectId)} (${error.slice(0, 32)})`,
                  });
                },
              },
            );
          };

          let relayResp: Awaited<ReturnType<typeof callRelay>>;
          try {
            relayResp = await callRelay(activeTipDigest, activeNonceB64);
          } catch (error) {
            if (
              error instanceof RunAbortedError ||
              runAbort.signal.aborted ||
              !isUploadRelayTipRejectionError(error)
            ) {
              throw error;
            }
            if (isOptedOutOwner(row.owner)) {
              throw new Error(
                `Refusing standalone upload-relay tip spend for opted-out owner ${row.owner}/${row.blobId}: ${cleanError(error)}`,
              );
            }
            const priorTipAttempts = countStandaloneUploadTipAttempts(row);
            if (priorTipAttempts >= MAX_STANDALONE_UPLOAD_TIPS_PER_MEMORY) {
              throw new Error(
                `Standalone upload-relay tip cap (${MAX_STANDALONE_UPLOAD_TIPS_PER_MEMORY}) reached for ${row.owner}/${row.blobId}: ${cleanError(error)}`,
              );
            }
            // Reload upload-relay tip config and verify the registered blob is still unexpired
            // before paying a standalone tip PTB with a fresh 32-byte nonce.
            deps.chain.invalidateWalrusClient();
            await ensureRegisteredBlobUnexpired((await deps.chain.getSystemState()).epoch);
            const freshNonce = randomBytes(32);
            const freshNonceB64 = freshNonce.toString('base64');
            const blobDigest = new Uint8Array(Buffer.from(row.ciphertextSha256, 'hex'));
            const tipRes = await submitTx(
              row,
              'renew.upload_tip',
              () => {
                const walrus = deps.chain.getWalrusClient();
                const tx = new Transaction();
                tx.add(
                  walrus.sendUploadRelayTip({
                    size: bytes.length,
                    blobDigest,
                    nonce: freshNonce,
                  }),
                );
                return tx;
              },
              { nonce: freshNonceB64 },
            );
            activeTipDigest = tipRes.digest;
            activeNonceB64 = freshNonceB64;
            relayResp = await callRelay(activeTipDigest, activeNonceB64);
          }

          assert.equal(relayResp.blobId, encoded.blobId);
          const certificate = RelayCertificate.serialize(relayResp.certificate).toBase64();
          const certEpoch =
            extractCertificateEpoch(certificate) ?? (await deps.chain.getSystemState()).epoch;
          const nextUploaded: UploadedCheckpoint = {
            blobId: encoded.blobId,
            blobObjectId: registered.blobObjectId,
            txDigest: activeTipDigest,
            certificate,
            nonce: activeNonceB64,
            epoch: certEpoch,
          };
          deps.store.appendJournal({
            runId: deps.runId,
            owner: row.owner,
            blobId: row.blobId,
            phase: 'renew.flow',
            state: 'uploaded',
            payload: nextUploaded,
          });
          return nextUploaded;
        };

        /**
         * Compare a certificate's Walrus epoch against live chain state.
         * Because `LiveChainClient.getSystemState()` caches `{ epoch, numShards }` for 30s,
         * any apparent mismatch (`certEpoch !== liveEpoch`) first invalidates the cached
         * Walrus/system state, re-reads `freshEpoch` from chain, verifies the registered blob
         * is still unexpired at `freshEpoch`, and only marks the certificate stale when
         * `certEpoch !== freshEpoch`.
         */
        const checkCertificateEpoch = async (
          u: UploadedCheckpoint,
        ): Promise<{ stale: boolean; certEpoch: number | null; liveEpoch: number }> => {
          const certEpoch = getCertEpoch(u);
          let liveEpoch = (await deps.chain.getSystemState()).epoch;
          if (certEpoch === null || certEpoch === liveEpoch) {
            return { stale: false, certEpoch, liveEpoch };
          }
          deps.chain.invalidateWalrusClient();
          liveEpoch = (await deps.chain.getSystemState()).epoch;
          await ensureRegisteredBlobUnexpired(liveEpoch);
          return {
            stale: certEpoch !== liveEpoch,
            certEpoch,
            liveEpoch,
          };
        };

        if (!justRegistered) {
          await ensureRegisteredBlobUnexpired((await deps.chain.getSystemState()).epoch);
        }

        const existingUploaded = getFlowStep(row, 'uploaded') as UploadedCheckpoint | undefined;
        const resumeCertCheck = existingUploaded ? await checkCertificateEpoch(existingUploaded) : null;
        const uploadedStaleOnResume = Boolean(resumeCertCheck?.stale);

        const uploadStepInfo = {
          ...baseInfo,
          bytes: bytes.length,
          objectId: registered.blobObjectId,
          relay: relayHost,
          step: 'upload' as const,
          detail: uploadedStaleOnResume
            ? `refresh cert · obj ${shortAddr(registered.blobObjectId)} -> ${relayHost}`
            : `obj ${shortAddr(registered.blobObjectId)} -> ${relayHost}`,
          ...(existingUploaded && !uploadedStaleOnResume ? { reusedCheckpoint: true } : {}),
        };
        let uploaded = await runStep(uploadStepInfo, async () => {
          if (existingUploaded && !uploadedStaleOnResume) {
            return existingUploaded;
          }
          return uploadBlobToRelay(uploadStepInfo);
        });

        certified = await runStep(
          {
            ...baseInfo,
            bytes: bytes.length,
            objectId: registered.blobObjectId,
            step: 'certify',
            detail: `obj ${shortAddr(registered.blobObjectId)} · writer ${shortAddr(row.writerAddress)}`,
          },
          async () => {
            let certRefreshAttempts = 0;
            const MAX_CERT_REFRESH_ATTEMPTS = 1;

            const preCertCheck = await checkCertificateEpoch(uploaded);
            if (preCertCheck.stale) {
              uploaded = await uploadBlobToRelay({
                ...uploadStepInfo,
                reusedCheckpoint: false,
                detail: `refresh cert (ep ${preCertCheck.certEpoch}->${preCertCheck.liveEpoch}) · obj ${shortAddr(registered.blobObjectId)} -> ${relayHost}`,
              });
              certRefreshAttempts += 1;
            }

            while (true) {
              try {
                const res = await submitTx(row, 'renew.certify_transfer', () => {
                  const tx = deps.chain.getWalrusClient().certifyBlobTransaction({
                    blobId: encoded.blobId,
                    blobObjectId: registered.blobObjectId,
                    certificate: uploaded.certificate,
                    deletable: true,
                  });
                  tx.transferObjects([tx.object(registered.blobObjectId)], normalizeSuiAddress(row.owner));
                  return tx;
                });
                const nextCert = {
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
                  payload: nextCert,
                });
                certReceipt = getFinalized(row, 'renew.certify_transfer');
                return nextCert;
              } catch (error) {
                const hasPendingCert =
                  deps.store.listPendingPrepared(deps.runId, {
                    owner: row.owner,
                    blobId: row.blobId,
                    phase: 'renew.certify_transfer',
                  }).length > 0;
                const keywordMatched = isCertifyCertificateStaleError(error);
                const isMoveAbort = /moveabort|move_abort/i.test(errorTextWithContext(error));
                if (
                  error instanceof RunAbortedError ||
                  shouldStop() ||
                  isSystemicError(error) ||
                  hasPendingCert ||
                  certRefreshAttempts >= MAX_CERT_REFRESH_ATTEMPTS ||
                  (!keywordMatched && !isMoveAbort)
                ) {
                  throw error;
                }

                deps.chain.invalidateWalrusClient();
                const liveObj = await deps.chain.getObject(registered.blobObjectId, {
                  retryNotFound: true,
                  signal: runAbort.signal,
                });
                const liveOwner = extractAddressOwner(liveObj);
                if (
                  liveOwner === normalizeSuiAddress(row.owner) &&
                  liveObj.json?.certified_epoch !== null &&
                  liveObj.json?.certified_epoch !== undefined
                ) {
                  return adoptCertifiedBlob(liveObj);
                }
                const liveEpoch = (await deps.chain.getSystemState()).epoch;
                const certEpoch = getCertEpoch(uploaded);
                const epochChanged = certEpoch !== null && certEpoch !== liveEpoch;
                if (!keywordMatched && !epochChanged) {
                  throw error;
                }
                assert.equal(
                  liveOwner,
                  normalizeSuiAddress(row.writerAddress),
                  'Registered Blob must still be owned by its assigned writer before certificate refresh',
                );
                registeredEndEpoch = extractBlobEndEpoch(liveObj);
                await ensureRegisteredBlobUnexpired(liveEpoch);
                certRefreshAttempts += 1;
                uploaded = await uploadBlobToRelay({
                  ...uploadStepInfo,
                  reusedCheckpoint: false,
                  detail: `refresh cert (ep ${liveEpoch}) · obj ${shortAddr(registered.blobObjectId)} -> ${relayHost}`,
                });
              }
            }
          },
        );
      }
    }

    assert.ok(certified, 'Certified checkpoint missing after certification');

    // Step 7: Post-certify on-chain + aggregator readback verification and monotonic Postgres commit.
    const migratedMetric = await runStep(
      {
        ...baseInfo,
        bytes: bytes.length,
        objectId: certified.blobObjectId,
        step: 'verify_db',
        detail: `obj ${shortAddr(certified.blobObjectId)} · ${row.vectorEntryIds.length} row(s)`,
      },
      async () => {
      const [newObject, newMetadata, schedule, readback] = await Promise.all([
        deps.chain.getObject(certified!.blobObjectId, { retryNotFound: true, signal: deps.signal }),
        deps.chain.fetchBlobMetadata(certified!.blobObjectId, {
          retryNotFound: Object.keys(metadata).length > 0,
          signal: deps.signal,
        }),
        deps.chain.getEpochSchedule(),
        fetchBlobWithRetry(
          `${deps.chain.network.walrusAggregatorUrl}/v1/blobs/by-object-id/${certified!.blobObjectId}?strict_consistency_check=true`,
          {
            ...deps.retryOptions,
            retryNotFound: true,
            signal: deps.signal,
          },
        ),
      ]);
      const newEndEpoch = assertValidBlobObject(
        newObject,
        {
          objectId: certified!.blobObjectId,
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

      const uploadTipReceipts = deps.store.getJournalEntries(
        deps.runId,
        row.owner,
        row.blobId,
        'renew.upload_tip',
        'finalized',
      );
      const extraTipGasMist = uploadTipReceipts.reduce(
        (acc, r) => acc + BigInt(String(r.payload?.netGasMist ?? '0')),
        0n,
      );
      const extraTipSuiMist = uploadTipReceipts.reduce(
        (acc, r) => acc + BigInt(String(r.payload?.suiTipMist ?? '0')),
        0n,
      );
      const regGasMist = (
        BigInt(String(regReceipt?.payload?.netGasMist ?? '0')) + extraTipGasMist
      ).toString();
      const certGasMist = String(certReceipt?.payload?.netGasMist ?? '0');
      const suiTipMist = (
        BigInt(String(regReceipt?.payload?.suiTipMist ?? '0')) + extraTipSuiMist
      ).toString();
      const walFrost = String(regReceipt?.payload?.walFrost ?? '0');

      deps.store.appendJournal({
        runId: deps.runId,
        owner: row.owner,
        blobId: row.blobId,
        phase: 'db_commit',
        state: 'db_committed',
        payload: {
          oldObjectId: row.sourceObjectId,
          newObjectId: certified!.blobObjectId,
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
        newObjectId: certified!.blobObjectId,
        newEndEpoch,
        registerDigest: registered.txDigest,
        certifyDigest: certified!.certifyDigest,
        registerGasMist: regGasMist,
        certifyGasMist: certGasMist,
        suiTipMist,
        walCostFrost: walFrost,
      });

      return {
        owner: row.owner,
        blobId: row.blobId,
        namespace: row.namespace,
        oldObjectId: row.sourceObjectId,
        newObjectId: certified!.blobObjectId,
        oldEndEpoch: plan.inputEndEpoch,
        newEndEpoch,
        updatedVectorEntries: dbResult.updatedIds.length,
        concurrentDeletes: dbResult.missingIds.length,
        registerDigest: registered.txDigest,
        certifyDigest: certified!.certifyDigest,
        writer: row.writerAddress,
        index: meta.index,
        total: meta.total,
      };
    });

    // Emit terminal `migrated` event strictly AFTER `blob_step('verify_db', 'completed')`
    // so terminal UIs record the completed verify+db duration and never re-insert zombie trackers.
    deps.onMetric?.('migrated', migratedMetric);
  };

  const handleFailure = (row: MemoryRecord, error: unknown): 'skipped' | 'failed_after_payment' | 'aborted' => {
    const msg = scrubText(cleanError(error));
    const paidOrAmbiguous = hasRegisterPaidOrAmbiguous(row);

    if (error instanceof RunAbortedError || (shouldStop() && !paidOrAmbiguous)) {
      if (paidOrAmbiguous) {
        deps.store.markMemoryFailedAfterPayment(deps.runId, row.owner, row.blobId, msg);
        return 'failed_after_payment';
      }
      return 'aborted';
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
        phase: 'renew.upload_tip',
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
      deps.onMetric?.('memory_skipped', {
        owner: row.owner,
        blobId: row.blobId,
        reason: error.reason,
        error: msg,
      });
      return 'skipped';
    }

    if (hasOpenPrepared || isSystemicError(error) || !paidOrAmbiguous) {
      triggerStop(error);
      if (paidOrAmbiguous) {
        deps.store.markMemoryFailedAfterPayment(deps.runId, row.owner, row.blobId, msg);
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
      return paidOrAmbiguous ? 'failed_after_payment' : 'aborted';
    }

    deps.store.markMemoryFailedAfterPayment(deps.runId, row.owner, row.blobId, msg);
    deps.onMetric?.('memory_failed_after_payment', {
      owner: row.owner,
      blobId: row.blobId,
      error: msg,
    });
    return 'failed_after_payment';
  };

  return {
    shouldStop,
    triggerStop,
    systemicError: () => systemicError,
    systemicErrorMessage: () => (systemicError ? scrubText(cleanError(systemicError)) : null),
    cleanup: () => {
      deps.signal?.removeEventListener('abort', onExternalAbort);
    },
    async runSingleItem(unit, meta) {
      if (unit.kind === 'memory') {
        try {
          await renewSingleMemory(unit.row, meta);
          return 'migrated';
        } catch (error) {
          return handleFailure(unit.row, error);
        }
      }

      const { candidate } = unit;
      let stagedRow: MemoryRecord | null = null;
      let stagedBytes: Uint8Array | null = null;
      const stepInfo = {
        owner: candidate.owner,
        blobId: candidate.blobId,
        namespace: candidate.namespace,
        seq: -1,
        index: meta.index,
        total: meta.total,
      };
      try {
        assertActive();
        deps.onMetric?.('blob_step', { ...stepInfo, step: 'fetch', status: 'started' });
        const stageStart = Date.now();
        const staged = await stageCandidateForBlob({
          chain: deps.chain,
          store: deps.store,
          runId: deps.runId,
          cipherDir: unit.cipherDir,
          candidate,
          writers: unit.writers,
          allocateSeq: unit.allocateSeq,
          retryOptions: deps.retryOptions,
          signal: runAbort.signal,
        });
        if (staged.status === 'unavailable') {
          deps.onMetric?.('blob_step', {
            ...stepInfo,
            step: 'fetch',
            status: 'skipped',
            durationMs: Date.now() - stageStart,
            reason: 'unavailable',
          });
          deps.onMetric?.('memory_skipped', {
            owner: candidate.owner,
            blobId: candidate.blobId,
            reason: 'unavailable',
            error: `HTTP ${staged.httpStatus}`,
          });
          return 'skipped';
        }
        stagedRow = staged.memory;
        stagedBytes = staged.bytes;
        deps.onMetric?.('blob_step', {
          ...stepInfo,
          seq: stagedRow.seq,
          step: 'fetch',
          status: 'completed',
          durationMs: Date.now() - stageStart,
        });
      } catch (error) {
        if (error instanceof RunAbortedError || shouldStop()) {
          return 'aborted';
        }
        const scrubbedErr = scrubText(cleanError(error));
        deps.onMetric?.('blob_step', {
          ...stepInfo,
          step: 'fetch',
          status: 'failed',
          error: scrubbedErr,
        });
        triggerStop(error);
        deps.onMetric?.('systemic_stop', {
          owner: candidate.owner,
          blobId: candidate.blobId,
          paidOrAmbiguous: false,
          hasOpenPrepared: false,
          error: scrubbedErr,
        });
        return 'aborted';
      }

      try {
        await renewSingleMemory(stagedRow, meta, stagedBytes);
        return 'migrated';
      } catch (error) {
        return handleFailure(stagedRow, error);
      }
    },
  };
}

type WorkItemOutcome = 'migrated' | 'skipped' | 'failed_after_payment' | 'aborted';

interface WorkQueueCounts {
  migrated: number;
  skipped: number;
  failedAfterPayment: number;
  aborted: number;
}

/** Shared bounded-concurrency worker loop used by `migrateCohort`, `runBlobPipeline`, and `runAccountPipeline`. */
async function runWorkQueue<T>(params: {
  items: readonly T[];
  workers: number;
  shouldStop: () => boolean;
  processItem: (item: T, index: number, total: number) => Promise<WorkItemOutcome>;
  onMigrated?: (counts: WorkQueueCounts) => void;
}): Promise<WorkQueueCounts> {
  const counts: WorkQueueCounts = {
    migrated: 0,
    skipped: 0,
    failedAfterPayment: 0,
    aborted: 0,
  };
  if (params.items.length === 0 || params.shouldStop()) {
    return counts;
  }

  let cursor = 0;
  const workerCount = Math.max(1, Math.min(params.workers, params.items.length));
  await Promise.all(
    Array.from({ length: workerCount }, async () => {
      while (!params.shouldStop() && cursor < params.items.length) {
        const itemIdx = cursor++;
        const outcome = await params.processItem(
          params.items[itemIdx],
          itemIdx + 1,
          params.items.length,
        );
        if (outcome === 'migrated') {
          counts.migrated += 1;
          params.onMigrated?.(counts);
        } else if (outcome === 'skipped') {
          counts.skipped += 1;
        } else if (outcome === 'failed_after_payment') {
          counts.failedAfterPayment += 1;
        } else {
          counts.aborted += 1;
        }
      }
    }),
  );
  return counts;
}

function createMigrateProgressReporter(params: {
  runId: string;
  onMetric?: (event: string, data: Record<string, unknown>) => void;
  workQueueLength: number;
  alreadyMigrated: number;
  initiallySkipped: number;
  total: number;
  owner?: string;
}): (counts: WorkQueueCounts) => void {
  const startedAtMs = Date.now();
  let lastProgressAtMs = startedAtMs;
  const progressEvery = params.workQueueLength >= 1_000 ? 100 : 25;
  return (c) => {
    const nowMs = Date.now();
    if (c.migrated % progressEvery === 0 || nowMs - lastProgressAtMs >= 30_000) {
      lastProgressAtMs = nowMs;
      const elapsedMs = Math.max(1, nowMs - startedAtMs);
      params.onMetric?.('migrate_progress', {
        runId: params.runId,
        ...(params.owner ? { owner: params.owner } : {}),
        migrated: params.alreadyMigrated + c.migrated,
        migratedThisAttempt: c.migrated,
        total: params.total,
        remaining: Math.max(0, params.workQueueLength - c.migrated - c.skipped - c.failedAfterPayment),
        skipped: params.initiallySkipped + c.skipped,
        failedAfterPayment: c.failedAfterPayment,
        elapsedMs,
        memoriesPerMinute: Math.round((c.migrated / (elapsedMs / 60_000)) * 10) / 10,
      });
    }
  };
}

const PAID_FLOW_STATES = new Set(['registered', 'uploaded', 'certified']);
const PAID_TX_PHASES = ['renew.register', 'renew.certify_transfer', 'renew.upload_tip'] as const;

/**
 * True when a previously staged memory already has paid or potentially submitted
 * on-chain renewal work (registration, upload tip, certification, or post-payment failure).
 * Resuming must reconcile/complete such rows instead of skipping them to avoid
 * stranding already-paid WAL or writer-owned Blob objects.
 */
function hasPaidOrSubmittedRenewalWork(
  store: RenewalStore,
  runId: string,
  row: MemoryRecord,
): boolean {
  if (
    row.stage === 'migrated' ||
    row.registerDigest !== null ||
    row.certifyDigest !== null ||
    row.newObjectId !== null
  ) {
    return true;
  }
  const flowEntries = store.getJournalEntries(runId, row.owner, row.blobId, 'renew.flow');
  if (flowEntries.some((entry) => PAID_FLOW_STATES.has(entry.state))) {
    return true;
  }
  if (store.getJournalEntries(runId, row.owner, row.blobId, 'db_commit', 'db_committed').length > 0) {
    return true;
  }
  for (const phase of PAID_TX_PHASES) {
    if (store.getJournalEntries(runId, row.owner, row.blobId, phase, 'finalized').length > 0) {
      return true;
    }
    if (store.listPendingPrepared(runId, { owner: row.owner, blobId: row.blobId, phase }).length > 0) {
      return true;
    }
  }
  return false;
}

/**
 * Re-apply the current `--opt-out-file` set against pending resumed rows before
 * executing any payment. Unpaid `seeded` rows for opted-out owners are marked
 * `skipped` (`opted_out`) with zero new payments; rows with existing paid or
 * submitted checkpoints stay queued so reconciliation can complete cleanly.
 */
function skipUnpaidOptedOutMemories(params: {
  store: RenewalStore;
  runId: string;
  pending: MemoryRecord[];
  optOutOwners?: ReadonlySet<string>;
  onMetric?: (event: string, data: Record<string, unknown>) => void;
}): { retained: MemoryRecord[]; skippedCount: number } {
  if (!params.optOutOwners || params.optOutOwners.size === 0 || params.pending.length === 0) {
    return { retained: params.pending, skippedCount: 0 };
  }
  const normalizedOptOut = normalizeOptOutSet(params.optOutOwners);
  const retained: MemoryRecord[] = [];
  let skippedCount = 0;
  for (const row of params.pending) {
    const normOwner = normalizeOwnerKey(row.owner);
    if (
      normalizedOptOut.has(normOwner) &&
      !hasPaidOrSubmittedRenewalWork(params.store, params.runId, row)
    ) {
      const msg = 'Owner added to --opt-out-file before registration on resume';
      params.store.markMemorySkipped(
        params.runId,
        row.owner,
        row.blobId,
        'opted_out',
        msg,
        row.vectorEntryIds,
        { resumedBeforePayment: true },
      );
      params.onMetric?.('memory_skipped', {
        owner: row.owner,
        blobId: row.blobId,
        reason: 'opted_out',
        error: msg,
      });
      skippedCount += 1;
      continue;
    }
    retained.push(row);
  }
  return { retained, skippedCount };
}

/**
 * Execute the full renewal loop for all seeded / failed_after_payment memories in a run.
 * - Explicit `PerMemorySkipError` before any registration attempt skips cleanly and continues.
 * - Ambiguous/post-payment failures NEVER mark `skipped` and preserve checkpoints for resume.
 * - Unexpected pre-payment errors (RPC/chain/DB) halt cleanly without permanently skipping healthy memories.
 */
export async function migrateCohort(
  deps: RenewEngineDeps,
  options?: { optOutOwners?: ReadonlySet<string> },
): Promise<MigrateBatchSummary> {
  assert.ok(deps.execute, 'migrateCohort requires --execute');
  const memories = deps.store.listMemories(deps.runId);
  const rawWorkQueue = memories.filter(
    (m) => m.stage === 'seeded' || m.stage === 'failed_after_payment',
  );
  const alreadyMigrated = memories.filter((m) => m.stage === 'migrated').length;
  const initiallySkipped = memories.filter((m) => m.stage === 'skipped').length;
  const { retained: workQueue, skippedCount: optedOutSkipped } = skipUnpaidOptedOutMemories({
    store: deps.store,
    runId: deps.runId,
    pending: rawWorkQueue,
    optOutOwners: options?.optOutOwners,
    onMetric: deps.onMetric,
  });
  const effectiveInitiallySkipped = initiallySkipped + optedOutSkipped;

  const execCtx = createRenewalExecutionContext(deps, options?.optOutOwners);

  let counts: WorkQueueCounts;
  try {
    counts = await runWorkQueue({
      items: workQueue,
      workers: deps.workers,
      shouldStop: execCtx.shouldStop,
      processItem: (row, index, total) => execCtx.runSingleItem({ kind: 'memory', row }, { index, total }),
      onMigrated: createMigrateProgressReporter({
        runId: deps.runId,
        onMetric: deps.onMetric,
        workQueueLength: workQueue.length,
        alreadyMigrated,
        initiallySkipped: effectiveInitiallySkipped,
        total: memories.length,
      }),
    });
  } finally {
    execCtx.cleanup();
  }

  return {
    total: memories.length,
    migrated: alreadyMigrated + counts.migrated,
    alreadyMigrated,
    skipped: effectiveInitiallySkipped + counts.skipped,
    failedAfterPayment: counts.failedAfterPayment,
    stoppedBySystemicError: execCtx.systemicErrorMessage(),
  };
}

export interface PipelineRunParams {
  limit: number;
  maxEndEpoch: number | null;
  targetOwners?: string[];
  optOutOwners: ReadonlySet<string>;
  trustedUploaders?: ReadonlySet<string>;
  writers: Array<{ fundingAddress: string; fundingAlias: string; fundingPublicKey: string }>;
}

/**
 * Blob-by-blob end-to-end pipeline (`--mode blob`):
 * Scans up to `limit` unique eligible blobs, then runs each blob concurrently through
 * `fetch -> verify_source -> encode -> register -> upload -> certify -> verify_db`
 * without waiting to stage every ciphertext to disk upfront.
 */
export async function runBlobPipeline(
  deps: RenewEngineDeps,
  params: PipelineRunParams,
): Promise<MigrateBatchSummary & { scannedRows: number; scanDurationMs: number; newlyStaged: number }> {
  assert.ok(deps.execute, 'runBlobPipeline requires --execute');
  deps.store.markPipelineCompleted(deps.runId, false);
  const cipherDir = path.join(deps.runDir, 'ciphertext');
  await mkdir(cipherDir, { recursive: true, mode: 0o700 });

  const existingMemories = deps.store.listMemories(deps.runId);
  const existingTotal = existingMemories.length;
  const alreadyMigrated = existingMemories.filter((m) => m.stage === 'migrated').length;
  const initiallySkipped = existingMemories.filter((m) => m.stage === 'skipped').length;
  const pendingExisting = existingMemories.filter(
    (m) => m.stage === 'seeded' || m.stage === 'failed_after_payment',
  );
  let nextSeq = deps.store.maxRunSeq(deps.runId) + 1;
  const allocateSeq = () => nextSeq++;

  const execCtx = createRenewalExecutionContext(deps, params.optOutOwners);
  const scanStartedAtMs = Date.now();
  let newlyEligible: EligibleBlobCandidate[] = [];
  let scannedRows = 0;
  let scanAborted = false;

  try {
    if (existingTotal < params.limit && !execCtx.shouldStop()) {
      try {
        const scan = await scanEligibleCohort({
          db: deps.db,
          chain: deps.chain,
          store: deps.store,
          runId: deps.runId,
          trustedUploaders: params.trustedUploaders,
          limit: params.limit,
          renewalEpochs: deps.renewalEpochs,
          maxEndEpoch: params.maxEndEpoch,
          targetOwners: params.targetOwners,
          optOutOwners: params.optOutOwners,
          existingCount: existingTotal,
          signal: deps.signal,
          onMetric: deps.onMetric,
          onProgress: (update) => {
            deps.onMetric?.('scan_progress', {
              mode: 'blob',
              targetCount: params.limit,
              ...update,
            });
          },
        });
        if (execCtx.shouldStop()) {
          scanAborted = true;
        } else {
          recordScanSkips(deps.store, deps.runId, scan.skips);
          newlyEligible = scan.eligible;
          scannedRows = scan.scannedRows;
        }
      } catch (error) {
        if (execCtx.shouldStop() || deps.signal?.aborted || error instanceof RunAbortedError) {
          scanAborted = true;
        } else {
          throw error;
        }
      }
    } else if (existingTotal < params.limit && execCtx.shouldStop()) {
      scanAborted = true;
    }

    const scanDurationMs = Date.now() - scanStartedAtMs;
    if (scanAborted || execCtx.shouldStop()) {
      return {
        total: existingTotal,
        migrated: alreadyMigrated,
        alreadyMigrated,
        skipped: initiallySkipped,
        failedAfterPayment: 0,
        stoppedBySystemicError: execCtx.systemicErrorMessage(),
        scannedRows,
        scanDurationMs,
        newlyStaged: 0,
      };
    }

    const { retained: pendingExistingToRun, skippedCount: optedOutPendingSkipped } =
      skipUnpaidOptedOutMemories({
        store: deps.store,
        runId: deps.runId,
        pending: pendingExisting,
        optOutOwners: params.optOutOwners,
        onMetric: deps.onMetric,
      });
    const effectiveInitiallySkipped = initiallySkipped + optedOutPendingSkipped;

    const workQueue: Array<
      | { kind: 'memory'; row: MemoryRecord }
      | { kind: 'candidate'; candidate: EligibleBlobCandidate }
    > = [
      ...pendingExistingToRun.map((row) => ({ kind: 'memory' as const, row })),
      ...newlyEligible.map((candidate) => ({ kind: 'candidate' as const, candidate })),
    ];

    deps.onMetric?.('cohort_scanned', {
      runId: deps.runId,
      mode: 'blob',
      resumedPending: pendingExistingToRun.length,
      newlyEligible: newlyEligible.length,
      totalWork: workQueue.length,
      alreadyMigrated,
      alreadySkipped: effectiveInitiallySkipped,
      scannedRows,
      durationMs: scanDurationMs,
    });

    if (workQueue.length === 0) {
      deps.store.markPipelineCompleted(deps.runId, true);
      return {
        total: existingTotal,
        migrated: alreadyMigrated,
        alreadyMigrated,
        skipped: effectiveInitiallySkipped,
        failedAfterPayment: 0,
        stoppedBySystemicError: null,
        scannedRows,
        scanDurationMs,
        newlyStaged: 0,
      };
    }

    const priorProcessed = alreadyMigrated + effectiveInitiallySkipped;
    const totalBlobs = priorProcessed + workQueue.length;

    const counts = await runWorkQueue({
      items: workQueue,
      workers: deps.workers,
      shouldStop: execCtx.shouldStop,
      processItem: (entry, index) =>
        execCtx.runSingleItem(
          entry.kind === 'memory'
            ? entry
            : {
                kind: 'candidate',
                candidate: entry.candidate,
                allocateSeq,
                cipherDir,
                writers: params.writers,
              },
          { index: priorProcessed + index, total: totalBlobs },
        ),
      onMigrated: createMigrateProgressReporter({
        runId: deps.runId,
        onMetric: deps.onMetric,
        workQueueLength: workQueue.length,
        alreadyMigrated,
        initiallySkipped: effectiveInitiallySkipped,
        total: totalBlobs,
      }),
    });

    const completedCleanly =
      !execCtx.shouldStop() &&
      counts.failedAfterPayment === 0 &&
      counts.aborted === 0 &&
      counts.migrated + counts.skipped === workQueue.length;
    if (completedCleanly) {
      deps.store.markPipelineCompleted(deps.runId, true);
    }

    const finalMemories = deps.store.listMemories(deps.runId);
    return {
      total: finalMemories.length,
      migrated: alreadyMigrated + counts.migrated,
      alreadyMigrated,
      skipped: effectiveInitiallySkipped + counts.skipped,
      failedAfterPayment: counts.failedAfterPayment,
      stoppedBySystemicError: execCtx.systemicErrorMessage(),
      scannedRows,
      scanDurationMs,
      newlyStaged: Math.max(0, finalMemories.length - existingTotal),
    };
  } finally {
    execCtx.cleanup();
  }
}

/**
 * Account-by-account renewal pipeline (`--mode account`):
 * Processes up to `limit` eligible accounts sequentially, finishing ALL eligible blobs
 * of one owner account before starting the next account. Incomplete accounts from an
 * interrupted run are resumed and completed first.
 */
export async function runAccountPipeline(
  deps: RenewEngineDeps,
  params: PipelineRunParams,
): Promise<MigrateBatchSummary & { scannedRows: number; scanDurationMs: number; accountsCompleted: number }> {
  assert.ok(deps.execute, 'runAccountPipeline requires --execute');
  deps.store.markPipelineCompleted(deps.runId, false);
  const cipherDir = path.join(deps.runDir, 'ciphertext');
  await mkdir(cipherDir, { recursive: true, mode: 0o700 });

  const existingMemories = deps.store.listMemories(deps.runId);
  const alreadyMigrated = existingMemories.filter((m) => m.stage === 'migrated').length;
  const initiallySkipped = existingMemories.filter((m) => m.stage === 'skipped').length;
  let nextSeq = deps.store.maxRunSeq(deps.runId) + 1;
  const allocateSeq = () => nextSeq++;

  // Backfill run_accounts if resuming a store whose memories exist without run_accounts rows.
  let runAccounts = deps.store.listRunAccounts(deps.runId);
  if (runAccounts.length === 0 && existingMemories.length > 0) {
    const countsByOwner = new Map<string, number>();
    for (const m of existingMemories) {
      const k = normalizeOwnerKey(m.owner);
      countsByOwner.set(k, (countsByOwner.get(k) ?? 0) + 1);
    }
    for (const [owner, count] of countsByOwner) {
      deps.store.createOrResumeAccount({ runId: deps.runId, owner, eligibleBlobs: count });
    }
    runAccounts = deps.store.listRunAccounts(deps.runId);
  }

  const existingMemoryOwners = new Set(existingMemories.map((m) => normalizeOwnerKey(m.owner)));
  const startedOrDoneOwners = new Set(runAccounts.map((a) => normalizeOwnerKey(a.owner)));
  const completedAccounts = runAccounts.filter((a) => a.status === 'complete');
  const incompleteAccounts = runAccounts.filter((a) => a.status !== 'complete');

  const execCtx = createRenewalExecutionContext(deps, params.optOutOwners);
  let migratedNow = 0;
  let skippedNow = 0;
  let failedAfterPaymentNow = 0;
  let scannedRows = 0;
  let scanDurationMs = 0;
  let accountsCompletedNow = 0;
  let haltedByIncompleteAccount = false;
  let scanAborted = false;

  const processSingleAccount = async (
    owner: string,
    rawOwners: string[],
    accountIndex: number,
    accountTargetTotal: number,
  ): Promise<{ started: boolean; completed: boolean }> => {
    if (execCtx.shouldStop()) {
      return { started: false, completed: false };
    }
    const normOwner = normalizeOwnerKey(owner);
    const alreadyStarted = startedOrDoneOwners.has(normOwner);
    const ownerMemories =
      alreadyStarted || existingMemoryOwners.has(normOwner)
        ? deps.store.listMemoriesForOwner(deps.runId, normOwner)
        : [];
    const alreadyMigratedForOwner = ownerMemories.filter((m) => m.stage === 'migrated').length;
    const alreadySkippedForOwner = ownerMemories.filter((m) => m.stage === 'skipped').length;
    const pendingMemories = ownerMemories.filter(
      (m) => m.stage === 'seeded' || m.stage === 'failed_after_payment',
    );

    const ownerScanStartMs = Date.now();
    let ownerScan: Awaited<ReturnType<typeof scanEligibleCohort>>;
    try {
      ownerScan = await scanEligibleCohort({
        db: deps.db,
        chain: deps.chain,
        store: deps.store,
        runId: deps.runId,
        trustedUploaders: params.trustedUploaders,
        limit: Number.POSITIVE_INFINITY,
        renewalEpochs: deps.renewalEpochs,
        maxEndEpoch: params.maxEndEpoch,
        targetOwners: rawOwners,
        optOutOwners: params.optOutOwners,
        existingCount: 0,
        signal: deps.signal,
        onMetric: deps.onMetric,
        onProgress: (update) => {
          deps.onMetric?.('scan_progress', {
            mode: 'account',
            targetCount: params.limit,
            eligibleAccounts: startedOrDoneOwners.size,
            ...update,
          });
        },
      });
    } catch (error) {
      scanDurationMs += Date.now() - ownerScanStartMs;
      if (execCtx.shouldStop() || deps.signal?.aborted || error instanceof RunAbortedError) {
        scanAborted = true;
        return { started: false, completed: false };
      }
      throw error;
    }
    scanDurationMs += Date.now() - ownerScanStartMs;

    // Never persist partial skips or phantom `run_accounts` rows if aborted/lock-lost mid-scan.
    if (execCtx.shouldStop()) {
      scanAborted = true;
      return { started: false, completed: false };
    }

    scannedRows += ownerScan.scannedRows;
    recordScanSkips(deps.store, deps.runId, ownerScan.skips);

    const { retained: pendingMemoriesToRun, skippedCount: optedOutPendingSkipped } =
      skipUnpaidOptedOutMemories({
        store: deps.store,
        runId: deps.runId,
        pending: pendingMemories,
        optOutOwners: params.optOutOwners,
        onMetric: deps.onMetric,
      });
    skippedNow += optedOutPendingSkipped;
    const effectiveAlreadySkippedForOwner = alreadySkippedForOwner + optedOutPendingSkipped;

    const workQueue: Array<
      | { kind: 'memory'; row: MemoryRecord }
      | { kind: 'candidate'; candidate: EligibleBlobCandidate }
    > = [
      ...pendingMemoriesToRun.map((row) => ({ kind: 'memory' as const, row })),
      ...ownerScan.eligible.map((candidate) => ({ kind: 'candidate' as const, candidate })),
    ];

    if (!alreadyStarted && workQueue.length === 0) {
      return { started: false, completed: true };
    }

    const priorProcessedForOwner = alreadyMigratedForOwner + effectiveAlreadySkippedForOwner;
    const totalBlobsForOwner = priorProcessedForOwner + workQueue.length;

    deps.store.createOrResumeAccount({
      runId: deps.runId,
      owner: normOwner,
      eligibleBlobs: totalBlobsForOwner,
    });
    startedOrDoneOwners.add(normOwner);

    const accountStartMs = Date.now();
    deps.onMetric?.('account_started', {
      runId: deps.runId,
      owner: normOwner,
      accountIndex,
      accountTotal: accountTargetTotal,
      eligibleBlobs: totalBlobsForOwner,
      remainingBlobs: workQueue.length,
      alreadyMigrated: alreadyMigratedForOwner,
      alreadySkipped: effectiveAlreadySkippedForOwner,
      resumedPending: pendingMemoriesToRun.length,
      newlyEligible: ownerScan.eligible.length,
    });

    const accountCounts = await runWorkQueue({
      items: workQueue,
      workers: deps.workers,
      shouldStop: execCtx.shouldStop,
      processItem: (entry, index) =>
        execCtx.runSingleItem(
          entry.kind === 'memory'
            ? entry
            : {
                kind: 'candidate',
                candidate: entry.candidate,
                allocateSeq,
                cipherDir,
                writers: params.writers,
              },
          {
            index: priorProcessedForOwner + index,
            total: totalBlobsForOwner,
            ownerIndex: accountIndex,
            ownerTotal: accountTargetTotal,
          },
        ),
      onMigrated: createMigrateProgressReporter({
        runId: deps.runId,
        onMetric: deps.onMetric,
        workQueueLength: workQueue.length,
        alreadyMigrated: alreadyMigratedForOwner,
        initiallySkipped: effectiveAlreadySkippedForOwner,
        total: totalBlobsForOwner,
        owner: normOwner,
      }),
    });

    migratedNow += accountCounts.migrated;
    skippedNow += accountCounts.skipped;
    failedAfterPaymentNow += accountCounts.failedAfterPayment;

    const finishedCleanly =
      !execCtx.shouldStop() &&
      accountCounts.aborted === 0 &&
      accountCounts.migrated + accountCounts.skipped === workQueue.length &&
      accountCounts.failedAfterPayment === 0;
    if (finishedCleanly) {
      deps.store.markAccountCompleted(deps.runId, normOwner);
      accountsCompletedNow += 1;
    }

    deps.onMetric?.('account_completed', {
      runId: deps.runId,
      owner: normOwner,
      accountIndex,
      accountTotal: accountTargetTotal,
      completed: finishedCleanly,
      migrated: accountCounts.migrated,
      skipped: optedOutPendingSkipped + accountCounts.skipped,
      failedAfterPayment: accountCounts.failedAfterPayment,
      alreadyMigrated: alreadyMigratedForOwner,
      alreadySkipped: alreadySkippedForOwner,
      totalMigrated: alreadyMigratedForOwner + accountCounts.migrated,
      totalSkipped: effectiveAlreadySkippedForOwner + accountCounts.skipped,
      totalBlobs: totalBlobsForOwner,
      durationMs: Date.now() - accountStartMs,
    });

    return { started: true, completed: finishedCleanly };
  };

  try {
    if (completedAccounts.length > 0) {
      deps.onMetric?.('accounts_resumed', {
        runId: deps.runId,
        completedAccounts: completedAccounts.length,
        completedOwners: completedAccounts.map((a) => normalizeOwnerKey(a.owner)),
        inProgressAccounts: incompleteAccounts.length,
        alreadyMigrated,
        alreadySkipped: initiallySkipped,
      });
    }

    // 1. Finish any previously started incomplete accounts first.
    for (const acc of incompleteAccounts) {
      if (execCtx.shouldStop()) break;
      const normOwner = normalizeOwnerKey(acc.owner);
      const accRes = await processSingleAccount(normOwner, [normOwner], acc.accountSeq, params.limit);
      if (accRes.started && !accRes.completed) {
        haltedByIncompleteAccount = true;
        break;
      }
    }

    // 2. Stream remaining candidate owners lazily until `--count` (`params.limit`) accounts are started.
    if (!execCtx.shouldStop() && !haltedByIncompleteAccount && startedOrDoneOwners.size < params.limit) {
      try {
        for await (const candidateOwner of iterateCandidateOwners({
          db: deps.db,
          maxEndEpoch: params.maxEndEpoch,
          targetOwners: params.targetOwners,
          signal: deps.signal,
        })) {
          if (execCtx.shouldStop()) break;
          if (startedOrDoneOwners.size >= params.limit) break;
          if (startedOrDoneOwners.has(candidateOwner.owner)) continue;

          const accRes = await processSingleAccount(
            candidateOwner.owner,
            candidateOwner.rawOwners,
            startedOrDoneOwners.size + 1,
            params.limit,
          );
          if (accRes.started) {
            if (!accRes.completed) {
              haltedByIncompleteAccount = true;
              break;
            }
          }
        }
      } catch (error) {
        if (execCtx.shouldStop() || deps.signal?.aborted || error instanceof RunAbortedError) {
          scanAborted = true;
        } else {
          throw error;
        }
      }
    }

    const allAccountsComplete = deps.store
      .listRunAccounts(deps.runId)
      .every((a) => a.status === 'complete');
    if (
      !execCtx.shouldStop() &&
      !scanAborted &&
      !haltedByIncompleteAccount &&
      failedAfterPaymentNow === 0 &&
      allAccountsComplete
    ) {
      deps.store.markPipelineCompleted(deps.runId, true);
    }
  } finally {
    execCtx.cleanup();
  }

  const finalMemories = deps.store.listMemories(deps.runId);
  return {
    total: finalMemories.length,
    migrated: alreadyMigrated + migratedNow,
    alreadyMigrated,
    skipped: initiallySkipped + skippedNow,
    failedAfterPayment: failedAfterPaymentNow,
    stoppedBySystemicError: execCtx.systemicErrorMessage(),
    scannedRows,
    scanDurationMs,
    accountsCompleted: accountsCompletedNow,
  };
}
