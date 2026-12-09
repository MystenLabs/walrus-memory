import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { promisify } from 'node:util';
import { Signer } from '@mysten/sui/cryptography';
import { Ed25519PublicKey } from '@mysten/sui/keypairs/ed25519';
import type { Transaction } from '@mysten/sui/transactions';
import { normalizeStructTag, normalizeSuiAddress, parseStructTag } from '@mysten/sui/utils';
import { verifyTransactionSignature } from '@mysten/sui/verify';
import { SUI_COIN_TYPE } from './network.js';

const exec = promisify(execFile);
const COIN_WITH_BALANCE_INTENT = 'CoinWithBalance';
const SUI_FRAMEWORK_ADDRESS = normalizeSuiAddress('0x2');

export interface WriterSpec {
  fundingAlias: string;
  fundingPublicKey: string;
  fundingAddress: string;
}

export interface RawWriterInput {
  fundingAlias?: unknown;
  fundingPublicKey?: unknown;
  fundingAddress?: unknown;
}

export function validateWriter(raw: RawWriterInput, index: number): WriterSpec {
  if (typeof raw.fundingAlias !== 'string' || !raw.fundingAlias.trim()) {
    throw new Error(`Writer[${index}] requires a non-empty fundingAlias`);
  }
  if (typeof raw.fundingPublicKey !== 'string' || !raw.fundingPublicKey.trim()) {
    throw new Error(`Writer[${index}] requires a canonical base64 fundingPublicKey`);
  }
  const alias = raw.fundingAlias.trim();
  const publicKey = raw.fundingPublicKey.trim();
  const keyBytes = Buffer.from(publicKey, 'base64');
  if (keyBytes.length !== 33 || keyBytes[0] !== 0 || keyBytes.toString('base64') !== publicKey) {
    throw new Error(
      `Writer[${index}] (${alias}) fundingPublicKey must be canonical base64 containing Ed25519 flag 0x00 + 32 bytes`,
    );
  }
  const derivedAddress = normalizeSuiAddress(new Ed25519PublicKey(keyBytes.subarray(1)).toSuiAddress());
  if (raw.fundingAddress !== undefined && raw.fundingAddress !== null && raw.fundingAddress !== '') {
    if (typeof raw.fundingAddress !== 'string') {
      throw new Error(`Writer[${index}] (${alias}) fundingAddress must be a string`);
    }
    const provided = normalizeSuiAddress(raw.fundingAddress);
    if (provided !== derivedAddress) {
      throw new Error(
        `Writer[${index}] (${alias}) fundingAddress ${provided} does not match derived address ${derivedAddress}`,
      );
    }
  }
  return {
    fundingAlias: alias,
    fundingPublicKey: publicKey,
    fundingAddress: derivedAddress,
  };
}

export function validateWriters(
  rawList: RawWriterInput[],
  options: { requireMultiple?: boolean } = {},
): WriterSpec[] {
  const requireMultiple = options.requireMultiple ?? true;
  if (!Array.isArray(rawList) || rawList.length === 0) {
    throw new Error('At least one writer must be configured (--writers-file or --funding-alias/--funding-public-key)');
  }
  const writers = rawList.map((entry, idx) => validateWriter(entry, idx));
  const seenAliases = new Set<string>();
  const seenAddresses = new Set<string>();
  for (const w of writers) {
    if (seenAliases.has(w.fundingAlias)) {
      throw new Error(`Duplicate writer fundingAlias detected: ${w.fundingAlias}`);
    }
    if (seenAddresses.has(w.fundingAddress)) {
      throw new Error(`Duplicate writer fundingAddress detected: ${w.fundingAddress}`);
    }
    seenAliases.add(w.fundingAlias);
    seenAddresses.add(w.fundingAddress);
  }
  if (requireMultiple && writers.length < 2) {
    throw new Error(
      `Live runs require at least 2 distinct writer wallets (got ${writers.length}); pass --allow-single-writer only for local testing`,
    );
  }
  return writers;
}

export async function loadWritersFromFile(
  filePath: string,
  options: { requireMultiple?: boolean } = {},
): Promise<WriterSpec[]> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(await readFile(filePath, 'utf8'));
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new Error(`Failed to read writers file ${filePath}: ${detail}`);
  }
  if (!Array.isArray(parsed)) {
    throw new Error(`Writers file ${filePath} must contain a JSON array of writer objects`);
  }
  return validateWriters(parsed as RawWriterInput[], options);
}

export function writersFingerprint(writers: WriterSpec[]): string {
  const canonical = [...writers]
    .sort((a, b) => a.fundingAddress.localeCompare(b.fundingAddress))
    .map((w) => ({
      fundingAddress: w.fundingAddress,
      fundingAlias: w.fundingAlias,
      fundingPublicKey: w.fundingPublicKey,
    }));
  return createHash('sha256').update(JSON.stringify(canonical)).digest('hex');
}

/** Signing stays inside the operator's local Sui CLI keystore; private keys never enter Node. */
export class CliSigner extends Signer {
  private readonly publicKey: Ed25519PublicKey;

  constructor(
    readonly alias: string,
    publicKeyWithFlag: string,
  ) {
    super();
    const bytes = Buffer.from(publicKeyWithFlag, 'base64');
    if (bytes.length !== 33 || bytes[0] !== 0) {
      throw new Error('Expected 33-byte Ed25519 flagged public key');
    }
    this.publicKey = new Ed25519PublicKey(bytes.subarray(1));
  }

  getPublicKey() {
    return this.publicKey;
  }

  getKeyScheme() {
    return 'ED25519' as const;
  }

  async sign(_bytes: Uint8Array): Promise<Uint8Array> {
    throw new Error('Raw signing disabled; use signTransaction');
  }

  async signTransaction(bytes: Uint8Array) {
    const { stdout } = await exec(
      'sui',
      [
        'keytool',
        'sign',
        '--address',
        this.alias,
        '--data',
        Buffer.from(bytes).toString('base64'),
        '--intent',
        '000000',
        '--json',
      ],
      { timeout: 30_000, maxBuffer: 16 * 1024 * 1024 },
    );
    const result = JSON.parse(stdout) as { suiSignature?: string; sui_signature?: string };
    const signature = result.suiSignature ?? result.sui_signature;
    if (typeof signature !== 'string') {
      throw new Error(`Sui CLI omitted serialized signature for writer ${this.alias}`);
    }
    await verifyTransactionSignature(bytes, signature, { address: this.toSuiAddress() });
    return { bytes: Buffer.from(bytes).toString('base64'), signature };
  }

  async signPersonalMessage(_bytes: Uint8Array): Promise<{ bytes: string; signature: string }> {
    throw new Error('CLI signer only signs TransactionData');
  }
}

/**
 * Prevent SDK CoinWithBalance resolution from falling back to owned coins
 * when an address balance is insufficient.
 */
export function enforceAddressBalanceCoinIntents(transaction: Transaction): void {
  let initialOwnedObjectIds: Set<string> | undefined;
  let hasCoinWithBalanceIntents = false;

  transaction.addSerializationPlugin(async (transactionData, options, next) => {
    initialOwnedObjectIds ??= new Set(
      transactionData.inputs
        .map((input) => input.Object?.ImmOrOwnedObject?.objectId ?? input.UnresolvedObject?.objectId)
        .filter((objectId): objectId is string => typeof objectId === 'string'),
    );

    const requiredByType = new Map<string, bigint>();
    for (const command of transactionData.commands) {
      if (command.$kind !== '$Intent' || command.$Intent.name !== COIN_WITH_BALANCE_INTENT) {
        continue;
      }
      const type = command.$Intent.data?.type;
      const balance = command.$Intent.data?.balance;
      if (
        typeof type !== 'string' ||
        (typeof balance !== 'bigint' && typeof balance !== 'number' && typeof balance !== 'string')
      ) {
        continue;
      }
      const coinType = type === 'gas' ? SUI_COIN_TYPE : normalizeStructTag(type);
      requiredByType.set(coinType, (requiredByType.get(coinType) ?? 0n) + BigInt(balance));
    }

    if (requiredByType.size > 0) {
      hasCoinWithBalanceIntents = true;
      const client = options.client as {
        core?: { getBalance?: (arg: { owner: string; coinType: string }) => Promise<any> };
      };
      if (!client?.core?.getBalance || !transactionData.sender) {
        throw new Error('Address-balance transaction requires sender and Sui client');
      }
      await Promise.all(
        [...requiredByType.entries()].map(async ([coinType, required]) => {
          const response = await client.core!.getBalance!({
            owner: transactionData.sender!,
            coinType,
          });
          const available = BigInt(response?.balance?.addressBalance ?? 0);
          if (available < required) {
            throw new Error(
              `Insufficient ${coinType} address balance for ${transactionData.sender}: required ${required}, available ${available}`,
            );
          }
        }),
      );
    }

    await next();

    if (hasCoinWithBalanceIntents) {
      let usesGasCoin = false;
      transactionData.mapArguments((argument) => {
        if (argument.$kind === 'GasCoin') usesGasCoin = true;
        return argument;
      });
      if (usesGasCoin) {
        throw new Error('Address-balance transaction resolved a coin intent from GasCoin');
      }
    }

    const newlyResolvedOwned = transactionData.inputs
      .map((input) => input.Object?.ImmOrOwnedObject?.objectId)
      .filter(
        (objectId): objectId is string =>
          typeof objectId === 'string' && !initialOwnedObjectIds!.has(objectId),
      );
    if (hasCoinWithBalanceIntents && newlyResolvedOwned.length > 0) {
      const client = options.client as {
        core?: { getObjects?: (arg: { objectIds: string[] }) => Promise<any> };
      };
      if (!client?.core?.getObjects) {
        throw new Error('Address-balance guard could not verify newly resolved objects');
      }
      const response = await client.core.getObjects({ objectIds: newlyResolvedOwned });
      const coinObjectIds = (response.objects as any[])
        .map((object) => {
          if (object instanceof Error) {
            throw new Error(`Address-balance guard object lookup failed: ${object.message}`);
          }
          if (typeof object?.type !== 'string') {
            throw new Error(`Address-balance guard missing type for ${object?.objectId ?? ''}`);
          }
          const parsed = parseStructTag(object.type);
          return parsed.address === SUI_FRAMEWORK_ADDRESS &&
            parsed.module === 'coin' &&
            parsed.name === 'Coin'
            ? object.objectId
            : null;
        })
        .filter((objectId): objectId is string => typeof objectId === 'string');
      if (coinObjectIds.length > 0) {
        throw new Error(`Address-balance transaction resolved owned coin objects: ${coinObjectIds.join(', ')}`);
      }
    }
  });

  transaction.addBuildPlugin(async (transactionData, _options, next) => {
    await next();
    if (transactionData.gasData.payment && transactionData.gasData.payment.length > 0) {
      throw new Error('Address-balance transaction resolved gas from an owned coin');
    }
  });
}

export interface BalanceReader {
  getAddressBalance(owner: string, coinType: string): Promise<bigint>;
  invalidateBalanceCache?(owner?: string, coinType?: string): void;
}

/**
 * Per-(sender, coinType) in-flight balance reservation ledger so concurrent
 * transactions across multiple writers never charge writer A against writer B.
 */
export class AddressBalanceLedger {
  private readonly reservations = new Map<string, bigint>();
  private readonly queues = new Map<string, Promise<unknown>>();

  constructor(
    private readonly fundingAddresses: ReadonlySet<string>,
    private readonly reader: BalanceReader,
  ) {}

  private key(sender: string, coinType: string): string {
    return `${normalizeSuiAddress(sender)}|${normalizeStructTag(coinType)}`;
  }

  outstanding(sender: string, coinType: string): bigint {
    return this.reservations.get(this.key(sender, coinType)) ?? 0n;
  }

  async reserveForTransaction(txData: {
    sender?: string | null;
    gasData: { owner?: string | null; payment?: unknown[] | null; budget?: string | number | bigint | null };
    inputs: Array<{
      FundsWithdrawal?: {
        withdrawFrom?: { $kind?: string };
        reservation?: { $kind?: string; MaxAmountU64?: string | number | bigint };
        typeArg?: { $kind?: string; Balance?: string };
      };
    }>;
  }): Promise<() => void> {
    assert.ok(txData.sender, 'Transaction sender is required for fund reservation');
    const sender = normalizeSuiAddress(txData.sender);
    assert.ok(this.fundingAddresses.has(sender), `Sender ${sender} is not a configured funding writer`);
    assert.equal(normalizeSuiAddress(txData.gasData.owner ?? ''), sender, 'Gas owner must match sender');
    assert.deepEqual(txData.gasData.payment ?? [], [], 'Writer must use address-balance gas');

    const required = new Map<string, bigint>([[SUI_COIN_TYPE, BigInt(txData.gasData.budget ?? 0)]]);
    for (const input of txData.inputs) {
      const w = input.FundsWithdrawal;
      if (!w) continue;
      assert.equal(w.withdrawFrom?.$kind, 'Sender');
      assert.equal(w.reservation?.$kind, 'MaxAmountU64');
      assert.equal(w.typeArg?.$kind, 'Balance');
      const coinType = normalizeStructTag(w.typeArg!.Balance!);
      required.set(coinType, (required.get(coinType) ?? 0n) + BigInt(w.reservation!.MaxAmountU64!));
    }

    const prev = this.queues.get(sender) ?? Promise.resolve();
    const gate = prev.then(async () => {
      const checked = await Promise.all(
        [...required.entries()].map(async ([coinType, amount]) => {
          let available = await this.reader.getAddressBalance(sender, coinType);
          const reserved = this.outstanding(sender, coinType);
          if (available < reserved + amount && this.reader.invalidateBalanceCache) {
            this.reader.invalidateBalanceCache(sender, coinType);
            available = await this.reader.getAddressBalance(sender, coinType);
          }
          if (available < reserved + amount) {
            throw new Error(
              `Insufficient settled ${coinType} address balance for writer ${sender}: available ${available}, reserved ${reserved}, needed ${amount}`,
            );
          }
          return { coinType, amount };
        }),
      );
      for (const { coinType, amount } of checked) {
        const k = this.key(sender, coinType);
        this.reservations.set(k, (this.reservations.get(k) ?? 0n) + amount);
      }
    });
    this.queues.set(
      sender,
      gate.catch(() => {}),
    );
    await gate;

    let released = false;
    return () => {
      if (released) return;
      released = true;
      for (const [coinType, amount] of required) {
        const k = this.key(sender, coinType);
        const next = (this.reservations.get(k) ?? 0n) - amount;
        if (next <= 0n) this.reservations.delete(k);
        else this.reservations.set(k, next);
      }
    };
  }
}
