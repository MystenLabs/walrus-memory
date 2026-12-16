import { querySuiGraphql } from '@memwal/tools-shared/graphql';
import {
  NETWORK_DEFAULTS,
  createGuardedFetch,
  normalizeSuiAddressStrict,
  type NetworkName,
} from '@memwal/tools-shared/network';
import type {
  SealAccountVerdict,
  SealCheckInputRow,
  SealCheckSummary,
  SealExcludedAccount,
  SealHeader,
  SealPassedAccount,
} from './types.js';

const SUI_ADDR_RE = /^0x[0-9a-fA-F]{1,64}$/;
const SEAL_ID_BYTE_LENGTH = 40; // 32-byte owner address || 8-byte little-endian u64 counter
export const DEFAULT_SUI_GRAPHQL_URL = NETWORK_DEFAULTS.mainnet.suiGraphqlUrl;

const MULTI_GET_OBJECTS_QUERY = `query ($keys: [ObjectKey!]!) {
    multiGetObjects(keys: $keys) {
        address
        asMoveObject {
            contents {
                type { repr }
                json
            }
        }
    }
}`;

export interface SuiGraphqlMoveObject {
  address?: string;
  asMoveObject?: {
    contents?: {
      type?: { repr?: string } | null;
      json?: Record<string, unknown> | null;
    } | null;
  } | null;
}

export interface CheckSealAccountsOptions {
  suiGraphqlUrl?: string;
  network?: NetworkName;
  fetchImpl?: typeof fetch;
  chunkSize?: number;
  signal?: AbortSignal;
  timeoutMs?: number;
  maxAttempts?: number;
  baseDelayMs?: number;
  maxDelayMs?: number;
  sleep?: (ms: number) => Promise<void>;
}

export function normalizeSuiAddress(value: string): string {
  return normalizeSuiAddressStrict(value);
}

/**
 * Parse the SEAL v0 EncryptedObject BCS header:
 *   byte 0:       version (0x00)
 *   bytes 1..32:  package_id (32 bytes)
 *   byte 33:      ULEB128 id length (40 = 0x28 for MemWal owner||u64)
 *   bytes 34..65: owner address (32 bytes)
 *   bytes 66..73: access_counter_version (u64 little-endian)
 */
export function parseSealCiphertextHeader(encryptedB64: string): SealHeader {
  if (typeof encryptedB64 !== 'string' || encryptedB64.length === 0) {
    throw new Error('encrypted_b64 must be a non-empty base64 string');
  }
  const buf = Buffer.from(encryptedB64, 'base64');
  if (buf.length < 74) {
    throw new Error(`SEAL ciphertext too short (${buf.length} bytes, need >= 74)`);
  }
  const version = buf[0];
  if (version !== 0) {
    throw new Error(`Unsupported SEAL ciphertext version: ${version}`);
  }
  const packageId = `0x${buf.subarray(1, 33).toString('hex')}`;
  const idLen = buf[33];
  if (idLen !== SEAL_ID_BYTE_LENGTH) {
    throw new Error(`Unexpected SEAL id length: ${idLen} (expected ${SEAL_ID_BYTE_LENGTH})`);
  }
  const owner = `0x${buf.subarray(34, 66).toString('hex')}`;
  const accessCounterVersion = buf.readBigUInt64LE(66);
  return { version, packageId, owner, accessCounterVersion };
}

export function evaluateOnChainSealAccount(
  expected: SealCheckInputRow,
  gqlObject: SuiGraphqlMoveObject | null | undefined,
): SealAccountVerdict {
  if (!expected.all_headers_valid) {
    return { ok: false, reason: 'ciphertext_header_invalid' };
  }
  if (expected.min_ct_counter === null || expected.max_ct_counter === null) {
    return { ok: false, reason: 'ciphertext_header_invalid' };
  }
  const minCounter = BigInt(expected.min_ct_counter);
  const maxCounter = BigInt(expected.max_ct_counter);
  if (minCounter !== maxCounter) {
    return {
      ok: false,
      reason: `mixed_ciphertext_counters:${minCounter}..${maxCounter}`,
    };
  }
  if (!gqlObject) {
    return { ok: false, reason: 'account_unavailable:missing_object' };
  }

  const contents = gqlObject.asMoveObject?.contents;
  if (!contents || typeof contents !== 'object') {
    return { ok: false, reason: 'missing_move_fields' };
  }

  const expectedPackage = normalizeSuiAddress(expected.package_id);
  const expectedOwner = normalizeSuiAddress(expected.owner);
  const objType = contents.type?.repr;
  const typeParts = typeof objType === 'string' ? objType.split('::') : [];
  const typeMatches =
    typeParts.length === 3 &&
    SUI_ADDR_RE.test(typeParts[0]) &&
    normalizeSuiAddress(typeParts[0]) === expectedPackage &&
    typeParts[1] === 'account' &&
    typeParts[2] === 'MemWalAccount';
  if (!typeMatches) {
    return { ok: false, reason: `unexpected_object_type:${String(objType)}` };
  }

  const fields = contents.json;
  if (!fields || typeof fields !== 'object') {
    return { ok: false, reason: 'missing_move_fields' };
  }
  if (typeof fields.owner !== 'string' || !SUI_ADDR_RE.test(fields.owner)) {
    return { ok: false, reason: 'missing_owner_field' };
  }
  if (normalizeSuiAddress(fields.owner) !== expectedOwner) {
    return { ok: false, reason: 'owner_mismatch' };
  }
  if (fields.admin_quarantined === true) {
    return { ok: false, reason: 'admin_quarantined' };
  }
  if (fields.active !== true) {
    return { ok: false, reason: 'account_inactive' };
  }
  const rawCounter = fields.access_counter_version;
  if (
    rawCounter === undefined ||
    rawCounter === null ||
    (typeof rawCounter !== 'string' && typeof rawCounter !== 'number' && typeof rawCounter !== 'bigint')
  ) {
    return { ok: false, reason: 'missing_access_counter_version' };
  }
  const onChainCounter = BigInt(rawCounter);
  if (onChainCounter !== minCounter) {
    return {
      ok: false,
      reason: `seal_counter_rotated:ciphertext=${minCounter},onchain=${onChainCounter}`,
      onChainCounter: onChainCounter.toString(),
    };
  }

  return { ok: true, onChainCounter: onChainCounter.toString() };
}

export async function checkOnChainSealAccounts(
  records: readonly SealCheckInputRow[],
  options: CheckSealAccountsOptions = {},
): Promise<SealCheckSummary> {
  if (!Array.isArray(records)) {
    throw new Error('records must be an array');
  }
  const chunkSize = options.chunkSize ?? 50;
  if (!Number.isInteger(chunkSize) || chunkSize < 1 || chunkSize > 50) {
    throw new Error('chunkSize must be between 1 and 50');
  }

  const network = options.network ?? 'mainnet';
  const suiGraphqlUrl = options.suiGraphqlUrl ?? NETWORK_DEFAULTS[network].suiGraphqlUrl;
  const guardedFetch = createGuardedFetch(options.fetchImpl ?? globalThis.fetch, network);

  const passed: SealPassedAccount[] = [];
  const excluded: SealExcludedAccount[] = [];
  const passedJobIds: string[] = [];
  const excludedJobIds: string[] = [];

  for (let i = 0; i < records.length; i += chunkSize) {
    const chunk = records.slice(i, i + chunkSize);
    const keys = chunk.map((r) => ({ address: normalizeSuiAddress(r.account_id) }));
    const data = await querySuiGraphql<{ multiGetObjects?: unknown }>({
      url: suiGraphqlUrl,
      query: MULTI_GET_OBJECTS_QUERY,
      variables: { keys },
      fetchImpl: guardedFetch,
      signal: options.signal,
      timeoutMs: options.timeoutMs,
      maxAttempts: options.maxAttempts,
      baseDelayMs: options.baseDelayMs,
      maxDelayMs: options.maxDelayMs,
      sleep: options.sleep,
      label: 'sui.graphql.multiGetObjects',
    });

    const objects = data.multiGetObjects;
    if (!Array.isArray(objects) || objects.length !== chunk.length) {
      throw new Error(
        `Sui GraphQL returned ${Array.isArray(objects) ? objects.length : 'non-array'} objects for ${chunk.length} keys`,
      );
    }

    for (let j = 0; j < chunk.length; j += 1) {
      const rec = chunk[j];
      const verdict = evaluateOnChainSealAccount(
        rec,
        objects[j] as SuiGraphqlMoveObject | null | undefined,
      );
      const jobIds = Array.isArray(rec.job_ids) ? rec.job_ids : [];
      if (verdict.ok) {
        passed.push({
          account_id: rec.account_id,
          owner: rec.owner,
          job_count: rec.job_count,
          on_chain_counter: verdict.onChainCounter ?? '0',
          job_ids: jobIds,
        });
        passedJobIds.push(...jobIds);
      } else {
        excluded.push({
          account_id: rec.account_id,
          owner: rec.owner,
          job_count: rec.job_count,
          reason: verdict.reason ?? 'unknown_seal_exclusion',
          job_ids: jobIds,
        });
        excludedJobIds.push(...jobIds);
      }
    }
  }

  return {
    checked: records.length,
    passedCount: passed.length,
    excludedCount: excluded.length,
    passedJobIds,
    excludedJobIds,
    passed,
    excluded,
  };
}
