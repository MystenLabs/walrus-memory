const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE58_MAP = new Map<string, number>([...BASE58_ALPHABET].map((ch, idx) => [ch, idx]));

export function decodeBase58(input: string): Uint8Array {
  if (!input) throw new Error('Base58 input must be non-empty');
  let leadingZeros = 0;
  while (leadingZeros < input.length && input[leadingZeros] === '1') {
    leadingZeros += 1;
  }
  const bytes: number[] = [];
  for (let i = leadingZeros; i < input.length; i++) {
    const val = BASE58_MAP.get(input[i]);
    if (val === undefined) {
      throw new Error(`Invalid Base58 character ${JSON.stringify(input[i])}`);
    }
    let carry = val;
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  const out = new Uint8Array(leadingZeros + bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    out[leadingZeros + i] = bytes[bytes.length - 1 - i];
  }
  return out;
}

export function normalizeSuiAddressStrict(
  raw: string,
  options: { allowMissingPrefix?: boolean } = {},
): string {
  const trimmed = raw.trim();
  const pattern = options.allowMissingPrefix ? /^(?:0x)?[0-9a-fA-F]{1,64}$/ : /^0x[0-9a-fA-F]{1,64}$/;
  if (!pattern.test(trimmed)) {
    throw new Error(`Invalid Sui address: ${JSON.stringify(raw)}`);
  }
  const hex = trimmed.startsWith('0x') || trimmed.startsWith('0X') ? trimmed.slice(2) : trimmed;
  return `0x${hex.toLowerCase().padStart(64, '0')}`;
}

function splitTopLevelTypeArgs(raw: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch === '<') depth += 1;
    else if (ch === '>') depth -= 1;
    else if (ch === ',' && depth === 0) {
      out.push(raw.slice(start, i).trim());
      start = i + 1;
    }
  }
  out.push(raw.slice(start).trim());
  return out;
}

export function normalizeMoveStructTag(raw: string): string {
  const trimmed = raw.trim();
  const ltIdx = trimmed.indexOf('<');
  const head = ltIdx >= 0 ? trimmed.slice(0, ltIdx).trim() : trimmed;
  const parts = head.split('::');
  if (parts.length !== 3 || !parts[1] || !parts[2]) {
    throw new Error(`Invalid Move struct tag: ${JSON.stringify(raw)}`);
  }
  const normHead = `${normalizeSuiAddressStrict(parts[0], { allowMissingPrefix: true })}::${parts[1]}::${parts[2]}`;
  if (ltIdx < 0) return normHead;
  if (!trimmed.endsWith('>')) {
    throw new Error(`Invalid Move struct tag: ${JSON.stringify(raw)}`);
  }
  const inner = trimmed.slice(ltIdx + 1, -1).trim();
  const normArgs = splitTopLevelTypeArgs(inner).map((arg) =>
    arg.includes('::') ? normalizeMoveStructTag(arg) : arg,
  );
  return `${normHead}<${normArgs.join(', ')}>`;
}

export function parseOwnerAddresses(
  rawValues: readonly string[],
  label = 'owners',
  max = 2,
): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const rawEntry of rawValues) {
    for (const part of rawEntry.split(',')) {
      const trimmed = part.trim();
      if (!trimmed) continue;
      if (!/^(?:0x)?[0-9a-fA-F]{1,64}$/.test(trimmed)) {
        throw new Error(`Invalid Sui owner address in ${label}: ${JSON.stringify(trimmed)}`);
      }
      const norm = normalizeSuiAddressStrict(trimmed, { allowMissingPrefix: true });
      if (!seen.has(norm)) {
        seen.add(norm);
        out.push(norm);
      }
    }
  }
  if (out.length > max) {
    throw new Error(`At most ${max} owner addresses are allowed in ${label}, got ${out.length}`);
  }
  return out;
}
