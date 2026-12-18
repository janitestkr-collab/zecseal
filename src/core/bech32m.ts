export const BECH32M_CONST = 0x2bc830a3;
export const BECH32_MAX_ASCII_CHARS = 8192;

const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const CHARSET_MAP = new Int8Array(128).fill(-1);
for (let i = 0; i < CHARSET.length; i++) {
  CHARSET_MAP[CHARSET.charCodeAt(i)] = i;
}

const GENERATOR = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function polymod(values: number[]): number {
  let chk = 1;
  for (let i = 0; i < values.length; i++) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ values[i]!;
    for (let j = 0; j < 5; j++) {
      if ((top >>> j) & 1) {
        chk ^= GENERATOR[j]!;
      }
    }
  }
  return chk >>> 0;
}

function hrpExpand(hrp: string): number[] {
  const ret: number[] = [];
  for (let i = 0; i < hrp.length; i++) {
    ret.push(hrp.charCodeAt(i) >>> 5);
  }
  ret.push(0);
  for (let i = 0; i < hrp.length; i++) {
    ret.push(hrp.charCodeAt(i) & 31);
  }
  return ret;
}

function createChecksum(hrp: string, data: number[]): number[] {
  const values = hrpExpand(hrp).concat(data, [0, 0, 0, 0, 0, 0]);
  const mod = (polymod(values) ^ BECH32M_CONST) >>> 0;
  const ret: number[] = [];
  for (let i = 0; i < 6; i++) {
    ret.push((mod >>> (5 * (5 - i))) & 31);
  }
  return ret;
}

function verifyChecksum(hrp: string, data: number[]): boolean {
  return polymod(hrpExpand(hrp).concat(data)) === BECH32M_CONST;
}

export class Bech32mError extends Error {
  readonly code: 'INVALID_FORMAT' | 'RESOURCE_LIMIT';
  constructor(code: 'INVALID_FORMAT' | 'RESOURCE_LIMIT', message: string) {
    super(message);
    this.name = 'Bech32mError';
    this.code = code;
  }
}

export function convertBits(
  data: Uint8Array | number[],
  fromBits: number,
  toBits: number,
  pad: boolean
): Uint8Array {
  let acc = 0;
  let bits = 0;
  const maxv = (1 << toBits) - 1;
  const out: number[] = [];

  for (let i = 0; i < data.length; i++) {
    const value = data[i]!;
    if (value < 0 || value >>> fromBits !== 0) {
      throw new Bech32mError('INVALID_FORMAT', 'Invalid bit group value');
    }
    acc = (acc << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      out.push((acc >>> bits) & maxv);
    }
  }

  if (pad) {
    if (bits > 0) {
      out.push((acc << (toBits - bits)) & maxv);
    }
  } else {
    if (bits >= fromBits) {
      throw new Bech32mError('INVALID_FORMAT', 'Excess padding bits in 5-to-8 conversion');
    }
    if (((acc << (toBits - bits)) & maxv) !== 0) {
      throw new Bech32mError('INVALID_FORMAT', 'Non-zero padding bits in 5-to-8 conversion');
    }
  }

  return new Uint8Array(out);
}

export interface Bech32mDecoded {
  hrp: string;
  words: number[];
  bytes: Uint8Array;
  wasUppercase: boolean;
}

export function decodeBech32m(input: string, maxChars = BECH32_MAX_ASCII_CHARS): Bech32mDecoded {
  if (typeof input !== 'string' || input.length === 0) {
    throw new Bech32mError('INVALID_FORMAT', 'Empty Bech32m string');
  }
  if (input.length > maxChars) {
    throw new Bech32mError('RESOURCE_LIMIT', `Input exceeds ${maxChars} ASCII character limit`);
  }

  let hasLower = false;
  let hasUpper = false;
  for (let i = 0; i < input.length; i++) {
    const c = input.charCodeAt(i);
    if (c < 33 || c > 126) {
      throw new Bech32mError('INVALID_FORMAT', 'Invalid ASCII or whitespace character in Bech32m');
    }
    if (c >= 97 && c <= 122) hasLower = true;
    if (c >= 65 && c <= 90) hasUpper = true;
  }
  if (hasLower && hasUpper) {
    throw new Bech32mError('INVALID_FORMAT', 'Mixed case is not allowed in Bech32m');
  }

  const normalized = hasUpper ? input.toLowerCase() : input;
  const sep = normalized.lastIndexOf('1');
  if (sep < 1 || sep + 7 > normalized.length) {
    throw new Bech32mError('INVALID_FORMAT', 'Invalid Bech32m separator position');
  }

  const hrp = normalized.slice(0, sep);
  const dataPart = normalized.slice(sep + 1);
  const data: number[] = new Array(dataPart.length);
  for (let i = 0; i < dataPart.length; i++) {
    const c = dataPart.charCodeAt(i);
    const val = c < 128 ? CHARSET_MAP[c]! : -1;
    if (val < 0) {
      throw new Bech32mError('INVALID_FORMAT', 'Invalid character in Bech32m data part');
    }
    data[i] = val;
  }

  if (!verifyChecksum(hrp, data)) {
    throw new Bech32mError('INVALID_FORMAT', 'Invalid Bech32m checksum');
  }

  const words = data.slice(0, data.length - 6);
  const bytes = convertBits(words, 5, 8, false);
  return { hrp, words, bytes, wasUppercase: hasUpper };
}

export function encodeBech32m(hrp: string, bytes: Uint8Array): string {
  if (!hrp || hrp.length > 16) {
    throw new Bech32mError('INVALID_FORMAT', 'Invalid HRP length');
  }
  for (let i = 0; i < hrp.length; i++) {
    const c = hrp.charCodeAt(i);
    if (c < 97 || c > 122) {
      throw new Bech32mError('INVALID_FORMAT', 'HRP must be lowercase ASCII letters');
    }
  }
  const words = Array.from(convertBits(bytes, 8, 5, true));
  const checksum = createChecksum(hrp, words);
  let out = hrp + '1';
  for (let i = 0; i < words.length; i++) {
    out += CHARSET[words[i]!]!;
  }
  for (let i = 0; i < checksum.length; i++) {
    out += CHARSET[checksum[i]!]!;
  }
  return out;
}
