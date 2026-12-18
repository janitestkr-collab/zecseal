import { blake2b } from '@noble/hashes/blake2b';
import { asciiToBytes } from './bytes.js';

export const F4JUMBLE_MIN_LENGTH = 48;
export const F4JUMBLE_SPEC_MAX_LENGTH = 4_194_368;
export const F4JUMBLE_APP_MAX_LENGTH = 4_096;

const H_PREFIX = asciiToBytes('UA_F4Jumble_H');
const G_PREFIX = asciiToBytes('UA_F4Jumble_G');

function hRound(i: number, input: Uint8Array, l: number): Uint8Array {
  const personalization = new Uint8Array(16);
  personalization.set(H_PREFIX, 0);
  personalization[13] = i & 0xff;
  personalization[14] = 0;
  personalization[15] = 0;
  // Critical per ZIP-316: BLAKE2b output length parameter MUST be set to l (cannot truncate 64B output)
  return blake2b(input, { dkLen: l, personalization });
}

function gRound(i: number, input: Uint8Array, r: number): Uint8Array {
  const out = new Uint8Array(r);
  const chunks = Math.ceil(r / 64);
  const personalization = new Uint8Array(16);
  personalization.set(G_PREFIX, 0);
  personalization[13] = i & 0xff;

  for (let j = 0; j < chunks; j++) {
    personalization[14] = j & 0xff;
    personalization[15] = (j >>> 8) & 0xff;
    const block = blake2b(input, { dkLen: 64, personalization });
    const start = j * 64;
    const copyLen = Math.min(64, r - start);
    out.set(block.subarray(0, copyLen), start);
  }
  return out;
}

function xorInto(target: Uint8Array, mask: Uint8Array): void {
  for (let i = 0; i < target.length; i++) {
    target[i] = target[i]! ^ mask[i]!;
  }
}

export class F4JumbleError extends Error {
  readonly code: 'INVALID_LENGTH' | 'RESOURCE_LIMIT';
  constructor(code: 'INVALID_LENGTH' | 'RESOURCE_LIMIT', message: string) {
    super(message);
    this.name = 'F4JumbleError';
    this.code = code;
  }
}

export function validateF4Length(length: number, maxLength: number): void {
  if (length < F4JUMBLE_MIN_LENGTH || length > F4JUMBLE_SPEC_MAX_LENGTH) {
    throw new F4JumbleError(
      'INVALID_LENGTH',
      `F4Jumble length ${length} outside protocol range [${F4JUMBLE_MIN_LENGTH}, ${F4JUMBLE_SPEC_MAX_LENGTH}]`
    );
  }
  if (length > maxLength) {
    throw new F4JumbleError(
      'RESOURCE_LIMIT',
      `F4Jumble length ${length} exceeds application limit ${maxLength}`
    );
  }
}

/**
 * Forward F4Jumble: a || b -> c || d
 */
export function f4Jumble(message: Uint8Array, maxLength = F4JUMBLE_SPEC_MAX_LENGTH): Uint8Array {
  const n = message.length;
  validateF4Length(n, maxLength);
  const l = Math.min(64, Math.floor(n / 2));
  const r = n - l;

  const left = message.slice(0, l);
  const right = message.slice(l);

  // x = b XOR G_0(a)
  xorInto(right, gRound(0, left, r));
  // y = a XOR H_0(x)
  xorInto(left, hRound(0, right, l));
  // d = x XOR G_1(y)
  xorInto(right, gRound(1, left, r));
  // c = y XOR H_1(d)
  xorInto(left, hRound(1, right, l));

  const out = new Uint8Array(n);
  out.set(left, 0);
  out.set(right, l);
  return out;
}

/**
 * Inverse F4Jumble: c || d -> a || b
 */
export function f4JumbleInv(jumbled: Uint8Array, maxLength = F4JUMBLE_SPEC_MAX_LENGTH): Uint8Array {
  const n = jumbled.length;
  validateF4Length(n, maxLength);
  const l = Math.min(64, Math.floor(n / 2));
  const r = n - l;

  const left = jumbled.slice(0, l);
  const right = jumbled.slice(l);

  // y = c XOR H_1(d)
  xorInto(left, hRound(1, right, l));
  // x = d XOR G_1(y)
  xorInto(right, gRound(1, left, r));
  // a = y XOR H_0(x)
  xorInto(left, hRound(0, right, l));
  // b = x XOR G_0(a)
  xorInto(right, gRound(0, left, r));

  const out = new Uint8Array(n);
  out.set(left, 0);
  out.set(right, l);
  return out;
}
