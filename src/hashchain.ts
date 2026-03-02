import { sha256 } from '@noble/hashes/sha256';
import { HashChain } from './types.js';
import { equal } from './utils.js';

/**
 * Generate a hash chain of specified length from seed.
 * chain[0] = SHA-256(seed)
 * chain[i] = SHA-256(chain[i-1])
 * anchor = chain[length-1]
 *
 * Usage: reveal chain[length-2] first, then chain[length-3], etc.
 * Verifier checks: SHA-256(revealed) === lastKnownHash
 */
export function generateHashChain(seed: Uint8Array, length: number): HashChain {
  if (seed.length !== 32) throw new Error('seed must be 32 bytes');
  if (length < 1) throw new Error('length must be >= 1');

  const chain: Uint8Array[] = new Array(length);
  chain[0] = sha256(seed);
  for (let i = 1; i < length; i++) {
    chain[i] = sha256(chain[i - 1]);
  }

  return {
    seed: new Uint8Array(seed),
    chain,
    anchor: chain[length - 1],
    length,
  };
}

/**
 * Validate that SHA-256(hashValue) equals expectedNext.
 */
export function verifyHashLink(hashValue: Uint8Array, expectedNext: Uint8Array): boolean {
  return equal(sha256(hashValue), expectedNext);
}

/**
 * Walk chain forward: apply SHA-256 repeatedly up to maxSteps to reach expectedNext.
 * Returns number of steps, or -1 if not reachable.
 */
export function findChainDistance(
  hashValue: Uint8Array,
  expectedNext: Uint8Array,
  maxSteps: number
): number {
  let current = hashValue;
  for (let i = 1; i <= maxSteps; i++) {
    current = sha256(current);
    if (equal(current, expectedNext)) return i;
  }
  return -1;
}
