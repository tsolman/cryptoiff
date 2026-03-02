import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { toHex } from './utils.js';

/**
 * Derive a per-drone, per-epoch chain seed from the fleet master seed.
 *
 * HKDF-SHA256(
 *   ikm  = masterSeed,
 *   salt = epoch as 4-byte big-endian,
 *   info = "iff-chain:" + hex(dronePub),
 *   len  = 32
 * )
 */
export function deriveChainSeed(
  masterSeed: Uint8Array,
  epoch: number,
  dronePub: Uint8Array
): Uint8Array {
  if (masterSeed.length !== 32) throw new Error('masterSeed must be 32 bytes');
  if (dronePub.length !== 32) throw new Error('dronePub must be 32 bytes');

  const salt = new Uint8Array(4);
  new DataView(salt.buffer).setUint32(0, epoch, false); // big-endian

  const info = new TextEncoder().encode('iff-chain:' + toHex(dronePub));

  return hkdf(sha256, masterSeed, salt, info, 32);
}
