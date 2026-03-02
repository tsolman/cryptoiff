import { Challenge, Ed25519Keypair } from './types.js';
import { sign, verify } from './keypair.js';
import { randomBytes, nowSeconds, concat } from './utils.js';

function uint32BE(value: number): Uint8Array {
  const buf = new Uint8Array(4);
  const view = new DataView(buf.buffer);
  view.setUint32(0, value, false);
  return buf;
}

function buildChallengePayload(
  verifierId: Uint8Array,
  nonce: Uint8Array,
  timestamp: number,
  epoch: number
): Uint8Array {
  return concat(verifierId, nonce, uint32BE(timestamp), uint32BE(epoch));
}

export function createChallenge(
  verifierKeypair: Ed25519Keypair,
  epoch: number,
  fleetAuthKey: Uint8Array
): Challenge {
  const verifierId = verifierKeypair.publicKey.slice(0, 4);
  const nonce = randomBytes(16);
  const timestamp = nowSeconds();

  const payload = buildChallengePayload(verifierId, nonce, timestamp, epoch);
  const signature = sign(payload, fleetAuthKey);

  return { verifierId, nonce, timestamp, epoch, signature };
}

export function verifyChallenge(
  challenge: Challenge,
  fleetAuthPub: Uint8Array,
  toleranceSec: number = 30
): boolean {
  const payload = buildChallengePayload(
    challenge.verifierId,
    challenge.nonce,
    challenge.timestamp,
    challenge.epoch
  );

  if (!verify(payload, challenge.signature, fleetAuthPub)) return false;
  if (Math.abs(challenge.timestamp - nowSeconds()) > toleranceSec) return false;

  return true;
}
