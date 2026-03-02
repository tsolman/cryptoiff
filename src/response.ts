import {
  Challenge,
  Response,
  Ed25519Keypair,
  HashChain,
  DroneEntry,
  RevocationList,
  VerificationResult,
} from './types.js';
import { sign, verify } from './keypair.js';
import { findChainDistance } from './hashchain.js';
import { toHex, equal, nowSeconds, concat } from './utils.js';

function uint32BE(value: number): Uint8Array {
  const buf = new Uint8Array(4);
  const view = new DataView(buf.buffer);
  view.setUint32(0, value, false);
  return buf;
}

function buildResponsePayload(
  nonce: Uint8Array,
  hashValue: Uint8Array,
  epoch: number,
  droneIdHint: Uint8Array,
  timestamp: number
): Uint8Array {
  return concat(nonce, hashValue, uint32BE(epoch), droneIdHint, uint32BE(timestamp));
}

export function createResponse(
  challenge: Challenge,
  droneKeypair: Ed25519Keypair,
  hashChain: HashChain,
  chainIndex: number
): Response {
  if (chainIndex < 0 || chainIndex >= hashChain.length - 1) {
    throw new Error('chainIndex must be >= 0 and < chain.length - 1 (cannot reveal anchor)');
  }

  const nonce = challenge.nonce;
  const hashValue = hashChain.chain[chainIndex];
  const epoch = challenge.epoch;
  const droneIdHint = droneKeypair.publicKey.slice(0, 4);
  const timestamp = nowSeconds();

  const payload = buildResponsePayload(nonce, hashValue, epoch, droneIdHint, timestamp);
  const signature = sign(payload, droneKeypair.secretKey);

  return { nonce, hashValue, epoch, droneIdHint, timestamp, signature };
}

export function verifyResponse(
  response: Response,
  challenge: Challenge,
  droneRegistry: DroneEntry[],
  revocationList: RevocationList,
  maxChainGap: number = 10
): VerificationResult {
  const hintHex = toHex(response.droneIdHint);
  const ts = nowSeconds();

  const foe = (callsign?: string): VerificationResult => ({
    status: 'FOE',
    droneIdHint: hintHex,
    callsign,
    timestamp: ts,
  });

  if (!equal(response.nonce, challenge.nonce)) return foe();
  if (response.epoch !== challenge.epoch) return foe();

  const entry = droneRegistry.find((e) =>
    equal(e.dronePub.slice(0, 4), response.droneIdHint)
  );
  if (!entry) return foe();

  if (revocationList.has(toHex(entry.dronePub))) {
    return { status: 'REVOKED', droneIdHint: hintHex, callsign: entry.callsign, timestamp: ts };
  }

  const distance = findChainDistance(response.hashValue, entry.lastKnownHash, maxChainGap);
  if (distance === -1) return foe(entry.callsign);

  const payload = buildResponsePayload(
    response.nonce,
    response.hashValue,
    response.epoch,
    response.droneIdHint,
    response.timestamp
  );
  if (!verify(payload, response.signature, entry.dronePub)) return foe(entry.callsign);

  entry.lastKnownHash = response.hashValue;

  return { status: 'FRIEND', droneIdHint: hintHex, callsign: entry.callsign, timestamp: ts };
}
