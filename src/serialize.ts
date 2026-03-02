import type { Challenge, Response } from './types.js';

const CHALLENGE_SIZE = 92;
const RESPONSE_SIZE = 124;

export function serializeChallenge(challenge: Challenge): Uint8Array {
  const buf = new Uint8Array(CHALLENGE_SIZE);
  const view = new DataView(buf.buffer);

  buf.set(challenge.verifierId, 0);
  buf.set(challenge.nonce, 4);
  view.setUint32(20, challenge.timestamp, false);
  view.setUint32(24, challenge.epoch, false);
  buf.set(challenge.signature, 28);

  return buf;
}

export function deserializeChallenge(data: Uint8Array): Challenge {
  if (data.length !== CHALLENGE_SIZE) {
    throw new Error(`Challenge must be ${CHALLENGE_SIZE} bytes, got ${data.length}`);
  }

  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);

  return {
    verifierId: data.slice(0, 4),
    nonce: data.slice(4, 20),
    timestamp: view.getUint32(20, false),
    epoch: view.getUint32(24, false),
    signature: data.slice(28, 92),
  };
}

export function serializeResponse(response: Response): Uint8Array {
  const buf = new Uint8Array(RESPONSE_SIZE);
  const view = new DataView(buf.buffer);

  buf.set(response.nonce, 0);
  buf.set(response.hashValue, 16);
  view.setUint32(48, response.epoch, false);
  buf.set(response.droneIdHint, 52);
  view.setUint32(56, response.timestamp, false);
  buf.set(response.signature, 60);

  return buf;
}

export function deserializeResponse(data: Uint8Array): Response {
  if (data.length !== RESPONSE_SIZE) {
    throw new Error(`Response must be ${RESPONSE_SIZE} bytes, got ${data.length}`);
  }

  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);

  return {
    nonce: data.slice(0, 16),
    hashValue: data.slice(16, 48),
    epoch: view.getUint32(48, false),
    droneIdHint: data.slice(52, 56),
    timestamp: view.getUint32(56, false),
    signature: data.slice(60, 124),
  };
}
