import {
  generateKeypair,
  randomBytes,
  deriveChainSeed,
  generateHashChain,
  createChallenge,
  createResponse,
  serializeChallenge,
  deserializeChallenge,
  serializeResponse,
  deserializeResponse,
  equal,
} from '../src/index.js';

describe('serialization', () => {
  const fleetAuth = generateKeypair();
  const verifierKp = generateKeypair();
  const droneKp = generateKeypair();
  const masterSeed = randomBytes(32);
  const epoch = 1;
  const chainSeed = deriveChainSeed(masterSeed, epoch, droneKp.publicKey);
  const hashChain = generateHashChain(chainSeed, 100);

  it('challenge serialize/deserialize round-trip: all fields match', () => {
    const ch = createChallenge(verifierKp, epoch, fleetAuth.secretKey);
    const buf = serializeChallenge(ch);
    const restored = deserializeChallenge(buf);

    expect(equal(restored.verifierId, ch.verifierId)).toBe(true);
    expect(equal(restored.nonce, ch.nonce)).toBe(true);
    expect(restored.timestamp).toBe(ch.timestamp);
    expect(restored.epoch).toBe(ch.epoch);
    expect(equal(restored.signature, ch.signature)).toBe(true);
  });

  it('response serialize/deserialize round-trip: all fields match', () => {
    const ch = createChallenge(verifierKp, epoch, fleetAuth.secretKey);
    const resp = createResponse(ch, droneKp, hashChain, 98);
    const buf = serializeResponse(resp);
    const restored = deserializeResponse(buf);

    expect(equal(restored.nonce, resp.nonce)).toBe(true);
    expect(equal(restored.hashValue, resp.hashValue)).toBe(true);
    expect(restored.epoch).toBe(resp.epoch);
    expect(equal(restored.droneIdHint, resp.droneIdHint)).toBe(true);
    expect(restored.timestamp).toBe(resp.timestamp);
    expect(equal(restored.signature, resp.signature)).toBe(true);
  });

  it('challenge serialized size is exactly 92 bytes', () => {
    const ch = createChallenge(verifierKp, epoch, fleetAuth.secretKey);
    expect(serializeChallenge(ch).length).toBe(92);
  });

  it('response serialized size is exactly 124 bytes', () => {
    const ch = createChallenge(verifierKp, epoch, fleetAuth.secretKey);
    const resp = createResponse(ch, droneKp, hashChain, 98);
    expect(serializeResponse(resp).length).toBe(124);
  });

  it('deserializeChallenge throws on wrong length', () => {
    expect(() => deserializeChallenge(new Uint8Array(50))).toThrow();
  });

  it('deserializeResponse throws on wrong length', () => {
    expect(() => deserializeResponse(new Uint8Array(50))).toThrow();
  });
});
