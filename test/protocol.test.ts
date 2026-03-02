import type { DroneEntry, RevocationList } from '../src/index.js';
import {
  generateKeypair,
  randomBytes,
  deriveChainSeed,
  generateHashChain,
  createChallenge,
  verifyChallenge,
  createResponse,
  verifyResponse,
  serializeChallenge,
  deserializeChallenge,
  serializeResponse,
  deserializeResponse,
  toHex,
  equal,
} from '../src/index.js';

describe('protocol integration', () => {
  const fleetAuth = generateKeypair();
  const verifierKp = generateKeypair();
  const epoch = 1;

  function makeDrone(masterSeed: Uint8Array) {
    const kp = generateKeypair();
    const chainSeed = deriveChainSeed(masterSeed, epoch, kp.publicKey);
    const hashChain = generateHashChain(chainSeed, 100);
    const entry: DroneEntry = {
      dronePub: kp.publicKey,
      callsign: 'DRONE-' + toHex(kp.publicKey.slice(0, 2)),
      anchor: hashChain.anchor,
      lastKnownHash: hashChain.anchor,
    };
    return { kp, hashChain, entry };
  }

  it('full round-trip through serialization', () => {
    const masterSeed = randomBytes(32);
    const { kp: droneKp, hashChain, entry } = makeDrone(masterSeed);
    const registry = [entry];
    const revocationList: RevocationList = new Set();

    const ch = createChallenge(verifierKp, epoch, fleetAuth.secretKey);
    expect(verifyChallenge(ch, fleetAuth.publicKey)).toBe(true);

    const chBuf = serializeChallenge(ch);
    const chRestored = deserializeChallenge(chBuf);

    const resp = createResponse(chRestored, droneKp, hashChain, 98);
    const respBuf = serializeResponse(resp);
    const respRestored = deserializeResponse(respBuf);

    const result = verifyResponse(respRestored, chRestored, registry, revocationList);
    expect(result.status).toBe('FRIEND');
  });

  it('revoke-then-verify returns REVOKED', () => {
    const masterSeed = randomBytes(32);
    const { kp: droneKp, hashChain, entry } = makeDrone(masterSeed);
    const registry = [entry];
    const revocationList: RevocationList = new Set();

    const ch = createChallenge(verifierKp, epoch, fleetAuth.secretKey);
    const chRestored = deserializeChallenge(serializeChallenge(ch));
    const resp = createResponse(chRestored, droneKp, hashChain, 98);
    const respRestored = deserializeResponse(serializeResponse(resp));

    revocationList.add(toHex(droneKp.publicKey));

    const result = verifyResponse(respRestored, chRestored, registry, revocationList);
    expect(result.status).toBe('REVOKED');
  });

  it('multi-drone fleet: register 3 drones, verify each -> all FRIEND', () => {
    const masterSeed = randomBytes(32);
    const drones = [makeDrone(masterSeed), makeDrone(masterSeed), makeDrone(masterSeed)];
    const registry = drones.map((d) => d.entry);
    const revocationList: RevocationList = new Set();

    for (const drone of drones) {
      const ch = createChallenge(verifierKp, epoch, fleetAuth.secretKey);
      const resp = createResponse(ch, drone.kp, drone.hashChain, 98);
      const result = verifyResponse(resp, ch, registry, revocationList);
      expect(result.status).toBe('FRIEND');
    }
  });

  it('chain advancement: verify same drone twice, both FRIEND, lastKnownHash advances', () => {
    const masterSeed = randomBytes(32);
    const { kp: droneKp, hashChain, entry } = makeDrone(masterSeed);
    const registry = [entry];
    const revocationList: RevocationList = new Set();

    const ch1 = createChallenge(verifierKp, epoch, fleetAuth.secretKey);
    const resp1 = createResponse(ch1, droneKp, hashChain, 98);
    const result1 = verifyResponse(resp1, ch1, registry, revocationList);
    expect(result1.status).toBe('FRIEND');
    expect(equal(registry[0].lastKnownHash, hashChain.chain[98])).toBe(true);

    const ch2 = createChallenge(verifierKp, epoch, fleetAuth.secretKey);
    const resp2 = createResponse(ch2, droneKp, hashChain, 97);
    const result2 = verifyResponse(resp2, ch2, registry, revocationList);
    expect(result2.status).toBe('FRIEND');
    expect(equal(registry[0].lastKnownHash, hashChain.chain[97])).toBe(true);
  });
});
