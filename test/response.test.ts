import type { DroneEntry, RevocationList } from '../src/index.js';
import {
  generateKeypair,
  randomBytes,
  deriveChainSeed,
  generateHashChain,
  createChallenge,
  createResponse,
  verifyResponse,
  toHex,
  equal,
} from '../src/index.js';

describe('response', () => {
  const fleetAuth = generateKeypair();
  const verifierKp = generateKeypair();
  const droneKp = generateKeypair();
  const masterSeed = randomBytes(32);
  const epoch = 1;
  const chainSeed = deriveChainSeed(masterSeed, epoch, droneKp.publicKey);
  const hashChain = generateHashChain(chainSeed, 100);

  let registry: DroneEntry[];
  let revocationList: RevocationList;

  beforeEach(() => {
    registry = [
      {
        dronePub: droneKp.publicKey,
        callsign: 'ALPHA-7',
        anchor: hashChain.anchor,
        lastKnownHash: hashChain.anchor,
      },
    ];
    revocationList = new Set();
  });

  it('happy path: createChallenge -> createResponse -> verifyResponse returns FRIEND', () => {
    const ch = createChallenge(verifierKp, epoch, fleetAuth.secretKey);
    const resp = createResponse(ch, droneKp, hashChain, 98);
    const result = verifyResponse(resp, ch, registry, revocationList);
    expect(result.status).toBe('FRIEND');
    expect(result.callsign).toBe('ALPHA-7');
  });

  it('replay rejection: tampered response nonce -> FOE', () => {
    const ch = createChallenge(verifierKp, epoch, fleetAuth.secretKey);
    const resp = createResponse(ch, droneKp, hashChain, 98);
    resp.nonce = randomBytes(16);
    const result = verifyResponse(resp, ch, registry, revocationList);
    expect(result.status).toBe('FOE');
  });

  it('revoked drone: add drone to revocation list -> REVOKED', () => {
    const ch = createChallenge(verifierKp, epoch, fleetAuth.secretKey);
    const resp = createResponse(ch, droneKp, hashChain, 98);
    revocationList.add(toHex(droneKp.publicKey));
    const result = verifyResponse(resp, ch, registry, revocationList);
    expect(result.status).toBe('REVOKED');
  });

  it('bad signature: tamper response hashValue after creation -> FOE', () => {
    const ch = createChallenge(verifierKp, epoch, fleetAuth.secretKey);
    const resp = createResponse(ch, droneKp, hashChain, 98);
    resp.hashValue = randomBytes(32);
    const result = verifyResponse(resp, ch, registry, revocationList);
    expect(result.status).toBe('FOE');
  });

  it('hash mismatch: chainIndex too far from lastKnownHash -> FOE', () => {
    const ch = createChallenge(verifierKp, epoch, fleetAuth.secretKey);
    const resp = createResponse(ch, droneKp, hashChain, 50);
    const result = verifyResponse(resp, ch, registry, revocationList, 10);
    expect(result.status).toBe('FOE');
  });

  it('unknown droneIdHint (empty registry) -> FOE', () => {
    const ch = createChallenge(verifierKp, epoch, fleetAuth.secretKey);
    const resp = createResponse(ch, droneKp, hashChain, 98);
    const result = verifyResponse(resp, ch, [], revocationList);
    expect(result.status).toBe('FOE');
  });

  it('epoch mismatch: modify response epoch -> FOE', () => {
    const ch = createChallenge(verifierKp, epoch, fleetAuth.secretKey);
    const resp = createResponse(ch, droneKp, hashChain, 98);
    resp.epoch = 999;
    const result = verifyResponse(resp, ch, registry, revocationList);
    expect(result.status).toBe('FOE');
  });

  it('chain advancement: verify twice with consecutive indices, both FRIEND', () => {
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
