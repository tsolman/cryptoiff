import {
  generateKeypair,
  createChallenge,
  verifyChallenge,
  nowSeconds,
  equal,
} from '../src/index.js';

describe('challenge', () => {
  const fleetAuth = generateKeypair();
  const verifierKp = generateKeypair();
  const epoch = 1;

  it('createChallenge produces 16-byte nonce, valid timestamp, correct epoch', () => {
    const before = nowSeconds();
    const ch = createChallenge(verifierKp, epoch, fleetAuth.secretKey);
    const after = nowSeconds();

    expect(ch.nonce.length).toBe(16);
    expect(ch.timestamp).toBeGreaterThanOrEqual(before);
    expect(ch.timestamp).toBeLessThanOrEqual(after);
    expect(ch.epoch).toBe(epoch);
  });

  it('verifyChallenge succeeds on fresh challenge', () => {
    const ch = createChallenge(verifierKp, epoch, fleetAuth.secretKey);
    expect(verifyChallenge(ch, fleetAuth.publicKey)).toBe(true);
  });

  it('verifyChallenge fails with wrong fleet auth public key', () => {
    const ch = createChallenge(verifierKp, epoch, fleetAuth.secretKey);
    const wrong = generateKeypair();
    expect(verifyChallenge(ch, wrong.publicKey)).toBe(false);
  });

  it('verifyChallenge fails when timestamp is tampered (outside tolerance)', () => {
    const ch = createChallenge(verifierKp, epoch, fleetAuth.secretKey);
    ch.timestamp = nowSeconds() - 120;
    expect(verifyChallenge(ch, fleetAuth.publicKey)).toBe(false);
  });

  it('nonce is different across two createChallenge calls', () => {
    const a = createChallenge(verifierKp, epoch, fleetAuth.secretKey);
    const b = createChallenge(verifierKp, epoch, fleetAuth.secretKey);
    expect(equal(a.nonce, b.nonce)).toBe(false);
  });
});
