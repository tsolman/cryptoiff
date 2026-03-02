import { generateKeypair, sign, verify, randomBytes } from '../src/index.js';

describe('keypair', () => {
  it('returns correct key sizes (pub: 32, secret: 64)', () => {
    const kp = generateKeypair();
    expect(kp.publicKey.length).toBe(32);
    expect(kp.secretKey.length).toBe(64);
  });

  it('two keypairs are different', () => {
    const a = generateKeypair();
    const b = generateKeypair();
    expect(a.publicKey).not.toEqual(b.publicKey);
    expect(a.secretKey).not.toEqual(b.secretKey);
  });

  it('sign/verify round-trip succeeds', () => {
    const kp = generateKeypair();
    const msg = randomBytes(64);
    const sig = sign(msg, kp.secretKey);
    expect(verify(msg, sig, kp.publicKey)).toBe(true);
  });

  it('verify fails with wrong public key', () => {
    const kp = generateKeypair();
    const other = generateKeypair();
    const msg = randomBytes(64);
    const sig = sign(msg, kp.secretKey);
    expect(verify(msg, sig, other.publicKey)).toBe(false);
  });

  it('verify fails with tampered message', () => {
    const kp = generateKeypair();
    const msg = randomBytes(64);
    const sig = sign(msg, kp.secretKey);
    msg[0] ^= 0xff;
    expect(verify(msg, sig, kp.publicKey)).toBe(false);
  });
});
