import { deriveChainSeed, generateKeypair, randomBytes } from '../src/index.js';

describe('deriveChainSeed (HKDF)', () => {
  const masterSeed = randomBytes(32);
  const dronePub = generateKeypair().publicKey;

  it('determinism: same inputs produce same output', () => {
    const a = deriveChainSeed(masterSeed, 1, dronePub);
    const b = deriveChainSeed(masterSeed, 1, dronePub);
    expect(a).toEqual(b);
  });

  it('different epoch produces different seed', () => {
    const a = deriveChainSeed(masterSeed, 1, dronePub);
    const b = deriveChainSeed(masterSeed, 2, dronePub);
    expect(a).not.toEqual(b);
  });

  it('different dronePub produces different seed', () => {
    const otherPub = generateKeypair().publicKey;
    const a = deriveChainSeed(masterSeed, 1, dronePub);
    const b = deriveChainSeed(masterSeed, 1, otherPub);
    expect(a).not.toEqual(b);
  });

  it('output is 32 bytes', () => {
    const seed = deriveChainSeed(masterSeed, 1, dronePub);
    expect(seed.length).toBe(32);
  });

  it('throws on wrong masterSeed length', () => {
    expect(() => deriveChainSeed(randomBytes(16), 1, dronePub)).toThrow('masterSeed must be 32 bytes');
  });

  it('throws on wrong dronePub length', () => {
    expect(() => deriveChainSeed(masterSeed, 1, randomBytes(16))).toThrow('dronePub must be 32 bytes');
  });
});
