import { sha256 } from '@noble/hashes/sha256';
import {
  generateHashChain,
  verifyHashLink,
  findChainDistance,
  randomBytes,
  equal,
} from '../src/index.js';

describe('hashchain', () => {
  const seed = randomBytes(32);
  const chain = generateHashChain(seed, 20);

  it('chain property: SHA-256(chain[i]) === chain[i+1]', () => {
    for (let i = 0; i < chain.length - 1; i++) {
      expect(equal(sha256(chain.chain[i]), chain.chain[i + 1])).toBe(true);
    }
  });

  it('anchor is chain[length-1]', () => {
    expect(equal(chain.anchor, chain.chain[chain.length - 1])).toBe(true);
  });

  it('verifyHashLink(chain[i], chain[i+1]) returns true', () => {
    for (let i = 0; i < chain.length - 1; i++) {
      expect(verifyHashLink(chain.chain[i], chain.chain[i + 1])).toBe(true);
    }
  });

  it('verifyHashLink(chain[i], chain[i+2]) returns false', () => {
    expect(verifyHashLink(chain.chain[0], chain.chain[2])).toBe(false);
  });

  it('findChainDistance(chain[i], chain[i+3], 10) returns 3', () => {
    expect(findChainDistance(chain.chain[5], chain.chain[8], 10)).toBe(3);
  });

  it('findChainDistance returns -1 when unreachable', () => {
    expect(findChainDistance(chain.chain[0], chain.chain[15], 10)).toBe(-1);
  });

  it('throws on wrong seed length', () => {
    expect(() => generateHashChain(randomBytes(16), 10)).toThrow('seed must be 32 bytes');
  });

  it('throws on length < 1', () => {
    expect(() => generateHashChain(randomBytes(32), 0)).toThrow('length must be >= 1');
  });
});
