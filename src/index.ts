// Types
export type {
  Ed25519Keypair,
  HashChain,
  Challenge,
  Response,
  VerificationStatus,
  VerificationResult,
  DroneEntry,
  RevocationList,
} from './types.js';

// Key operations
export { generateKeypair, sign, verify } from './keypair.js';

// HKDF
export { deriveChainSeed } from './hkdf.js';

// Hash chain
export { generateHashChain, verifyHashLink, findChainDistance } from './hashchain.js';

// Protocol
export { createChallenge, verifyChallenge } from './challenge.js';
export { createResponse, verifyResponse } from './response.js';

// Serialization
export {
  serializeChallenge,
  deserializeChallenge,
  serializeResponse,
  deserializeResponse,
} from './serialize.js';

// Utilities
export { toHex, fromHex, concat, equal, randomBytes, nowSeconds } from './utils.js';
