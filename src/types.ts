export interface Ed25519Keypair {
  publicKey: Uint8Array; // 32 bytes
  secretKey: Uint8Array; // 64 bytes (tweetnacl format: 32-byte seed || 32-byte pub)
}

export interface HashChain {
  seed: Uint8Array; // 32 bytes, derived via HKDF
  chain: Uint8Array[]; // [h_0, h_1, ..., h_{n-1}] where h_0 = SHA-256(seed)
  anchor: Uint8Array; // h_{n-1} = chain[length-1], the published tip
  length: number;
}

export interface Challenge {
  verifierId: Uint8Array; // 4 bytes (first 4 bytes of verifier public key)
  nonce: Uint8Array; // 16 bytes (cryptographically random)
  timestamp: number; // unix seconds, uint32
  epoch: number; // uint32
  signature: Uint8Array; // 64 bytes Ed25519 sig
}

export interface Response {
  nonce: Uint8Array; // 16 bytes (echo of challenge nonce)
  hashValue: Uint8Array; // 32 bytes (current hash chain value)
  epoch: number; // uint32
  droneIdHint: Uint8Array; // 4 bytes (first 4 bytes of drone public key)
  timestamp: number; // unix seconds, uint32
  signature: Uint8Array; // 64 bytes Ed25519 sig
}

export type VerificationStatus = 'FRIEND' | 'FOE' | 'REVOKED';

export interface VerificationResult {
  status: VerificationStatus;
  droneIdHint: string; // hex string of the 4-byte hint
  callsign?: string; // resolved callsign if drone is in verifier's registry
  timestamp: number; // when verification was performed
}

export interface DroneEntry {
  dronePub: Uint8Array; // 32 bytes, full public key
  callsign: string;
  anchor: Uint8Array; // 32 bytes, the published chain tip
  lastKnownHash: Uint8Array; // starts as anchor, advances on each FRIEND verification
}

export type RevocationList = Set<string>; // hex-encoded 32-byte public keys
