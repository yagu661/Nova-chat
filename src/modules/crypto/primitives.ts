/**
 * NOVA Chat Cryptographic Primitives
 * Uses reviewed @noble/curves, @noble/hashes, and @noble/ciphers implementations:
 * - Ed25519 for identity signatures and authentication
 * - X25519 for Diffie-Hellman key agreement
 * - HKDF-SHA256 & HMAC-SHA256 for key derivation and authentication tags
 * - XChaCha20-Poly1305 for authenticated encryption (24-byte CSPRNG nonce)
 * - Scrypt for passphrase-based key derivation on exported identity envelopes
 */

import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { scrypt } from '@noble/hashes/scrypt.js';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import {
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  concatBytes,
  constantTimeEqual,
  utf8ToBytes,
} from './encoding';

export interface KeyPairBytes {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

export function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  if (typeof globalThis.crypto !== 'undefined' && typeof globalThis.crypto.getRandomValues === 'function') {
    globalThis.crypto.getRandomValues(out);
    return out;
  }
  throw new Error('Secure CSPRNG (crypto.getRandomValues) is unavailable in this runtime.');
}

export function generateRandomId(prefix = 'id'): string {
  return `${prefix}_${bytesToHex(randomBytes(16))}`;
}

export function generateEd25519KeyPair(seed?: Uint8Array): KeyPairBytes {
  const { secretKey, publicKey } = ed25519.keygen(seed);
  return { secretKey, publicKey };
}

export function generateX25519KeyPair(seed?: Uint8Array): KeyPairBytes {
  const { secretKey, publicKey } = x25519.keygen(seed);
  return { secretKey, publicKey };
}

export function computeX25519SharedSecret(mySecretKey: Uint8Array, peerPublicKey: Uint8Array): Uint8Array {
  if (mySecretKey.length !== 32 || peerPublicKey.length !== 32) {
    throw new Error('Invalid X25519 key length (expected 32 bytes).');
  }
  const shared = x25519.getSharedSecret(mySecretKey, peerPublicKey);
  let zeroCheck = 0;
  for (let i = 0; i < shared.length; i++) {
    zeroCheck |= shared[i];
  }
  if (zeroCheck === 0) {
    throw new Error('Rejected invalid X25519 shared secret (all-zero point).');
  }
  return shared;
}

export function signEd25519(message: Uint8Array, secretKey: Uint8Array): Uint8Array {
  return ed25519.sign(message, secretKey);
}

export function verifyEd25519(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean {
  try {
    return ed25519.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}

export function hashSha256(data: Uint8Array): Uint8Array {
  return sha256(data);
}

export function deriveKeyHkdf(
  ikm: Uint8Array,
  salt: Uint8Array | undefined,
  info: string,
  length = 32
): Uint8Array {
  return hkdf(sha256, ikm, salt, utf8ToBytes(info), length);
}

export function computeHmacSha256(key: Uint8Array, data: Uint8Array): Uint8Array {
  return hmac(sha256, key, data);
}

export function verifyHmacSha256(key: Uint8Array, data: Uint8Array, tag: Uint8Array): boolean {
  const expected = computeHmacSha256(key, data);
  return constantTimeEqual(expected, tag);
}

export function deriveKeyScrypt(passphrase: string, salt: Uint8Array, length = 32): Uint8Array {
  return scrypt(utf8ToBytes(passphrase), salt, { N: 16384, r: 8, p: 1, dkLen: length });
}

export interface AeadBox {
  nonceB64: string;
  ciphertextB64: string;
}

export function encryptAead(key: Uint8Array, plaintext: Uint8Array, aad?: Uint8Array): AeadBox {
  if (key.length !== 32) {
    throw new Error('AEAD key must be 32 bytes');
  }
  const nonce = randomBytes(24);
  const cipher = xchacha20poly1305(key, nonce, aad);
  const ciphertext = cipher.encrypt(plaintext);
  return {
    nonceB64: bytesToBase64(nonce),
    ciphertextB64: bytesToBase64(ciphertext),
  };
}

export function decryptAead(key: Uint8Array, box: AeadBox, aad?: Uint8Array): Uint8Array {
  if (key.length !== 32) {
    throw new Error('AEAD key must be 32 bytes');
  }
  const nonce = base64ToBytes(box.nonceB64);
  const ciphertext = base64ToBytes(box.ciphertextB64);
  const cipher = xchacha20poly1305(key, nonce, aad);
  return cipher.decrypt(ciphertext);
}

/**
 * Deterministic canonical JSON serialization with sorted keys for unambiguous signing.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',')}}`;
}

/**
 * Formats an identity's Ed25519 + X25519 public keys into a verifiable fingerprint.
 */
export function computeIdentityFingerprint(signPub: Uint8Array, dhPub: Uint8Array): string {
  const digest = sha256(concatBytes(utf8ToBytes('NOVA-FP-v1'), signPub, dhPub));
  const hex = bytesToHex(digest).toUpperCase().slice(0, 40);
  const groups: string[] = [];
  for (let i = 0; i < hex.length; i += 5) {
    groups.push(hex.slice(i, i + 5));
  }
  return groups.join('-');
}

/**
 * Computes a symmetric 60-digit Safety Number for two peers (order-independent).
 */
export function computeSafetyNumber(
  signPubA: Uint8Array,
  dhPubA: Uint8Array,
  signPubB: Uint8Array,
  dhPubB: Uint8Array
): string {
  const hexA = bytesToHex(signPubA) + bytesToHex(dhPubA);
  const hexB = bytesToHex(signPubB) + bytesToHex(dhPubB);
  const [first, second] =
    hexA < hexB
      ? [concatBytes(signPubA, dhPubA), concatBytes(signPubB, dhPubB)]
      : [concatBytes(signPubB, dhPubB), concatBytes(signPubA, dhPubA)];

  const digest = sha256(concatBytes(utf8ToBytes('NOVA-SAFETY-v1'), first, second));
  let digits = '';
  for (let i = 0; i < 30; i++) {
    const val = ((digest[i % digest.length] << 8) | digest[(i + 1) % digest.length]) % 100;
    digits += val.toString().padStart(2, '0');
  }
  const blocks: string[] = [];
  for (let i = 0; i < 60; i += 5) {
    blocks.push(digits.slice(i, i + 5));
  }
  return blocks.join(' ');
}
