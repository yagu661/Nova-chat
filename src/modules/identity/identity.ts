/**
 * NOVA Chat Identity Module
 *
 * Security design:
 * - Every fresh installation generates an independent Ed25519 signing identity and X25519 key-agreement pair.
 * - Private keys remain strictly local and are never uploaded to the relay or developer infrastructure.
 * - Key export encrypts private material using scrypt + XChaCha20-Poly1305 under a user-supplied passphrase.
 * - Key import restores cryptographic identity ONLY (never chat history or message backups).
 */

import {
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  bytesToUtf8,
  hexToBytes,
  utf8ToBytes,
  wipeBytes,
} from '../crypto/encoding';
import {
  AeadBox,
  canonicalJson,
  computeIdentityFingerprint,
  decryptAead,
  deriveKeyHkdf,
  deriveKeyScrypt,
  encryptAead,
  generateEd25519KeyPair,
  generateX25519KeyPair,
  randomBytes,
  signEd25519,
  verifyEd25519,
} from '../crypto/primitives';

export interface NovaIdentity {
  version: 1;
  displayName: string;
  bio?: string;
  statusText?: string;
  avatarDataUrl?: string | null;
  avatarHue: number;
  createdAt: number;
  fingerprint: string;
  signPublicKeyB64: string;
  signSecretKeyB64: string;
  dhPublicKeyB64: string;
  dhSecretKeyB64: string;
  recoverySeedHex: string;
}

export interface PublicIdentityCard {
  displayName: string;
  fingerprint: string;
  signPublicKeyB64: string;
  dhPublicKeyB64: string;
}

export interface EncryptedIdentityExport {
  format: 'NOVA-IDENTITY-BACKUP-v1';
  exportedAt: number;
  fingerprint: string;
  displayName: string;
  saltB64: string;
  box: AeadBox;
  note: 'Cryptographic identity only. Contains zero chat history or message backups.';
}

export function deriveIdentityFromSeed(
  seed32: Uint8Array,
  displayName: string,
  createdAt = Date.now(),
  avatarHue = Math.floor((seed32[0] / 255) * 360)
): NovaIdentity {
  if (seed32.length !== 32) {
    throw new Error('Identity recovery seed must be 32 bytes (256 bits)');
  }
  const signSeed = deriveKeyHkdf(seed32, undefined, 'NOVA-IDENTITY-ED25519-v1', 32);
  const dhSeed = deriveKeyHkdf(seed32, undefined, 'NOVA-IDENTITY-X25519-v1', 32);

  const signPair = generateEd25519KeyPair(signSeed);
  const dhPair = generateX25519KeyPair(dhSeed);
  const fingerprint = computeIdentityFingerprint(signPair.publicKey, dhPair.publicKey);

  const identity: NovaIdentity = {
    version: 1,
    displayName: displayName.trim() || 'Anonymous Peer',
    avatarHue,
    createdAt,
    fingerprint,
    signPublicKeyB64: bytesToBase64(signPair.publicKey),
    signSecretKeyB64: bytesToBase64(signPair.secretKey),
    dhPublicKeyB64: bytesToBase64(dhPair.publicKey),
    dhSecretKeyB64: bytesToBase64(dhPair.secretKey),
    recoverySeedHex: bytesToHex(seed32),
  };

  wipeBytes(signSeed);
  wipeBytes(dhSeed);
  return identity;
}

export function generateFreshIdentity(displayName: string): NovaIdentity {
  const seed = randomBytes(32);
  const identity = deriveIdentityFromSeed(seed, displayName);
  wipeBytes(seed);
  return identity;
}

export function getPublicIdentityCard(identity: NovaIdentity): PublicIdentityCard {
  return {
    displayName: identity.displayName,
    fingerprint: identity.fingerprint,
    signPublicKeyB64: identity.signPublicKeyB64,
    dhPublicKeyB64: identity.dhPublicKeyB64,
  };
}

export function signObject(identity: NovaIdentity, payload: unknown): string {
  const msg = utf8ToBytes(canonicalJson(payload));
  const sig = signEd25519(msg, base64ToBytes(identity.signSecretKeyB64));
  return bytesToBase64(sig);
}

export function verifyObjectSignature(
  signPublicKeyB64: string,
  payload: unknown,
  signatureB64: string
): boolean {
  try {
    const msg = utf8ToBytes(canonicalJson(payload));
    const sig = base64ToBytes(signatureB64);
    const pub = base64ToBytes(signPublicKeyB64);
    return verifyEd25519(sig, msg, pub);
  } catch {
    return false;
  }
}

export function exportEncryptedIdentity(
  identity: NovaIdentity,
  passphrase: string
): EncryptedIdentityExport {
  if (!passphrase || passphrase.length < 8) {
    throw new Error('Export passphrase must be at least 8 characters.');
  }
  const salt = randomBytes(16);
  const key = deriveKeyScrypt(passphrase, salt, 32);
  const innerPayload = utf8ToBytes(
    JSON.stringify({
      version: identity.version,
      displayName: identity.displayName,
      avatarHue: identity.avatarHue,
      createdAt: identity.createdAt,
      fingerprint: identity.fingerprint,
      signPublicKeyB64: identity.signPublicKeyB64,
      signSecretKeyB64: identity.signSecretKeyB64,
      dhPublicKeyB64: identity.dhPublicKeyB64,
      dhSecretKeyB64: identity.dhSecretKeyB64,
      recoverySeedHex: identity.recoverySeedHex,
    })
  );

  const aad = utf8ToBytes(`NOVA-IDENTITY-BACKUP-v1:${identity.fingerprint}`);
  const box = encryptAead(key, innerPayload, aad);
  wipeBytes(key);
  wipeBytes(innerPayload);

  return {
    format: 'NOVA-IDENTITY-BACKUP-v1',
    exportedAt: Date.now(),
    fingerprint: identity.fingerprint,
    displayName: identity.displayName,
    saltB64: bytesToBase64(salt),
    box,
    note: 'Cryptographic identity only. Contains zero chat history or message backups.',
  };
}

export function importEncryptedIdentity(
  backup: EncryptedIdentityExport,
  passphrase: string
): NovaIdentity {
  if (backup.format !== 'NOVA-IDENTITY-BACKUP-v1') {
    throw new Error('Unsupported identity backup format.');
  }
  const salt = base64ToBytes(backup.saltB64);
  const key = deriveKeyScrypt(passphrase, salt, 32);
  const aad = utf8ToBytes(`NOVA-IDENTITY-BACKUP-v1:${backup.fingerprint}`);

  let plaintext: Uint8Array;
  try {
    plaintext = decryptAead(key, backup.box, aad);
  } catch {
    wipeBytes(key);
    throw new Error('Incorrect passphrase or corrupted identity backup.');
  }
  wipeBytes(key);

  const parsed = JSON.parse(bytesToUtf8(plaintext)) as NovaIdentity;
  wipeBytes(plaintext);

  const expectedFp = computeIdentityFingerprint(
    base64ToBytes(parsed.signPublicKeyB64),
    base64ToBytes(parsed.dhPublicKeyB64)
  );
  if (expectedFp !== parsed.fingerprint) {
    throw new Error('Restored keypair fingerprint integrity check failed.');
  }
  return parsed;
}

export function importIdentityFromRecoverySeed(
  recoverySeedHex: string,
  displayName: string
): NovaIdentity {
  const clean = recoverySeedHex.replace(/\s+/g, '');
  const seed = hexToBytes(clean);
  if (seed.length !== 32) {
    throw new Error('Recovery seed must be exactly 64 hex characters (256 bits).');
  }
  const restored = deriveIdentityFromSeed(seed, displayName);
  wipeBytes(seed);
  return restored;
}
