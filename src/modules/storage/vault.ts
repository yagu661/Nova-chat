/**
 * NOVA Chat Local Encrypted Storage Vault
 *
 * Security design:
 * - Zero automatic cloud backup, zero automatic synchronization of private conversations.
 * - All local state (identity private keys, ratchet sessions, contacts, groups, messages,
 *   and privacy settings) can be sealed at rest with scrypt + XChaCha20-Poly1305.
 * - Supports quick-lock vault mode (passphrase required to unlock local vault) or
 *   device-key sealing when no passphrase lock is set, while strictly warning users of
 *   the security difference in Key Management & Security Settings.
 */

import { base64ToBytes, bytesToBase64, bytesToUtf8, utf8ToBytes, wipeBytes } from '../crypto/encoding';
import {
  AeadBox,
  decryptAead,
  deriveKeyScrypt,
  encryptAead,
  randomBytes,
} from '../crypto/primitives';
import { ContactRelationship, LocalPendingInvitation } from '../connection/invitation';
import { GroupChat } from '../group/group';
import { NovaIdentity } from '../identity/identity';
import { ChatMessage } from '../messaging/messaging';

import { LanguageStyle } from '../ui/copy';

export interface NovaPrivacySettings {
  theme: 'dark' | 'light';
  languageStyle: LanguageStyle;
  hapticsEnabled: boolean;
  reducedMotion: boolean;
  sharePresence: boolean;
  screenshotProtectionEnabled: boolean;
  privacyCurtainOnBlur: boolean;
  disableCopyOnSensitiveChats: boolean;
  sendReadReceipts: boolean;
  sendTypingIndicators: boolean;
  notificationPreview: 'hidden' | 'sender_only' | 'full';
  notificationSound: boolean;
  defaultMessageTtlMs: number | null;
  vaultLockEnabled: boolean;
}

export const DEFAULT_PRIVACY_SETTINGS: NovaPrivacySettings = {
  theme: 'dark',
  languageStyle: 'casual',
  hapticsEnabled: true,
  reducedMotion: false,
  sharePresence: false, // Privacy-first: do not expose online/activity status unless opted in
  screenshotProtectionEnabled: true,
  privacyCurtainOnBlur: true,
  disableCopyOnSensitiveChats: false,
  sendReadReceipts: true,
  sendTypingIndicators: true,
  notificationPreview: 'hidden',
  notificationSound: true,
  defaultMessageTtlMs: null,
  vaultLockEnabled: false,
};

export interface NovaVaultState {
  identity: NovaIdentity | null;
  contacts: ContactRelationship[];
  pendingInvitations: LocalPendingInvitation[];
  groups: GroupChat[];
  messages: Record<string, ChatMessage[]>; // conversationId -> messages
  queuedDeletions: Array<{
    targetPeerSignPubB64: string;
    reason: string;
    queuedAt: number;
  }>;
  settings: NovaPrivacySettings;
}

export function createEmptyVaultState(): NovaVaultState {
  return {
    identity: null,
    contacts: [],
    pendingInvitations: [],
    groups: [],
    messages: {},
    queuedDeletions: [],
    settings: { ...DEFAULT_PRIVACY_SETTINGS },
  };
}

export interface SealedVaultRecord {
  version: 1 | 2;
  passphraseProtected: boolean;
  saltB64: string;
  deviceKeyB64?: string; // Legacy v1 read-only migration field; never written by hardened builds
  wrappedKeyB64?: string; // AES-GCM wrapped deviceKey using non-extractable CryptoKey in IndexedDB
  wrappedKeyIvB64?: string;
  box: AeadBox;
}

const VAULT_STORAGE_KEY = 'nova_chat_encrypted_vault_v1';
const IDB_DB_NAME = 'nova_chat_keystore_v1';
const IDB_STORE_NAME = 'keys';
const IDB_WRAP_KEY_ID = 'device_wrap_key';

let failedUnlockCount = 0;
let unlockCooldownUntil = 0;

export function getVaultUnlockCooldownMs(): number {
  return Math.max(0, unlockCooldownUntil - Date.now());
}

export function resetVaultUnlockFailures(): void {
  failedUnlockCount = 0;
  unlockCooldownUntil = 0;
}

export function recordVaultUnlockFailure(): number {
  failedUnlockCount += 1;
  if (failedUnlockCount >= 3) {
    const backoffMs = Math.min(60_000, 1500 * Math.pow(2, failedUnlockCount - 3));
    unlockCooldownUntil = Date.now() + backoffMs;
    return backoffMs;
  }
  return 0;
}

async function getOrCreateNonExtractableWrapKey(): Promise<CryptoKey | null> {
  if (typeof indexedDB === 'undefined' || typeof globalThis.crypto?.subtle === 'undefined') {
    return null;
  }
  return new Promise((resolve) => {
    try {
      const openReq = indexedDB.open(IDB_DB_NAME, 1);
      openReq.onupgradeneeded = () => {
        const db = openReq.result;
        if (!db.objectStoreNames.contains(IDB_STORE_NAME)) {
          db.createObjectStore(IDB_STORE_NAME);
        }
      };
      openReq.onerror = () => resolve(null);
      openReq.onsuccess = async () => {
        const db = openReq.result;
        try {
          const readTx = db.transaction(IDB_STORE_NAME, 'readonly');
          const getReq = readTx.objectStore(IDB_STORE_NAME).get(IDB_WRAP_KEY_ID);
          getReq.onsuccess = async () => {
            if (getReq.result) {
              db.close();
              resolve(getReq.result as CryptoKey);
              return;
            }
            try {
              const wrapKey = await globalThis.crypto.subtle.generateKey(
                { name: 'AES-GCM', length: 256 },
                false, // Non-extractable key handle
                ['wrapKey', 'unwrapKey', 'encrypt', 'decrypt']
              );
              const writeTx = db.transaction(IDB_STORE_NAME, 'readwrite');
              writeTx.objectStore(IDB_STORE_NAME).put(wrapKey, IDB_WRAP_KEY_ID);
              writeTx.oncomplete = () => {
                db.close();
                resolve(wrapKey);
              };
              writeTx.onerror = () => {
                db.close();
                resolve(null);
              };
            } catch {
              db.close();
              resolve(null);
            }
          };
          getReq.onerror = () => {
            db.close();
            resolve(null);
          };
        } catch {
          db.close();
          resolve(null);
        }
      };
    } catch {
      resolve(null);
    }
  });
}

function normalizeVaultState(parsed: Partial<NovaVaultState>): NovaVaultState {
  return {
    ...createEmptyVaultState(),
    ...parsed,
    settings: {
      ...DEFAULT_PRIVACY_SETTINGS,
      ...(parsed.settings ?? {}),
    },
  };
}

/**
 * Seals vault state into a passphrase-protected AEAD record (scrypt + XChaCha20-Poly1305).
 * Never emits raw device keys into portable or localStorage records.
 */
export function sealVaultToRecord(
  state: NovaVaultState,
  passphrase: string
): SealedVaultRecord {
  if (!passphrase || passphrase.length < 8) {
    throw new Error('Vault passphrase must be at least 8 characters.');
  }
  const plaintext = utf8ToBytes(JSON.stringify(state));
  const salt = randomBytes(16);
  const aad = utf8ToBytes('NOVA-LOCAL-VAULT-v1');

  const key = deriveKeyScrypt(passphrase, salt, 32);
  const box = encryptAead(key, plaintext, aad);
  wipeBytes(key);
  wipeBytes(plaintext);

  return {
    version: 1,
    passphraseProtected: true,
    saltB64: bytesToBase64(salt),
    box,
  };
}

export function unsealVaultFromRecord(
  record: SealedVaultRecord,
  passphrase?: string
): NovaVaultState {
  const aad = utf8ToBytes('NOVA-LOCAL-VAULT-v1');
  let key: Uint8Array;
  if (record.passphraseProtected) {
    const waitMs = getVaultUnlockCooldownMs();
    if (waitMs > 0) {
      throw new Error(`Too many failed unlock attempts. Try again in ${Math.ceil(waitMs / 1000)}s.`);
    }
    if (!passphrase) {
      throw new Error('VAULT_LOCKED');
    }
    key = deriveKeyScrypt(passphrase, base64ToBytes(record.saltB64), 32);
  } else {
    if (!record.deviceKeyB64) {
      throw new Error('Corrupted or hardware-wrapped vault record requires async WebCrypto unlock.');
    }
    key = base64ToBytes(record.deviceKeyB64);
  }

  let plaintext: Uint8Array;
  try {
    plaintext = decryptAead(key, record.box, aad);
  } catch {
    wipeBytes(key);
    if (record.passphraseProtected) {
      recordVaultUnlockFailure();
    }
    throw new Error('Incorrect vault passphrase or corrupted local vault.');
  }
  wipeBytes(key);
  if (record.passphraseProtected) {
    resetVaultUnlockFailures();
  }

  const parsed = JSON.parse(bytesToUtf8(plaintext)) as NovaVaultState;
  wipeBytes(plaintext);
  return normalizeVaultState(parsed);
}

/**
 * Synchronous save helper strictly for passphrase-protected unload flushes.
 */
export function sealPassphraseVaultSyncToBrowser(state: NovaVaultState, passphrase: string): void {
  if (typeof localStorage === 'undefined') return;
  const record = sealVaultToRecord(state, passphrase);
  localStorage.setItem(VAULT_STORAGE_KEY, JSON.stringify(record));
}

export async function sealVaultToBrowserAsync(state: NovaVaultState, passphrase?: string): Promise<void> {
  if (typeof localStorage === 'undefined') return;
  if (passphrase && passphrase.length > 0) {
    const rec = sealVaultToRecord(state, passphrase);
    localStorage.setItem(VAULT_STORAGE_KEY, JSON.stringify(rec));
    return;
  }

  const wrapKey = await getOrCreateNonExtractableWrapKey();
  if (!wrapKey) {
    throw new Error('Secure IndexedDB/WebCrypto keystore unavailable; set a vault passphrase to store data locally.');
  }

  const plaintext = utf8ToBytes(JSON.stringify(state));
  const salt = randomBytes(16);
  const aad = utf8ToBytes('NOVA-LOCAL-VAULT-v1');
  const deviceKey = randomBytes(32);
  const box = encryptAead(deviceKey, plaintext, aad);
  wipeBytes(plaintext);

  const rawIv = randomBytes(12);
  const iv = new Uint8Array(new ArrayBuffer(rawIv.length));
  iv.set(rawIv);
  const deviceKeyCopy = new Uint8Array(new ArrayBuffer(deviceKey.length));
  deviceKeyCopy.set(deviceKey);
  wipeBytes(deviceKey);

  const wrapped = await globalThis.crypto.subtle.encrypt({ name: 'AES-GCM', iv }, wrapKey, deviceKeyCopy);
  wipeBytes(deviceKeyCopy);

  const record: SealedVaultRecord = {
    version: 2,
    passphraseProtected: false,
    saltB64: bytesToBase64(salt),
    wrappedKeyB64: bytesToBase64(new Uint8Array(wrapped)),
    wrappedKeyIvB64: bytesToBase64(iv),
    box,
  };
  localStorage.setItem(VAULT_STORAGE_KEY, JSON.stringify(record));
}

export async function loadVaultFromBrowserAsync(passphrase?: string): Promise<NovaVaultState | null> {
  if (typeof localStorage === 'undefined') return null;
  const raw = localStorage.getItem(VAULT_STORAGE_KEY);
  if (!raw) return null;
  const record = JSON.parse(raw) as SealedVaultRecord;

  if (record.passphraseProtected) {
    return unsealVaultFromRecord(record, passphrase);
  }

  // Automatic migration for legacy v1 records that stored deviceKeyB64 in localStorage
  if (record.deviceKeyB64) {
    const legacyState = unsealVaultFromRecord(record);
    await sealVaultToBrowserAsync(legacyState, passphrase).catch(() => {
      // If IndexedDB wrap is unavailable in a restricted runtime, do not re-write legacy deviceKeyB64
    });
    return legacyState;
  }

  if (!record.wrappedKeyB64 || !record.wrappedKeyIvB64) {
    throw new Error('Corrupted wrapped vault record.');
  }
  const wrapKey = await getOrCreateNonExtractableWrapKey();
  if (!wrapKey) {
    throw new Error('Hardware/IndexedDB keystore unavailable for unlocking wrapped vault.');
  }
  const ivBytes = base64ToBytes(record.wrappedKeyIvB64);
  const iv = new Uint8Array(new ArrayBuffer(ivBytes.length));
  iv.set(ivBytes);
  const wrappedBytes = base64ToBytes(record.wrappedKeyB64);
  const wrapped = new Uint8Array(new ArrayBuffer(wrappedBytes.length));
  wrapped.set(wrappedBytes);
  const unwrappedBuf = await globalThis.crypto.subtle.decrypt({ name: 'AES-GCM', iv }, wrapKey, wrapped);
  const key = new Uint8Array(unwrappedBuf);
  const plaintext = decryptAead(key, record.box, utf8ToBytes('NOVA-LOCAL-VAULT-v1'));
  wipeBytes(key);
  const parsed = JSON.parse(bytesToUtf8(plaintext)) as NovaVaultState;
  wipeBytes(plaintext);
  return normalizeVaultState(parsed);
}

export function hasStoredVault(): { exists: boolean; passphraseProtected: boolean } {
  if (typeof localStorage === 'undefined') return { exists: false, passphraseProtected: false };
  const raw = localStorage.getItem(VAULT_STORAGE_KEY);
  if (!raw) return { exists: false, passphraseProtected: false };
  try {
    const parsed = JSON.parse(raw) as SealedVaultRecord;
    return { exists: true, passphraseProtected: !!parsed.passphraseProtected };
  } catch {
    return { exists: false, passphraseProtected: false };
  }
}

export function wipeVaultFromBrowser(): void {
  if (typeof localStorage !== 'undefined') {
    localStorage.removeItem(VAULT_STORAGE_KEY);
  }
  if (typeof indexedDB !== 'undefined') {
    try {
      indexedDB.deleteDatabase(IDB_DB_NAME);
    } catch {
      // Ignore cleanup errors
    }
  }
}
