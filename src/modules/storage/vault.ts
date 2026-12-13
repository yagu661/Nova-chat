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

interface SealedVaultRecord {
  version: 1;
  passphraseProtected: boolean;
  saltB64: string;
  deviceKeyB64?: string; // Present ONLY when passphrase lock is disabled by user
  box: AeadBox;
}

const VAULT_STORAGE_KEY = 'nova_chat_encrypted_vault_v1';

export function sealVaultToRecord(
  state: NovaVaultState,
  passphrase?: string
): SealedVaultRecord {
  const plaintext = utf8ToBytes(JSON.stringify(state));
  const salt = randomBytes(16);
  const aad = utf8ToBytes('NOVA-LOCAL-VAULT-v1');

  if (passphrase && passphrase.length > 0) {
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

  const deviceKey = randomBytes(32);
  const box = encryptAead(deviceKey, plaintext, aad);
  const deviceKeyB64 = bytesToBase64(deviceKey);
  wipeBytes(deviceKey);
  wipeBytes(plaintext);

  return {
    version: 1,
    passphraseProtected: false,
    saltB64: bytesToBase64(salt),
    deviceKeyB64,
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
    if (!passphrase) {
      throw new Error('VAULT_LOCKED');
    }
    key = deriveKeyScrypt(passphrase, base64ToBytes(record.saltB64), 32);
  } else {
    if (!record.deviceKeyB64) {
      throw new Error('Corrupted vault record.');
    }
    key = base64ToBytes(record.deviceKeyB64);
  }

  let plaintext: Uint8Array;
  try {
    plaintext = decryptAead(key, record.box, aad);
  } catch {
    wipeBytes(key);
    throw new Error('Incorrect vault passphrase or corrupted local vault.');
  }
  wipeBytes(key);

  const parsed = JSON.parse(bytesToUtf8(plaintext)) as NovaVaultState;
  wipeBytes(plaintext);
  return {
    ...createEmptyVaultState(),
    ...parsed,
    settings: {
      ...DEFAULT_PRIVACY_SETTINGS,
      ...(parsed.settings ?? {}),
    },
  };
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

export function saveVaultToBrowser(state: NovaVaultState, passphrase?: string): void {
  if (typeof localStorage === 'undefined') return;
  const record = sealVaultToRecord(state, passphrase);
  localStorage.setItem(VAULT_STORAGE_KEY, JSON.stringify(record));
}

export function loadVaultFromBrowser(passphrase?: string): NovaVaultState | null {
  if (typeof localStorage === 'undefined') return null;
  const raw = localStorage.getItem(VAULT_STORAGE_KEY);
  if (!raw) return null;
  const record = JSON.parse(raw) as SealedVaultRecord;
  return unsealVaultFromRecord(record, passphrase);
}

export function wipeVaultFromBrowser(): void {
  if (typeof localStorage === 'undefined') return;
  localStorage.removeItem(VAULT_STORAGE_KEY);
}
