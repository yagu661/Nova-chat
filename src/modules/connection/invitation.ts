/**
 * NOVA Chat Authenticated Connection & Invitation Module
 *
 * Security design:
 * - Invitation secrets are 256-bit CSPRNG secrets (never short PINs).
 * - The invitation secret is NEVER used directly as an encryption key; it acts as a PSK salt
 *   combined with ephemeral + static X25519 Diffie-Hellman outputs via HKDF-SHA256.
 * - Both parties verify Ed25519 identity signatures AND HMAC key-confirmation tags to prevent
 *   impersonation and replay attacks.
 * - Relationship Recovery Secrets are derived separately from messaging session keys so
 *   reinstalling and re-importing an identity can re-establish a fresh ratchet session
 *   without restoring old chat history or compromising forward secrecy.
 */

import {
  base64ToBytes,
  base64UrlToBytes,
  bytesToBase64,
  bytesToBase64Url,
  bytesToHex,
  concatBytes,
  utf8ToBytes,
  wipeBytes,
} from '../crypto/encoding';
import {
  computeHmacSha256,
  computeIdentityFingerprint,
  computeSafetyNumber,
  computeX25519SharedSecret,
  deriveKeyHkdf,
  generateRandomId,
  generateX25519KeyPair,
  hashSha256,
  randomBytes,
  verifyHmacSha256,
} from '../crypto/primitives';
import {
  initRatchetInitiator,
  initRatchetResponder,
  RatchetState,
} from '../crypto/ratchet';
import {
  NovaIdentity,
  PublicIdentityCard,
  signObject,
  verifyObjectSignature,
} from '../identity/identity';

export type ExpirationPreset = '1h' | '24h' | '7d' | '30d' | 'custom' | 'unlimited';

export function presetToMs(preset: ExpirationPreset, customMinutes?: number): number | null {
  switch (preset) {
    case '1h':
      return 60 * 60 * 1000;
    case '24h':
      return 24 * 60 * 60 * 1000;
    case '7d':
      return 7 * 24 * 60 * 60 * 1000;
    case '30d':
      return 30 * 24 * 60 * 60 * 1000;
    case 'custom': {
      const mins = Math.max(1, Math.min(365 * 24 * 60, customMinutes ?? 60));
      return mins * 60 * 1000;
    }
    case 'unlimited':
      return null;
  }
}

export interface InvitationCommitment {
  inviteId: string;
  creatorDisplayName: string;
  creatorSignPubB64: string;
  creatorDhPubB64: string;
  creatorFingerprint: string;
  creatorEphPubB64: string;
  createdAt: number;
  inviteExpiresAt: number | null; // null = unlimited invitation window
  relationshipExpiresAt: number | null; // null = unlimited relationship
  reusable: boolean;
  signatureB64: string;
}

export interface LocalPendingInvitation {
  inviteId: string;
  inviteSecret: string; // Kept locally & shared out-of-band by creator
  label: string;
  creatorEphPrivB64: string;
  creatorEphPubB64: string;
  createdAt: number;
  inviteExpiresAt: number | null;
  relationshipExpiresAt: number | null;
  reusable: boolean;
  consumedJoinNonces: string[];
}

export interface JoinHandshakePayload {
  inviteId: string;
  joinNonce: string;
  joinerDisplayName: string;
  joinerSignPubB64: string;
  joinerDhPubB64: string;
  joinerFingerprint: string;
  joinerEphPubB64: string;
  timestamp: number;
  keyConfirmationMacB64: string;
  signatureB64: string;
}

export interface JoinAcceptAckPayload {
  inviteId: string;
  joinNonce: string;
  creatorSignPubB64: string;
  creatorDhPubB64: string;
  creatorDisplayName: string;
  creatorFingerprint: string;
  creatorRatchetPubB64: string;
  relationshipExpiresAt: number | null;
  keyConfirmationMacB64: string;
  signatureB64: string;
}

export interface ContactRelationship {
  id: string;
  displayName: string;
  bio?: string;
  statusText?: string;
  avatarDataUrl?: string | null;
  peerOnline?: boolean;
  lastPresenceAt?: number | null;
  fingerprint: string;
  signPublicKeyB64: string;
  dhPublicKeyB64: string;
  safetyNumber: string;
  verified: boolean;
  blocked: boolean;
  revoked: boolean;
  muted: boolean;
  recoverySecretB64: string;
  recoveryKeyBackedUp?: boolean;
  createdAt: number;
  relationshipExpiresAt: number | null;
  pendingExtensionProposal?: {
    proposedExpiresAt: number | null;
    proposerSignPubB64: string;
    proposerSigB64: string;
    createdAt: number;
  } | null;
  defaultMessageTtlMs: number | null;
  ratchet: RatchetState;
  lastKeyChangeWarning?: number | null;
}

export function deriveInviteIdFromSecret(inviteSecret: string): string {
  const clean = inviteSecret.trim();
  if (!clean.startsWith('nova-inv-') || clean.length < 32) {
    throw new Error('Invalid NOVA invitation secret format (expected 256-bit nova-inv-... token).');
  }
  const secretBytes = base64UrlToBytes(clean.slice('nova-inv-'.length));
  if (secretBytes.length < 24) {
    throw new Error('Invitation secret entropy too low.');
  }
  const digest = hashSha256(concatBytes(utf8ToBytes('NOVA-INVITE-ID-v1'), secretBytes));
  return bytesToHex(digest);
}

export function createConnectionInvitation(
  identity: NovaIdentity,
  options: {
    label?: string;
    inviteTtlMs: number | null;
    relationshipTtlMs: number | null;
    reusable?: boolean;
    now?: number;
  }
): { commitment: InvitationCommitment; localState: LocalPendingInvitation; inviteSecret: string } {
  const now = options.now ?? Date.now();
  const secretBytes = randomBytes(32); // 256-bit CSPRNG secret
  const inviteSecret = `nova-inv-${bytesToBase64Url(secretBytes)}`;
  const inviteId = deriveInviteIdFromSecret(inviteSecret);
  wipeBytes(secretBytes);

  const eph = generateX25519KeyPair();
  const inviteExpiresAt = options.inviteTtlMs !== null ? now + options.inviteTtlMs : null;
  const relationshipExpiresAt = options.relationshipTtlMs !== null ? now + options.relationshipTtlMs : null;

  const unsignedCommitment = {
    inviteId,
    creatorDisplayName: identity.displayName,
    creatorSignPubB64: identity.signPublicKeyB64,
    creatorDhPubB64: identity.dhPublicKeyB64,
    creatorFingerprint: identity.fingerprint,
    creatorEphPubB64: bytesToBase64(eph.publicKey),
    createdAt: now,
    inviteExpiresAt,
    relationshipExpiresAt,
    reusable: options.reusable ?? true,
  };

  const signatureB64 = signObject(identity, unsignedCommitment);

  const commitment: InvitationCommitment = {
    ...unsignedCommitment,
    signatureB64,
  };

  const localState: LocalPendingInvitation = {
    inviteId,
    inviteSecret,
    label: options.label?.trim() || 'Private Invitation',
    creatorEphPrivB64: bytesToBase64(eph.secretKey),
    creatorEphPubB64: bytesToBase64(eph.publicKey),
    createdAt: now,
    inviteExpiresAt,
    relationshipExpiresAt,
    reusable: options.reusable ?? true,
    consumedJoinNonces: [],
  };

  return { commitment, localState, inviteSecret };
}

function deriveHandshakeSecrets(
  dh1: Uint8Array,
  dh2: Uint8Array,
  inviteSecretStr: string
): { authKey: Uint8Array; rootSessionKey: Uint8Array; recoverySecret: Uint8Array } {
  const ikm = concatBytes(dh1, dh2);
  const salt = utf8ToBytes(inviteSecretStr.trim());
  const authKey = deriveKeyHkdf(ikm, salt, 'NOVA-HANDSHAKE-AUTH-v1', 32);
  const rootSessionKey = deriveKeyHkdf(ikm, salt, 'NOVA-SESSION-ROOT-v1', 32);
  const recoverySecret = deriveKeyHkdf(ikm, salt, 'NOVA-REL-RECOVERY-v1', 32);
  wipeBytes(ikm);
  return { authKey, rootSessionKey, recoverySecret };
}

/**
 * Joiner calls this after fetching the creator's InvitationCommitment from relay or QR payload.
 */
export function prepareJoinHandshake(
  joiner: NovaIdentity,
  inviteSecret: string,
  commitment: InvitationCommitment,
  synchronizedNow: number
): {
  joinPayload: JoinHandshakePayload;
  pendingJoinState: {
    inviteId: string;
    joinNonce: string;
    authKeyB64: string;
    rootSessionKeyB64: string;
    recoverySecretB64: string;
    joinerEphPrivB64: string;
    joinerEphPubB64: string;
    commitment: InvitationCommitment;
  };
} {
  // 1. Verify inviteId matches secret
  const expectedInviteId = deriveInviteIdFromSecret(inviteSecret);
  if (expectedInviteId !== commitment.inviteId) {
    throw new Error('Invitation secret does not match invitation commitment.');
  }

  // 2. Verify invitation expiration against synchronized clock
  if (commitment.inviteExpiresAt !== null && synchronizedNow > commitment.inviteExpiresAt) {
    throw new Error('This invitation has expired.');
  }
  if (commitment.relationshipExpiresAt !== null && synchronizedNow > commitment.relationshipExpiresAt) {
    throw new Error('This relationship policy has already expired.');
  }
  if (commitment.creatorSignPubB64 === joiner.signPublicKeyB64) {
    throw new Error('Cannot join your own identity invitation.');
  }

  // 3. Verify Ed25519 signature over commitment & key integrity
  const { signatureB64, ...unsigned } = commitment;
  if (!verifyObjectSignature(commitment.creatorSignPubB64, unsigned, signatureB64)) {
    throw new Error('Invitation signature verification failed — possible tampering or impersonation.');
  }
  const creatorSignBytes = base64ToBytes(commitment.creatorSignPubB64);
  const creatorDhBytes = base64ToBytes(commitment.creatorDhPubB64);
  if (creatorSignBytes.length !== 32 || creatorDhBytes.length !== 32) {
    throw new Error('Invalid creator public key lengths in invitation commitment.');
  }
  const expectedCreatorFp = computeIdentityFingerprint(creatorSignBytes, creatorDhBytes);
  if (expectedCreatorFp !== commitment.creatorFingerprint) {
    throw new Error('Invitation fingerprint mismatch — invalid identity binding.');
  }

  // 4. Generate joiner ephemeral X25519 keypair & compute dual DH
  const joinerEph = generateX25519KeyPair();
  const dh1 = computeX25519SharedSecret(joinerEph.secretKey, base64ToBytes(commitment.creatorEphPubB64));
  const dh2 = computeX25519SharedSecret(
    base64ToBytes(joiner.dhSecretKeyB64),
    base64ToBytes(commitment.creatorDhPubB64)
  );

  const { authKey, rootSessionKey, recoverySecret } = deriveHandshakeSecrets(dh1, dh2, inviteSecret);
  wipeBytes(dh1);
  wipeBytes(dh2);

  const joinNonce = generateRandomId('jn');
  const joinerEphPubB64 = bytesToBase64(joinerEph.publicKey);
  const confirmTranscript = utf8ToBytes(
    `NOVA-JOIN-CONFIRM|${commitment.inviteId}|${joinNonce}|${joiner.signPublicKeyB64}|${commitment.creatorSignPubB64}|${joinerEphPubB64}|${commitment.creatorEphPubB64}`
  );
  const mac = computeHmacSha256(authKey, confirmTranscript);

  const unsignedJoin = {
    inviteId: commitment.inviteId,
    joinNonce,
    joinerDisplayName: joiner.displayName,
    joinerSignPubB64: joiner.signPublicKeyB64,
    joinerDhPubB64: joiner.dhPublicKeyB64,
    joinerFingerprint: joiner.fingerprint,
    joinerEphPubB64,
    timestamp: synchronizedNow,
    keyConfirmationMacB64: bytesToBase64(mac),
  };

  const joinSig = signObject(joiner, unsignedJoin);

  return {
    joinPayload: {
      ...unsignedJoin,
      signatureB64: joinSig,
    },
    pendingJoinState: {
      inviteId: commitment.inviteId,
      joinNonce,
      authKeyB64: bytesToBase64(authKey),
      rootSessionKeyB64: bytesToBase64(rootSessionKey),
      recoverySecretB64: bytesToBase64(recoverySecret),
      joinerEphPrivB64: bytesToBase64(joinerEph.secretKey),
      joinerEphPubB64,
      commitment,
    },
  };
}

/**
 * Creator verifies JoinHandshakePayload, creates ContactRelationship (responder ratchet),
 * and produces JoinAcceptAckPayload so joiner can finalize initiator ratchet.
 */
export function finalizeInvitationAsCreator(
  creator: NovaIdentity,
  localInvite: LocalPendingInvitation,
  joinPayload: JoinHandshakePayload,
  synchronizedNow: number
): {
  updatedInvite: LocalPendingInvitation;
  contact: ContactRelationship;
  ackPayload: JoinAcceptAckPayload;
} {
  if (joinPayload.inviteId !== localInvite.inviteId) {
    throw new Error('Invitation ID mismatch.');
  }
  if (localInvite.inviteExpiresAt !== null && synchronizedNow > localInvite.inviteExpiresAt) {
    throw new Error('Invitation has expired.');
  }
  if (!localInvite.reusable && localInvite.consumedJoinNonces.length > 0) {
    throw new Error('Single-use invitation has already been redeemed.');
  }
  if (localInvite.consumedJoinNonces.includes(joinPayload.joinNonce)) {
    throw new Error('Replay detected: join nonce already consumed.');
  }

  if (joinPayload.joinerSignPubB64 === creator.signPublicKeyB64) {
    throw new Error('Rejected self-join attempt.');
  }
  if (!joinPayload.joinNonce || joinPayload.joinNonce.length > 128) {
    throw new Error('Invalid join nonce.');
  }
  const joinerSignBytes = base64ToBytes(joinPayload.joinerSignPubB64);
  const joinerDhBytes = base64ToBytes(joinPayload.joinerDhPubB64);
  if (joinerSignBytes.length !== 32 || joinerDhBytes.length !== 32) {
    throw new Error('Invalid joiner public key lengths.');
  }
  if (computeIdentityFingerprint(joinerSignBytes, joinerDhBytes) !== joinPayload.joinerFingerprint) {
    throw new Error('Joiner fingerprint does not match public keys.');
  }

  // Verify joiner Ed25519 signature
  const { signatureB64, ...unsignedJoin } = joinPayload;
  if (!verifyObjectSignature(joinPayload.joinerSignPubB64, unsignedJoin, signatureB64)) {
    throw new Error('Joiner Ed25519 signature invalid.');
  }

  // Compute DH & verify MAC proving joiner possesses the invitation secret
  const dh1 = computeX25519SharedSecret(
    base64ToBytes(localInvite.creatorEphPrivB64),
    base64ToBytes(joinPayload.joinerEphPubB64)
  );
  const dh2 = computeX25519SharedSecret(
    base64ToBytes(creator.dhSecretKeyB64),
    base64ToBytes(joinPayload.joinerDhPubB64)
  );

  const { authKey, rootSessionKey, recoverySecret } = deriveHandshakeSecrets(
    dh1,
    dh2,
    localInvite.inviteSecret
  );
  wipeBytes(dh1);
  wipeBytes(dh2);

  const confirmTranscript = utf8ToBytes(
    `NOVA-JOIN-CONFIRM|${localInvite.inviteId}|${joinPayload.joinNonce}|${joinPayload.joinerSignPubB64}|${creator.signPublicKeyB64}|${joinPayload.joinerEphPubB64}|${localInvite.creatorEphPubB64}`
  );
  if (!verifyHmacSha256(authKey, confirmTranscript, base64ToBytes(joinPayload.keyConfirmationMacB64))) {
    wipeBytes(authKey);
    wipeBytes(rootSessionKey);
    wipeBytes(recoverySecret);
    throw new Error('Key confirmation MAC failed — peer does not hold the valid invitation secret.');
  }

  // Fresh responder ratchet keypair
  const creatorRatchetKey = generateX25519KeyPair();
  const ratchet = initRatchetResponder(
    rootSessionKey,
    creatorRatchetKey.secretKey,
    creatorRatchetKey.publicKey
  );

  const creatorRatchetPubB64 = bytesToBase64(creatorRatchetKey.publicKey);
  const ackTranscript = utf8ToBytes(
    `NOVA-CREATOR-ACK|${localInvite.inviteId}|${joinPayload.joinNonce}|${creator.signPublicKeyB64}|${joinPayload.joinerSignPubB64}|${creatorRatchetPubB64}`
  );
  const ackMac = computeHmacSha256(authKey, ackTranscript);
  wipeBytes(authKey);
  wipeBytes(rootSessionKey);

  const unsignedAck = {
    inviteId: localInvite.inviteId,
    joinNonce: joinPayload.joinNonce,
    creatorSignPubB64: creator.signPublicKeyB64,
    creatorDhPubB64: creator.dhPublicKeyB64,
    creatorDisplayName: creator.displayName,
    creatorFingerprint: creator.fingerprint,
    creatorRatchetPubB64,
    relationshipExpiresAt: localInvite.relationshipExpiresAt,
    keyConfirmationMacB64: bytesToBase64(ackMac),
  };

  const ackPayload: JoinAcceptAckPayload = {
    ...unsignedAck,
    signatureB64: signObject(creator, unsignedAck),
  };

  const safetyNumber = computeSafetyNumber(
    base64ToBytes(creator.signPublicKeyB64),
    base64ToBytes(creator.dhPublicKeyB64),
    base64ToBytes(joinPayload.joinerSignPubB64),
    base64ToBytes(joinPayload.joinerDhPubB64)
  );

  const contact: ContactRelationship = {
    id: joinPayload.joinerSignPubB64,
    displayName: joinPayload.joinerDisplayName,
    fingerprint: joinPayload.joinerFingerprint,
    signPublicKeyB64: joinPayload.joinerSignPubB64,
    dhPublicKeyB64: joinPayload.joinerDhPubB64,
    safetyNumber,
    verified: false,
    blocked: false,
    revoked: false,
    muted: false,
    recoverySecretB64: bytesToBase64(recoverySecret),
    createdAt: synchronizedNow,
    relationshipExpiresAt: localInvite.relationshipExpiresAt,
    pendingExtensionProposal: null,
    defaultMessageTtlMs: null,
    ratchet,
    lastKeyChangeWarning: null,
  };
  wipeBytes(recoverySecret);

  const updatedInvite: LocalPendingInvitation = {
    ...localInvite,
    consumedJoinNonces: [...localInvite.consumedJoinNonces, joinPayload.joinNonce],
  };

  return { updatedInvite, contact, ackPayload };
}

/**
 * Joiner verifies JoinAcceptAckPayload and initializes initiator ratchet.
 */
export function completeInvitationAsJoiner(
  joiner: NovaIdentity,
  pendingJoinState: {
    inviteId: string;
    joinNonce: string;
    authKeyB64: string;
    rootSessionKeyB64: string;
    recoverySecretB64: string;
    commitment: InvitationCommitment;
  },
  ackPayload: JoinAcceptAckPayload,
  synchronizedNow: number
): ContactRelationship {
  if (ackPayload.inviteId !== pendingJoinState.inviteId || ackPayload.joinNonce !== pendingJoinState.joinNonce) {
    throw new Error('Ack payload does not match pending join handshake.');
  }
  if (
    ackPayload.creatorSignPubB64 !== pendingJoinState.commitment.creatorSignPubB64 ||
    ackPayload.creatorDhPubB64 !== pendingJoinState.commitment.creatorDhPubB64
  ) {
    throw new Error('Ack creator keys do not match signed invitation commitment.');
  }

  const { signatureB64, ...unsignedAck } = ackPayload;
  if (!verifyObjectSignature(ackPayload.creatorSignPubB64, unsignedAck, signatureB64)) {
    throw new Error('Creator ACK signature invalid.');
  }

  const authKey = base64ToBytes(pendingJoinState.authKeyB64);
  const ackTranscript = utf8ToBytes(
    `NOVA-CREATOR-ACK|${ackPayload.inviteId}|${ackPayload.joinNonce}|${ackPayload.creatorSignPubB64}|${joiner.signPublicKeyB64}|${ackPayload.creatorRatchetPubB64}`
  );
  if (!verifyHmacSha256(authKey, ackTranscript, base64ToBytes(ackPayload.keyConfirmationMacB64))) {
    wipeBytes(authKey);
    throw new Error('Creator ACK key confirmation MAC failed.');
  }
  wipeBytes(authKey);

  const rootSessionKey = base64ToBytes(pendingJoinState.rootSessionKeyB64);
  const ratchet = initRatchetInitiator(rootSessionKey, base64ToBytes(ackPayload.creatorRatchetPubB64));
  wipeBytes(rootSessionKey);

  const safetyNumber = computeSafetyNumber(
    base64ToBytes(joiner.signPublicKeyB64),
    base64ToBytes(joiner.dhPublicKeyB64),
    base64ToBytes(ackPayload.creatorSignPubB64),
    base64ToBytes(ackPayload.creatorDhPubB64)
  );

  return {
    id: ackPayload.creatorSignPubB64,
    displayName: ackPayload.creatorDisplayName,
    fingerprint: ackPayload.creatorFingerprint,
    signPublicKeyB64: ackPayload.creatorSignPubB64,
    dhPublicKeyB64: ackPayload.creatorDhPubB64,
    safetyNumber,
    verified: false,
    blocked: false,
    revoked: false,
    muted: false,
    recoverySecretB64: pendingJoinState.recoverySecretB64,
    createdAt: synchronizedNow,
    relationshipExpiresAt: ackPayload.relationshipExpiresAt,
    pendingExtensionProposal: null,
    defaultMessageTtlMs: null,
    ratchet,
    lastKeyChangeWarning: null,
  };
}

/**
 * Re-establishes a fresh forward-secret session after reinstallation using the stored
 * relationship recovery secret + mutual X25519 + Ed25519 authentication.
 */
export function reestablishSessionFromRecoverySecret(
  selfIdentity: NovaIdentity,
  peerCard: PublicIdentityCard,
  recoverySecretB64: string,
  isInitiator: boolean,
  peerEphemeralPubB64: string,
  selfEphemeralPair: { secretKey: Uint8Array; publicKey: Uint8Array }
): { ratchet: RatchetState; newRecoverySecretB64: string } {
  if (peerCard.signPublicKeyB64 === selfIdentity.signPublicKeyB64) {
    throw new Error('Cannot recover a session with self identity.');
  }
  const peerSignBytes = base64ToBytes(peerCard.signPublicKeyB64);
  const peerDhBytes = base64ToBytes(peerCard.dhPublicKeyB64);
  if (peerSignBytes.length !== 32 || peerDhBytes.length !== 32) {
    throw new Error('Invalid peer identity key length.');
  }
  const recoveryBytes = base64ToBytes(recoverySecretB64.trim());
  if (recoveryBytes.length !== 32) {
    throw new Error('Invalid recovery secret (expected 32-byte base64 secret).');
  }
  const peerEphBytes = base64ToBytes(peerEphemeralPubB64);
  const dhEph = computeX25519SharedSecret(selfEphemeralPair.secretKey, peerEphBytes);
  const dhStatic = computeX25519SharedSecret(
    base64ToBytes(selfIdentity.dhSecretKeyB64),
    peerDhBytes
  );
  const ikm = concatBytes(dhEph, dhStatic);
  const rootKey = deriveKeyHkdf(ikm, recoveryBytes, 'NOVA-RECOVERY-SESSION-v1', 32);
  const nextRecovery = deriveKeyHkdf(ikm, recoveryBytes, 'NOVA-RECOVERY-ROTATE-v1', 32);

  wipeBytes(dhEph);
  wipeBytes(dhStatic);
  wipeBytes(ikm);
  wipeBytes(recoveryBytes);

  const ratchet = isInitiator
    ? initRatchetInitiator(rootKey, peerEphBytes)
    : initRatchetResponder(rootKey, selfEphemeralPair.secretKey, selfEphemeralPair.publicKey);
  wipeBytes(rootKey);

  return {
    ratchet,
    newRecoverySecretB64: bytesToBase64(nextRecovery),
  };
}
