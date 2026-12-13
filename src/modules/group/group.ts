/**
 * NOVA Chat Group Encryption Module (Epoch-Ratcheted Group Keys)
 *
 * Security design:
 * - Each group has a monotonic `epoch` and a 32-byte `epochSecret` known ONLY to current members.
 * - Per-message symmetric keys are derived via HKDF(epochSecret, senderSignPub || msgSeq) and
 *   encrypted with XChaCha20-Poly1305 + Ed25519 sender signature over the ciphertext & header
 *   so group members authenticate the exact sender and prevent forgery or replay.
 * - Any membership change (member added, removed, or exited) increments `epoch` and generates
 *   a brand-new `epochSecret` distributed over pairwise E2EE 1:1 channels ONLY to remaining
 *   members, ensuring removed members cannot decrypt future epoch traffic (forward & post-compromise isolation).
 * - Group expiration extension enforces the configured group authorization policy
 *   ('admin_only' | 'all_members' | 'majority').
 */

import {
  base64ToBytes,
  bytesToBase64,
  bytesToUtf8,
  concatBytes,
  utf8ToBytes,
  wipeBytes,
} from '../crypto/encoding';
import {
  AeadBox,
  canonicalJson,
  decryptAead,
  deriveKeyHkdf,
  encryptAead,
  generateRandomId,
  randomBytes,
} from '../crypto/primitives';
import { NovaIdentity, signObject, verifyObjectSignature } from '../identity/identity';

export type GroupExtensionPolicy = 'admin_only' | 'majority' | 'unanimous';

export interface GroupMember {
  signPublicKeyB64: string;
  dhPublicKeyB64: string;
  displayName: string;
  fingerprint: string;
  role: 'admin' | 'member';
  permissions: {
    canInvite: boolean;
    canSendMedia: boolean;
    canProposeExpiration: boolean;
  };
  joinedAt: number;
}

export interface GroupChat {
  groupId: string;
  name: string;
  description: string;
  epoch: number;
  epochSecretB64: string;
  members: GroupMember[];
  createdAt: number;
  expiresAt: number | null;
  extensionPolicy: GroupExtensionPolicy;
  pendingExtension?: {
    proposalId: string;
    proposedExpiresAt: number | null;
    proposerSignPubB64: string;
    approvals: Record<string, string>; // memberSignPubB64 -> signatureB64
    createdAt: number;
  } | null;
  muted: boolean;
  defaultMessageTtlMs: number | null;
  sendSeq: number;
  seenMessageIds: string[];
  revoked: boolean;
}

export interface GroupEncryptedPacket {
  groupId: string;
  epoch: number;
  seq: number;
  messageId: string;
  senderSignPubB64: string;
  box: AeadBox;
  signatureB64: string;
}

export function createGroupChat(
  creator: NovaIdentity,
  options: {
    name: string;
    description?: string;
    initialMembers: Array<{
      signPublicKeyB64: string;
      dhPublicKeyB64: string;
      displayName: string;
      fingerprint: string;
    }>;
    expiresAt: number | null;
    extensionPolicy?: GroupExtensionPolicy;
    now?: number;
  }
): GroupChat {
  const now = options.now ?? Date.now();
  const epochSecret = randomBytes(32);

  const creatorMember: GroupMember = {
    signPublicKeyB64: creator.signPublicKeyB64,
    dhPublicKeyB64: creator.dhPublicKeyB64,
    displayName: creator.displayName,
    fingerprint: creator.fingerprint,
    role: 'admin',
    permissions: {
      canInvite: true,
      canSendMedia: true,
      canProposeExpiration: true,
    },
    joinedAt: now,
  };

  const peers: GroupMember[] = options.initialMembers
    .filter((m) => m.signPublicKeyB64 !== creator.signPublicKeyB64)
    .map((m) => ({
      ...m,
      role: 'member' as const,
      permissions: {
        canInvite: false,
        canSendMedia: true,
        canProposeExpiration: true,
      },
      joinedAt: now,
    }));

  const group: GroupChat = {
    groupId: generateRandomId('grp'),
    name: options.name.trim() || 'Private Group',
    description: options.description?.trim() || '',
    epoch: 1,
    epochSecretB64: bytesToBase64(epochSecret),
    members: [creatorMember, ...peers],
    createdAt: now,
    expiresAt: options.expiresAt,
    extensionPolicy: options.extensionPolicy ?? 'majority',
    pendingExtension: null,
    muted: false,
    defaultMessageTtlMs: null,
    sendSeq: 0,
    seenMessageIds: [],
    revoked: false,
  };
  wipeBytes(epochSecret);
  return group;
}

export function isGroupAdmin(group: GroupChat, memberSignPubB64: string): boolean {
  const found = group.members.find((m) => m.signPublicKeyB64 === memberSignPubB64);
  return found?.role === 'admin';
}

/**
 * Rotates the group epoch key on membership changes (add, remove, or exit).
 * Old epoch secrets are replaced so removed members cannot decrypt any future messages.
 */
export function rotateGroupEpoch(
  group: GroupChat,
  updatedMembers: GroupMember[]
): GroupChat {
  const freshEpochSecret = randomBytes(32);
  const next: GroupChat = {
    ...group,
    epoch: group.epoch + 1,
    epochSecretB64: bytesToBase64(freshEpochSecret),
    members: updatedMembers,
    sendSeq: 0,
  };
  wipeBytes(freshEpochSecret);
  return next;
}

export function removeGroupMember(
  group: GroupChat,
  actorSignPubB64: string,
  targetSignPubB64: string
): GroupChat {
  if (!isGroupAdmin(group, actorSignPubB64)) {
    throw new Error('Only group administrators can remove members.');
  }
  if (actorSignPubB64 === targetSignPubB64) {
    throw new Error('Use leaveGroup to exit the group yourself.');
  }
  const remaining = group.members.filter((m) => m.signPublicKeyB64 !== targetSignPubB64);
  if (remaining.length === group.members.length) {
    throw new Error('Member not found in group.');
  }
  return rotateGroupEpoch(group, remaining);
}

export function addGroupMember(
  group: GroupChat,
  actorSignPubB64: string,
  newMember: Omit<GroupMember, 'joinedAt'> & { joinedAt?: number },
  now = Date.now()
): GroupChat {
  const actor = group.members.find((m) => m.signPublicKeyB64 === actorSignPubB64);
  if (!actor || (actor.role !== 'admin' && !actor.permissions.canInvite)) {
    throw new Error('You do not have permission to invite members to this group.');
  }
  if (group.members.some((m) => m.signPublicKeyB64 === newMember.signPublicKeyB64)) {
    throw new Error('Member is already in this group.');
  }
  const updated = [
    ...group.members,
    {
      ...newMember,
      joinedAt: newMember.joinedAt ?? now,
    },
  ];
  return rotateGroupEpoch(group, updated);
}

export function updateMemberPermissions(
  group: GroupChat,
  actorSignPubB64: string,
  targetSignPubB64: string,
  updates: Partial<Pick<GroupMember, 'role' | 'permissions'>>
): GroupChat {
  if (!isGroupAdmin(group, actorSignPubB64)) {
    throw new Error('Only administrators can change member permissions.');
  }
  return {
    ...group,
    members: group.members.map((m) =>
      m.signPublicKeyB64 === targetSignPubB64
        ? {
            ...m,
            role: updates.role ?? m.role,
            permissions: updates.permissions ? { ...m.permissions, ...updates.permissions } : m.permissions,
          }
        : m
    ),
  };
}

function deriveGroupMessageKey(
  epochSecret: Uint8Array,
  groupId: string,
  epoch: number,
  senderSignPubB64: string,
  seq: number,
  messageId: string
): Uint8Array {
  const info = `NOVA-GRP-MSG-v1|${groupId}|${epoch}|${senderSignPubB64}|${seq}|${messageId}`;
  return deriveKeyHkdf(epochSecret, undefined, info, 32);
}

export function encryptGroupMessage(
  group: GroupChat,
  sender: NovaIdentity,
  plaintextPayload: unknown,
  messageId = generateRandomId('gmsg')
): { nextGroup: GroupChat; packet: GroupEncryptedPacket } {
  if (group.revoked) {
    throw new Error('Group has expired or been revoked.');
  }
  const isMember = group.members.some((m) => m.signPublicKeyB64 === sender.signPublicKeyB64);
  if (!isMember) {
    throw new Error('Sender is not an active member of this group.');
  }

  const seq = group.sendSeq + 1;
  const epochSecret = base64ToBytes(group.epochSecretB64);
  const msgKey = deriveGroupMessageKey(
    epochSecret,
    group.groupId,
    group.epoch,
    sender.signPublicKeyB64,
    seq,
    messageId
  );
  wipeBytes(epochSecret);

  const aad = utf8ToBytes(
    canonicalJson({
      groupId: group.groupId,
      epoch: group.epoch,
      seq,
      messageId,
      senderSignPubB64: sender.signPublicKeyB64,
    })
  );
  const plaintext = utf8ToBytes(JSON.stringify(plaintextPayload));
  const box = encryptAead(msgKey, plaintext, aad);
  wipeBytes(msgKey);
  wipeBytes(plaintext);

  const unsignedPacket = {
    groupId: group.groupId,
    epoch: group.epoch,
    seq,
    messageId,
    senderSignPubB64: sender.signPublicKeyB64,
    box,
  };

  const packet: GroupEncryptedPacket = {
    ...unsignedPacket,
    signatureB64: signObject(sender, unsignedPacket),
  };

  return {
    nextGroup: {
      ...group,
      sendSeq: seq,
    },
    packet,
  };
}

export function decryptGroupMessage<T = unknown>(
  group: GroupChat,
  packet: GroupEncryptedPacket
): { nextGroup: GroupChat; payload: T } {
  if (group.revoked) {
    throw new Error('Cannot decrypt: group is expired or revoked.');
  }
  if (packet.groupId !== group.groupId) {
    throw new Error('Group ID mismatch.');
  }
  if (packet.epoch !== group.epoch) {
    throw new Error(`Epoch mismatch: expected ${group.epoch}, received ${packet.epoch}.`);
  }
  if (group.seenMessageIds.includes(packet.messageId)) {
    throw new Error(`Replay detected in group: duplicate messageId ${packet.messageId}`);
  }
  const senderMember = group.members.find((m) => m.signPublicKeyB64 === packet.senderSignPubB64);
  if (!senderMember) {
    throw new Error('Sender is not a current member of this group epoch.');
  }

  const { signatureB64, ...unsignedPacket } = packet;
  if (!verifyObjectSignature(packet.senderSignPubB64, unsignedPacket, signatureB64)) {
    throw new Error('Group message Ed25519 signature verification failed.');
  }

  const epochSecret = base64ToBytes(group.epochSecretB64);
  const msgKey = deriveGroupMessageKey(
    epochSecret,
    group.groupId,
    packet.epoch,
    packet.senderSignPubB64,
    packet.seq,
    packet.messageId
  );
  wipeBytes(epochSecret);

  const aad = utf8ToBytes(
    canonicalJson({
      groupId: packet.groupId,
      epoch: packet.epoch,
      seq: packet.seq,
      messageId: packet.messageId,
      senderSignPubB64: packet.senderSignPubB64,
    })
  );

  const plaintext = decryptAead(msgKey, packet.box, aad);
  wipeBytes(msgKey);

  const payload = JSON.parse(bytesToUtf8(plaintext)) as T;
  wipeBytes(plaintext);

  return {
    nextGroup: {
      ...group,
      seenMessageIds: [...group.seenMessageIds, packet.messageId].slice(-1000),
    },
    payload,
  };
}

export function checkGroupExtensionThresholdMet(group: GroupChat): boolean {
  const pending = group.pendingExtension;
  if (!pending) return false;

  const validApprovers = Object.keys(pending.approvals).filter((pub) =>
    group.members.some((m) => m.signPublicKeyB64 === pub)
  );

  switch (group.extensionPolicy) {
    case 'admin_only':
      return validApprovers.some((pub) => isGroupAdmin(group, pub));
    case 'unanimous':
      return group.members.every((m) => validApprovers.includes(m.signPublicKeyB64));
    case 'majority':
      return validApprovers.length >= Math.floor(group.members.length / 2) + 1;
  }
}
