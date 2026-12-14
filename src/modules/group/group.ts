/**
 * NOVA Chat Group Encryption Module (Epoch + Per-Sender Forward-Ratcheted Group Keys)
 *
 * Security design & scope:
 * - Each group has a monotonic `epoch` and per-member forward-ratcheted sender chains derived
 *   from the epoch seed; old sender chain keys and message keys are overwritten/wiped after use
 *   (intra-epoch forward secrecy per sender) while monotonic sender sequences block replay.
 * - Per-message AEAD uses XChaCha20-Poly1305 + Ed25519 sender signature over ciphertext & header.
 * - Membership changes increment `epoch` with a fresh 32-byte epoch seed distributed over pairwise
 *   E2EE 1:1 channels ONLY to remaining members (excluding removed/exited peers).
 * - Architectural limitation: This custom epoch + pairwise distribution design is NOT equivalent to
 *   MLS (RFC 9420 TreeKEM). It lacks O(log N) TreeKEM post-compromise isolation and automated
 *   Delivery Service commit linearization when multiple admins edit membership concurrently.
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
  senderChainKeys?: Record<string, string>; // memberSignPubB64 -> forward-ratcheted 32-byte chain key
  senderSeqs?: Record<string, number>; // memberSignPubB64 -> highest consumed seq in current epoch
  skippedSenderKeys?: Record<string, string>; // `${senderSignPubB64}:${seq}` -> 32-byte msg key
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
    ...initEpochSenderChains(epochSecret, options.name ? undefined : undefined),
    seenMessageIds: [],
    revoked: false,
  };
  const groupId = group.groupId;
  const chains = deriveEpochSenderChains(epochSecret, groupId, 1, group.members);
  group.senderChainKeys = chains.senderChainKeys;
  group.senderSeqs = chains.senderSeqs;
  group.skippedSenderKeys = {};
  wipeBytes(epochSecret);
  return group;
}

const MAX_GROUP_SKIP = 100;

function initEpochSenderChains(_epochSecret: Uint8Array, _unused?: unknown): {
  senderChainKeys: Record<string, string>;
  senderSeqs: Record<string, number>;
  skippedSenderKeys: Record<string, string>;
} {
  return { senderChainKeys: {}, senderSeqs: {}, skippedSenderKeys: {} };
}

function deriveInitialSenderChain(
  epochSecret: Uint8Array,
  groupId: string,
  epoch: number,
  memberSignPubB64: string
): Uint8Array {
  return deriveKeyHkdf(
    epochSecret,
    undefined,
    `NOVA-GRP-SENDER-INIT-v2|${groupId}|${epoch}|${memberSignPubB64}`,
    32
  );
}

function deriveEpochSenderChains(
  epochSecret: Uint8Array,
  groupId: string,
  epoch: number,
  members: GroupMember[]
): {
  senderChainKeys: Record<string, string>;
  senderSeqs: Record<string, number>;
  skippedSenderKeys: Record<string, string>;
} {
  const senderChainKeys: Record<string, string> = {};
  const senderSeqs: Record<string, number> = {};
  for (const m of members) {
    const chain = deriveInitialSenderChain(epochSecret, groupId, epoch, m.signPublicKeyB64);
    senderChainKeys[m.signPublicKeyB64] = bytesToBase64(chain);
    senderSeqs[m.signPublicKeyB64] = 0;
    wipeBytes(chain);
  }
  return { senderChainKeys, senderSeqs, skippedSenderKeys: {} };
}

function stepGroupSenderChain(
  chainKey: Uint8Array,
  groupId: string,
  epoch: number,
  senderSignPubB64: string
): { nextChain: Uint8Array; msgKey: Uint8Array } {
  const nextChain = deriveKeyHkdf(
    chainKey,
    undefined,
    `NOVA-GRP-CHAIN-STEP-v2|${groupId}|${epoch}|${senderSignPubB64}`,
    32
  );
  const msgKey = deriveKeyHkdf(
    chainKey,
    undefined,
    `NOVA-GRP-MSG-KEY-v2|${groupId}|${epoch}|${senderSignPubB64}`,
    32
  );
  return { nextChain, msgKey };
}

export function isGroupAdmin(group: GroupChat, memberSignPubB64: string): boolean {
  const found = group.members.find((m) => m.signPublicKeyB64 === memberSignPubB64);
  return found?.role === 'admin';
}

/**
 * Rotates the group epoch key and re-initializes per-sender forward-ratcheted chains
 * ONLY for remaining members so removed members cannot decrypt any future epoch traffic.
 */
export function rotateGroupEpoch(
  group: GroupChat,
  updatedMembers: GroupMember[]
): GroupChat {
  const freshEpochSecret = randomBytes(32);
  const nextEpoch = group.epoch + 1;
  const chains = deriveEpochSenderChains(freshEpochSecret, group.groupId, nextEpoch, updatedMembers);
  const next: GroupChat = {
    ...group,
    epoch: nextEpoch,
    epochSecretB64: bytesToBase64(freshEpochSecret),
    members: updatedMembers,
    sendSeq: 0,
    ...chains,
    seenMessageIds: [],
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

function getSeedChainForSender(group: GroupChat, senderSignPubB64: string): Uint8Array {
  const existingB64 = group.senderChainKeys?.[senderSignPubB64];
  if (existingB64) {
    const existing = base64ToBytes(existingB64);
    if (existing.length !== 32) {
      throw new Error('Corrupted sender chain key length.');
    }
    return existing;
  }
  const epochSecret = base64ToBytes(group.epochSecretB64);
  if (epochSecret.length !== 32) {
    throw new Error('Corrupted group epoch key length.');
  }
  const derived = deriveInitialSenderChain(epochSecret, group.groupId, group.epoch, senderSignPubB64);
  wipeBytes(epochSecret);
  return derived;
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
  const curChain = getSeedChainForSender(group, sender.signPublicKeyB64);
  const { nextChain, msgKey } = stepGroupSenderChain(
    curChain,
    group.groupId,
    group.epoch,
    sender.signPublicKeyB64
  );
  wipeBytes(curChain);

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
  let box: AeadBox;
  try {
    box = encryptAead(msgKey, plaintext, aad);
  } finally {
    wipeBytes(msgKey);
    wipeBytes(plaintext);
  }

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

  const nextChainB64 = bytesToBase64(nextChain);
  wipeBytes(nextChain);

  return {
    nextGroup: {
      ...group,
      sendSeq: seq,
      senderChainKeys: {
        ...(group.senderChainKeys ?? {}),
        [sender.signPublicKeyB64]: nextChainB64,
      },
      senderSeqs: {
        ...(group.senderSeqs ?? {}),
        [sender.signPublicKeyB64]: seq,
      },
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
  if (!Number.isSafeInteger(packet.epoch) || packet.epoch < 1 || packet.epoch !== group.epoch) {
    throw new Error(`Epoch mismatch: expected ${group.epoch}, received ${packet.epoch}.`);
  }
  if (!Number.isSafeInteger(packet.seq) || packet.seq < 1) {
    throw new Error('Invalid group message sequence number.');
  }
  if (typeof packet.messageId !== 'string' || !packet.messageId || packet.messageId.length > 128) {
    throw new Error('Invalid group message ID.');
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

  const aad = utf8ToBytes(
    canonicalJson({
      groupId: packet.groupId,
      epoch: packet.epoch,
      seq: packet.seq,
      messageId: packet.messageId,
      senderSignPubB64: packet.senderSignPubB64,
    })
  );

  const skipKey = `${packet.senderSignPubB64}:${packet.seq}`;
  const skippedMap = { ...(group.skippedSenderKeys ?? {}) };
  if (skippedMap[skipKey]) {
    const msgKey = base64ToBytes(skippedMap[skipKey]);
    let plaintext: Uint8Array;
    try {
      plaintext = decryptAead(msgKey, packet.box, aad);
    } finally {
      wipeBytes(msgKey);
    }
    const payload = JSON.parse(bytesToUtf8(plaintext)) as T;
    wipeBytes(plaintext);
    delete skippedMap[skipKey];
    return {
      nextGroup: {
        ...group,
        skippedSenderKeys: skippedMap,
        seenMessageIds: [...group.seenMessageIds, packet.messageId].slice(-1000),
      },
      payload,
    };
  }

  const currentSenderSeq = group.senderSeqs?.[packet.senderSignPubB64] ?? 0;
  if (packet.seq <= currentSenderSeq) {
    throw new Error(
      `Replay detected in group: sender seq ${packet.seq} already consumed (current=${currentSenderSeq}).`
    );
  }
  if (packet.seq - currentSenderSeq > MAX_GROUP_SKIP) {
    throw new Error('Too many skipped group messages from sender.');
  }

  let curChain = getSeedChainForSender(group, packet.senderSignPubB64);
  let curSeq = currentSenderSeq;
  let targetMsgKey: Uint8Array | null = null;

  while (curSeq < packet.seq) {
    const stepped = stepGroupSenderChain(
      curChain,
      group.groupId,
      packet.epoch,
      packet.senderSignPubB64
    );
    wipeBytes(curChain);
    curChain = stepped.nextChain;
    curSeq += 1;
    if (curSeq < packet.seq) {
      skippedMap[`${packet.senderSignPubB64}:${curSeq}`] = bytesToBase64(stepped.msgKey);
      wipeBytes(stepped.msgKey);
    } else {
      targetMsgKey = stepped.msgKey;
    }
  }

  const skippedKeysList = Object.keys(skippedMap);
  if (skippedKeysList.length > MAX_GROUP_SKIP * 4) {
    const excess = skippedKeysList.length - MAX_GROUP_SKIP * 4;
    for (let i = 0; i < excess; i++) {
      delete skippedMap[skippedKeysList[i]];
    }
  }

  if (!targetMsgKey) {
    wipeBytes(curChain);
    throw new Error('Failed to derive group message key.');
  }

  let plaintext: Uint8Array;
  try {
    plaintext = decryptAead(targetMsgKey, packet.box, aad);
  } catch (err) {
    wipeBytes(curChain);
    throw err;
  } finally {
    wipeBytes(targetMsgKey);
  }

  const payload = JSON.parse(bytesToUtf8(plaintext)) as T;
  wipeBytes(plaintext);

  const nextChainB64 = bytesToBase64(curChain);
  wipeBytes(curChain);

  return {
    nextGroup: {
      ...group,
      senderChainKeys: {
        ...(group.senderChainKeys ?? {}),
        [packet.senderSignPubB64]: nextChainB64,
      },
      senderSeqs: {
        ...(group.senderSeqs ?? {}),
        [packet.senderSignPubB64]: packet.seq,
      },
      skippedSenderKeys: skippedMap,
      seenMessageIds: [...group.seenMessageIds, packet.messageId].slice(-1000),
    },
    payload,
  };
}

export function verifyGroupExtensionApprovals(group: GroupChat): string[] {
  const pending = group.pendingExtension;
  if (!pending) return [];

  const memberSet = new Set(group.members.map((m) => m.signPublicKeyB64));
  const verified: string[] = [];

  for (const [pub, sigB64] of Object.entries(pending.approvals)) {
    if (!memberSet.has(pub) || typeof sigB64 !== 'string' || !sigB64) continue;
    const unsignedVote = {
      groupId: group.groupId,
      proposalId: pending.proposalId,
      proposedExpiresAt: pending.proposedExpiresAt,
      voterSignPubB64: pub,
    };
    if (verifyObjectSignature(pub, unsignedVote, sigB64)) {
      verified.push(pub);
    }
  }
  return verified;
}

export function checkGroupExtensionThresholdMet(group: GroupChat): boolean {
  const pending = group.pendingExtension;
  if (!pending) return false;

  const validApprovers = verifyGroupExtensionApprovals(group);

  switch (group.extensionPolicy) {
    case 'admin_only':
      return validApprovers.some((pub) => isGroupAdmin(group, pub));
    case 'unanimous':
      return group.members.length > 0 && group.members.every((m) => validApprovers.includes(m.signPublicKeyB64));
    case 'majority':
      return validApprovers.length >= Math.floor(group.members.length / 2) + 1;
  }
}

export function validateIncomingGroupSync(params: {
  existing: GroupChat | undefined;
  incoming: GroupChat;
  senderSignPubB64: string;
  selfSignPubB64: string;
  reason: string;
}): { accepted: boolean; sanitizedGroup?: GroupChat; reason?: string } {
  const { existing, incoming, senderSignPubB64, selfSignPubB64, reason } = params;
  if (!incoming || typeof incoming.groupId !== 'string' || !incoming.groupId) {
    return { accepted: false, reason: 'Invalid group payload' };
  }
  if (!Number.isSafeInteger(incoming.epoch) || incoming.epoch < 1) {
    return { accepted: false, reason: 'Invalid group epoch' };
  }
  if (!Array.isArray(incoming.members) || incoming.members.length === 0 || incoming.members.length > 100) {
    return { accepted: false, reason: 'Invalid group membership list' };
  }
  const memberKeySet = new Set<string>();
  for (const member of incoming.members) {
    if (!member || typeof member.signPublicKeyB64 !== 'string' || typeof member.dhPublicKeyB64 !== 'string') {
      return { accepted: false, reason: 'Malformed group member entry' };
    }
    if (memberKeySet.has(member.signPublicKeyB64)) {
      return { accepted: false, reason: 'Duplicate member public key in group list' };
    }
    try {
      if (base64ToBytes(member.signPublicKeyB64).length !== 32 || base64ToBytes(member.dhPublicKeyB64).length !== 32) {
        return { accepted: false, reason: 'Invalid member public key length' };
      }
    } catch {
      return { accepted: false, reason: 'Malformed member public key encoding' };
    }
    memberKeySet.add(member.signPublicKeyB64);
  }

  // Validate epochSecret length unless revoked
  let parsedEpochSecret: Uint8Array | null = null;
  if (!incoming.revoked) {
    try {
      parsedEpochSecret = base64ToBytes(incoming.epochSecretB64);
      if (parsedEpochSecret.length !== 32) {
        return { accepted: false, reason: 'Invalid epoch key length' };
      }
    } catch {
      return { accepted: false, reason: 'Malformed epoch key' };
    }
  }

  if (!existing) {
    if (reason !== 'invite') {
      if (parsedEpochSecret) wipeBytes(parsedEpochSecret);
      return { accepted: false, reason: 'Rejecting unsolicited non-invite group creation' };
    }
    if (!incoming.members.some((m) => m.signPublicKeyB64 === senderSignPubB64)) {
      if (parsedEpochSecret) wipeBytes(parsedEpochSecret);
      return { accepted: false, reason: 'Sender is not in incoming group members' };
    }
    if (!incoming.members.some((m) => m.signPublicKeyB64 === selfSignPubB64)) {
      if (parsedEpochSecret) wipeBytes(parsedEpochSecret);
      return { accepted: false, reason: 'Self not included in group invitation' };
    }
    const senderMember = incoming.members.find((m) => m.signPublicKeyB64 === senderSignPubB64);
    if (!senderMember || (senderMember.role !== 'admin' && !senderMember.permissions?.canInvite)) {
      if (parsedEpochSecret) wipeBytes(parsedEpochSecret);
      return { accepted: false, reason: 'Sender lacks invite privilege' };
    }
    const chains = parsedEpochSecret
      ? deriveEpochSenderChains(parsedEpochSecret, incoming.groupId, incoming.epoch, incoming.members)
      : initEpochSenderChains(new Uint8Array(32));
    if (parsedEpochSecret) wipeBytes(parsedEpochSecret);
    return {
      accepted: true,
      sanitizedGroup: {
        ...incoming,
        sendSeq: 0,
        ...chains,
        seenMessageIds: [],
        pendingExtension: null,
      },
    };
  }

  if (existing.revoked) {
    if (parsedEpochSecret) wipeBytes(parsedEpochSecret);
    return { accepted: false, reason: 'Local group is revoked' };
  }

  if (reason === 'epoch_rotate') {
    // Membership or key rotation strictly requires higher epoch & authorized actor in CURRENT group state
    if (incoming.epoch <= existing.epoch) {
      if (parsedEpochSecret) wipeBytes(parsedEpochSecret);
      return { accepted: false, reason: 'Stale or replay epoch_rotate rejected' };
    }
    const senderInExisting = existing.members.find((m) => m.signPublicKeyB64 === senderSignPubB64);
    if (!senderInExisting) {
      if (parsedEpochSecret) wipeBytes(parsedEpochSecret);
      return { accepted: false, reason: 'Sender not a member of current epoch' };
    }
    const existingSet = new Set(existing.members.map((m) => m.signPublicKeyB64));
    const incomingSet = new Set(incoming.members.map((m) => m.signPublicKeyB64));
    const removedAny = existing.members.some((m) => !incomingSet.has(m.signPublicKeyB64));
    const addedAny = incoming.members.some((m) => !existingSet.has(m.signPublicKeyB64));

    if (removedAny) {
      // Only a self-exit (only sender left) or an existing admin can remove members
      const removedOthers = existing.members.some(
        (m) => m.signPublicKeyB64 !== senderSignPubB64 && !incomingSet.has(m.signPublicKeyB64)
      );
      if (removedOthers && senderInExisting.role !== 'admin') {
        if (parsedEpochSecret) wipeBytes(parsedEpochSecret);
        return { accepted: false, reason: 'Non-admin attempted member removal' };
      }
    }
    if (addedAny && senderInExisting.role !== 'admin' && !senderInExisting.permissions?.canInvite) {
      if (parsedEpochSecret) wipeBytes(parsedEpochSecret);
      return { accepted: false, reason: 'Unauthorized member addition' };
    }
    // Check role escalations only allowed by admin
    for (const nextMember of incoming.members) {
      const prevMember = existing.members.find((m) => m.signPublicKeyB64 === nextMember.signPublicKeyB64);
      if (
        prevMember &&
        (prevMember.role !== nextMember.role ||
          JSON.stringify(prevMember.permissions) !== JSON.stringify(nextMember.permissions)) &&
        senderInExisting.role !== 'admin'
      ) {
        if (parsedEpochSecret) wipeBytes(parsedEpochSecret);
        return { accepted: false, reason: 'Non-admin attempted permission escalation' };
      }
    }

    const stillMember = incoming.members.some((m) => m.signPublicKeyB64 === selfSignPubB64);
    const chains =
      stillMember && parsedEpochSecret
        ? deriveEpochSenderChains(parsedEpochSecret, existing.groupId, incoming.epoch, incoming.members)
        : initEpochSenderChains(new Uint8Array(32));
    if (parsedEpochSecret) wipeBytes(parsedEpochSecret);
    return {
      accepted: true,
      sanitizedGroup: {
        ...existing,
        epoch: incoming.epoch,
        epochSecretB64: stillMember ? incoming.epochSecretB64 : '',
        members: incoming.members,
        revoked: stillMember ? existing.revoked : true,
        sendSeq: 0,
        ...chains,
        seenMessageIds: [],
      },
    };
  }

  if (parsedEpochSecret) wipeBytes(parsedEpochSecret);
  if (!incoming.members.some((m) => m.signPublicKeyB64 === senderSignPubB64)) {
    return { accepted: false, reason: 'Sender is not in group members' };
  }

  if (reason === 'extension_vote') {
    const senderInExisting = existing.members.find((m) => m.signPublicKeyB64 === senderSignPubB64);
    if (!senderInExisting) {
      return { accepted: false, reason: 'Non-member cannot vote on group extension' };
    }
    // Verify extension approvals cryptographically against existing members
    const candidate: GroupChat = {
      ...existing,
      pendingExtension: incoming.pendingExtension ?? null,
    };
    const validVotes = verifyGroupExtensionApprovals(candidate);
    if (candidate.pendingExtension) {
      if (
        candidate.pendingExtension.proposerSignPubB64 !== existing.pendingExtension?.proposerSignPubB64 &&
        !senderInExisting.permissions?.canProposeExpiration &&
        senderInExisting.role !== 'admin'
      ) {
        return { accepted: false, reason: 'Sender lacks permission to propose group expiration extension' };
      }
      const filteredApprovals: Record<string, string> = {};
      for (const pub of validVotes) {
        filteredApprovals[pub] = candidate.pendingExtension.approvals[pub];
      }
      candidate.pendingExtension = {
        ...candidate.pendingExtension,
        approvals: filteredApprovals,
      };
    }
    if (checkGroupExtensionThresholdMet(candidate)) {
      return {
        accepted: true,
        sanitizedGroup: {
          ...candidate,
          expiresAt: candidate.pendingExtension?.proposedExpiresAt ?? candidate.expiresAt,
          pendingExtension: null,
        },
      };
    }
    return {
      accepted: true,
      sanitizedGroup: candidate,
    };
  }

  return { accepted: false, reason: `Unsupported group sync reason: ${reason}` };
}
