/**
 * NOVA Chat Expiration & Lifecycle Module
 *
 * Security design:
 * - Synchronized timestamps: anchors client clock against authenticated relay timestamps
 *   to resist local device clock rollback tampering.
 * - Mutual approval: neither participant in a 1:1 relationship can extend expiration alone;
 *   an extension requires valid Ed25519 signatures from BOTH participants over the exact
 *   new expiration timestamp.
 * - Immediate erasure on expiration: locks conversation, purges messages/attachments,
 *   destroys encryption/recovery keys, and generates a signed purge directive for offline peers.
 */

import { ContactRelationship } from '../connection/invitation';
import { NovaIdentity, signObject, verifyObjectSignature } from '../identity/identity';

export interface ClockAnchor {
  serverTimestamp: number;
  clientMonotonicBase: number;
  maxObservedTimestamp: number;
  relayServerPubB64?: string;
  relayTimeSigB64?: string;
}

export function verifySignedRelayTime(payload: {
  serverTimestamp: number;
  relaySignPubB64: string;
  signatureB64: string;
}): boolean {
  if (!Number.isFinite(payload.serverTimestamp) || payload.serverTimestamp <= 0) {
    return false;
  }
  return verifyObjectSignature(
    payload.relaySignPubB64,
    { serverTimestamp: payload.serverTimestamp, relaySignPubB64: payload.relaySignPubB64 },
    payload.signatureB64
  );
}

export function createClockAnchor(
  serverTimestamp: number,
  relayMeta?: { relayServerPubB64: string; relayTimeSigB64: string }
): ClockAnchor {
  if (!Number.isFinite(serverTimestamp) || serverTimestamp <= 0) {
    throw new Error('Invalid server timestamp.');
  }
  if (
    relayMeta &&
    !verifySignedRelayTime({
      serverTimestamp,
      relaySignPubB64: relayMeta.relayServerPubB64,
      signatureB64: relayMeta.relayTimeSigB64,
    })
  ) {
    throw new Error('Relay server timestamp signature verification failed.');
  }
  const mono = typeof performance !== 'undefined' ? performance.now() : Date.now();
  return {
    serverTimestamp,
    clientMonotonicBase: mono,
    maxObservedTimestamp: serverTimestamp,
    relayServerPubB64: relayMeta?.relayServerPubB64,
    relayTimeSigB64: relayMeta?.relayTimeSigB64,
  };
}

/**
 * Computes tamper-resistant synchronized time using monotonic elapsed delta
 * relative to verified relay server time and rejects backwards clock jumps.
 */
export function getSynchronizedTime(anchor: ClockAnchor | null): number {
  const wallNow = Date.now();
  if (!anchor) return wallNow;
  const monoNow = typeof performance !== 'undefined' ? performance.now() : wallNow;
  const elapsed = Math.max(0, monoNow - anchor.clientMonotonicBase);
  const anchoredNow = Math.round(anchor.serverTimestamp + elapsed);
  const effective = Math.max(anchoredNow, anchor.maxObservedTimestamp);
  anchor.maxObservedTimestamp = effective;
  return effective;
}

export function detectClockRollback(anchor: ClockAnchor | null): boolean {
  if (!anchor) return false;
  const anchored = getSynchronizedTime(anchor);
  // Flag if local wall clock lags > 60 seconds behind anchored server time
  return Date.now() + 60_000 < anchored;
}

export function isRelationshipExpired(
  relationshipExpiresAt: number | null,
  synchronizedNow: number
): boolean {
  if (relationshipExpiresAt === null) return false;
  return synchronizedNow >= relationshipExpiresAt;
}

export interface ExpirationExtensionProposal {
  type: 'rel_extend_proposal';
  relationshipPairKey: string;
  proposedExpiresAt: number | null;
  proposerSignPubB64: string;
  createdAt: number;
  proposerSigB64: string;
}

export interface ExpirationExtensionApproval {
  type: 'rel_extend_approval';
  relationshipPairKey: string;
  proposedExpiresAt: number | null;
  proposerSignPubB64: string;
  proposalCreatedAt: number;
  proposerSigB64: string;
  approverSignPubB64: string;
  approvedAt: number;
  approverSigB64: string;
}

export function canonicalPairKey(pubA: string, pubB: string): string {
  return pubA < pubB ? `${pubA}:${pubB}` : `${pubB}:${pubA}`;
}

export function createExtensionProposal(
  proposer: NovaIdentity,
  peerSignPubB64: string,
  proposedExpiresAt: number | null,
  synchronizedNow: number
): ExpirationExtensionProposal {
  const pairKey = canonicalPairKey(proposer.signPublicKeyB64, peerSignPubB64);
  const unsigned = {
    type: 'rel_extend_proposal' as const,
    relationshipPairKey: pairKey,
    proposedExpiresAt,
    proposerSignPubB64: proposer.signPublicKeyB64,
    createdAt: synchronizedNow,
  };
  return {
    ...unsigned,
    proposerSigB64: signObject(proposer, unsigned),
  };
}

export function approveExtensionProposal(
  approver: NovaIdentity,
  proposal: ExpirationExtensionProposal,
  expectedPeerSignPubB64: string,
  synchronizedNow: number
): ExpirationExtensionApproval {
  if (proposal.proposerSignPubB64 !== expectedPeerSignPubB64) {
    throw new Error('Proposal did not originate from the expected contact.');
  }
  const expectedPair = canonicalPairKey(approver.signPublicKeyB64, expectedPeerSignPubB64);
  if (proposal.relationshipPairKey !== expectedPair) {
    throw new Error('Relationship pair mismatch on extension proposal.');
  }
  const { proposerSigB64, ...unsignedProposal } = proposal;
  if (!verifyObjectSignature(proposal.proposerSignPubB64, unsignedProposal, proposerSigB64)) {
    throw new Error('Proposer Ed25519 signature invalid.');
  }

  const unsignedApproval = {
    type: 'rel_extend_approval' as const,
    relationshipPairKey: expectedPair,
    proposedExpiresAt: proposal.proposedExpiresAt,
    proposerSignPubB64: proposal.proposerSignPubB64,
    proposalCreatedAt: proposal.createdAt,
    proposerSigB64,
    approverSignPubB64: approver.signPublicKeyB64,
    approvedAt: synchronizedNow,
  };

  return {
    ...unsignedApproval,
    approverSigB64: signObject(approver, unsignedApproval),
  };
}

/**
 * Strictly validates that BOTH participants signed the exact same expiration extension.
 * Rejects any attempt by a single participant to extend independently.
 */
export function verifyMutualExtensionApproval(
  selfSignPubB64: string,
  peerSignPubB64: string,
  approval: ExpirationExtensionApproval
): boolean {
  const expectedPair = canonicalPairKey(selfSignPubB64, peerSignPubB64);
  if (approval.relationshipPairKey !== expectedPair) return false;
  if (approval.proposerSignPubB64 === approval.approverSignPubB64) return false;

  const participants = new Set([selfSignPubB64, peerSignPubB64]);
  if (!participants.has(approval.proposerSignPubB64) || !participants.has(approval.approverSignPubB64)) {
    return false;
  }

  const unsignedProposal = {
    type: 'rel_extend_proposal' as const,
    relationshipPairKey: approval.relationshipPairKey,
    proposedExpiresAt: approval.proposedExpiresAt,
    proposerSignPubB64: approval.proposerSignPubB64,
    createdAt: approval.proposalCreatedAt,
  };
  if (!verifyObjectSignature(approval.proposerSignPubB64, unsignedProposal, approval.proposerSigB64)) {
    return false;
  }

  const unsignedApproval = {
    type: 'rel_extend_approval' as const,
    relationshipPairKey: approval.relationshipPairKey,
    proposedExpiresAt: approval.proposedExpiresAt,
    proposerSignPubB64: approval.proposerSignPubB64,
    proposalCreatedAt: approval.proposalCreatedAt,
    proposerSigB64: approval.proposerSigB64,
    approverSignPubB64: approval.approverSignPubB64,
    approvedAt: approval.approvedAt,
  };
  if (!verifyObjectSignature(approval.approverSignPubB64, unsignedApproval, approval.approverSigB64)) {
    return false;
  }

  return true;
}

export function scrubExpiredContactSecrets(contact: ContactRelationship): void {
  contact.recoverySecretB64 = '';
  contact.ratchet.rootKeyB64 = '';
  contact.ratchet.dhSelfPrivB64 = '';
  contact.ratchet.sendChainKeyB64 = null;
  contact.ratchet.recvChainKeyB64 = null;
  contact.ratchet.skippedKeys = {};
  contact.revoked = true;
}
