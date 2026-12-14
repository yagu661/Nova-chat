/**
 * Shared Wire Protocol for the NOVA Chat Temporary Encrypted Relay
 *
 * Notice: The relay is strictly a temporary ciphertext router.
 * It NEVER receives plaintext messages, private keys, or invitation secrets.
 * It CAN observe routing metadata (sender public identity, recipient public identity,
 * timestamps, and ciphertext sizes), which is disclosed transparently to users.
 */

import {
  InvitationCommitment,
  JoinAcceptAckPayload,
  JoinHandshakePayload,
} from '../connection/invitation';

export type RelayEnvelopeKind =
  | 'ratchet_msg'
  | 'group_msg'
  | 'call_signal'
  | 'purge_notice';

export interface RelayEnvelope {
  id: string;
  toSignPubB64: string;
  fromSignPubB64: string;
  kind: RelayEnvelopeKind;
  ciphertextPayload: unknown; // Encrypted RatchetPacket / GroupEncryptedPacket / E2EE-wrapped signal
  createdAt: number;
  expiresAt: number;
  signatureB64: string;
}

export interface RelayAckRequest {
  envelopeIds: string[];
  recipientSignPubB64: string;
  timestamp: number;
  nonce?: string;
  signatureB64: string;
}

export interface RelayPurgeRequest {
  fromSignPubB64: string;
  toSignPubB64: string;
  timestamp: number;
  nonce?: string;
  signatureB64: string;
}

export interface RelayAckPollRequest {
  joinerSignPubB64: string;
  timestamp: number;
  nonce: string;
  signatureB64: string;
}

export type ServerToClientWsMessage =
  | {
      type: 'challenge';
      nonce: string;
      serverTimestamp: number;
      relaySignPubB64: string;
      timeSignatureB64: string;
    }
  | {
      type: 'authenticated';
      signPubB64: string;
      serverTimestamp: number;
    }
  | {
      type: 'envelope';
      envelope: RelayEnvelope;
    }
  | {
      type: 'invite_join_request';
      joinPayload: JoinHandshakePayload;
    }
  | {
      type: 'invite_join_ack';
      ackPayload: JoinAcceptAckPayload;
    }
  | {
      type: 'delivery_confirmed';
      envelopeId: string;
      deliveredAt: number;
    }
  | {
      type: 'error';
      message: string;
    };

export type ClientToServerWsMessage =
  | {
      type: 'auth';
      signPubB64: string;
      nonce: string;
      timestamp: number;
      signatureB64: string;
    }
  | {
      type: 'send_envelope';
      envelope: RelayEnvelope;
    }
  | {
      type: 'ack_envelopes';
      ack: RelayAckRequest;
    }
  | {
      type: 'ping';
    };

export interface SignedTimeResponse {
  serverTimestamp: number;
  relaySignPubB64: string;
  signatureB64: string;
}

export interface RelayInviteBundle {
  commitment: InvitationCommitment;
}
