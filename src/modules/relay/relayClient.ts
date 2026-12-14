/**
 * NOVA Chat Browser Relay Client
 *
 * Manages authenticated WebSocket connectivity, offline retry buffer,
 * duplicate envelope filtering, authenticated delivery receipts, and
 * signed time anchoring.
 */

import { generateRandomId } from '../crypto/primitives';
import { verifySignedRelayTime } from '../expiration/expiration';
import { NovaIdentity, signObject } from '../identity/identity';
import {
  InvitationCommitment,
  JoinAcceptAckPayload,
  JoinHandshakePayload,
} from '../connection/invitation';
import {
  RelayAckPollRequest,
  RelayAckRequest,
  RelayEnvelope,
  RelayEnvelopeKind,
  RelayPurgeRequest,
  ServerToClientWsMessage,
  SignedTimeResponse,
} from './relayProtocol';

export interface RelayClientHandlers {
  onStatusChange: (status: 'disconnected' | 'connecting' | 'authenticated') => void;
  onServerTime: (
    serverTimestamp: number,
    relayMeta?: { relayServerPubB64: string; relayTimeSigB64: string }
  ) => void;
  onEnvelope: (envelope: RelayEnvelope) => void;
  onJoinRequest: (joinPayload: JoinHandshakePayload) => void;
  onJoinAck: (ackPayload: JoinAcceptAckPayload) => void;
  onDeliveryConfirmed: (envelopeId: string, deliveredAt: number) => void;
  onError: (msg: string) => void;
}

export class NovaRelayClient {
  private ws: WebSocket | null = null;
  private identity: NovaIdentity | null = null;
  private handlers: RelayClientHandlers;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private pingTimer: ReturnType<typeof setInterval> | null = null;
  private pendingOutbox: RelayEnvelope[] = [];
  private processedIds = new Set<string>();
  private pinnedRelayPubB64: string | null = null;
  private disposed = false;

  constructor(handlers: RelayClientHandlers) {
    this.handlers = handlers;
  }

  connect(identity: NovaIdentity): void {
    this.identity = identity;
    this.disposed = false;
    this.openSocket();
  }

  disconnect(): void {
    this.disposed = true;
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    if (this.pingTimer) clearInterval(this.pingTimer);
    if (this.ws) {
      this.ws.close();
      this.ws = null;
    }
    this.handlers.onStatusChange('disconnected');
  }

  private openSocket(): void {
    if (this.disposed || !this.identity || typeof window === 'undefined') return;
    if (this.ws && (this.ws.readyState === WebSocket.OPEN || this.ws.readyState === WebSocket.CONNECTING)) {
      return;
    }

    this.handlers.onStatusChange('connecting');
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${protocol}//${window.location.host}/ws`;
    const ws = new WebSocket(wsUrl);
    this.ws = ws;

    ws.onmessage = (event) => {
      try {
        const msg = JSON.parse(String(event.data)) as ServerToClientWsMessage;
        this.handleServerMessage(msg);
      } catch {
        // Ignore malformed frames
      }
    };

    ws.onclose = () => {
      if (this.pingTimer) clearInterval(this.pingTimer);
      this.handlers.onStatusChange('disconnected');
      if (!this.disposed) {
        this.reconnectTimer = setTimeout(() => this.openSocket(), 2500);
      }
    };

    ws.onerror = () => {
      // Handled via onclose reconnect
    };
  }

  private handleServerMessage(msg: ServerToClientWsMessage): void {
    if (!this.identity) return;

    switch (msg.type) {
      case 'challenge': {
        if (
          !verifySignedRelayTime({
            serverTimestamp: msg.serverTimestamp,
            relaySignPubB64: msg.relaySignPubB64,
            signatureB64: msg.timeSignatureB64,
          })
        ) {
          this.handlers.onError('Relay challenge timestamp signature invalid — closing connection');
          this.ws?.close();
          return;
        }
        if (this.pinnedRelayPubB64 && this.pinnedRelayPubB64 !== msg.relaySignPubB64) {
          this.handlers.onError('Relay signing key changed unexpectedly during session');
        }
        this.pinnedRelayPubB64 = msg.relaySignPubB64;
        this.handlers.onServerTime(msg.serverTimestamp, {
          relayServerPubB64: msg.relaySignPubB64,
          relayTimeSigB64: msg.timeSignatureB64,
        });
        const timestamp = Date.now();
        const sig = signObject(this.identity, {
          nonce: msg.nonce,
          signPubB64: this.identity.signPublicKeyB64,
          timestamp,
        });
        this.ws?.send(
          JSON.stringify({
            type: 'auth',
            signPubB64: this.identity.signPublicKeyB64,
            nonce: msg.nonce,
            timestamp,
            signatureB64: sig,
          })
        );
        break;
      }
      case 'authenticated': {
        this.handlers.onStatusChange('authenticated');
        if (this.pingTimer) clearInterval(this.pingTimer);
        this.pingTimer = setInterval(() => {
          if (this.ws?.readyState === WebSocket.OPEN) {
            this.ws.send(JSON.stringify({ type: 'ping' }));
          }
        }, 20_000);
        this.flushOutbox();
        break;
      }
      case 'envelope': {
        if (this.processedIds.has(msg.envelope.id)) {
          // Still send ACK so relay clears duplicate copy
          this.ackEnvelopes([msg.envelope.id]);
          return;
        }
        this.processedIds.add(msg.envelope.id);
        if (this.processedIds.size > 2000) {
          const first = this.processedIds.values().next().value;
          if (first) this.processedIds.delete(first);
        }
        this.handlers.onEnvelope(msg.envelope);
        this.ackEnvelopes([msg.envelope.id]);
        break;
      }
      case 'invite_join_request':
        this.handlers.onJoinRequest(msg.joinPayload);
        break;
      case 'invite_join_ack':
        this.handlers.onJoinAck(msg.ackPayload);
        break;
      case 'delivery_confirmed':
        this.handlers.onDeliveryConfirmed(msg.envelopeId, msg.deliveredAt);
        break;
      case 'error':
        this.handlers.onError(msg.message);
        break;
    }
  }

  buildAndSendEnvelope(
    toSignPubB64: string,
    kind: RelayEnvelopeKind,
    ciphertextPayload: unknown,
    ttlMs = 7 * 24 * 60 * 60 * 1000,
    now = Date.now()
  ): RelayEnvelope {
    if (!this.identity) {
      throw new Error('Identity not initialized');
    }
    const unsigned = {
      id: generateRandomId('env'),
      toSignPubB64,
      fromSignPubB64: this.identity.signPublicKeyB64,
      kind,
      ciphertextPayload,
      createdAt: now,
      expiresAt: now + ttlMs,
    };
    const envelope: RelayEnvelope = {
      ...unsigned,
      signatureB64: signObject(this.identity, unsigned),
    };

    if (this.ws?.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify({ type: 'send_envelope', envelope }));
    } else {
      this.pendingOutbox.push(envelope);
      // Also attempt HTTP relay fallback immediately
      void this.sendViaHttp(envelope);
    }
    return envelope;
  }

  private async sendViaHttp(envelope: RelayEnvelope): Promise<void> {
    try {
      const res = await fetch('/api/relay/send', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(envelope),
      });
      if (res.ok) {
        this.pendingOutbox = this.pendingOutbox.filter((e) => e.id !== envelope.id);
      }
    } catch {
      // Retain in pendingOutbox for retry on reconnect
    }
  }

  private flushOutbox(): void {
    if (this.ws?.readyState !== WebSocket.OPEN) return;
    while (this.pendingOutbox.length > 0) {
      const env = this.pendingOutbox.shift();
      if (env) {
        this.ws.send(JSON.stringify({ type: 'send_envelope', envelope: env }));
      }
    }
  }

  ackEnvelopes(envelopeIds: string[]): void {
    if (!this.identity || envelopeIds.length === 0) return;
    const unsigned = {
      envelopeIds,
      recipientSignPubB64: this.identity.signPublicKeyB64,
      timestamp: Date.now(),
      nonce: generateRandomId('ack'),
    };
    const ack: RelayAckRequest = {
      ...unsigned,
      signatureB64: signObject(this.identity, unsigned),
    };
    if (this.ws?.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify({ type: 'ack_envelopes', ack }));
    } else {
      void fetch('/api/relay/ack', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(ack),
      }).catch(() => {});
    }
  }

  async syncServerTime(): Promise<SignedTimeResponse> {
    const res = await fetch('/api/time');
    if (!res.ok) throw new Error('Failed to fetch relay time anchor');
    const data = (await res.json()) as SignedTimeResponse;
    if (!verifySignedRelayTime(data)) {
      throw new Error('Relay time response Ed25519 signature verification failed');
    }
    this.pinnedRelayPubB64 = data.relaySignPubB64;
    this.handlers.onServerTime(data.serverTimestamp, {
      relayServerPubB64: data.relaySignPubB64,
      relayTimeSigB64: data.signatureB64,
    });
    return data;
  }

  async publishInvitation(commitment: InvitationCommitment): Promise<void> {
    const res = await fetch('/api/invitations', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(commitment),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ error: 'Failed to publish invitation' }));
      throw new Error(err.error || 'Failed to publish invitation');
    }
  }

  async fetchInvitation(inviteId: string): Promise<InvitationCommitment> {
    const res = await fetch(`/api/invitations/${encodeURIComponent(inviteId)}`);
    if (!res.ok) {
      const err = await res.json().catch(() => ({ error: 'Invitation not found or expired' }));
      throw new Error(err.error || 'Invitation not found or expired');
    }
    const data = (await res.json()) as { commitment: InvitationCommitment };
    return data.commitment;
  }

  async submitJoinRequest(inviteId: string, joinPayload: JoinHandshakePayload): Promise<void> {
    const res = await fetch(`/api/invitations/${encodeURIComponent(inviteId)}/join`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(joinPayload),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ error: 'Failed to send join request' }));
      throw new Error(err.error || 'Failed to send join request');
    }
  }

  async pollPendingJoins(inviteIds: string[]): Promise<JoinHandshakePayload[]> {
    if (!this.identity || inviteIds.length === 0) return [];
    const timestamp = Date.now();
    const nonce = generateRandomId('pj');
    const payload = {
      creatorSignPubB64: this.identity.signPublicKeyB64,
      inviteIds,
      timestamp,
      nonce,
    };
    const res = await fetch('/api/invitations/pending-joins', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ...payload,
        signatureB64: signObject(this.identity, payload),
      }),
    });
    if (!res.ok) return [];
    const data = (await res.json()) as { joins: JoinHandshakePayload[] };
    return data.joins;
  }

  async sendJoinAck(inviteId: string, ackPayload: JoinAcceptAckPayload, joinerSignPubB64: string): Promise<void> {
    const res = await fetch(`/api/invitations/${encodeURIComponent(inviteId)}/ack`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ackPayload, joinerSignPubB64 }),
    });
    if (!res.ok) {
      throw new Error('Failed to send join acknowledgement');
    }
  }

  async pollJoinAck(inviteId: string, joinNonce: string): Promise<JoinAcceptAckPayload | null> {
    if (!this.identity) return null;
    const timestamp = Date.now();
    const nonce = generateRandomId('ap');
    const unsigned: {
      action: 'ack_poll';
      inviteId: string;
      joinNonce: string;
      joinerSignPubB64: string;
      timestamp: number;
      nonce: string;
    } = {
      action: 'ack_poll',
      inviteId,
      joinNonce,
      joinerSignPubB64: this.identity.signPublicKeyB64,
      timestamp,
      nonce,
    };
    const reqBody: RelayAckPollRequest = {
      joinerSignPubB64: this.identity.signPublicKeyB64,
      timestamp,
      nonce,
      signatureB64: signObject(this.identity, unsigned),
    };
    const res = await fetch(
      `/api/invitations/${encodeURIComponent(inviteId)}/ack/${encodeURIComponent(joinNonce)}/poll`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(reqBody),
      }
    );
    if (!res.ok) return null;
    const data = (await res.json()) as { ackPayload: JoinAcceptAckPayload };
    return data.ackPayload;
  }

  async purgeRelayPair(peerSignPubB64: string): Promise<void> {
    if (!this.identity) return;
    const unsigned = {
      fromSignPubB64: this.identity.signPublicKeyB64,
      toSignPubB64: peerSignPubB64,
      timestamp: Date.now(),
      nonce: generateRandomId('prg'),
    };
    const reqBody: RelayPurgeRequest = {
      ...unsigned,
      signatureB64: signObject(this.identity, unsigned),
    };
    await fetch('/api/relay/purge', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(reqBody),
    }).catch(() => {});
  }

  async reportIdentity(targetSignPubB64: string, category: string): Promise<void> {
    if (!this.identity) return;
    const payload = {
      reporterSignPubB64: this.identity.signPublicKeyB64,
      targetSignPubB64,
      category,
      timestamp: Date.now(),
      nonce: generateRandomId('rpt'),
    };
    await fetch('/api/report', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ...payload,
        signatureB64: signObject(this.identity, payload),
      }),
    });
  }
}
