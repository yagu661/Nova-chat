/**
 * NOVA Chat Temporary Encrypted Relay & Web Server
 *
 * Architecture & Privacy Boundaries:
 * - Runs Express + WebSocket (`ws`) + Vite middleware (dev) / static dist (prod) on port 3000.
 * - Stores ZERO plaintext messages, ZERO private keys, ZERO invitation secrets, and ZERO
 *   permanent message databases.
 * - All queued ciphertext envelopes are held strictly in volatile memory with automatic TTL
 *   expiration and immediate deletion upon authenticated recipient delivery ACK.
 * - Authenticates peers via Ed25519 challenge-response signatures.
 */

import express from 'express';
import http from 'http';
import path from 'path';
import fs from 'fs';
import { WebSocketServer, WebSocket } from 'ws';
import { createServer as createViteServer } from 'vite';
import { ed25519 } from '@noble/curves/ed25519.js';
import {
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  utf8ToBytes,
} from './src/modules/crypto/encoding.ts';
import { canonicalJson, randomBytes } from './src/modules/crypto/primitives.ts';
import {
  ClientToServerWsMessage,
  RelayAckRequest,
  RelayEnvelope,
  RelayPurgeRequest,
  ServerToClientWsMessage,
} from './src/modules/relay/relayProtocol.ts';
import {
  InvitationCommitment,
  JoinAcceptAckPayload,
  JoinHandshakePayload,
} from './src/modules/connection/invitation.ts';

const PORT = 3000;
const MAX_QUEUED_PER_RECIPIENT = 500;
const DEFAULT_ENVELOPE_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days max undelivered relay TTL
const MAX_CLOCK_SKEW_MS = 5 * 60 * 1000; // +-5 minutes replay window
const MAX_ACTIVE_INVITATIONS = 5000;
const MAX_PENDING_ACKS = 5000;
const MAX_WS_PAYLOAD_BYTES = 12 * 1024 * 1024; // 12 MiB
const WS_AUTH_TIMEOUT_MS = 10_000;
const PENDING_ACK_TTL_MS = 15 * 60 * 1000;

const ALLOWED_ENVELOPE_KINDS = new Set(['ratchet_msg', 'group_msg', 'call_signal', 'purge_notice']);

// Ephemeral relay signing key used solely to sign synchronized UTC timestamps
const relayKeyPair = ed25519.keygen();
const relaySignPubB64 = bytesToBase64(relayKeyPair.publicKey);

function verifySig(signPubB64: string, payload: unknown, signatureB64: string): boolean {
  try {
    if (typeof signPubB64 !== 'string' || typeof signatureB64 !== 'string') return false;
    const pub = base64ToBytes(signPubB64);
    const sig = base64ToBytes(signatureB64);
    if (pub.length !== 32 || sig.length !== 64) return false;
    const msg = utf8ToBytes(canonicalJson(payload));
    return ed25519.verify(sig, msg, pub);
  } catch {
    return false;
  }
}

function isFreshTimestamp(ts: unknown, now = Date.now()): ts is number {
  return typeof ts === 'number' && Number.isFinite(ts) && Math.abs(now - ts) <= MAX_CLOCK_SKEW_MS;
}

function signRelayTimestamp(serverTimestamp: number): string {
  const msg = utf8ToBytes(canonicalJson({ serverTimestamp, relaySignPubB64 }));
  return bytesToBase64(ed25519.sign(msg, relayKeyPair.secretKey));
}

// Volatile temporary stores (purged on delivery or TTL expiration)
const queuedEnvelopes = new Map<string, RelayEnvelope[]>(); // recipientSignPubB64 -> envelopes
const recentlySeenEnvelopeIds = new Map<string, number>(); // envelopeId -> timestamp (duplicate guard)
const seenControlDigests = new Map<string, number>(); // signature replay guard

// Temporary invitation commitments keyed by hashed inviteId (never inviteSecret)
const activeInvitations = new Map<string, InvitationCommitment>();
// Temporary pending join handshakes keyed by inviteId
const pendingJoins = new Map<string, JoinHandshakePayload[]>();
// Temporary creator ACKs keyed by `${inviteId}:${joinNonce}` bound to authenticated joinerSignPubB64
interface StoredPendingAck {
  ackPayload: JoinAcceptAckPayload;
  joinerSignPubB64: string;
  expiresAt: number;
}
const pendingAcks = new Map<string, StoredPendingAck>();

// Abuse reports (public identity key + category only, never plaintext)
const abuseReportCounts = new Map<string, number>();

// Live authenticated WebSocket connections: signPubB64 -> Set<WebSocket>
const connectedClients = new Map<string, Set<WebSocket>>();

// Sliding-window HTTP rate limiter buckets keyed by ip+tier
const rateLimitBuckets = new Map<string, { count: number; resetAt: number }>();

function checkControlReplay(scope: string, timestamp: unknown, signatureB64: string, nonce?: string): string | null {
  const now = Date.now();
  if (!isFreshTimestamp(timestamp, now)) {
    return 'Timestamp outside acceptable freshness window';
  }
  const digest = `${scope}:${nonce ?? ''}:${signatureB64}`;
  if (seenControlDigests.has(digest)) {
    return 'Replay detected on signed control request';
  }
  seenControlDigests.set(digest, now + MAX_CLOCK_SKEW_MS);
  if (seenControlDigests.size > 20_000) {
    const first = seenControlDigests.keys().next().value;
    if (first) seenControlDigests.delete(first);
  }
  return null;
}

function checkRateLimit(key: string, maxRequests: number, windowMs: number): boolean {
  const now = Date.now();
  const current = rateLimitBuckets.get(key);
  if (!current || current.resetAt <= now) {
    if (rateLimitBuckets.size > 10_000) {
      const first = rateLimitBuckets.keys().next().value;
      if (first) rateLimitBuckets.delete(first);
    }
    rateLimitBuckets.set(key, { count: 1, resetAt: now + windowMs });
    return true;
  }
  if (current.count >= maxRequests) {
    return false;
  }
  current.count += 1;
  return true;
}

function sendWs(ws: WebSocket, msg: ServerToClientWsMessage): void {
  if (ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(msg));
  }
}

function broadcastToPeer(signPubB64: string, msg: ServerToClientWsMessage): boolean {
  const sockets = connectedClients.get(signPubB64);
  if (!sockets || sockets.size === 0) return false;
  let sent = false;
  for (const sock of sockets) {
    if (sock.readyState === WebSocket.OPEN) {
      sock.send(JSON.stringify(msg));
      sent = true;
    }
  }
  return sent;
}

function enqueueEnvelope(envelope: RelayEnvelope): { status: 'delivered_live' | 'queued' | 'duplicate' } {
  if (recentlySeenEnvelopeIds.has(envelope.id)) {
    return { status: 'duplicate' };
  }
  const now = Date.now();
  recentlySeenEnvelopeIds.set(envelope.id, now);
  if (recentlySeenEnvelopeIds.size > 10_000) {
    const firstKey = recentlySeenEnvelopeIds.keys().next().value;
    if (firstKey) recentlySeenEnvelopeIds.delete(firstKey);
  }

  const rawExpires =
    typeof envelope.expiresAt === 'number' && Number.isFinite(envelope.expiresAt) && envelope.expiresAt > now
      ? envelope.expiresAt
      : now + DEFAULT_ENVELOPE_TTL_MS;
  const boundedExpiresAt = Math.min(rawExpires, now + 30 * 24 * 60 * 60 * 1000);
  const storedEnvelope: RelayEnvelope = {
    ...envelope,
    expiresAt: boundedExpiresAt,
  };

  // Store in temporary queue until authenticated ACK confirms delivery
  const list = queuedEnvelopes.get(storedEnvelope.toSignPubB64) ?? [];
  list.push(storedEnvelope);
  if (list.length > MAX_QUEUED_PER_RECIPIENT) {
    list.shift();
  }
  queuedEnvelopes.set(storedEnvelope.toSignPubB64, list);

  // If recipient is online, push immediately (copy remains until recipient ACKs receipt)
  const pushed = broadcastToPeer(storedEnvelope.toSignPubB64, {
    type: 'envelope',
    envelope: storedEnvelope,
  });

  return { status: pushed ? 'delivered_live' : 'queued' };
}

function ackAndDeleteEnvelopes(ack: RelayAckRequest): number {
  const replayErr = checkControlReplay('relay_ack', ack.timestamp, ack.signatureB64, ack.nonce);
  if (replayErr) {
    throw new Error(replayErr);
  }
  const { signatureB64, ...unsigned } = ack;
  if (!verifySig(ack.recipientSignPubB64, unsigned, signatureB64)) {
    throw new Error('Invalid authenticated delivery receipt signature');
  }
  const list = queuedEnvelopes.get(ack.recipientSignPubB64);
  if (!list || list.length === 0) return 0;

  const ackSet = new Set(ack.envelopeIds);
  const removedSenders: Array<{ id: string; from: string }> = [];
  const remaining = list.filter((env) => {
    if (ackSet.has(env.id)) {
      removedSenders.push({ id: env.id, from: env.fromSignPubB64 });
      return false;
    }
    return true;
  });

  if (remaining.length === 0) {
    queuedEnvelopes.delete(ack.recipientSignPubB64);
  } else {
    queuedEnvelopes.set(ack.recipientSignPubB64, remaining);
  }

  const now = Date.now();
  for (const item of removedSenders) {
    broadcastToPeer(item.from, {
      type: 'delivery_confirmed',
      envelopeId: item.id,
      deliveredAt: now,
    });
  }
  return removedSenders.length;
}

// Periodic sweep for expired envelopes, invitations, ACKs, and replay caches
setInterval(() => {
  const now = Date.now();
  for (const [recipient, list] of queuedEnvelopes.entries()) {
    const active = list.filter((e) => e.expiresAt > now);
    if (active.length === 0) {
      queuedEnvelopes.delete(recipient);
    } else if (active.length !== list.length) {
      queuedEnvelopes.set(recipient, active);
    }
  }
  for (const [inviteId, commitment] of activeInvitations.entries()) {
    if (commitment.inviteExpiresAt !== null && commitment.inviteExpiresAt <= now) {
      activeInvitations.delete(inviteId);
      pendingJoins.delete(inviteId);
    }
  }
  for (const [ackKey, entry] of pendingAcks.entries()) {
    if (entry.expiresAt <= now) {
      pendingAcks.delete(ackKey);
    }
  }
  for (const [digest, exp] of seenControlDigests.entries()) {
    if (exp <= now) {
      seenControlDigests.delete(digest);
    }
  }
}, 15_000).unref();

export function createNovaRelayApp() {
  const app = express();
  app.disable('x-powered-by');

  // Security headers applied on all HTTP responses
  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader(
      'Permissions-Policy',
      'camera=(self), microphone=(self), geolocation=(), payment=(), usb=(), interest-cohort=()'
    );
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
    if (process.env.NODE_ENV === 'production') {
      res.setHeader('X-Frame-Options', 'DENY');
      res.setHeader(
        'Content-Security-Policy',
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' data: blob:; connect-src 'self' ws: wss:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
      );
    } else {
      res.setHeader(
        'Content-Security-Policy',
        "object-src 'none'; base-uri 'self'; form-action 'self'"
      );
    }
    if (req.path.startsWith('/api/')) {
      res.setHeader('Cache-Control', 'no-store');
    }
    next();
  });

  app.use(express.json({ limit: '12mb' }));

  // Tiered rate limiting on API endpoints
  app.use('/api', (req, res, next) => {
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    const isSensitiveWrite =
      req.path.startsWith('/invitations') || req.path === '/relay/purge' || req.path === '/report';
    const allowed = isSensitiveWrite
      ? checkRateLimit(`write:${ip}`, 60, 60_000)
      : checkRateLimit(`api:${ip}`, 300, 60_000);
    if (!allowed) {
      return res.status(429).json({ error: 'Too many requests — rate limit exceeded' });
    }
    next();
  });

  // Health & Transparency metadata (zero user data exposed)
  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      relayMode: 'ephemeral_ciphertext_only',
      serverTimestamp: Date.now(),
    });
  });

  // Authenticated synchronized UTC timestamp
  app.get('/api/time', (_req, res) => {
    const serverTimestamp = Date.now();
    res.json({
      serverTimestamp,
      relaySignPubB64,
      signatureB64: signRelayTimestamp(serverTimestamp),
    });
  });

  // Publish signed invitation commitment (server only sees hashed inviteId, never inviteSecret)
  app.post('/api/invitations', (req, res) => {
    const commitment = req.body as InvitationCommitment;
    if (
      !commitment ||
      typeof commitment.inviteId !== 'string' ||
      commitment.inviteId.length < 16 ||
      commitment.inviteId.length > 128 ||
      !commitment.creatorSignPubB64 ||
      !commitment.signatureB64
    ) {
      return res.status(400).json({ error: 'Malformed invitation commitment' });
    }
    const { signatureB64, ...unsigned } = commitment;
    if (!verifySig(commitment.creatorSignPubB64, unsigned, signatureB64)) {
      return res.status(401).json({ error: 'Invalid Ed25519 signature on invitation commitment' });
    }
    if (commitment.inviteExpiresAt !== null && commitment.inviteExpiresAt <= Date.now()) {
      return res.status(400).json({ error: 'Invitation expiration is already in the past' });
    }
    if (activeInvitations.size >= MAX_ACTIVE_INVITATIONS) {
      const oldest = activeInvitations.keys().next().value;
      if (oldest) {
        activeInvitations.delete(oldest);
        pendingJoins.delete(oldest);
      }
    }
    activeInvitations.set(commitment.inviteId, commitment);
    return res.json({ stored: true, inviteId: commitment.inviteId });
  });

  // Fetch invitation commitment by derived inviteId
  app.get('/api/invitations/:inviteId', (req, res) => {
    const commitment = activeInvitations.get(req.params.inviteId);
    if (!commitment) {
      return res.status(404).json({ error: 'Invitation not found or expired' });
    }
    if (commitment.inviteExpiresAt !== null && commitment.inviteExpiresAt <= Date.now()) {
      activeInvitations.delete(req.params.inviteId);
      return res.status(410).json({ error: 'Invitation expired' });
    }
    return res.json({ commitment });
  });

  // Joiner submits signed + MAC-authenticated join request
  app.post('/api/invitations/:inviteId/join', (req, res) => {
    const inviteId = req.params.inviteId;
    const commitment = activeInvitations.get(inviteId);
    if (!commitment) {
      return res.status(404).json({ error: 'Invitation not found or expired' });
    }
    if (commitment.inviteExpiresAt !== null && commitment.inviteExpiresAt <= Date.now()) {
      activeInvitations.delete(inviteId);
      return res.status(410).json({ error: 'Invitation expired' });
    }

    const joinPayload = req.body as JoinHandshakePayload;
    if (!joinPayload || joinPayload.inviteId !== inviteId || !joinPayload.joinNonce) {
      return res.status(400).json({ error: 'Invitation ID mismatch' });
    }
    const replayErr = checkControlReplay(
      `join:${inviteId}`,
      joinPayload.timestamp,
      joinPayload.signatureB64,
      joinPayload.joinNonce
    );
    if (replayErr) {
      return res.status(401).json({ error: replayErr });
    }
    const { signatureB64, ...unsignedJoin } = joinPayload;
    if (!verifySig(joinPayload.joinerSignPubB64, unsignedJoin, signatureB64)) {
      return res.status(401).json({ error: 'Invalid joiner Ed25519 signature' });
    }

    const existing = pendingJoins.get(inviteId) ?? [];
    if (!existing.some((j) => j.joinNonce === joinPayload.joinNonce)) {
      if (existing.length >= 25) existing.shift();
      existing.push(joinPayload);
      pendingJoins.set(inviteId, existing);
    }

    // Push live to creator if connected
    broadcastToPeer(commitment.creatorSignPubB64, {
      type: 'invite_join_request',
      joinPayload,
    });

    return res.json({ queued: true, joinNonce: joinPayload.joinNonce });
  });

  // Creator polls pending join requests for their invitations (verified via fresh signed request)
  app.post('/api/invitations/pending-joins', (req, res) => {
    const { creatorSignPubB64, inviteIds, timestamp, nonce, signatureB64 } = req.body as {
      creatorSignPubB64: string;
      inviteIds: string[];
      timestamp: number;
      nonce?: string;
      signatureB64: string;
    };
    const replayErr = checkControlReplay('pending_joins', timestamp, signatureB64, nonce);
    if (replayErr) {
      return res.status(401).json({ error: replayErr });
    }
    const signedBody =
      nonce !== undefined
        ? { creatorSignPubB64, inviteIds, timestamp, nonce }
        : { creatorSignPubB64, inviteIds, timestamp };
    if (!verifySig(creatorSignPubB64, signedBody, signatureB64)) {
      return res.status(401).json({ error: 'Unauthorized signature' });
    }
    const joins: JoinHandshakePayload[] = [];
    for (const id of inviteIds ?? []) {
      const commitment = activeInvitations.get(id);
      if (commitment && commitment.creatorSignPubB64 === creatorSignPubB64) {
        joins.push(...(pendingJoins.get(id) ?? []));
      }
    }
    return res.json({ joins });
  });

  // Creator posts signed ACK back to joiner and clears pending join request
  app.post('/api/invitations/:inviteId/ack', (req, res) => {
    const inviteId = req.params.inviteId;
    const { ackPayload, joinerSignPubB64 } = req.body as {
      ackPayload: JoinAcceptAckPayload;
      joinerSignPubB64: string;
    };
    if (!ackPayload || ackPayload.inviteId !== inviteId || !ackPayload.joinNonce) {
      return res.status(400).json({ error: 'Invalid ack payload' });
    }
    const commitment = activeInvitations.get(inviteId);
    if (commitment && commitment.creatorSignPubB64 !== ackPayload.creatorSignPubB64) {
      return res.status(403).json({ error: 'Creator key does not match invitation owner' });
    }
    const matchingJoin = (pendingJoins.get(inviteId) ?? []).find(
      (j) => j.joinNonce === ackPayload.joinNonce
    );
    const boundJoinerPub = matchingJoin?.joinerSignPubB64 ?? joinerSignPubB64;
    if (!boundJoinerPub) {
      return res.status(400).json({ error: 'Missing joiner identity binding' });
    }

    const { signatureB64, ...unsignedAck } = ackPayload;
    if (!verifySig(ackPayload.creatorSignPubB64, unsignedAck, signatureB64)) {
      return res.status(401).json({ error: 'Invalid creator ACK signature' });
    }

    const ackKey = `${inviteId}:${ackPayload.joinNonce}`;
    if (pendingAcks.size >= MAX_PENDING_ACKS) {
      const oldest = pendingAcks.keys().next().value;
      if (oldest) pendingAcks.delete(oldest);
    }
    pendingAcks.set(ackKey, {
      ackPayload,
      joinerSignPubB64: boundJoinerPub,
      expiresAt: Date.now() + PENDING_ACK_TTL_MS,
    });

    // Clear processed join request
    const list = pendingJoins.get(inviteId) ?? [];
    pendingJoins.set(
      inviteId,
      list.filter((j) => j.joinNonce !== ackPayload.joinNonce)
    );

    // Remove single-use invitation immediately once accepted
    if (commitment && !commitment.reusable) {
      activeInvitations.delete(inviteId);
    }

    broadcastToPeer(boundJoinerPub, {
      type: 'invite_join_ack',
      ackPayload,
    });

    return res.json({ stored: true });
  });

  // Block unauthenticated legacy GET access to creator ACKs
  app.get('/api/invitations/:inviteId/ack/:joinNonce', (_req, res) => {
    return res.status(401).json({
      error: 'Unauthenticated ACK retrieval is disabled. Submit a signed POST request to /ack/:joinNonce/poll.',
    });
  });

  // Joiner polls for creator ACK with fresh Ed25519 signature proving identity matching the join request
  app.post('/api/invitations/:inviteId/ack/:joinNonce/poll', (req, res) => {
    const { inviteId, joinNonce } = req.params;
    const { joinerSignPubB64, timestamp, nonce, signatureB64 } = req.body as {
      joinerSignPubB64: string;
      timestamp: number;
      nonce: string;
      signatureB64: string;
    };
    const replayErr = checkControlReplay(`ack_poll:${inviteId}:${joinNonce}`, timestamp, signatureB64, nonce);
    if (replayErr) {
      return res.status(401).json({ error: replayErr });
    }
    if (
      !verifySig(
        joinerSignPubB64,
        { action: 'ack_poll', inviteId, joinNonce, joinerSignPubB64, timestamp, nonce },
        signatureB64
      )
    ) {
      return res.status(401).json({ error: 'Unauthorized ACK poll signature' });
    }

    const ackKey = `${inviteId}:${joinNonce}`;
    const stored = pendingAcks.get(ackKey);
    if (!stored || stored.expiresAt <= Date.now()) {
      pendingAcks.delete(ackKey);
      return res.status(404).json({ error: 'Pending creator acknowledgement' });
    }
    if (stored.joinerSignPubB64 !== joinerSignPubB64) {
      return res.status(403).json({ error: 'Forbidden: joiner identity does not match acknowledgement recipient' });
    }
    pendingAcks.delete(ackKey);
    return res.json({ ackPayload: stored.ackPayload });
  });

  // HTTP fallback to submit an encrypted envelope
  app.post('/api/relay/send', (req, res) => {
    const envelope = req.body as RelayEnvelope;
    if (
      !envelope ||
      typeof envelope.id !== 'string' ||
      !envelope.id ||
      envelope.id.length > 128 ||
      !envelope.toSignPubB64 ||
      !envelope.fromSignPubB64 ||
      !ALLOWED_ENVELOPE_KINDS.has(envelope.kind) ||
      typeof envelope.expiresAt !== 'number' ||
      !Number.isFinite(envelope.expiresAt) ||
      envelope.expiresAt <= Date.now() ||
      !envelope.signatureB64
    ) {
      return res.status(400).json({ error: 'Malformed or expired encrypted envelope' });
    }
    const { signatureB64, ...unsigned } = envelope;
    if (!verifySig(envelope.fromSignPubB64, unsigned, signatureB64)) {
      return res.status(401).json({ error: 'Envelope signature verification failed' });
    }
    const result = enqueueEnvelope(envelope);
    return res.json(result);
  });

  // Authenticated poll for queued offline envelopes
  app.post('/api/relay/poll', (req, res) => {
    const { signPubB64, timestamp, nonce, signatureB64 } = req.body as {
      signPubB64: string;
      timestamp: number;
      nonce?: string;
      signatureB64: string;
    };
    const replayErr = checkControlReplay('relay_poll', timestamp, signatureB64, nonce);
    if (replayErr) {
      return res.status(401).json({ error: replayErr });
    }
    const signedBody =
      nonce !== undefined
        ? { action: 'poll', signPubB64, timestamp, nonce }
        : { action: 'poll', signPubB64, timestamp };
    if (!verifySig(signPubB64, signedBody, signatureB64)) {
      return res.status(401).json({ error: 'Unauthorized poll signature' });
    }
    const now = Date.now();
    const list = (queuedEnvelopes.get(signPubB64) ?? []).filter((e) => e.expiresAt > now);
    return res.json({ envelopes: list });
  });

  // Authenticated delivery receipt -> deletes relay copies immediately
  app.post('/api/relay/ack', (req, res) => {
    try {
      const deleted = ackAndDeleteEnvelopes(req.body as RelayAckRequest);
      return res.json({ deleted });
    } catch (err) {
      return res.status(401).json({ error: err instanceof Error ? err.message : 'Invalid ACK' });
    }
  });

  // Purge pending relay messages on expiration / revocation
  app.post('/api/relay/purge', (req, res) => {
    const purge = req.body as RelayPurgeRequest;
    if (!purge || !purge.fromSignPubB64 || !purge.toSignPubB64 || !purge.signatureB64) {
      return res.status(400).json({ error: 'Malformed purge request' });
    }
    const replayErr = checkControlReplay('relay_purge', purge.timestamp, purge.signatureB64, purge.nonce);
    if (replayErr) {
      return res.status(401).json({ error: replayErr });
    }
    const { signatureB64, ...unsigned } = purge;
    if (!verifySig(purge.fromSignPubB64, unsigned, signatureB64)) {
      return res.status(401).json({ error: 'Invalid purge signature' });
    }
    let purgedCount = 0;
    for (const target of [purge.toSignPubB64, purge.fromSignPubB64]) {
      const list = queuedEnvelopes.get(target);
      if (!list) continue;
      const filtered = list.filter((e) => {
        const isPair =
          (e.fromSignPubB64 === purge.fromSignPubB64 && e.toSignPubB64 === purge.toSignPubB64) ||
          (e.fromSignPubB64 === purge.toSignPubB64 && e.toSignPubB64 === purge.fromSignPubB64);
        if (isPair && e.kind !== 'purge_notice') {
          purgedCount += 1;
          return false;
        }
        return true;
      });
      if (filtered.length === 0) queuedEnvelopes.delete(target);
      else queuedEnvelopes.set(target, filtered);
    }
    return res.json({ purgedCount });
  });

  // Privacy-preserving abuse report (no message content collected)
  app.post('/api/report', (req, res) => {
    const { reporterSignPubB64, targetSignPubB64, category, timestamp, nonce, signatureB64 } = req.body as {
      reporterSignPubB64: string;
      targetSignPubB64: string;
      category: string;
      timestamp: number;
      nonce?: string;
      signatureB64: string;
    };
    const replayErr = checkControlReplay('abuse_report', timestamp, signatureB64, nonce);
    if (replayErr) {
      return res.status(401).json({ error: replayErr });
    }
    const signedBody =
      nonce !== undefined
        ? { reporterSignPubB64, targetSignPubB64, category, timestamp, nonce }
        : { reporterSignPubB64, targetSignPubB64, category, timestamp };
    if (!verifySig(reporterSignPubB64, signedBody, signatureB64)) {
      return res.status(401).json({ error: 'Invalid report signature' });
    }
    if (abuseReportCounts.size >= 5000 && !abuseReportCounts.has(targetSignPubB64)) {
      const oldest = abuseReportCounts.keys().next().value;
      if (oldest) abuseReportCounts.delete(oldest);
    }
    const count = (abuseReportCounts.get(targetSignPubB64) ?? 0) + 1;
    abuseReportCounts.set(targetSignPubB64, count);
    return res.json({ recorded: true, reportId: bytesToHex(randomBytes(8)) });
  });

  return app;
}

export function attachWebSocketRelay(server: http.Server): WebSocketServer {
  const wss = new WebSocketServer({
    server,
    path: '/ws',
    maxPayload: MAX_WS_PAYLOAD_BYTES,
  });

  wss.on('connection', (ws) => {
    const challengeNonce = bytesToHex(randomBytes(32));
    let authenticatedPub: string | null = null;
    let frameCount = 0;
    let frameWindowReset = Date.now() + 10_000;

    // Close unauthenticated idle WebSockets after timeout
    const authTimeout = setTimeout(() => {
      if (!authenticatedPub && ws.readyState === WebSocket.OPEN) {
        sendWs(ws, { type: 'error', message: 'Authentication timeout' });
        ws.close(4001, 'Authentication timeout');
      }
    }, WS_AUTH_TIMEOUT_MS);
    authTimeout.unref?.();

    const now = Date.now();
    sendWs(ws, {
      type: 'challenge',
      nonce: challengeNonce,
      serverTimestamp: now,
      relaySignPubB64,
      timeSignatureB64: signRelayTimestamp(now),
    });

    ws.on('message', (raw) => {
      const msgNow = Date.now();
      if (msgNow > frameWindowReset) {
        frameCount = 0;
        frameWindowReset = msgNow + 10_000;
      }
      frameCount += 1;
      if (frameCount > 120) {
        sendWs(ws, { type: 'error', message: 'WebSocket message rate limit exceeded' });
        ws.close(4008, 'Rate limit exceeded');
        return;
      }

      let msg: ClientToServerWsMessage;
      try {
        msg = JSON.parse(raw.toString()) as ClientToServerWsMessage;
      } catch {
        sendWs(ws, { type: 'error', message: 'Invalid JSON frame' });
        return;
      }

      if (msg.type === 'ping') return;

      if (msg.type === 'auth') {
        if (msg.nonce !== challengeNonce) {
          sendWs(ws, { type: 'error', message: 'Challenge nonce mismatch' });
          return;
        }
        if (!isFreshTimestamp(msg.timestamp)) {
          sendWs(ws, { type: 'error', message: 'Stale WebSocket authentication timestamp' });
          return;
        }
        const ok = verifySig(
          msg.signPubB64,
          { nonce: msg.nonce, signPubB64: msg.signPubB64, timestamp: msg.timestamp },
          msg.signatureB64
        );
        if (!ok) {
          sendWs(ws, { type: 'error', message: 'Ed25519 challenge signature rejected' });
          return;
        }

        clearTimeout(authTimeout);
        authenticatedPub = msg.signPubB64;
        const set = connectedClients.get(authenticatedPub) ?? new Set<WebSocket>();
        set.add(ws);
        connectedClients.set(authenticatedPub, set);

        sendWs(ws, {
          type: 'authenticated',
          signPubB64: authenticatedPub,
          serverTimestamp: Date.now(),
        });

        // Flush any queued offline envelopes immediately upon authentication
        const pending = queuedEnvelopes.get(authenticatedPub) ?? [];
        const activeNow = Date.now();
        for (const env of pending) {
          if (env.expiresAt > activeNow) {
            sendWs(ws, { type: 'envelope', envelope: env });
          }
        }
        return;
      }

      if (!authenticatedPub) {
        sendWs(ws, { type: 'error', message: 'Unauthenticated WebSocket session' });
        return;
      }

      if (msg.type === 'send_envelope') {
        const env = msg.envelope;
        if (
          !env ||
          typeof env.id !== 'string' ||
          !env.id ||
          env.id.length > 128 ||
          !ALLOWED_ENVELOPE_KINDS.has(env.kind) ||
          typeof env.expiresAt !== 'number' ||
          !Number.isFinite(env.expiresAt) ||
          env.expiresAt <= Date.now() ||
          env.fromSignPubB64 !== authenticatedPub
        ) {
          sendWs(ws, { type: 'error', message: 'Sender identity or envelope format rejected' });
          return;
        }
        const { signatureB64, ...unsigned } = env;
        if (!verifySig(env.fromSignPubB64, unsigned, signatureB64)) {
          sendWs(ws, { type: 'error', message: 'Envelope signature invalid' });
          return;
        }
        enqueueEnvelope(env);
        return;
      }

      if (msg.type === 'ack_envelopes') {
        if (msg.ack.recipientSignPubB64 !== authenticatedPub) {
          sendWs(ws, { type: 'error', message: 'Cannot ACK envelopes for another identity' });
          return;
        }
        try {
          ackAndDeleteEnvelopes(msg.ack);
        } catch (err) {
          sendWs(ws, {
            type: 'error',
            message: err instanceof Error ? err.message : 'Invalid ACK',
          });
        }
      }
    });

    ws.on('close', () => {
      clearTimeout(authTimeout);
      if (authenticatedPub) {
        const set = connectedClients.get(authenticatedPub);
        if (set) {
          set.delete(ws);
          if (set.size === 0) connectedClients.delete(authenticatedPub);
        }
      }
    });
  });

  return wss;
}

async function startServer() {
  const app = createNovaRelayApp();
  const server = http.createServer(app);
  attachWebSocketRelay(server);

  const isProd = process.env.NODE_ENV === 'production' && fs.existsSync(path.resolve('dist/index.html'));
  if (isProd) {
    app.use(express.static(path.resolve('dist')));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve('dist/index.html'));
    });
  } else {
    const vite = await createViteServer({
      server: { middlewareMode: true, hmr: false },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  server.listen(PORT, '0.0.0.0', () => {
    console.log(`NOVA Chat encrypted relay & server listening on http://0.0.0.0:${PORT}`);
  });
}

// Start only when invoked directly as entrypoint (not when imported in tests)
const isDirectEntry =
  typeof process !== 'undefined' &&
  process.argv[1] &&
  process.argv[1].endsWith('server.ts');

if (isDirectEntry) {
  startServer().catch((err) => {
    console.error('Failed to start NOVA Chat server:', err);
    process.exit(1);
  });
}
