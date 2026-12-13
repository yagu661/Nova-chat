/**
 * NOVA Chat Messaging Module
 *
 * Defines plaintext payloads (which ONLY ever exist inside E2EE encrypted envelopes)
 * for text, replies, reactions, edits, deletions, forwarding, voice messages,
 * encrypted media attachments with attachment expiration, typing indicators,
 * delivery/read receipts, and screenshot-capture notices.
 */

import { generateRandomId } from '../crypto/primitives';

export type AttachmentKind = 'image' | 'video' | 'audio' | 'document' | 'voice';

export interface EncryptedAttachmentPayload {
  attachmentId: string;
  kind: AttachmentKind;
  fileName: string;
  mimeType: string;
  byteSize: number;
  durationSec?: number;
  dataUrl: string; // Base64 data URL inside the E2EE payload; never sent in plaintext to relay
  expiresAt: number | null;
}

export interface ChatMessage {
  id: string;
  conversationId: string; // peer signPublicKeyB64 for 1:1, or groupId for group
  conversationType: 'direct' | 'group';
  senderSignPubB64: string;
  senderName: string;
  kind: 'text' | 'attachment' | 'system';
  text: string;
  attachment?: EncryptedAttachmentPayload | null;
  replyTo?: {
    messageId: string;
    senderName: string;
    preview: string;
  } | null;
  forwardedFrom?: string | null;
  reactions: Record<string, string[]>; // emoji -> array of senderSignPubB64
  editedAt?: number | null;
  deletedForEveryone?: boolean;
  createdAt: number;
  expiresAt: number | null;
  status: 'sending' | 'relayed' | 'delivered' | 'read' | 'failed';
}

export type DecryptedWireEvent =
  | {
      type: 'chat_message';
      message: Omit<ChatMessage, 'conversationId' | 'status'>;
    }
  | {
      type: 'message_reaction';
      targetMessageId: string;
      emoji: string;
      action: 'add' | 'remove';
      actorSignPubB64: string;
    }
  | {
      type: 'message_edit';
      targetMessageId: string;
      newText: string;
      editedAt: number;
    }
  | {
      type: 'message_delete';
      targetMessageId: string;
      deletedAt: number;
    }
  | {
      type: 'read_receipt';
      messageIds: string[];
      readAt: number;
    }
  | {
      type: 'typing_indicator';
      isTyping: boolean;
      sentAt: number;
    }
  | {
      type: 'screenshot_alert';
      method: string;
      detectedAt: number;
    }
  | {
      type: 'rel_extend_proposal';
      proposal: unknown;
    }
  | {
      type: 'rel_extend_approval';
      approval: unknown;
    }
  | {
      type: 'relationship_revoke';
      reason: string;
      revokedAt: number;
    }
  | {
      type: 'group_sync';
      action: 'invite' | 'epoch_rotate' | 'extension_vote' | 'dissolve';
      groupState: unknown;
    }
  | {
      type: 'profile_sync';
      displayName: string;
      bio?: string;
      statusText?: string;
      avatarDataUrl?: string | null;
      online?: boolean;
      sentAt: number;
    };

export function createOutgoingTextEvent(params: {
  senderSignPubB64: string;
  senderName: string;
  text: string;
  replyTo?: ChatMessage['replyTo'];
  forwardedFrom?: string | null;
  messageTtlMs: number | null;
  now: number;
}): { messageId: string; wireEvent: DecryptedWireEvent } {
  const messageId = generateRandomId('msg');
  return {
    messageId,
    wireEvent: {
      type: 'chat_message',
      message: {
        id: messageId,
        conversationType: 'direct',
        senderSignPubB64: params.senderSignPubB64,
        senderName: params.senderName,
        kind: 'text',
        text: params.text,
        replyTo: params.replyTo ?? null,
        forwardedFrom: params.forwardedFrom ?? null,
        reactions: {},
        editedAt: null,
        deletedForEveryone: false,
        createdAt: params.now,
        expiresAt: params.messageTtlMs !== null ? params.now + params.messageTtlMs : null,
      },
    },
  };
}

export function createOutgoingAttachmentEvent(params: {
  senderSignPubB64: string;
  senderName: string;
  caption: string;
  attachment: EncryptedAttachmentPayload;
  conversationType: 'direct' | 'group';
  messageTtlMs: number | null;
  now: number;
}): { messageId: string; wireEvent: DecryptedWireEvent } {
  const messageId = generateRandomId('msg');
  return {
    messageId,
    wireEvent: {
      type: 'chat_message',
      message: {
        id: messageId,
        conversationType: params.conversationType,
        senderSignPubB64: params.senderSignPubB64,
        senderName: params.senderName,
        kind: 'attachment',
        text: params.caption,
        attachment: params.attachment,
        replyTo: null,
        forwardedFrom: null,
        reactions: {},
        editedAt: null,
        deletedForEveryone: false,
        createdAt: params.now,
        expiresAt: params.messageTtlMs !== null ? params.now + params.messageTtlMs : null,
      },
    },
  };
}
