import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { MotionConfig, motion, AnimatePresence } from 'motion/react';
import {
  CheckCircle2,
  KeyRound,
  Link2,
  Lock,
  MessageSquare,
  Plus,
  Search,
  Settings,
  ShieldCheck,
  UserPlus,
  Users,
  WifiOff,
} from 'lucide-react';
import {
  ContactRelationship,
  InvitationCommitment,
  JoinAcceptAckPayload,
  JoinHandshakePayload,
  completeInvitationAsJoiner,
  createConnectionInvitation,
  deriveInviteIdFromSecret,
  finalizeInvitationAsCreator,
  prepareJoinHandshake,
  reestablishSessionFromRecoverySecret,
} from './modules/connection/invitation';
import { base64ToBytes, bytesToUtf8, utf8ToBytes } from './modules/crypto/encoding';
import {
  computeIdentityFingerprint,
  computeSafetyNumber,
  generateRandomId,
  generateX25519KeyPair,
} from './modules/crypto/primitives';
import { ratchetDecrypt, ratchetEncrypt } from './modules/crypto/ratchet';
import {
  ClockAnchor,
  ExpirationExtensionApproval,
  ExpirationExtensionProposal,
  approveExtensionProposal,
  canonicalPairKey,
  createClockAnchor,
  createExtensionProposal,
  detectClockRollback,
  getSynchronizedTime,
  isRelationshipExpired,
  scrubExpiredContactSecrets,
  verifyMutualExtensionApproval,
} from './modules/expiration/expiration';
import {
  GroupChat,
  GroupEncryptedPacket,
  GroupExtensionPolicy,
  addGroupMember,
  checkGroupExtensionThresholdMet,
  createGroupChat,
  decryptGroupMessage,
  encryptGroupMessage,
  removeGroupMember,
  rotateGroupEpoch,
  validateIncomingGroupSync,
} from './modules/group/group';
import { NovaIdentity, signObject, verifyObjectSignature } from './modules/identity/identity';
import {
  ChatMessage,
  DecryptedWireEvent,
  EncryptedAttachmentPayload,
  createOutgoingAttachmentEvent,
  createOutgoingTextEvent,
} from './modules/messaging/messaging';
import { NovaRelayClient } from './modules/relay/relayClient';
import { RelayEnvelope } from './modules/relay/relayProtocol';
import {
  ActiveCallSession,
  CallMode,
  CallSignalPayload,
  WebRtcCallManager,
  computeCallSasCode,
} from './modules/calling/webrtcCall';
import { attachWebCaptureMitigations } from './modules/security/screenshotGuard';
import {
  sanitizeAvatarDataUrl,
  sanitizeFileName,
  sanitizeMediaDataUrl,
  sanitizeSafeText,
} from './modules/security/sanitize';
import {
  NovaVaultState,
  createEmptyVaultState,
  hasStoredVault,
  loadVaultFromBrowserAsync,
  sealPassphraseVaultSyncToBrowser,
  sealVaultToBrowserAsync,
  wipeVaultFromBrowser,
} from './modules/storage/vault';
import { getNovaCopy } from './modules/ui/copy';
import { triggerHaptic } from './modules/ui/feedback';
import { CallOverlay } from './components/CallOverlay';
import { ChatThread } from './components/ChatThread';
import { ActiveModalType, ConnectionModals } from './components/ConnectionModals';
import { Identicon } from './components/Identicon';
import { RecoveryBackupModal } from './components/KeyBackupWarning';
import { OnboardingStep, OnboardingViews } from './components/OnboardingViews';
import { SettingsSection, SettingsSuite } from './components/SettingsSuite';

type MainTab = 'chats' | 'contacts' | 'settings';

export default function App() {
  const [onboardingStep, setOnboardingStep] = useState<OnboardingStep>('splash');
  const [vaultPassphrase, setVaultPassphrase] = useState<string | undefined>(undefined);
  const [unlockError, setUnlockError] = useState<string | null>(null);
  const [vault, setVault] = useState<NovaVaultState>(createEmptyVaultState);

  const [mainTab, setMainTab] = useState<MainTab>('chats');
  const [settingsSection, setSettingsSection] = useState<SettingsSection>('privacy');
  const [activeConv, setActiveConv] = useState<{ id: string; type: 'direct' | 'group' } | null>(null);
  const [chatListFilter, setChatListFilter] = useState<'all' | 'direct' | 'group'>('all');
  const [globalSearch, setGlobalSearch] = useState('');
  const [activeModal, setActiveModal] = useState<ActiveModalType>(null);
  const [verifyTarget, setVerifyTarget] = useState<ContactRelationship | null>(null);

  const [relayStatus, setRelayStatus] = useState<'disconnected' | 'connecting' | 'authenticated'>('disconnected');
  const [browserOffline, setBrowserOffline] = useState<boolean>(
    typeof navigator !== 'undefined' ? !navigator.onLine : false
  );
  const [clockAnchor, setClockAnchor] = useState<ClockAnchor | null>(null);
  const [typingPeers, setTypingPeers] = useState<Record<string, number>>({});
  const [unreadCounts, setUnreadCounts] = useState<Record<string, number>>({});
  const [privacyCurtain, setPrivacyCurtain] = useState(false);
  const [screenshotBanner, setScreenshotBanner] = useState<string | null>(null);
  const [toastNotice, setToastNotice] = useState<string | null>(null);
  const [connectedBannerPeer, setConnectedBannerPeer] = useState<string | null>(null);
  const [recoveryBackupTarget, setRecoveryBackupTarget] = useState<ContactRelationship | null>(null);
  const [sensitiveKeyViewActive, setSensitiveKeyViewActive] = useState(false);

  const pendingJoinsAsJoinerRef = useRef<
    Map<
      string,
      {
        inviteId: string;
        joinNonce: string;
        authKeyB64: string;
        rootSessionKeyB64: string;
        recoverySecretB64: string;
        commitment: InvitationCommitment;
      }
    >
  >(new Map());

  // Calling state
  const [activeCall, setActiveCall] = useState<ActiveCallSession | null>(null);
  const incomingOfferRef = useRef<{
    peerSignPubB64: string;
    offer: RTCSessionDescriptionInit;
    callId: string;
    mode: CallMode;
  } | null>(null);

  const vaultRef = useRef(vault);
  const activeConvRef = useRef(activeConv);
  activeConvRef.current = activeConv;
  const clockAnchorRef = useRef(clockAnchor);
  clockAnchorRef.current = clockAnchor;
  const recoveryAttemptsRef = useRef<{ count: number; resetAt: number }>({ count: 0, resetAt: 0 });

  const updateVault = useCallback((updater: (prev: NovaVaultState) => NovaVaultState) => {
    const next = updater(vaultRef.current);
    vaultRef.current = next;
    setVault(next);
  }, []);

  const relayClientRef = useRef<NovaRelayClient | null>(null);
  const callManagerRef = useRef<WebRtcCallManager | null>(null);

  const copy = useMemo(() => getNovaCopy(vault.settings.languageStyle), [vault.settings.languageStyle]);

  // Sync theme (.dark class on <html>)
  useEffect(() => {
    document.documentElement.classList.toggle('dark', vault.settings.theme === 'dark');
  }, [vault.settings.theme]);

  // Track browser online/offline state gracefully
  useEffect(() => {
    const goOnline = () => setBrowserOffline(false);
    const goOffline = () => setBrowserOffline(true);
    window.addEventListener('online', goOnline);
    window.addEventListener('offline', goOffline);
    return () => {
      window.removeEventListener('online', goOnline);
      window.removeEventListener('offline', goOffline);
    };
  }, []);

  const showToast = useCallback((msg: string) => {
    setToastNotice(msg);
    setTimeout(() => {
      setToastNotice((cur) => (cur === msg ? null : cur));
    }, 3800);
  }, []);

  // Persist vault changes locally (async non-extractable WebCrypto wrap when unlocked; sync scrypt on flush)
  useEffect(() => {
    if (!vault.identity) return;
    const timer = setTimeout(() => {
      void sealVaultToBrowserAsync(vaultRef.current, vaultPassphrase).catch((err) => {
        showToast(err instanceof Error ? err.message : 'Unable to seal local vault securely.');
      });
    }, 350);
    const flush = () => {
      if (vaultRef.current.identity && vaultPassphrase) {
        sealPassphraseVaultSyncToBrowser(vaultRef.current, vaultPassphrase);
      }
    };
    window.addEventListener('beforeunload', flush);
    return () => {
      clearTimeout(timer);
      window.removeEventListener('beforeunload', flush);
    };
  }, [vault, vaultPassphrase, showToast]);

  // Splash check for existing local vault
  useEffect(() => {
    const timer = setTimeout(() => {
      const info = hasStoredVault();
      if (!info.exists) {
        setOnboardingStep('welcome');
        return;
      }
      if (info.passphraseProtected) {
        setOnboardingStep('unlock_vault');
        return;
      }
      void loadVaultFromBrowserAsync()
        .then((loaded) => {
          if (loaded?.identity) {
            vaultRef.current = loaded;
            setVault(loaded);
            setOnboardingStep('splash');
            const unbacked = loaded.contacts.find(
              (c) => !c.blocked && !c.revoked && c.recoveryKeyBackedUp === false
            );
            if (unbacked) setRecoveryBackupTarget(unbacked);
          } else {
            setOnboardingStep('welcome');
          }
        })
        .catch(() => {
          setOnboardingStep('welcome');
        });
    }, 650);
    return () => clearTimeout(timer);
  }, []);

  // Helper to append a decrypted message locally
  const appendMessage = useCallback(
    (convId: string, msg: ChatMessage) => {
      updateVault((prev) => {
        const existing = prev.messages[convId] ?? [];
        if (existing.some((m) => m.id === msg.id)) return prev;
        return {
          ...prev,
          messages: {
            ...prev.messages,
            [convId]: [...existing, msg],
          },
        };
      });
    },
    [updateVault]
  );

  // Send a DecryptedWireEvent over 1:1 Ratchet
  const sendDirectWireEvent = useCallback(
    (
      contactId: string,
      wireEvent: DecryptedWireEvent,
      kind: 'ratchet_msg' | 'call_signal' = 'ratchet_msg'
    ): string | null => {
      const curVault = vaultRef.current;
      const relay = relayClientRef.current;
      if (!curVault.identity || !relay) return null;

      const contact = curVault.contacts.find((c) => c.id === contactId);
      if (!contact || contact.blocked || contact.revoked) return null;

      const now = getSynchronizedTime(clockAnchorRef.current);
      if (isRelationshipExpired(contact.relationshipExpiresAt, now)) return null;

      const msgId = wireEvent.type === 'chat_message' ? wireEvent.message.id : generateRandomId('evt');
      const plaintext = utf8ToBytes(JSON.stringify(wireEvent));
      const { nextState, packet } = ratchetEncrypt(contact.ratchet, plaintext, msgId);

      updateVault((prev) => ({
        ...prev,
        contacts: prev.contacts.map((c) => (c.id === contactId ? { ...c, ratchet: nextState } : c)),
      }));

      const env = relay.buildAndSendEnvelope(contact.signPublicKeyB64, kind, packet, 7 * 86_400_000, now);
      return env.id;
    },
    [updateVault]
  );

  // Send a DecryptedWireEvent over Group Epoch Encryption
  const sendGroupWireEvent = useCallback(
    (groupId: string, wireEvent: DecryptedWireEvent, kind: 'group_msg' | 'call_signal' = 'group_msg') => {
      const curVault = vaultRef.current;
      const relay = relayClientRef.current;
      if (!curVault.identity || !relay) return;

      const group = curVault.groups.find((g) => g.groupId === groupId);
      if (!group || group.revoked) return;

      const now = getSynchronizedTime(clockAnchorRef.current);
      const msgId = wireEvent.type === 'chat_message' ? wireEvent.message.id : generateRandomId('gevt');
      const { nextGroup, packet } = encryptGroupMessage(group, curVault.identity, wireEvent, msgId);

      updateVault((prev) => ({
        ...prev,
        groups: prev.groups.map((g) => (g.groupId === groupId ? nextGroup : g)),
      }));

      for (const member of group.members) {
        if (member.signPublicKeyB64 === curVault.identity.signPublicKeyB64) continue;
        relay.buildAndSendEnvelope(member.signPublicKeyB64, kind, packet, 7 * 86_400_000, now);
      }
    },
    [updateVault]
  );

  // Broadcast local profile/presence over E2EE ratchets only if opted in or explicitly updating profile
  const syncProfileToContacts = useCallback(
    (onlineFlag?: boolean) => {
      const curVault = vaultRef.current;
      if (!curVault.identity || !relayClientRef.current) return;
      const evt: DecryptedWireEvent = {
        type: 'profile_sync',
        displayName: curVault.identity.displayName,
        bio: curVault.identity.bio ?? '',
        statusText: curVault.identity.statusText ?? '',
        avatarDataUrl: curVault.identity.avatarDataUrl ?? null,
        online: onlineFlag ?? curVault.settings.sharePresence,
        sentAt: getSynchronizedTime(clockAnchorRef.current),
      };
      for (const c of curVault.contacts) {
        if (!c.blocked && !c.revoked) {
          sendDirectWireEvent(c.id, evt);
        }
      }
    },
    [sendDirectWireEvent]
  );

  // Handle incoming decrypted wire event
  const handleDecryptedWireEvent = useCallback(
    (convId: string, convType: 'direct' | 'group', senderName: string, senderPub: string, evt: DecryptedWireEvent) => {
      const curVault = vaultRef.current;
      if (!curVault.identity) return;
      const curCopy = getNovaCopy(curVault.settings.languageStyle);

      switch (evt.type) {
        case 'chat_message': {
          const safeAttachment = evt.message.attachment
            ? (() => {
                const validUrl = sanitizeMediaDataUrl(evt.message.attachment.dataUrl, evt.message.attachment.kind);
                if (!validUrl) return null;
                return {
                  ...evt.message.attachment,
                  fileName: sanitizeFileName(evt.message.attachment.fileName),
                  dataUrl: validUrl,
                };
              })()
            : null;
          const sanitizedText = sanitizeSafeText(evt.message.text, 8000);
          const msg: ChatMessage = {
            ...evt.message,
            senderSignPubB64: senderPub,
            senderName: sanitizeSafeText(senderName, 64) || 'Peer',
            text: sanitizedText,
            attachment: safeAttachment,
            replyTo: evt.message.replyTo
              ? {
                  messageId: sanitizeSafeText(evt.message.replyTo.messageId, 128),
                  senderName: sanitizeSafeText(evt.message.replyTo.senderName, 64),
                  preview: sanitizeSafeText(evt.message.replyTo.preview, 240),
                }
              : null,
            forwardedFrom: evt.message.forwardedFrom ? sanitizeSafeText(evt.message.forwardedFrom, 64) : undefined,
            conversationId: convId,
            conversationType: convType,
            status: 'delivered',
          };
          appendMessage(convId, msg);

          const isViewing = activeConvRef.current?.id === convId;
          if (!isViewing) {
            setUnreadCounts((prev) => ({ ...prev, [convId]: (prev[convId] ?? 0) + 1 }));
            const preview = curVault.settings.notificationPreview;
            if (preview === 'hidden') showToast(curCopy.notifHiddenPreview);
            else if (preview === 'sender_only') showToast(`${curCopy.notifSenderPreviewPrefix} ${senderName}`);
            else showToast(`${senderName}: ${msg.text || msg.attachment?.fileName || 'Attachment'}`);
          } else if (curVault.settings.sendReadReceipts && convType === 'direct') {
            sendDirectWireEvent(convId, {
              type: 'read_receipt',
              messageIds: [msg.id],
              readAt: getSynchronizedTime(clockAnchorRef.current),
            });
          }
          break;
        }

        case 'profile_sync': {
          if (convType !== 'direct') return;
          const safeDisplay = sanitizeSafeText(evt.displayName, 40).trim();
          const safeBio = evt.bio !== undefined ? sanitizeSafeText(evt.bio, 120) : undefined;
          const safeStatus = evt.statusText !== undefined ? sanitizeSafeText(evt.statusText, 120) : undefined;
          const safeAvatar = evt.avatarDataUrl !== undefined ? sanitizeAvatarDataUrl(evt.avatarDataUrl) : undefined;
          updateVault((prev) => ({
            ...prev,
            contacts: prev.contacts.map((c) =>
              c.id === convId
                ? {
                    ...c,
                    displayName: safeDisplay || c.displayName,
                    bio: safeBio !== undefined ? safeBio : c.bio,
                    statusText: safeStatus !== undefined ? safeStatus : c.statusText,
                    avatarDataUrl: safeAvatar !== undefined ? safeAvatar : c.avatarDataUrl,
                    peerOnline: !!evt.online,
                    lastPresenceAt: evt.online ? Date.now() : null,
                  }
                : c
            ),
          }));
          break;
        }

        case 'message_reaction': {
          const verifiedActor = senderPub;
          const cleanEmoji = sanitizeSafeText(evt.emoji, 16);
          if (!cleanEmoji) return;
          updateVault((prev) => {
            const list = prev.messages[convId] ?? [];
            return {
              ...prev,
              messages: {
                ...prev.messages,
                [convId]: list.map((m) => {
                  if (m.id !== evt.targetMessageId) return m;
                  const nextReactions = { ...m.reactions };
                  const arr = nextReactions[cleanEmoji] ?? [];
                  nextReactions[cleanEmoji] =
                    evt.action === 'add'
                      ? Array.from(new Set([...arr, verifiedActor]))
                      : arr.filter((p) => p !== verifiedActor);
                  return { ...m, reactions: nextReactions };
                }),
              },
            };
          });
          break;
        }

        case 'message_edit': {
          const cleanEdit = sanitizeSafeText(evt.newText, 8000);
          updateVault((prev) => ({
            ...prev,
            messages: {
              ...prev.messages,
              [convId]: (prev.messages[convId] ?? []).map((m) =>
                m.id === evt.targetMessageId && m.senderSignPubB64 === senderPub
                  ? { ...m, text: cleanEdit, editedAt: evt.editedAt }
                  : m
              ),
            },
          }));
          break;
        }

        case 'message_delete': {
          updateVault((prev) => ({
            ...prev,
            messages: {
              ...prev.messages,
              [convId]: (prev.messages[convId] ?? []).map((m) =>
                m.id === evt.targetMessageId && m.senderSignPubB64 === senderPub
                  ? { ...m, deletedForEveryone: true, text: '', attachment: null }
                  : m
              ),
            },
          }));
          break;
        }

        case 'read_receipt': {
          const readSet = new Set(evt.messageIds);
          updateVault((prev) => ({
            ...prev,
            messages: {
              ...prev.messages,
              [convId]: (prev.messages[convId] ?? []).map((m) =>
                readSet.has(m.id) ? { ...m, status: 'read' } : m
              ),
            },
          }));
          break;
        }

        case 'typing_indicator': {
          setTypingPeers((prev) => ({
            ...prev,
            [convId]: evt.isTyping ? Date.now() + 4500 : 0,
          }));
          break;
        }

        case 'screenshot_alert': {
          const safeMethod = sanitizeSafeText(evt.method, 64) || 'screen capture';
          appendMessage(convId, {
            id: generateRandomId('sys'),
            conversationId: convId,
            conversationType: convType,
            senderSignPubB64: senderPub,
            senderName,
            kind: 'system',
            text: `${senderName} triggered a screen-capture detection (${safeMethod}).`,
            reactions: {},
            createdAt: evt.detectedAt,
            expiresAt: null,
            status: 'delivered',
          });
          if (activeConvRef.current?.id === convId) {
            setScreenshotBanner(`${senderName} may have captured the screen (${safeMethod}).`);
          }
          break;
        }

        case 'rel_extend_proposal': {
          const proposal = evt.proposal as ExpirationExtensionProposal;
          if (!proposal || proposal.proposerSignPubB64 !== senderPub) return;
          if (proposal.relationshipPairKey !== canonicalPairKey(curVault.identity.signPublicKeyB64, senderPub)) {
            return;
          }
          const { proposerSigB64, ...unsigned } = proposal;
          if (!verifyObjectSignature(senderPub, unsigned, proposerSigB64)) return;
          updateVault((prev) => ({
            ...prev,
            contacts: prev.contacts.map((c) =>
              c.id === convId
                ? {
                    ...c,
                    pendingExtensionProposal: {
                      proposedExpiresAt: proposal.proposedExpiresAt,
                      proposerSignPubB64: proposal.proposerSignPubB64,
                      proposerSigB64: proposal.proposerSigB64,
                      createdAt: proposal.createdAt,
                    },
                  }
                : c
            ),
          }));
          showToast(`${senderName} proposed extending chat expiration`);
          break;
        }

        case 'rel_extend_approval': {
          const approval = evt.approval as ExpirationExtensionApproval;
          if (!verifyMutualExtensionApproval(curVault.identity.signPublicKeyB64, senderPub, approval)) {
            return;
          }
          updateVault((prev) => ({
            ...prev,
            contacts: prev.contacts.map((c) =>
              c.id === convId
                ? {
                    ...c,
                    relationshipExpiresAt: approval.proposedExpiresAt,
                    pendingExtensionProposal: null,
                  }
                : c
            ),
          }));
          appendMessage(convId, {
            id: generateRandomId('sys'),
            conversationId: convId,
            conversationType: 'direct',
            senderSignPubB64: senderPub,
            senderName,
            kind: 'system',
            text: 'Both participants co-signed the updated thread expiration timer.',
            reactions: {},
            createdAt: Date.now(),
            expiresAt: null,
            status: 'delivered',
          });
          break;
        }

        case 'relationship_revoke': {
          updateVault((prev) => {
            const nextMsgs = { ...prev.messages };
            delete nextMsgs[convId];
            return {
              ...prev,
              contacts: prev.contacts.map((c) => {
                if (c.id !== convId) return c;
                const clone = { ...c, ratchet: { ...c.ratchet } };
                scrubExpiredContactSecrets(clone);
                return clone;
              }),
              messages: nextMsgs,
            };
          });
          showToast(`Connection with ${senderName} was revoked and keys purged.`);
          break;
        }

        case 'group_sync': {
          const incomingGroup = evt.groupState as GroupChat;
          const selfPub = curVault.identity.signPublicKeyB64;
          updateVault((prev) => {
            const existing = prev.groups.find((g) => g.groupId === incomingGroup?.groupId);
            const validation = validateIncomingGroupSync({
              existing,
              incoming: incomingGroup,
              senderSignPubB64: senderPub,
              selfSignPubB64: selfPub,
              reason: evt.action,
            });
            if (!validation.accepted || !validation.sanitizedGroup) {
              return prev;
            }
            const nextGroup = validation.sanitizedGroup;
            if (!existing) {
              return { ...prev, groups: [...prev.groups, nextGroup] };
            }
            return {
              ...prev,
              groups: prev.groups.map((g) => (g.groupId === nextGroup.groupId ? nextGroup : g)),
            };
          });
          break;
        }
      }
    },
    [appendMessage, sendDirectWireEvent, showToast, updateVault]
  );

  // Handle incoming call signaling
  const handleIncomingCallSignal = useCallback(
    async (peerPub: string, peerName: string, signal: CallSignalPayload) => {
      const curIdentity = vaultRef.current.identity;
      const cm = callManagerRef.current;
      if (!curIdentity || !cm) return;

      switch (signal.type) {
        case 'call_offer': {
          incomingOfferRef.current = {
            peerSignPubB64: peerPub,
            offer: signal.sdp,
            callId: signal.callId,
            mode: signal.mode,
          };
          setActiveCall({
            callId: signal.callId,
            mode: signal.mode,
            status: 'ringing_in',
            peerSignPubB64: peerPub,
            peerName,
            groupId: signal.groupId ?? null,
            startedAt: null,
            sasCode: computeCallSasCode(signal.callId, curIdentity.signPublicKeyB64, peerPub),
            muted: false,
            cameraEnabled: signal.mode === 'video',
            speakerMuted: false,
            localStream: null,
            remoteStreams: {},
            errorMessage: null,
          });
          break;
        }
        case 'call_answer': {
          await cm.handleRemoteAnswer(peerPub, signal.sdp);
          setActiveCall((prev) =>
            prev && prev.callId === signal.callId
              ? { ...prev, status: 'active', startedAt: prev.startedAt ?? Date.now() }
              : prev
          );
          break;
        }
        case 'call_ice': {
          await cm.handleRemoteIce(peerPub, signal.candidate);
          break;
        }
        case 'call_reject':
        case 'call_hangup': {
          cm.closeAll();
          setActiveCall(null);
          showToast(`Call ended (${peerName})`);
          break;
        }
      }
    },
    [showToast]
  );

  // Initialize Relay Client & WebRTC Manager whenever identity is active
  useEffect(() => {
    const identity = vault.identity;
    if (!identity) return;

    const relay = new NovaRelayClient({
      onStatusChange: (status) => {
        setRelayStatus(status);
        if (status === 'authenticated' && vaultRef.current.settings.sharePresence) {
          setTimeout(() => syncProfileToContacts(true), 250);
        }
      },
      onServerTime: (serverTs, relayMeta) => {
        try {
          const anchor = createClockAnchor(serverTs, relayMeta);
          setClockAnchor((prev) => prev ?? anchor);
        } catch {
          // Reject tampered server timestamps
        }
      },
      onEnvelope: (env: RelayEnvelope) => {
        const curVault = vaultRef.current;
        if (!curVault.identity) return;

        const senderContact = curVault.contacts.find((c) => c.signPublicKeyB64 === env.fromSignPubB64);
        if (senderContact?.blocked) return;

        const { signatureB64, ...unsignedEnv } = env;
        if (!verifyObjectSignature(env.fromSignPubB64, unsignedEnv, signatureB64)) {
          return;
        }

        if (env.kind === 'purge_notice') {
          if (senderContact) {
            updateVault((prev) => {
              const nextMsgs = { ...prev.messages };
              delete nextMsgs[senderContact.id];
              return {
                ...prev,
                contacts: prev.contacts.filter((c) => c.id !== senderContact.id),
                messages: nextMsgs,
              };
            });
          }
          return;
        }

        if (env.kind === 'ratchet_msg' || (env.kind === 'call_signal' && senderContact)) {
          if (!senderContact || senderContact.revoked) return;
          try {
            const packet = env.ciphertextPayload as Parameters<typeof ratchetDecrypt>[1];
            const { nextState, plaintext } = ratchetDecrypt(senderContact.ratchet, packet);

            updateVault((prev) => ({
              ...prev,
              contacts: prev.contacts.map((c) =>
                c.id === senderContact.id ? { ...c, ratchet: nextState } : c
              ),
            }));

            const parsed = JSON.parse(bytesToUtf8(plaintext));
            if (env.kind === 'call_signal') {
              void handleIncomingCallSignal(
                senderContact.signPublicKeyB64,
                senderContact.displayName,
                parsed as CallSignalPayload
              );
            } else {
              handleDecryptedWireEvent(
                senderContact.id,
                'direct',
                senderContact.displayName,
                senderContact.signPublicKeyB64,
                parsed as DecryptedWireEvent
              );
            }
          } catch {
            // Decryption / replay / tamper failure -> silently drop
          }
          return;
        }

        if (env.kind === 'group_msg') {
          const packet = env.ciphertextPayload as GroupEncryptedPacket;
          const grp = curVault.groups.find((g) => g.groupId === packet.groupId);
          if (!grp || grp.revoked) return;
          try {
            const { nextGroup, payload } = decryptGroupMessage<DecryptedWireEvent>(grp, packet);
            updateVault((prev) => ({
              ...prev,
              groups: prev.groups.map((g) => (g.groupId === grp.groupId ? nextGroup : g)),
            }));
            const member = grp.members.find((m) => m.signPublicKeyB64 === packet.senderSignPubB64);
            handleDecryptedWireEvent(
              grp.groupId,
              'group',
              member?.displayName ?? 'Group Member',
              packet.senderSignPubB64,
              payload
            );
          } catch {
            // Invalid epoch or replay
          }
        }
      },
      onJoinRequest: (joinPayload: JoinHandshakePayload) => {
        const curVault = vaultRef.current;
        if (!curVault.identity) return;
        const localInv = curVault.pendingInvitations.find((i) => i.inviteId === joinPayload.inviteId);
        if (!localInv) return;

        try {
          const now = getSynchronizedTime(clockAnchorRef.current);
          const { updatedInvite, contact, ackPayload } = finalizeInvitationAsCreator(
            curVault.identity,
            localInv,
            joinPayload,
            now
          );

          void relay.sendJoinAck(joinPayload.inviteId, ackPayload, joinPayload.joinerSignPubB64);

          const contactWithBackupFlag: ContactRelationship = {
            ...contact,
            recoveryKeyBackedUp: false,
          };

          updateVault((prev) => {
            const exists = prev.contacts.some((c) => c.id === contactWithBackupFlag.id);
            return {
              ...prev,
              pendingInvitations: prev.pendingInvitations.map((i) =>
                i.inviteId === updatedInvite.inviteId ? updatedInvite : i
              ),
              contacts: exists
                ? prev.contacts.map((c) => (c.id === contactWithBackupFlag.id ? contactWithBackupFlag : c))
                : [contactWithBackupFlag, ...prev.contacts],
            };
          });
          triggerHaptic(curVault.settings.hapticsEnabled, 'success');
          setConnectedBannerPeer(contactWithBackupFlag.displayName);
          setTimeout(() => setConnectedBannerPeer(null), 4200);
          setRecoveryBackupTarget((cur) => cur ?? contactWithBackupFlag);
        } catch {
          // Reject invalid/replayed join request
        }
      },
      onJoinAck: (ackPayload: JoinAcceptAckPayload) => {
        const curVault = vaultRef.current;
        if (!curVault.identity) return;
        const pending = pendingJoinsAsJoinerRef.current.get(`${ackPayload.inviteId}:${ackPayload.joinNonce}`);
        if (!pending) return;

        try {
          const contact = completeInvitationAsJoiner(
            curVault.identity,
            pending,
            ackPayload,
            getSynchronizedTime(clockAnchorRef.current)
          );
          const contactWithBackupFlag: ContactRelationship = {
            ...contact,
            recoveryKeyBackedUp: false,
          };
          pendingJoinsAsJoinerRef.current.delete(`${ackPayload.inviteId}:${ackPayload.joinNonce}`);
          updateVault((prev) => ({
            ...prev,
            contacts: [contactWithBackupFlag, ...prev.contacts.filter((c) => c.id !== contactWithBackupFlag.id)],
          }));
          setActiveConv({ id: contactWithBackupFlag.id, type: 'direct' });
          triggerHaptic(curVault.settings.hapticsEnabled, 'success');
          setConnectedBannerPeer(contactWithBackupFlag.displayName);
          setTimeout(() => setConnectedBannerPeer(null), 4200);
          setRecoveryBackupTarget((cur) => cur ?? contactWithBackupFlag);
        } catch {
          // Ignore invalid ACK
        }
      },
      onDeliveryConfirmed: (envelopeId) => {
        updateVault((prev) => {
          const nextMsgs: Record<string, ChatMessage[]> = {};
          for (const [cid, list] of Object.entries(prev.messages)) {
            nextMsgs[cid] = list.map((m) =>
              m.id === envelopeId && m.status === 'sending' ? { ...m, status: 'delivered' } : m
            );
          }
          return { ...prev, messages: nextMsgs };
        });
      },
      onError: () => {},
    });

    relayClientRef.current = relay;
    relay.connect(identity);
    void relay.syncServerTime();

    const cm = new WebRtcCallManager({
      onSendSignal: (peerSignPubB64, signal) => {
        sendDirectWireEvent(peerSignPubB64, signal as unknown as DecryptedWireEvent, 'call_signal');
      },
      onRemoteStream: (peerSignPubB64, stream) => {
        setActiveCall((prev) =>
          prev
            ? {
                ...prev,
                status: 'active',
                startedAt: prev.startedAt ?? Date.now(),
                remoteStreams: { ...prev.remoteStreams, [peerSignPubB64]: stream },
              }
            : null
        );
      },
      onPeerDisconnected: () => {},
    });
    callManagerRef.current = cm;

    const handshakePoll = setInterval(async () => {
      const cur = vaultRef.current;
      if (!cur.identity) return;
      if (cur.pendingInvitations.length > 0) {
        const joins = await relay.pollPendingJoins(cur.pendingInvitations.map((i) => i.inviteId));
        for (const j of joins) {
          const localInv = vaultRef.current.pendingInvitations.find((i) => i.inviteId === j.inviteId);
          if (localInv && !localInv.consumedJoinNonces.includes(j.joinNonce)) {
            try {
              const { updatedInvite, contact, ackPayload } = finalizeInvitationAsCreator(
                cur.identity,
                localInv,
                j,
                getSynchronizedTime(clockAnchorRef.current)
              );
              await relay.sendJoinAck(j.inviteId, ackPayload, j.joinerSignPubB64);
              const contactWithBackupFlag: ContactRelationship = {
                ...contact,
                recoveryKeyBackedUp: false,
              };
              updateVault((prev) => ({
                ...prev,
                pendingInvitations: prev.pendingInvitations.map((i) =>
                  i.inviteId === updatedInvite.inviteId ? updatedInvite : i
                ),
                contacts: [contactWithBackupFlag, ...prev.contacts.filter((c) => c.id !== contactWithBackupFlag.id)],
              }));
              triggerHaptic(cur.settings.hapticsEnabled, 'success');
              setConnectedBannerPeer(contactWithBackupFlag.displayName);
              setTimeout(() => setConnectedBannerPeer(null), 4200);
              setRecoveryBackupTarget((curTarget) => curTarget ?? contactWithBackupFlag);
            } catch {
              // ignore invalid
            }
          }
        }
      }

      for (const [key, pending] of pendingJoinsAsJoinerRef.current.entries()) {
        const ack = await relay.pollJoinAck(pending.inviteId, pending.joinNonce);
        if (ack && cur.identity) {
          try {
            const contact = completeInvitationAsJoiner(
              cur.identity,
              pending,
              ack,
              getSynchronizedTime(clockAnchorRef.current)
            );
            const contactWithBackupFlag: ContactRelationship = {
              ...contact,
              recoveryKeyBackedUp: false,
            };
            pendingJoinsAsJoinerRef.current.delete(key);
            updateVault((prev) => ({
              ...prev,
              contacts: [contactWithBackupFlag, ...prev.contacts.filter((c) => c.id !== contactWithBackupFlag.id)],
            }));
            setActiveConv({ id: contactWithBackupFlag.id, type: 'direct' });
            triggerHaptic(cur.settings.hapticsEnabled, 'success');
            setConnectedBannerPeer(contactWithBackupFlag.displayName);
            setTimeout(() => setConnectedBannerPeer(null), 4200);
            setRecoveryBackupTarget((curTarget) => curTarget ?? contactWithBackupFlag);
          } catch {
            // ignore
          }
        }
      }
    }, 3500);

    return () => {
      clearInterval(handshakePoll);
      relay.disconnect();
      cm.closeAll();
    };
  }, [
    vault.identity?.signPublicKeyB64,
    handleDecryptedWireEvent,
    handleIncomingCallSignal,
    sendDirectWireEvent,
    showToast,
    syncProfileToContacts,
    updateVault,
  ]);

  // Continuous Expiration Sweep
  useEffect(() => {
    if (!vault.identity) return;
    const sweep = setInterval(() => {
      const now = getSynchronizedTime(clockAnchorRef.current);
      updateVault((prev) => {
        let changed = false;
        const nextContacts: ContactRelationship[] = [];
        const nextMsgs = { ...prev.messages };

        for (const c of prev.contacts) {
          if (isRelationshipExpired(c.relationshipExpiresAt, now)) {
            changed = true;
            const clone = { ...c, ratchet: { ...c.ratchet } };
            scrubExpiredContactSecrets(clone);
            delete nextMsgs[c.id];
            void relayClientRef.current?.purgeRelayPair(c.signPublicKeyB64);
            continue;
          }
          nextContacts.push(c);
        }

        const nextGroups: GroupChat[] = [];
        for (const g of prev.groups) {
          if (isRelationshipExpired(g.expiresAt, now)) {
            changed = true;
            delete nextMsgs[g.groupId];
            continue;
          }
          nextGroups.push(g);
        }

        for (const [cid, list] of Object.entries(nextMsgs)) {
          const filtered = list
            .filter((m) => m.expiresAt === null || m.expiresAt > now)
            .map((m) => {
              if (m.attachment && m.attachment.expiresAt !== null && m.attachment.expiresAt <= now) {
                changed = true;
                return { ...m, attachment: null, text: m.text || 'Attachment expired' };
              }
              return m;
            });
          if (filtered.length !== list.length) {
            changed = true;
          }
          nextMsgs[cid] = filtered;
        }

        if (!changed) return prev;
        return {
          ...prev,
          contacts: nextContacts,
          groups: nextGroups,
          messages: nextMsgs,
        };
      });
    }, 5000);

    return () => clearInterval(sweep);
  }, [vault.identity, updateVault]);

  // Web Screen-Capture Mitigation Hooks (always blur sensitive key backup views on focus loss)
  const isSensitiveKeyOpen = sensitiveKeyViewActive || recoveryBackupTarget !== null;
  useEffect(() => {
    if (!vault.identity) return;
    return attachWebCaptureMitigations({
      enabled: vault.settings.screenshotProtectionEnabled || isSensitiveKeyOpen,
      curtainOnBlur: vault.settings.privacyCurtainOnBlur || isSensitiveKeyOpen,
      onCurtainChange: setPrivacyCurtain,
      onCaptureSuspected: (method) => {
        if (activeConvRef.current?.type === 'direct') {
          sendDirectWireEvent(activeConvRef.current.id, {
            type: 'screenshot_alert',
            method,
            detectedAt: getSynchronizedTime(clockAnchorRef.current),
          });
        }
      },
    });
  }, [
    vault.identity,
    vault.settings.screenshotProtectionEnabled,
    vault.settings.privacyCurtainOnBlur,
    isSensitiveKeyOpen,
    sendDirectWireEvent,
  ]);

  const activeContact = useMemo(
    () =>
      activeConv?.type === 'direct'
        ? vault.contacts.find((c) => c.id === activeConv.id) ?? null
        : null,
    [activeConv, vault.contacts]
  );

  const activeGroup = useMemo(
    () =>
      activeConv?.type === 'group'
        ? vault.groups.find((g) => g.groupId === activeConv.id) ?? null
        : null,
    [activeConv, vault.groups]
  );

  const synchronizedNow = getSynchronizedTime(clockAnchor);
  const clockRollbackDetected = detectClockRollback(clockAnchor);

  const toggleThemePref = () => {
    triggerHaptic(vault.settings.hapticsEnabled, 'light');
    updateVault((prev) => ({
      ...prev,
      settings: {
        ...prev.settings,
        theme: prev.settings.theme === 'dark' ? 'light' : 'dark',
      },
    }));
  };

  const toggleLanguagePref = () => {
    triggerHaptic(vault.settings.hapticsEnabled, 'light');
    updateVault((prev) => ({
      ...prev,
      settings: {
        ...prev.settings,
        languageStyle: prev.settings.languageStyle === 'casual' ? 'classic' : 'casual',
      },
    }));
  };

  // Onboarding gate
  if (!vault.identity) {
    return (
      <MotionConfig reducedMotion={vault.settings.reducedMotion ? 'always' : 'never'}>
        <OnboardingViews
          step={onboardingStep}
          setStep={setOnboardingStep}
          copy={copy}
          theme={vault.settings.theme}
          languageStyle={vault.settings.languageStyle}
          onToggleTheme={toggleThemePref}
          onToggleLanguageStyle={toggleLanguagePref}
          unlockError={unlockError}
          onUnlockVault={async (pass) => {
            try {
              const loaded = await loadVaultFromBrowserAsync(pass);
              if (loaded?.identity) {
                setVaultPassphrase(pass);
                vaultRef.current = loaded;
                setVault(loaded);
                setUnlockError(null);
                const unbacked = loaded.contacts.find(
                  (c) => !c.blocked && !c.revoked && c.recoveryKeyBackedUp === false
                );
                if (unbacked) setRecoveryBackupTarget(unbacked);
                triggerHaptic(loaded.settings.hapticsEnabled, 'success');
              }
            } catch (err) {
              setUnlockError(err instanceof Error ? err.message : 'Incorrect passphrase');
            }
          }}
          onWipeVault={() => {
            wipeVaultFromBrowser();
            const empty = createEmptyVaultState();
            vaultRef.current = empty;
            setVault(empty);
            setVaultPassphrase(undefined);
            setOnboardingStep('welcome');
          }}
          onCompleteIdentity={(identity, pass) => {
            if (pass && pass.length < 8) {
              showToast('Vault passphrase must be at least 8 characters.');
              return;
            }
            const freshState: NovaVaultState = {
              ...createEmptyVaultState(),
              identity,
              settings: {
                ...vaultRef.current.settings,
                vaultLockEnabled: !!pass,
              },
            };
            setVaultPassphrase(pass);
            vaultRef.current = freshState;
            setVault(freshState);
            void sealVaultToBrowserAsync(freshState, pass);
          }}
        />
      </MotionConfig>
    );
  }

  // Combined conversation list for sidebar
  const conversationItems = [
    ...vault.contacts
      .filter((c) => !c.blocked)
      .map((c) => {
        const msgs = vault.messages[c.id] ?? [];
        const last = msgs[msgs.length - 1];
        const isOnline = !!c.peerOnline && !!c.lastPresenceAt && Date.now() - c.lastPresenceAt < 180_000;
        return {
          id: c.id,
          type: 'direct' as const,
          title: c.displayName,
          seed: c.signPublicKeyB64,
          avatarDataUrl: c.avatarDataUrl,
          isOnline,
          preview: last
            ? last.deletedForEveryone
              ? 'Message deleted'
              : last.text || last.attachment?.fileName || 'Encrypted attachment'
            : c.statusText || 'Verified session ready',
          timestamp: last?.createdAt ?? c.createdAt,
          verified: c.verified,
          unread: unreadCounts[c.id] ?? 0,
        };
      }),
    ...vault.groups.map((g) => {
      const msgs = vault.messages[g.groupId] ?? [];
      const last = msgs[msgs.length - 1];
      return {
        id: g.groupId,
        type: 'group' as const,
        title: g.name,
        seed: g.groupId,
        avatarDataUrl: null,
        isOnline: undefined,
        preview: last
          ? last.text || last.attachment?.fileName || 'Encrypted attachment'
          : `${g.members.length} members · Epoch ${g.epoch}`,
        timestamp: last?.createdAt ?? g.createdAt,
        verified: true,
        unread: unreadCounts[g.groupId] ?? 0,
      };
    }),
  ]
    .filter((item) => (chatListFilter === 'all' ? true : item.type === chatListFilter))
    .filter((item) => {
      if (!globalSearch.trim()) return true;
      const q = globalSearch.toLowerCase();
      if (item.title.toLowerCase().includes(q)) return true;
      return (vault.messages[item.id] ?? []).some((m) => m.text.toLowerCase().includes(q));
    })
    .sort((a, b) => b.timestamp - a.timestamp);

  const selectConversation = (id: string, type: 'direct' | 'group') => {
    setActiveConv({ id, type });
    setMainTab('chats');
    setUnreadCounts((prev) => ({ ...prev, [id]: 0 }));
    if (type === 'direct' && vault.settings.sendReadReceipts) {
      const unreadIds = (vault.messages[id] ?? [])
        .filter((m) => m.senderSignPubB64 !== vault.identity!.signPublicKeyB64 && m.status !== 'read')
        .map((m) => m.id);
      if (unreadIds.length > 0) {
        sendDirectWireEvent(id, {
          type: 'read_receipt',
          messageIds: unreadIds,
          readAt: synchronizedNow,
        });
      }
    }
  };

  return (
    <MotionConfig reducedMotion={vault.settings.reducedMotion ? 'always' : 'never'}>
      <div className="h-screen w-screen bg-slate-50 dark:bg-[#07070B] text-slate-900 dark:text-[#F3F4F8] flex flex-col overflow-hidden">
        {/* Privacy Curtain Overlay on Focus Loss */}
        {privacyCurtain && (
          <div className="fixed inset-0 z-[70] bg-slate-950/85 dark:bg-[#07070B]/92 backdrop-blur-2xl flex flex-col items-center justify-center p-6 text-center pointer-events-none text-white">
            <Lock className="w-8 h-8 text-violet-400 mb-3" />
            <div className="font-display text-lg font-semibold">NOVA Privacy Curtain</div>
            <p className="mt-1 text-xs text-slate-300">Return focus to view decrypted chats</p>
          </div>
        )}

        {/* Toast Notice */}
        <AnimatePresence>
          {toastNotice && (
            <motion.div
              initial={{ opacity: 0, y: -10, scale: 0.96 }}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              exit={{ opacity: 0, y: -10, scale: 0.96 }}
              className="fixed top-4 right-4 z-[60] max-w-sm px-4 py-3 rounded-2xl bg-white/95 dark:bg-[#141422]/95 backdrop-blur-md border border-slate-200 dark:border-violet-500/35 text-xs text-slate-900 dark:text-slate-100 shadow-2xl"
            >
              {toastNotice}
            </motion.div>
          )}
        </AnimatePresence>

        {/* Animated Connection Celebration Banner */}
        <AnimatePresence>
          {connectedBannerPeer && (
            <motion.div
              initial={{ opacity: 0, y: -16, scale: 0.95 }}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              exit={{ opacity: 0, y: -16, scale: 0.95 }}
              className="fixed top-4 left-1/2 -translate-x-1/2 z-[65] w-[92%] max-w-md p-4 rounded-3xl bg-white dark:bg-[#131322] border border-violet-500/40 shadow-2xl flex items-center gap-3.5"
            >
              <div className="w-10 h-10 rounded-2xl bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center shrink-0">
                <CheckCircle2 className="w-5 h-5 text-emerald-500 dark:text-emerald-400" />
              </div>
              <div className="min-w-0 flex-1">
                <div className="font-display text-sm font-semibold text-slate-900 dark:text-white">
                  {copy.connectedSuccessTitle}
                </div>
                <div className="text-xs text-slate-600 dark:text-slate-300 truncate">
                  {connectedBannerPeer} · {copy.connectedSuccessBody}
                </div>
              </div>
            </motion.div>
          )}
        </AnimatePresence>

        {/* Offline Banner */}
        {(browserOffline || relayStatus === 'disconnected') && (
          <div className="px-4 py-2 bg-amber-500/15 border-b border-amber-500/25 flex items-center justify-center gap-2 text-xs text-amber-800 dark:text-amber-200 shrink-0">
            <WifiOff className="w-3.5 h-3.5 shrink-0" />
            <span>{copy.offlineBanner}</span>
          </div>
        )}

        <div className={`flex-1 flex min-h-0 ${privacyCurtain ? 'nova-privacy-curtain' : ''}`}>
          {/* Left Navigation Rail (Desktop >= 1024px) */}
          <aside className="hidden lg:flex w-16 border-r border-slate-200 dark:border-[#1D1D2E] bg-white dark:bg-[#0B0B12] flex-col items-center justify-between py-4 shrink-0">
            <div className="flex flex-col items-center gap-3">
              <div className="w-10 h-10 rounded-2xl bg-gradient-to-br from-violet-600/20 to-sky-500/20 border border-violet-500/30 flex items-center justify-center mb-2">
                <ShieldCheck className="w-5 h-5 text-violet-600 dark:text-violet-400" />
              </div>
              {[
                { id: 'chats' as const, label: 'Chats', icon: MessageSquare },
                { id: 'contacts' as const, label: copy.contactsTitle, icon: Users },
                { id: 'settings' as const, label: copy.settingsTitle, icon: Settings },
              ].map((tab) => {
                const Icon = tab.icon;
                const active = mainTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => {
                      setMainTab(tab.id);
                      if (tab.id === 'contacts') setSettingsSection('contacts');
                      if (tab.id === 'settings' && settingsSection === 'contacts') setSettingsSection('privacy');
                    }}
                    className={`w-11 h-11 rounded-2xl flex items-center justify-center transition-all ${
                      active
                        ? 'bg-gradient-to-br from-violet-600 to-indigo-600 text-white shadow-md shadow-violet-600/25'
                        : 'text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-[#161624]'
                    }`}
                    aria-label={tab.label}
                    title={tab.label}
                  >
                    <Icon className="w-5 h-5" />
                  </button>
                );
              })}
            </div>

            <button
              type="button"
              onClick={() => {
                setMainTab('settings');
                setSettingsSection('profile');
              }}
              className="rounded-2xl hover:opacity-90 transition-opacity"
              title={vault.identity.displayName}
            >
              <Identicon
                seed={vault.identity.signPublicKeyB64}
                label={vault.identity.displayName}
                avatarDataUrl={vault.identity.avatarDataUrl}
                isOnline={vault.settings.sharePresence}
                size={38}
              />
            </button>
          </aside>

          {/* Main Workspace Area */}
          {mainTab === 'chats' ? (
            <div className="flex-1 flex min-w-0 min-h-0">
              {/* Chat List Sidebar */}
              <section
                className={`${
                  activeConv ? 'hidden lg:flex' : 'flex'
                } w-full lg:w-80 xl:w-96 border-r border-slate-200 dark:border-[#1D1D2E] bg-white dark:bg-[#0C0C14] flex-col shrink-0`}
              >
                <div className="p-4 border-b border-slate-200 dark:border-[#1D1D2E] space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <div>
                      <h1 className="font-display text-lg font-semibold text-slate-900 dark:text-white tracking-tight">
                        NOVA Chat
                      </h1>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">
                        {relayStatus === 'authenticated'
                          ? 'Encrypted relay ready'
                          : relayStatus === 'connecting'
                            ? copy.loadingLabel
                            : 'Offline'}
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => setActiveModal('create_connection')}
                        className="h-9 px-3 rounded-xl bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 text-xs font-medium text-white inline-flex items-center gap-1.5 whitespace-nowrap shadow-sm"
                      >
                        <Plus className="w-3.5 h-3.5" />
                        {copy.connect}
                      </button>
                      <button
                        type="button"
                        onClick={() => setActiveModal('join_connection')}
                        className="w-9 h-9 rounded-xl bg-slate-100 dark:bg-[#161624] hover:bg-slate-200 dark:hover:bg-[#1F1F33] border border-slate-200 dark:border-[#26263C] flex items-center justify-center text-slate-700 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white"
                        title={copy.joinConnectionTitle}
                        aria-label={copy.joinConnectionTitle}
                      >
                        <KeyRound className="w-4 h-4" />
                      </button>
                      <button
                        type="button"
                        onClick={() => setActiveModal('create_group')}
                        className="w-9 h-9 rounded-xl bg-slate-100 dark:bg-[#161624] hover:bg-slate-200 dark:hover:bg-[#1F1F33] border border-slate-200 dark:border-[#26263C] flex items-center justify-center text-slate-700 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white"
                        title={copy.makeAGroup}
                        aria-label={copy.makeAGroup}
                      >
                        <UserPlus className="w-4 h-4" />
                      </button>
                    </div>
                  </div>

                  <div className="relative">
                    <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                    <input
                      type="text"
                      value={globalSearch}
                      onChange={(e) => setGlobalSearch(e.target.value)}
                      placeholder={copy.searchChats}
                      className="w-full h-9 pl-9 pr-3 rounded-xl bg-slate-100 dark:bg-[#08080E] border border-slate-200 dark:border-[#222236] text-xs text-slate-900 dark:text-white placeholder-slate-400 dark:placeholder-slate-500 focus:outline-none focus:border-violet-500"
                    />
                  </div>

                  <div className="grid grid-cols-3 gap-1 p-1 rounded-xl bg-slate-100 dark:bg-[#08080E] border border-slate-200 dark:border-[#1E1E30]">
                    {(['all', 'direct', 'group'] as const).map((tab) => (
                      <button
                        key={tab}
                        type="button"
                        onClick={() => setChatListFilter(tab)}
                        className={`h-7 rounded-lg text-[11px] font-medium capitalize transition-colors ${
                          chatListFilter === tab
                            ? 'bg-white dark:bg-[#19192A] text-slate-900 dark:text-white shadow-sm'
                            : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                        }`}
                      >
                        {tab === 'all' ? 'All' : tab === 'direct' ? 'Direct' : 'Groups'}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="flex-1 overflow-y-auto divide-y divide-slate-100 dark:divide-[#171726]">
                  {conversationItems.length === 0 ? (
                    <div className="p-8 text-center space-y-4">
                      <div className="w-12 h-12 rounded-2xl bg-slate-100 dark:bg-[#141422] border border-slate-200 dark:border-[#242438] flex items-center justify-center mx-auto">
                        <Link2 className="w-5 h-5 text-violet-500 dark:text-violet-400" />
                      </div>
                      <div>
                        <div className="text-sm font-medium text-slate-900 dark:text-white">
                          {copy.emptyChatsTitle}
                        </div>
                        <p className="mt-1 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                          {copy.emptyChatsBody}
                        </p>
                      </div>
                      <div className="flex flex-col gap-2 pt-1">
                        <button
                          type="button"
                          onClick={() => setActiveModal('create_connection')}
                          className="h-10 rounded-2xl bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 text-xs font-medium text-white"
                        >
                          {copy.inviteYourPeople}
                        </button>
                        <button
                          type="button"
                          onClick={() => setActiveModal('join_connection')}
                          className="h-10 rounded-2xl bg-slate-100 dark:bg-[#161624] border border-slate-200 dark:border-[#26263C] text-xs font-medium text-slate-800 dark:text-slate-200"
                        >
                          {copy.joinConnectionTitle}
                        </button>
                      </div>
                    </div>
                  ) : (
                    conversationItems.map((item) => {
                      const isSelected = activeConv?.id === item.id;
                      return (
                        <button
                          key={item.id}
                          type="button"
                          onClick={() => selectConversation(item.id, item.type)}
                          className={`w-full px-4 py-3.5 flex items-center gap-3 text-left transition-colors ${
                            isSelected
                              ? 'bg-violet-50 dark:bg-[#161626]'
                              : 'hover:bg-slate-50 dark:hover:bg-[#11111C]'
                          }`}
                        >
                          <Identicon
                            seed={item.seed}
                            label={item.title}
                            avatarDataUrl={item.avatarDataUrl}
                            isOnline={item.isOnline}
                            size={44}
                            isGroup={item.type === 'group'}
                          />
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center justify-between gap-2">
                              <span className="text-sm font-medium text-slate-900 dark:text-white truncate">
                                {item.title}
                              </span>
                              <span className="text-[11px] text-slate-500 font-mono tabular-nums shrink-0">
                                {new Date(item.timestamp).toLocaleTimeString([], {
                                  hour: '2-digit',
                                  minute: '2-digit',
                                })}
                              </span>
                            </div>
                            <div className="flex items-center justify-between gap-2 mt-0.5">
                              <span className="text-xs text-slate-500 dark:text-slate-400 truncate">
                                {item.preview}
                              </span>
                              {item.unread > 0 && (
                                <span className="px-1.5 py-0.5 rounded-md bg-violet-600 text-[10px] font-mono text-white shrink-0">
                                  {item.unread}
                                </span>
                              )}
                            </div>
                          </div>
                        </button>
                      );
                    })
                  )}
                </div>
              </section>

              {/* Active Conversation Pane */}
              <div className={`${activeConv ? 'flex' : 'hidden lg:flex'} flex-1 min-w-0 min-h-0`}>
                <ChatThread
                  selfSignPubB64={vault.identity.signPublicKeyB64}
                  copy={copy}
                  hapticsEnabled={vault.settings.hapticsEnabled}
                  activeContact={activeContact}
                  activeGroup={activeGroup}
                  messages={activeConv ? vault.messages[activeConv.id] ?? [] : []}
                  allContacts={vault.contacts}
                  allGroups={vault.groups}
                  isPeerTyping={!!activeConv && (typingPeers[activeConv.id] ?? 0) > Date.now()}
                  disableCopy={vault.settings.disableCopyOnSensitiveChats}
                  screenshotAlertBanner={screenshotBanner}
                  onDismissScreenshotAlert={() => setScreenshotBanner(null)}
                  onBackMobile={() => setActiveConv(null)}
                  onSendText={(text, replyTo, ttlMs) => {
                    if (!activeConv || !vault.identity) return;
                    const { messageId, wireEvent } = createOutgoingTextEvent({
                      senderSignPubB64: vault.identity.signPublicKeyB64,
                      senderName: vault.identity.displayName,
                      text,
                      replyTo,
                      messageTtlMs: ttlMs,
                      now: synchronizedNow,
                    });

                    if (activeConv.type === 'direct') {
                      sendDirectWireEvent(activeConv.id, wireEvent);
                    } else {
                      sendGroupWireEvent(activeConv.id, wireEvent);
                    }

                    appendMessage(activeConv.id, {
                      ...(wireEvent.type === 'chat_message' ? wireEvent.message : ({} as ChatMessage)),
                      id: messageId,
                      conversationId: activeConv.id,
                      conversationType: activeConv.type,
                      status: 'relayed',
                    });
                  }}
                  onSendTyping={(isTyping) => {
                    if (!activeConv || !vault.settings.sendTypingIndicators) return;
                    const evt: DecryptedWireEvent = {
                      type: 'typing_indicator',
                      isTyping,
                      sentAt: synchronizedNow,
                    };
                    if (activeConv.type === 'direct') sendDirectWireEvent(activeConv.id, evt);
                  }}
                  onSendAttachment={(attachment: EncryptedAttachmentPayload, caption: string, ttlMs: number | null) => {
                    if (!activeConv || !vault.identity) return;
                    const { messageId, wireEvent } = createOutgoingAttachmentEvent({
                      senderSignPubB64: vault.identity.signPublicKeyB64,
                      senderName: vault.identity.displayName,
                      caption,
                      attachment,
                      conversationType: activeConv.type,
                      messageTtlMs: ttlMs,
                      now: synchronizedNow,
                    });
                    if (activeConv.type === 'direct') sendDirectWireEvent(activeConv.id, wireEvent);
                    else sendGroupWireEvent(activeConv.id, wireEvent);

                    appendMessage(activeConv.id, {
                      ...(wireEvent.type === 'chat_message' ? wireEvent.message : ({} as ChatMessage)),
                      id: messageId,
                      conversationId: activeConv.id,
                      conversationType: activeConv.type,
                      status: 'relayed',
                    });
                  }}
                  onReactMessage={(messageId, emoji) => {
                    if (!activeConv || !vault.identity) return;
                    const existing = (vault.messages[activeConv.id] ?? []).find((m) => m.id === messageId);
                    const alreadyReacted = existing?.reactions[emoji]?.includes(vault.identity.signPublicKeyB64);
                    const action = alreadyReacted ? 'remove' : 'add';
                    const evt: DecryptedWireEvent = {
                      type: 'message_reaction',
                      targetMessageId: messageId,
                      emoji,
                      action,
                      actorSignPubB64: vault.identity.signPublicKeyB64,
                    };
                    if (activeConv.type === 'direct') sendDirectWireEvent(activeConv.id, evt);
                    else sendGroupWireEvent(activeConv.id, evt);
                    handleDecryptedWireEvent(
                      activeConv.id,
                      activeConv.type,
                      vault.identity.displayName,
                      vault.identity.signPublicKeyB64,
                      evt
                    );
                  }}
                  onEditMessage={(messageId, newText) => {
                    if (!activeConv || !vault.identity) return;
                    const evt: DecryptedWireEvent = {
                      type: 'message_edit',
                      targetMessageId: messageId,
                      newText,
                      editedAt: synchronizedNow,
                    };
                    if (activeConv.type === 'direct') sendDirectWireEvent(activeConv.id, evt);
                    else sendGroupWireEvent(activeConv.id, evt);
                    handleDecryptedWireEvent(
                      activeConv.id,
                      activeConv.type,
                      vault.identity.displayName,
                      vault.identity.signPublicKeyB64,
                      evt
                    );
                  }}
                  onDeleteMessage={(messageId, forEveryone) => {
                    if (!activeConv || !vault.identity) return;
                    if (forEveryone) {
                      const evt: DecryptedWireEvent = {
                        type: 'message_delete',
                        targetMessageId: messageId,
                        deletedAt: synchronizedNow,
                      };
                      if (activeConv.type === 'direct') sendDirectWireEvent(activeConv.id, evt);
                      else sendGroupWireEvent(activeConv.id, evt);
                    }
                    updateVault((prev) => ({
                      ...prev,
                      messages: {
                        ...prev.messages,
                        [activeConv.id]: (prev.messages[activeConv.id] ?? []).filter((m) => m.id !== messageId),
                      },
                    }));
                  }}
                  onForwardMessage={(msg, targetId, targetType) => {
                    if (!vault.identity) return;
                    const { messageId, wireEvent } = createOutgoingTextEvent({
                      senderSignPubB64: vault.identity.signPublicKeyB64,
                      senderName: vault.identity.displayName,
                      text: msg.text || msg.attachment?.fileName || '',
                      forwardedFrom: msg.senderName,
                      messageTtlMs: vault.settings.defaultMessageTtlMs,
                      now: synchronizedNow,
                    });
                    if (targetType === 'direct') sendDirectWireEvent(targetId, wireEvent);
                    else sendGroupWireEvent(targetId, wireEvent);
                    appendMessage(targetId, {
                      ...(wireEvent.type === 'chat_message' ? wireEvent.message : ({} as ChatMessage)),
                      id: messageId,
                      conversationId: targetId,
                      conversationType: targetType,
                      status: 'relayed',
                    });
                    showToast('Encrypted message forwarded');
                  }}
                  onStartCall={async (mode) => {
                    if (!activeConv || !vault.identity || !callManagerRef.current) return;
                    if (activeConv.type === 'direct' && activeContact) {
                      const { callId, stream } = await callManagerRef.current.startOutgoingCall(
                        activeContact.signPublicKeyB64,
                        mode
                      );
                      setActiveCall({
                        callId,
                        mode,
                        status: 'ringing_out',
                        peerSignPubB64: activeContact.signPublicKeyB64,
                        peerName: activeContact.displayName,
                        groupId: null,
                        startedAt: null,
                        sasCode: computeCallSasCode(
                          callId,
                          vault.identity.signPublicKeyB64,
                          activeContact.signPublicKeyB64
                        ),
                        muted: false,
                        cameraEnabled: mode === 'video',
                        speakerMuted: false,
                        localStream: stream,
                        remoteStreams: {},
                        errorMessage: stream
                          ? null
                          : 'No microphone/camera accessible in browser; signaling encrypted channel only.',
                      });
                    } else if (activeConv.type === 'group' && activeGroup) {
                      const sharedCallId = generateRandomId('gcall');
                      let localStream: MediaStream | null = null;
                      for (const m of activeGroup.members) {
                        if (m.signPublicKeyB64 === vault.identity.signPublicKeyB64) continue;
                        const res = await callManagerRef.current.startOutgoingCall(
                          m.signPublicKeyB64,
                          mode,
                          activeGroup.groupId,
                          sharedCallId
                        );
                        localStream = res.stream;
                      }
                      setActiveCall({
                        callId: sharedCallId,
                        mode,
                        status: 'ringing_out',
                        peerSignPubB64: activeGroup.groupId,
                        peerName: activeGroup.name,
                        groupId: activeGroup.groupId,
                        startedAt: null,
                        sasCode: computeCallSasCode(sharedCallId, vault.identity.signPublicKeyB64, activeGroup.groupId),
                        muted: false,
                        cameraEnabled: mode === 'video',
                        speakerMuted: false,
                        localStream,
                        remoteStreams: {},
                        errorMessage: localStream ? null : 'Audio/video device unavailable in browser.',
                      });
                    }
                  }}
                  onOpenVerifyModal={() => {
                    if (activeContact) {
                      setVerifyTarget(activeContact);
                      setActiveModal('qr_verify');
                    }
                  }}
                  onProposeRelationshipExtension={(contactId, newTtlMs) => {
                    if (!vault.identity) return;
                    const target = vault.contacts.find((c) => c.id === contactId);
                    if (!target) return;
                    const proposedExpiresAt = newTtlMs !== null ? synchronizedNow + newTtlMs : null;
                    const proposal = createExtensionProposal(
                      vault.identity,
                      target.signPublicKeyB64,
                      proposedExpiresAt,
                      synchronizedNow
                    );
                    updateVault((prev) => ({
                      ...prev,
                      contacts: prev.contacts.map((c) =>
                        c.id === contactId
                          ? {
                              ...c,
                              pendingExtensionProposal: {
                                proposedExpiresAt: proposal.proposedExpiresAt,
                                proposerSignPubB64: proposal.proposerSignPubB64,
                                proposerSigB64: proposal.proposerSigB64,
                                createdAt: proposal.createdAt,
                              },
                            }
                          : c
                      ),
                    }));
                    sendDirectWireEvent(contactId, { type: 'rel_extend_proposal', proposal });
                    showToast('Signed expiration extension request sent');
                  }}
                  onRespondExtensionProposal={(contactId, accept) => {
                    if (!vault.identity) return;
                    const target = vault.contacts.find((c) => c.id === contactId);
                    if (!target?.pendingExtensionProposal) return;
                    if (!accept) {
                      updateVault((prev) => ({
                        ...prev,
                        contacts: prev.contacts.map((c) =>
                          c.id === contactId ? { ...c, pendingExtensionProposal: null } : c
                        ),
                      }));
                      return;
                    }
                    const proposal: ExpirationExtensionProposal = {
                      type: 'rel_extend_proposal',
                      relationshipPairKey:
                        vault.identity.signPublicKeyB64 < target.signPublicKeyB64
                          ? `${vault.identity.signPublicKeyB64}:${target.signPublicKeyB64}`
                          : `${target.signPublicKeyB64}:${vault.identity.signPublicKeyB64}`,
                      ...target.pendingExtensionProposal,
                    };
                    const approval = approveExtensionProposal(
                      vault.identity,
                      proposal,
                      target.signPublicKeyB64,
                      synchronizedNow
                    );
                    sendDirectWireEvent(contactId, { type: 'rel_extend_approval', approval });
                    updateVault((prev) => ({
                      ...prev,
                      contacts: prev.contacts.map((c) =>
                        c.id === contactId
                          ? {
                              ...c,
                              relationshipExpiresAt: approval.proposedExpiresAt,
                              pendingExtensionProposal: null,
                            }
                          : c
                      ),
                    }));
                    showToast('Mutual expiration timer updated');
                  }}
                  onToggleMute={() => {
                    if (!activeConv) return;
                    updateVault((prev) => ({
                      ...prev,
                      contacts:
                        activeConv.type === 'direct'
                          ? prev.contacts.map((c) => (c.id === activeConv.id ? { ...c, muted: !c.muted } : c))
                          : prev.contacts,
                      groups:
                        activeConv.type === 'group'
                          ? prev.groups.map((g) => (g.groupId === activeConv.id ? { ...g, muted: !g.muted } : g))
                          : prev.groups,
                    }));
                  }}
                  onClearLocalChat={() => {
                    if (!activeConv) return;
                    updateVault((prev) => ({
                      ...prev,
                      messages: { ...prev.messages, [activeConv.id]: [] },
                    }));
                    showToast('Local chat history cleared');
                  }}
                  onBlockContact={(contactId) => {
                    sendDirectWireEvent(contactId, {
                      type: 'relationship_revoke',
                      reason: 'blocked_by_peer',
                      revokedAt: synchronizedNow,
                    });
                    void relayClientRef.current?.purgeRelayPair(contactId);
                    updateVault((prev) => ({
                      ...prev,
                      contacts: prev.contacts.map((c) =>
                        c.id === contactId ? { ...c, blocked: true, revoked: true } : c
                      ),
                    }));
                    setActiveConv(null);
                    showToast('Contact blocked and session keys revoked');
                  }}
                  onReportContact={async (contactId, reason) => {
                    await relayClientRef.current?.reportIdentity(contactId, reason);
                    showToast('Identity reported (zero message content transmitted)');
                  }}
                  onAddGroupMember={(groupId, contactId) => {
                    const grp = vault.groups.find((g) => g.groupId === groupId);
                    const contact = vault.contacts.find((c) => c.id === contactId);
                    if (!grp || !contact || !vault.identity) return;
                    const nextGrp = addGroupMember(
                      grp,
                      vault.identity.signPublicKeyB64,
                      {
                        signPublicKeyB64: contact.signPublicKeyB64,
                        dhPublicKeyB64: contact.dhPublicKeyB64,
                        displayName: contact.displayName,
                        fingerprint: contact.fingerprint,
                        role: 'member',
                        permissions: { canInvite: false, canSendMedia: true, canProposeExpiration: true },
                      },
                      synchronizedNow
                    );
                    updateVault((prev) => ({
                      ...prev,
                      groups: prev.groups.map((g) => (g.groupId === groupId ? nextGrp : g)),
                    }));
                    for (const m of nextGrp.members) {
                      if (m.signPublicKeyB64 !== vault.identity.signPublicKeyB64) {
                        sendDirectWireEvent(m.signPublicKeyB64, {
                          type: 'group_sync',
                          action: 'epoch_rotate',
                          groupState: nextGrp,
                        });
                      }
                    }
                    showToast(`Added ${contact.displayName} (Epoch rotated to #${nextGrp.epoch})`);
                  }}
                  onRemoveGroupMember={(groupId, memberPub) => {
                    const grp = vault.groups.find((g) => g.groupId === groupId);
                    if (!grp || !vault.identity) return;
                    const nextGrp = removeGroupMember(grp, vault.identity.signPublicKeyB64, memberPub);
                    updateVault((prev) => ({
                      ...prev,
                      groups: prev.groups.map((g) => (g.groupId === groupId ? nextGrp : g)),
                    }));
                    for (const m of nextGrp.members) {
                      if (m.signPublicKeyB64 !== vault.identity.signPublicKeyB64) {
                        sendDirectWireEvent(m.signPublicKeyB64, {
                          type: 'group_sync',
                          action: 'epoch_rotate',
                          groupState: nextGrp,
                        });
                      }
                    }
                    showToast(`Member removed and group epoch rotated to #${nextGrp.epoch}`);
                  }}
                  onLeaveGroup={(groupId) => {
                    const grp = vault.groups.find((g) => g.groupId === groupId);
                    if (!grp || !vault.identity) return;
                    const remaining = grp.members.filter(
                      (m) => m.signPublicKeyB64 !== vault.identity!.signPublicKeyB64
                    );
                    const rotated = rotateGroupEpoch(grp, remaining);
                    for (const m of remaining) {
                      sendDirectWireEvent(m.signPublicKeyB64, {
                        type: 'group_sync',
                        action: 'epoch_rotate',
                        groupState: rotated,
                      });
                    }
                    updateVault((prev) => {
                      const nextMsgs = { ...prev.messages };
                      delete nextMsgs[groupId];
                      return {
                        ...prev,
                        groups: prev.groups.filter((g) => g.groupId !== groupId),
                        messages: nextMsgs,
                      };
                    });
                    setActiveConv(null);
                    showToast('Left group and destroyed local group keys');
                  }}
                  onProposeGroupExtension={(groupId, newTtlMs) => {
                    const grp = vault.groups.find((g) => g.groupId === groupId);
                    if (!grp || !vault.identity) return;
                    const proposalId = generateRandomId('gext');
                    const proposedExpiresAt = newTtlMs !== null ? synchronizedNow + newTtlMs : null;
                    const sig = signObject(vault.identity, {
                      groupId,
                      proposalId,
                      proposedExpiresAt,
                      voterSignPubB64: vault.identity.signPublicKeyB64,
                    });
                    const updated: GroupChat = {
                      ...grp,
                      pendingExtension: {
                        proposalId,
                        proposedExpiresAt,
                        proposerSignPubB64: vault.identity.signPublicKeyB64,
                        approvals: { [vault.identity.signPublicKeyB64]: sig },
                        createdAt: synchronizedNow,
                      },
                    };
                    if (checkGroupExtensionThresholdMet(updated)) {
                      updated.expiresAt = proposedExpiresAt;
                      updated.pendingExtension = null;
                    }
                    updateVault((prev) => ({
                      ...prev,
                      groups: prev.groups.map((g) => (g.groupId === groupId ? updated : g)),
                    }));
                    for (const m of updated.members) {
                      if (m.signPublicKeyB64 !== vault.identity.signPublicKeyB64) {
                        sendDirectWireEvent(m.signPublicKeyB64, {
                          type: 'group_sync',
                          action: 'extension_vote',
                          groupState: updated,
                        });
                      }
                    }
                  }}
                  onApproveGroupExtension={(groupId) => {
                    const grp = vault.groups.find((g) => g.groupId === groupId);
                    if (!grp?.pendingExtension || !vault.identity) return;
                    const sig = signObject(vault.identity, {
                      groupId,
                      proposalId: grp.pendingExtension.proposalId,
                      proposedExpiresAt: grp.pendingExtension.proposedExpiresAt,
                      voterSignPubB64: vault.identity.signPublicKeyB64,
                    });
                    const updated: GroupChat = {
                      ...grp,
                      pendingExtension: {
                        ...grp.pendingExtension,
                        approvals: {
                          ...grp.pendingExtension.approvals,
                          [vault.identity.signPublicKeyB64]: sig,
                        },
                      },
                    };
                    if (checkGroupExtensionThresholdMet(updated) && updated.pendingExtension) {
                      updated.expiresAt = updated.pendingExtension.proposedExpiresAt;
                      updated.pendingExtension = null;
                    }
                    updateVault((prev) => ({
                      ...prev,
                      groups: prev.groups.map((g) => (g.groupId === groupId ? updated : g)),
                    }));
                    for (const m of updated.members) {
                      if (m.signPublicKeyB64 !== vault.identity.signPublicKeyB64) {
                        sendDirectWireEvent(m.signPublicKeyB64, {
                          type: 'group_sync',
                          action: 'extension_vote',
                          groupState: updated,
                        });
                      }
                    }
                  }}
                />
              </div>
            </div>
          ) : (
            <SettingsSuite
              section={settingsSection}
              onSelectSection={setSettingsSection}
              copy={copy}
              identity={vault.identity}
              contacts={vault.contacts}
              settings={vault.settings}
              synchronizedNow={synchronizedNow}
              clockRollbackDetected={clockRollbackDetected}
              onUpdateSettings={(patch) => {
                updateVault((prev) => ({ ...prev, settings: { ...prev.settings, ...patch } }));
                if (patch.sharePresence !== undefined) {
                  setTimeout(() => syncProfileToContacts(patch.sharePresence), 40);
                }
              }}
              onUpdateProfile={(patch) => {
                updateVault((prev) =>
                  prev.identity
                    ? {
                        ...prev,
                        identity: {
                          ...prev.identity,
                          displayName: patch.displayName,
                          bio: patch.bio,
                          statusText: patch.statusText,
                          avatarDataUrl: patch.avatarDataUrl,
                        },
                      }
                    : prev
                );
                setTimeout(() => syncProfileToContacts(), 40);
                showToast('Profile saved locally');
              }}
              onSelectChat={(contactId) => selectConversation(contactId, 'direct')}
              onVerifyContact={(c) => {
                setVerifyTarget(c);
                setActiveModal('qr_verify');
              }}
              onUnblockContact={(contactId) =>
                updateVault((prev) => ({
                  ...prev,
                  contacts: prev.contacts.map((c) => (c.id === contactId ? { ...c, blocked: false } : c)),
                }))
              }
              onRevokeAndDeleteContact={(contactId) => {
                updateVault((prev) => {
                  const nextMsgs = { ...prev.messages };
                  delete nextMsgs[contactId];
                  return {
                    ...prev,
                    contacts: prev.contacts.filter((c) => c.id !== contactId),
                    messages: nextMsgs,
                  };
                });
              }}
              onOpenRecoverModal={() => setActiveModal('recover_relationship')}
              onLockVault={async (newPass) => {
                const effectivePass = newPass ?? vaultPassphrase;
                if (!effectivePass || effectivePass.length < 8) {
                  showToast('Enter a passphrase of at least 8 characters to lock your local vault.');
                  return;
                }
                const nextState: NovaVaultState = {
                  ...vaultRef.current,
                  settings: { ...vaultRef.current.settings, vaultLockEnabled: true },
                };
                await sealVaultToBrowserAsync(nextState, effectivePass);
                setVaultPassphrase(undefined);
                const empty = createEmptyVaultState();
                vaultRef.current = empty;
                setVault(empty);
                setOnboardingStep('unlock_vault');
              }}
              onWipeEverything={() => {
                wipeVaultFromBrowser();
                relayClientRef.current?.disconnect();
                setVaultPassphrase(undefined);
                const empty = createEmptyVaultState();
                vaultRef.current = empty;
                setVault(empty);
                setActiveConv(null);
                setOnboardingStep('welcome');
              }}
            />
          )}
        </div>

        {/* Mobile Bottom Thumb Navigation (hidden when inside an active mobile chat thread) */}
        {!activeConv && (
          <nav className="lg:hidden h-16 border-t border-slate-200 dark:border-[#1D1D2E] bg-white dark:bg-[#0C0C14] grid grid-cols-3 shrink-0">
            {[
              { id: 'chats' as const, label: 'Chats', icon: MessageSquare },
              { id: 'contacts' as const, label: copy.contactsTitle, icon: Users },
              { id: 'settings' as const, label: copy.settingsTitle, icon: Settings },
            ].map((tab) => {
              const Icon = tab.icon;
              const active = mainTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => {
                    setMainTab(tab.id);
                    if (tab.id === 'contacts') setSettingsSection('contacts');
                    if (tab.id === 'settings' && settingsSection === 'contacts') setSettingsSection('privacy');
                  }}
                  className={`flex flex-col items-center justify-center gap-1 min-h-[44px] ${
                    active ? 'text-violet-600 dark:text-violet-400' : 'text-slate-500 dark:text-slate-400'
                  }`}
                >
                  <Icon className="w-5 h-5" />
                  <span className="text-[10px] font-medium">{tab.label}</span>
                </button>
              );
            })}
          </nav>
        )}

        {/* Modals */}
        <ConnectionModals
          modal={activeModal}
          onClose={() => setActiveModal(null)}
          copy={copy}
          hapticsEnabled={vault.settings.hapticsEnabled}
          selfFingerprint={vault.identity.fingerprint}
          selfSignPubB64={vault.identity.signPublicKeyB64}
          contacts={vault.contacts}
          pendingInvitations={vault.pendingInvitations}
          selectedContactForVerify={verifyTarget}
          onCreateInvitation={async (opts) => {
            const { commitment, localState, inviteSecret } = createConnectionInvitation(vault.identity!, {
              ...opts,
              now: synchronizedNow,
            });
            await relayClientRef.current?.publishInvitation(commitment);
            updateVault((prev) => ({
              ...prev,
              pendingInvitations: [localState, ...prev.pendingInvitations],
            }));
            return { inviteSecret, commitment };
          }}
          onLookupInvitation={async (secret) => {
            const inviteId = deriveInviteIdFromSecret(secret);
            return relayClientRef.current!.fetchInvitation(inviteId);
          }}
          onAcceptInvitation={async (secret, commitment) => {
            const { joinPayload, pendingJoinState } = prepareJoinHandshake(
              vault.identity!,
              secret,
              commitment,
              synchronizedNow
            );
            pendingJoinsAsJoinerRef.current.set(
              `${pendingJoinState.inviteId}:${pendingJoinState.joinNonce}`,
              pendingJoinState
            );
            await relayClientRef.current?.submitJoinRequest(commitment.inviteId, joinPayload);
            showToast('Handshake sent — waiting for creator confirmation');
          }}
          onToggleVerifyContact={(contactId, verified) => {
            updateVault((prev) => ({
              ...prev,
              contacts: prev.contacts.map((c) => (c.id === contactId ? { ...c, verified } : c)),
            }));
            setVerifyTarget((prev) => (prev && prev.id === contactId ? { ...prev, verified } : prev));
          }}
          onRevokeContact={(contactId) => {
            sendDirectWireEvent(contactId, {
              type: 'relationship_revoke',
              reason: 'revoked_by_peer',
              revokedAt: synchronizedNow,
            });
            void relayClientRef.current?.purgeRelayPair(contactId);
            updateVault((prev) => {
              const nextMsgs = { ...prev.messages };
              delete nextMsgs[contactId];
              return {
                ...prev,
                contacts: prev.contacts.filter((c) => c.id !== contactId),
                messages: nextMsgs,
              };
            });
            if (activeConv?.id === contactId) setActiveConv(null);
            showToast('Credentials revoked and session keys scrubbed');
          }}
          onCreateGroup={async (opts) => {
            const members = vault.contacts
              .filter((c) => opts.memberIds.includes(c.id))
              .map((c) => ({
                signPublicKeyB64: c.signPublicKeyB64,
                dhPublicKeyB64: c.dhPublicKeyB64,
                displayName: c.displayName,
                fingerprint: c.fingerprint,
              }));
            const group = createGroupChat(vault.identity!, {
              name: opts.name,
              description: opts.description,
              initialMembers: members,
              expiresAt: opts.expiresAt,
              extensionPolicy: opts.extensionPolicy,
              now: synchronizedNow,
            });
            updateVault((prev) => ({ ...prev, groups: [group, ...prev.groups] }));
            for (const m of members) {
              sendDirectWireEvent(m.signPublicKeyB64, {
                type: 'group_sync',
                action: 'invite',
                groupState: group,
              });
            }
            setActiveConv({ id: group.groupId, type: 'group' });
            showToast(`Group "${group.name}" created (Epoch #1)`);
          }}
          onReestablishViaRecovery={async (params) => {
            const nowMs = Date.now();
            if (nowMs > recoveryAttemptsRef.current.resetAt) {
              recoveryAttemptsRef.current = { count: 0, resetAt: nowMs + 60_000 };
            }
            if (recoveryAttemptsRef.current.count >= 5) {
              throw new Error('Too many recovery attempts — wait 60 seconds before retrying.');
            }
            recoveryAttemptsRef.current.count += 1;

            const selfEph = generateX25519KeyPair();
            const { ratchet, newRecoverySecretB64 } = reestablishSessionFromRecoverySecret(
              vault.identity!,
              {
                displayName: sanitizeSafeText(params.peerName, 40) || 'Peer',
                fingerprint: '',
                signPublicKeyB64: params.peerSignPubB64.trim(),
                dhPublicKeyB64: params.peerDhPubB64.trim(),
              },
              params.recoverySecretB64,
              true,
              params.peerDhPubB64.trim(),
              selfEph
            );
            const peerSignBytes = base64ToBytes(params.peerSignPubB64.trim());
            const peerDhBytes = base64ToBytes(params.peerDhPubB64.trim());
            const safetyNumber = computeSafetyNumber(
              base64ToBytes(vault.identity!.signPublicKeyB64),
              base64ToBytes(vault.identity!.dhPublicKeyB64),
              peerSignBytes,
              peerDhBytes
            );
            const cleanPeerSign = params.peerSignPubB64.trim();
            const cleanPeerDh = params.peerDhPubB64.trim();
            const cleanPeerName = sanitizeSafeText(params.peerName, 40) || 'Peer';
            const recovered: ContactRelationship = {
              id: cleanPeerSign,
              displayName: cleanPeerName,
              fingerprint: computeIdentityFingerprint(peerSignBytes, peerDhBytes),
              signPublicKeyB64: cleanPeerSign,
              dhPublicKeyB64: cleanPeerDh,
              safetyNumber,
              verified: false,
              blocked: false,
              revoked: false,
              muted: false,
              recoverySecretB64: newRecoverySecretB64,
              recoveryKeyBackedUp: false,
              createdAt: synchronizedNow,
              relationshipExpiresAt: null,
              pendingExtensionProposal: null,
              defaultMessageTtlMs: null,
              ratchet,
              lastKeyChangeWarning: null,
            };
            updateVault((prev) => ({
              ...prev,
              contacts: [recovered, ...prev.contacts.filter((c) => c.id !== recovered.id)],
            }));
            setActiveConv({ id: recovered.id, type: 'direct' });
            setRecoveryBackupTarget(recovered);
            showToast('Fresh forward-secret session derived — save your rotated recovery key');
          }}
          onOpenRecoveryBackup={(contact) => setRecoveryBackupTarget(contact)}
          onSensitiveKeyViewChange={setSensitiveKeyViewActive}
        />

        {/* Mandatory Recovery Key Backup Warning Modal */}
        <RecoveryBackupModal
          contact={recoveryBackupTarget}
          copy={copy}
          hapticsEnabled={vault.settings.hapticsEnabled}
          onConfirmBackedUp={(contactId) => {
            updateVault((prev) => ({
              ...prev,
              contacts: prev.contacts.map((c) =>
                c.id === contactId ? { ...c, recoveryKeyBackedUp: true } : c
              ),
            }));
            const nextPending = vaultRef.current.contacts.find(
              (c) => c.id !== contactId && !c.blocked && !c.revoked && c.recoveryKeyBackedUp === false
            );
            setRecoveryBackupTarget(nextPending ?? null);
          }}
        />

        {/* Active Call Screen */}
        <CallOverlay
          call={activeCall}
          onAcceptIncoming={async () => {
            if (!activeCall || !incomingOfferRef.current || !callManagerRef.current) return;
            const info = incomingOfferRef.current;
            try {
              const stream = await callManagerRef.current.acceptIncomingCall(
                info.peerSignPubB64,
                info.callId,
                info.mode,
                info.offer
              );
              setActiveCall((prev) =>
                prev
                  ? {
                      ...prev,
                      status: 'connecting',
                      localStream: stream,
                      errorMessage: stream ? null : 'Microphone/camera unavailable; signaling only.',
                    }
                  : null
              );
            } catch (err) {
              setActiveCall((prev) =>
                prev
                  ? {
                      ...prev,
                      errorMessage: err instanceof Error ? err.message : 'Failed to answer call.',
                    }
                  : null
              );
            }
          }}
          onRejectIncoming={() => {
            if (activeCall && incomingOfferRef.current) {
              sendDirectWireEvent(
                incomingOfferRef.current.peerSignPubB64,
                { type: 'call_reject', callId: activeCall.callId } as unknown as DecryptedWireEvent,
                'call_signal'
              );
            }
            callManagerRef.current?.closeAll();
            setActiveCall(null);
          }}
          onHangup={() => {
            callManagerRef.current?.closeAll(activeCall?.callId);
            setActiveCall(null);
          }}
          onToggleMute={() => {
            if (!activeCall || !callManagerRef.current) return;
            const nextMuted = !activeCall.muted;
            callManagerRef.current.setMuted(nextMuted);
            setActiveCall((prev) => (prev ? { ...prev, muted: nextMuted } : null));
          }}
          onToggleCamera={() => {
            if (!activeCall || !callManagerRef.current) return;
            const nextCam = !activeCall.cameraEnabled;
            callManagerRef.current.setCameraEnabled(nextCam);
            setActiveCall((prev) => (prev ? { ...prev, cameraEnabled: nextCam } : null));
          }}
          onToggleSpeaker={() => {
            setActiveCall((prev) => (prev ? { ...prev, speakerMuted: !prev.speakerMuted } : null));
          }}
        />
      </div>
    </MotionConfig>
  );
}
