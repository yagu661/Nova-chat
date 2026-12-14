import React, { useEffect, useRef, useState } from 'react';
import { motion, AnimatePresence } from 'motion/react';
import {
  ArrowLeft,
  BellOff,
  Check,
  CheckCheck,
  Clock,
  Copy,
  Edit3,
  FileText,
  Forward,
  Lock,
  Mic,
  MoreVertical,
  Paperclip,
  Phone,
  QrCode,
  Reply,
  Search,
  Send,
  ShieldAlert,
  ShieldCheck,
  Smile,
  Square,
  Trash2,
  UserMinus,
  UserPlus,
  Users,
  Video,
  X,
} from 'lucide-react';
import { ContactRelationship, ExpirationPreset, presetToMs } from '../modules/connection/invitation';
import { GroupChat, isGroupAdmin } from '../modules/group/group';
import { AttachmentKind, ChatMessage, EncryptedAttachmentPayload } from '../modules/messaging/messaging';
import {
  safeDownloadDataUrl,
  sanitizeFileName,
  sanitizeMediaDataUrl,
} from '../modules/security/sanitize';
import { NovaCopy } from '../modules/ui/copy';
import { triggerHaptic } from '../modules/ui/feedback';
import { Identicon } from './Identicon';

interface ChatThreadProps {
  selfSignPubB64: string;
  copy: NovaCopy;
  hapticsEnabled: boolean;
  activeContact: ContactRelationship | null;
  activeGroup: GroupChat | null;
  messages: ChatMessage[];
  allContacts: ContactRelationship[];
  allGroups: GroupChat[];
  isPeerTyping: boolean;
  disableCopy: boolean;
  screenshotAlertBanner: string | null;
  onDismissScreenshotAlert: () => void;
  onBackMobile: () => void;
  onSendText: (text: string, replyTo: ChatMessage['replyTo'], ttlMs: number | null) => void;
  onSendTyping: (typing: boolean) => void;
  onSendAttachment: (attachment: EncryptedAttachmentPayload, caption: string, ttlMs: number | null) => void;
  onReactMessage: (messageId: string, emoji: string) => void;
  onEditMessage: (messageId: string, newText: string) => void;
  onDeleteMessage: (messageId: string, forEveryone: boolean) => void;
  onForwardMessage: (message: ChatMessage, targetId: string, targetType: 'direct' | 'group') => void;
  onStartCall: (mode: 'voice' | 'video') => void;
  onOpenVerifyModal: () => void;
  onProposeRelationshipExtension: (contactId: string, newTtlMs: number | null) => void;
  onRespondExtensionProposal: (contactId: string, accept: boolean) => void;
  onToggleMute: () => void;
  onClearLocalChat: () => void;
  onBlockContact: (contactId: string) => void;
  onReportContact: (contactId: string, reason: string) => void;
  // Group management handlers
  onAddGroupMember: (groupId: string, contactId: string) => void;
  onRemoveGroupMember: (groupId: string, memberSignPubB64: string) => void;
  onLeaveGroup: (groupId: string) => void;
  onProposeGroupExtension: (groupId: string, newTtlMs: number | null) => void;
  onApproveGroupExtension: (groupId: string) => void;
}

const QUICK_EMOJIS = ['👍', '❤️', '🔒', '👀', '✅', '🔥'];

export const ChatThread: React.FC<ChatThreadProps> = ({
  selfSignPubB64,
  copy,
  hapticsEnabled,
  activeContact,
  activeGroup,
  messages,
  allContacts,
  allGroups,
  isPeerTyping,
  disableCopy,
  screenshotAlertBanner,
  onDismissScreenshotAlert,
  onBackMobile,
  onSendText,
  onSendTyping,
  onSendAttachment,
  onReactMessage,
  onEditMessage,
  onDeleteMessage,
  onForwardMessage,
  onStartCall,
  onOpenVerifyModal,
  onProposeRelationshipExtension,
  onRespondExtensionProposal,
  onToggleMute,
  onClearLocalChat,
  onBlockContact,
  onReportContact,
  onAddGroupMember,
  onRemoveGroupMember,
  onLeaveGroup,
  onProposeGroupExtension,
  onApproveGroupExtension,
}) => {
  const [draft, setDraft] = useState('');
  const [replyTo, setReplyTo] = useState<ChatMessage['replyTo']>(null);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [forwardingMsg, setForwardingMsg] = useState<ChatMessage | null>(null);
  const [reactPickerForId, setReactPickerForId] = useState<string | null>(null);
  const [msgTtlPreset, setMsgTtlPreset] = useState<'default' | '1h' | '24h' | '7d' | 'off'>('default');
  const [showSearch, setShowSearch] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [showMenu, setShowMenu] = useState(false);
  const [showGroupDrawer, setShowGroupDrawer] = useState(false);
  const [showExtendModal, setShowExtendModal] = useState(false);
  const [extendPreset, setExtendPreset] = useState<ExpirationPreset>('7d');
  const [recording, setRecording] = useState(false);
  const [recordSeconds, setRecordSeconds] = useState(0);
  const [confirmAction, setConfirmAction] = useState<null | 'end_chat' | 'block_person' | 'report_person'>(null);

  const mediaRecorderRef = useRef<MediaRecorder | null>(null);
  const audioChunksRef = useRef<Blob[]>([]);
  const recordTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const bottomRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages.length, activeContact?.id, activeGroup?.groupId]);

  useEffect(() => {
    setDraft('');
    setReplyTo(null);
    setEditingId(null);
    setReactPickerForId(null);
    setConfirmAction(null);
  }, [activeContact?.id, activeGroup?.groupId]);

  if (!activeContact && !activeGroup) {
    return (
      <div className="hidden lg:flex flex-1 flex-col items-center justify-center bg-slate-50 dark:bg-[#07070B] px-8 text-center">
        <div className="w-16 h-16 rounded-3xl bg-white dark:bg-[#11111C] border border-slate-200 dark:border-[#242438] flex items-center justify-center mb-5 shadow-sm">
          <Lock className="w-7 h-7 text-violet-500 dark:text-violet-400" />
        </div>
        <h2 className="font-display text-xl font-semibold text-slate-900 dark:text-white">
          {copy.emptySelectChatTitle}
        </h2>
        <p className="mt-2 text-xs text-slate-600 dark:text-slate-400 max-w-sm leading-relaxed">
          {copy.emptySelectChatBody}
        </p>
      </div>
    );
  }

  const title = activeContact ? activeContact.displayName : activeGroup!.name;
  const expiresAt = activeContact ? activeContact.relationshipExpiresAt : activeGroup!.expiresAt;
  const isMuted = activeContact ? activeContact.muted : activeGroup!.muted;
  const isRevoked = activeContact ? activeContact.revoked || activeContact.blocked : activeGroup!.revoked;
  const isPeerOnlineFresh =
    !!activeContact?.peerOnline &&
    !!activeContact.lastPresenceAt &&
    Date.now() - activeContact.lastPresenceAt < 180_000;

  const resolveMessageTtlMs = (): number | null => {
    if (msgTtlPreset === '1h') return 3600_000;
    if (msgTtlPreset === '24h') return 86_400_000;
    if (msgTtlPreset === '7d') return 7 * 86_400_000;
    if (msgTtlPreset === 'off') return null;
    return activeContact?.defaultMessageTtlMs ?? activeGroup?.defaultMessageTtlMs ?? null;
  };

  const filteredMessages = searchQuery.trim()
    ? messages.filter(
        (m) =>
          m.text.toLowerCase().includes(searchQuery.toLowerCase()) ||
          m.attachment?.fileName.toLowerCase().includes(searchQuery.toLowerCase())
      )
    : messages;

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = draft.trim();
    if (!trimmed || isRevoked) return;

    triggerHaptic(hapticsEnabled, 'light');
    if (editingId) {
      onEditMessage(editingId, trimmed);
      setEditingId(null);
      setDraft('');
      return;
    }

    onSendText(trimmed, replyTo, resolveMessageTtlMs());
    setDraft('');
    setReplyTo(null);
    onSendTyping(false);
  };

  const handleFilePicked = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file || isRevoked) return;
    if (file.size > 6 * 1024 * 1024) {
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const rawUrl = String(reader.result || '');
      let kind: AttachmentKind = 'document';
      if (file.type.startsWith('image/') && file.type !== 'image/svg+xml') kind = 'image';
      else if (file.type.startsWith('video/')) kind = 'video';
      else if (file.type.startsWith('audio/')) kind = 'audio';

      const safeUrl = sanitizeMediaDataUrl(rawUrl, kind);
      if (!safeUrl) {
        return;
      }

      const ttl = resolveMessageTtlMs();
      triggerHaptic(hapticsEnabled, 'light');
      onSendAttachment(
        {
          attachmentId: `att_${Date.now()}`,
          kind,
          fileName: sanitizeFileName(file.name),
          mimeType: file.type || 'application/octet-stream',
          byteSize: file.size,
          dataUrl: safeUrl,
          expiresAt: ttl !== null ? Date.now() + ttl : null,
        },
        '',
        ttl
      );
    };
    reader.readAsDataURL(file);
    e.target.value = '';
  };

  const toggleVoiceRecording = async () => {
    if (recording) {
      mediaRecorderRef.current?.stop();
      setRecording(false);
      if (recordTimerRef.current) clearInterval(recordTimerRef.current);
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      const mr = new MediaRecorder(stream);
      audioChunksRef.current = [];
      const started = Date.now();
      mr.ondataavailable = (ev) => {
        if (ev.data.size > 0) audioChunksRef.current.push(ev.data);
      };
      mr.onstop = () => {
        stream.getTracks().forEach((t) => t.stop());
        const blob = new Blob(audioChunksRef.current, { type: mr.mimeType || 'audio/webm' });
        const durationSec = Math.max(1, Math.round((Date.now() - started) / 1000));
        const reader = new FileReader();
        reader.onload = () => {
          const ttl = resolveMessageTtlMs();
          triggerHaptic(hapticsEnabled, 'success');
          onSendAttachment(
            {
              attachmentId: `voice_${Date.now()}`,
              kind: 'voice',
              fileName: `voice-note-${durationSec}s.webm`,
              mimeType: blob.type || 'audio/webm',
              byteSize: blob.size,
              durationSec,
              dataUrl: String(reader.result || ''),
              expiresAt: ttl !== null ? Date.now() + ttl : null,
            },
            '',
            ttl
          );
        };
        reader.readAsDataURL(blob);
      };
      mediaRecorderRef.current = mr;
      mr.start();
      setRecordSeconds(0);
      setRecording(true);
      triggerHaptic(hapticsEnabled, 'light');
      recordTimerRef.current = setInterval(() => setRecordSeconds((s) => s + 1), 1000);
    } catch {
      setRecording(false);
    }
  };

  const formatExpiry = (ts: number | null) => {
    if (!ts) return 'No expiry';
    const diff = ts - Date.now();
    if (diff <= 0) return 'Expired';
    const hours = Math.floor(diff / 3600_000);
    if (hours < 24) return `Expires in ${Math.max(1, hours)}h`;
    return `Expires in ${Math.ceil(hours / 24)}d`;
  };

  const canSendMediaInGroup =
    !activeGroup ||
    activeGroup.members.find((m) => m.signPublicKeyB64 === selfSignPubB64)?.permissions.canSendMedia !== false;

  return (
    <div className="flex-1 flex flex-col bg-slate-50 dark:bg-[#07070B] h-full min-w-0 relative">
      {/* Header */}
      <header className="h-16 px-4 border-b border-slate-200 dark:border-[#1D1D2E] bg-white/85 dark:bg-[#0C0C14]/90 backdrop-blur-md flex items-center justify-between gap-3 shrink-0">
        <div className="flex items-center gap-3 min-w-0">
          <button
            type="button"
            onClick={onBackMobile}
            className="lg:hidden w-10 h-10 -ml-2 rounded-xl hover:bg-slate-100 dark:hover:bg-[#171726] flex items-center justify-center text-slate-600 dark:text-slate-300"
            aria-label="Back to chats"
          >
            <ArrowLeft className="w-5 h-5" />
          </button>

          <Identicon
            seed={activeContact ? activeContact.signPublicKeyB64 : activeGroup!.groupId}
            label={title}
            avatarDataUrl={activeContact?.avatarDataUrl}
            isOnline={activeContact ? isPeerOnlineFresh : undefined}
            size={40}
            isGroup={!!activeGroup}
          />

          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <h2 className="font-display text-sm sm:text-base font-semibold text-slate-900 dark:text-white truncate">
                {title}
              </h2>
              {activeContact?.verified && (
                <ShieldCheck className="w-4 h-4 text-sky-500 dark:text-sky-400 shrink-0" aria-label="Verified identity" />
              )}
              {isMuted && <BellOff className="w-3.5 h-3.5 text-slate-400 shrink-0" aria-label="Muted" />}
            </div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400 flex items-center gap-1.5 truncate tabular-nums">
              {isPeerTyping ? (
                <span className="text-violet-600 dark:text-violet-300 font-medium inline-flex items-center gap-1">
                  {copy.typingText}
                </span>
              ) : activeContact ? (
                <>
                  {activeContact.statusText ? (
                    <span className="truncate">{activeContact.statusText}</span>
                  ) : isPeerOnlineFresh ? (
                    <span className="text-emerald-600 dark:text-emerald-400">Active now</span>
                  ) : (
                    <span>E2EE Ratchet</span>
                  )}
                  <span aria-hidden="true">·</span>
                  <span>{formatExpiry(expiresAt)}</span>
                </>
              ) : (
                <>
                  <span>{activeGroup!.members.length} members</span>
                  <span aria-hidden="true">·</span>
                  <span>Epoch {activeGroup!.epoch}</span>
                  <span aria-hidden="true">·</span>
                  <span>{formatExpiry(expiresAt)}</span>
                </>
              )}
            </div>
          </div>
        </div>

        <div className="flex items-center gap-1 shrink-0">
          <button
            type="button"
            onClick={() => onStartCall('voice')}
            disabled={isRevoked}
            className="w-10 h-10 rounded-xl hover:bg-slate-100 dark:hover:bg-[#171726] disabled:opacity-40 flex items-center justify-center text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white transition-colors"
            aria-label="Start voice call"
          >
            <Phone className="w-4 h-4" />
          </button>
          <button
            type="button"
            onClick={() => onStartCall('video')}
            disabled={isRevoked}
            className="w-10 h-10 rounded-xl hover:bg-slate-100 dark:hover:bg-[#171726] disabled:opacity-40 flex items-center justify-center text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white transition-colors"
            aria-label="Start video call"
          >
            <Video className="w-4 h-4" />
          </button>
          <button
            type="button"
            onClick={() => setShowSearch(!showSearch)}
            className={`w-10 h-10 rounded-xl flex items-center justify-center transition-colors ${
              showSearch
                ? 'bg-violet-600/15 text-violet-600 dark:text-violet-300'
                : 'hover:bg-slate-100 dark:hover:bg-[#171726] text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
            }`}
            aria-label="Search conversation"
          >
            <Search className="w-4 h-4" />
          </button>
          {activeContact && (
            <button
              type="button"
              onClick={onOpenVerifyModal}
              className="w-10 h-10 rounded-xl hover:bg-slate-100 dark:hover:bg-[#171726] flex items-center justify-center text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white transition-colors"
              aria-label="Verify QR and Safety Number"
            >
              <QrCode className="w-4 h-4" />
            </button>
          )}
          {activeGroup && (
            <button
              type="button"
              onClick={() => setShowGroupDrawer(!showGroupDrawer)}
              className={`w-10 h-10 rounded-xl flex items-center justify-center transition-colors ${
                showGroupDrawer
                  ? 'bg-violet-600/15 text-violet-600 dark:text-violet-300'
                  : 'hover:bg-slate-100 dark:hover:bg-[#171726] text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
              aria-label="Group settings"
            >
              <Users className="w-4 h-4" />
            </button>
          )}
          <div className="relative">
            <button
              type="button"
              onClick={() => setShowMenu(!showMenu)}
              className="w-10 h-10 rounded-xl hover:bg-slate-100 dark:hover:bg-[#171726] flex items-center justify-center text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white"
              aria-label="Conversation options"
            >
              <MoreVertical className="w-4 h-4" />
            </button>
            {showMenu && (
              <div className="absolute right-0 mt-1 w-60 rounded-2xl bg-white dark:bg-[#131320] border border-slate-200 dark:border-[#26263C] py-1.5 shadow-xl z-30 text-xs">
                <button
                  type="button"
                  onClick={() => {
                    setShowMenu(false);
                    setShowExtendModal(true);
                  }}
                  className="w-full px-3.5 py-2.5 text-left text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-[#1D1D30] flex items-center gap-2.5"
                >
                  <Clock className="w-3.5 h-3.5 text-sky-500 dark:text-sky-400" />
                  Extend chat expiration
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setShowMenu(false);
                    onToggleMute();
                  }}
                  className="w-full px-3.5 py-2.5 text-left text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-[#1D1D30] flex items-center gap-2.5"
                >
                  <BellOff className="w-3.5 h-3.5 text-slate-400" />
                  {isMuted ? 'Unmute notifications' : 'Mute notifications'}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setShowMenu(false);
                    setConfirmAction('end_chat');
                  }}
                  className="w-full px-3.5 py-2.5 text-left text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-[#1D1D30] flex items-center gap-2.5"
                >
                  <Trash2 className="w-3.5 h-3.5 text-slate-400" />
                  {copy.endThisChat}
                </button>
                {activeContact && (
                  <>
                    <button
                      type="button"
                      onClick={() => {
                        setShowMenu(false);
                        setConfirmAction('block_person');
                      }}
                      className="w-full px-3.5 py-2.5 text-left text-rose-600 dark:text-rose-300 hover:bg-rose-500/10 flex items-center gap-2.5"
                    >
                      <ShieldAlert className="w-3.5 h-3.5" />
                      {copy.blockPerson}
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setShowMenu(false);
                        setConfirmAction('report_person');
                      }}
                      className="w-full px-3.5 py-2.5 text-left text-amber-600 dark:text-amber-300 hover:bg-amber-500/10 flex items-center gap-2.5"
                    >
                      <ShieldAlert className="w-3.5 h-3.5" />
                      {copy.reportAccount}
                    </button>
                  </>
                )}
              </div>
            )}
          </div>
        </div>
      </header>

      {/* Optional Contact Bio Banner */}
      {activeContact?.bio && (
        <div className="px-4 py-1.5 bg-slate-100/70 dark:bg-[#0B0B13] border-b border-slate-200 dark:border-[#1B1B2B] text-[11px] text-slate-600 dark:text-slate-400 truncate">
          {activeContact.bio}
        </div>
      )}

      {/* Search bar */}
      {showSearch && (
        <div className="px-4 py-2.5 bg-white dark:bg-[#0C0C14] border-b border-slate-200 dark:border-[#1D1D2E] flex items-center gap-2">
          <Search className="w-4 h-4 text-slate-400 shrink-0" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder={copy.searchMessages}
            className="flex-1 bg-transparent text-xs text-slate-900 dark:text-white placeholder-slate-400 dark:placeholder-slate-500 focus:outline-none"
            autoFocus
          />
          {searchQuery && (
            <button
              type="button"
              onClick={() => setSearchQuery('')}
              className="text-xs text-slate-500 hover:text-slate-900 dark:hover:text-white"
            >
              Clear
            </button>
          )}
        </div>
      )}

      {/* Screenshot / Screen capture alert banner */}
      {screenshotAlertBanner && (
        <div className="px-4 py-2.5 bg-amber-500/10 border-b border-amber-500/20 flex items-center justify-between gap-3 text-xs text-amber-800 dark:text-amber-200">
          <span>{screenshotAlertBanner}</span>
          <button
            type="button"
            onClick={onDismissScreenshotAlert}
            className="text-amber-700 dark:text-amber-300 hover:underline shrink-0"
          >
            {copy.gotIt}
          </button>
        </div>
      )}

      {/* Mutual Extension Approval Banner */}
      {activeContact?.pendingExtensionProposal && (
        <div className="px-4 py-3 bg-violet-500/10 dark:bg-[#131322] border-b border-violet-500/20 dark:border-[#25253D] flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="text-slate-800 dark:text-slate-200">
            {activeContact.pendingExtensionProposal.proposerSignPubB64 === selfSignPubB64 ? (
              <span>Waiting for {activeContact.displayName} to co-sign your timer update.</span>
            ) : (
              <span>
                <strong>{activeContact.displayName}</strong> asked to update expiration to{' '}
                <span className="font-mono text-sky-600 dark:text-sky-300">
                  {activeContact.pendingExtensionProposal.proposedExpiresAt
                    ? new Date(activeContact.pendingExtensionProposal.proposedExpiresAt).toLocaleString()
                    : 'Unlimited'}
                </span>
                .
              </span>
            )}
          </div>
          {activeContact.pendingExtensionProposal.proposerSignPubB64 !== selfSignPubB64 && (
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => onRespondExtensionProposal(activeContact.id, true)}
                className="px-3 py-1.5 rounded-xl bg-violet-600 hover:bg-violet-500 text-white font-medium"
              >
                Approve
              </button>
              <button
                type="button"
                onClick={() => onRespondExtensionProposal(activeContact.id, false)}
                className="px-3 py-1.5 rounded-xl bg-white dark:bg-[#1B1B2B] border border-slate-200 dark:border-[#2A2A42] text-slate-700 dark:text-slate-300"
              >
                Decline
              </button>
            </div>
          )}
        </div>
      )}

      {activeGroup?.pendingExtension && (
        <div className="px-4 py-3 bg-violet-500/10 dark:bg-[#131322] border-b border-violet-500/20 dark:border-[#25253D] flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="text-slate-800 dark:text-slate-200">
            Group extension vote ({Object.keys(activeGroup.pendingExtension.approvals).length}/
            {activeGroup.members.length} approved · {activeGroup.extensionPolicy})
          </div>
          {!activeGroup.pendingExtension.approvals[selfSignPubB64] && (
            <button
              type="button"
              onClick={() => onApproveGroupExtension(activeGroup.groupId)}
              className="px-3 py-1.5 rounded-xl bg-violet-600 hover:bg-violet-500 text-white font-medium"
            >
              Approve extension
            </button>
          )}
        </div>
      )}

      {/* Body + Optional Group Drawer */}
      <div className="flex-1 flex min-h-0 relative">
        <div className={`flex-1 flex flex-col min-w-0 ${disableCopy ? 'select-none' : ''}`}>
          {/* Messages feed */}
          <div className="flex-1 overflow-y-auto px-4 py-5 space-y-3">
            {filteredMessages.length === 0 ? (
              <div className="h-full flex flex-col items-center justify-center text-center px-4 py-12">
                <p className="text-xs text-slate-500 dark:text-slate-400 max-w-xs leading-relaxed">
                  {copy.emptyMessages}
                </p>
              </div>
            ) : (
              filteredMessages.map((msg) => {
                if (msg.kind === 'system') {
                  return (
                    <div key={msg.id} className="flex justify-center py-1">
                      <span className="text-[11px] text-slate-500 dark:text-slate-400 px-3 py-1 rounded-xl bg-white dark:bg-[#11111A] border border-slate-200 dark:border-[#1E1E30]">
                        {msg.text}
                      </span>
                    </div>
                  );
                }

                const isSelf = msg.senderSignPubB64 === selfSignPubB64;
                const reactionEntries = Object.entries(msg.reactions || {}).filter(([, users]) => users.length > 0);

                return (
                  <motion.div
                    key={msg.id}
                    initial={{ opacity: 0, y: 6, scale: 0.98 }}
                    animate={{ opacity: 1, y: 0, scale: 1 }}
                    transition={{ duration: 0.16 }}
                    className={`flex flex-col ${isSelf ? 'items-end' : 'items-start'} group`}
                  >
                    {!isSelf && activeGroup && (
                      <span className="text-[11px] text-slate-500 dark:text-slate-400 mb-1 px-1">{msg.senderName}</span>
                    )}

                    <div
                      className={`relative max-w-[82%] sm:max-w-[68%] rounded-2xl px-4 py-2.5 border shadow-sm ${
                        isSelf
                          ? 'bg-gradient-to-br from-violet-600 to-indigo-600 dark:from-[#301E63] dark:to-[#241A47] border-violet-500/40 text-white rounded-br-md'
                          : 'bg-white dark:bg-[#13131E] border-slate-200 dark:border-[#242438] text-slate-900 dark:text-slate-100 rounded-bl-md'
                      }`}
                    >
                      {msg.forwardedFrom && (
                        <div className={`text-[11px] mb-1 flex items-center gap-1 ${isSelf ? 'text-sky-200' : 'text-sky-600 dark:text-sky-300/80'}`}>
                          <Forward className="w-3 h-3" />
                          Forwarded
                        </div>
                      )}

                      {msg.replyTo && (
                        <div className={`mb-2 px-2.5 py-1.5 rounded-xl border text-xs ${isSelf ? 'bg-black/20 border-white/15' : 'bg-slate-50 dark:bg-black/25 border-slate-200 dark:border-white/10'}`}>
                          <div className={`font-medium text-[11px] ${isSelf ? 'text-sky-200' : 'text-sky-600 dark:text-sky-300'}`}>
                            {msg.replyTo.senderName}
                          </div>
                          <div className={`truncate ${isSelf ? 'text-white/80' : 'text-slate-600 dark:text-slate-300'}`}>
                            {msg.replyTo.preview}
                          </div>
                        </div>
                      )}

                      {msg.deletedForEveryone ? (
                        <p className={`text-xs italic ${isSelf ? 'text-white/70' : 'text-slate-500 dark:text-slate-400'}`}>
                          Message deleted
                        </p>
                      ) : (
                        <>
                          {msg.attachment && (() => {
                            const safeMediaUrl = sanitizeMediaDataUrl(msg.attachment.dataUrl, msg.attachment.kind);
                            const safeName = sanitizeFileName(msg.attachment.fileName);
                            if (!safeMediaUrl) {
                              return (
                                <div className="mb-1.5 px-3 py-2 rounded-xl border border-amber-500/30 bg-amber-500/10 text-[11px] text-amber-700 dark:text-amber-300">
                                  Blocked potentially unsafe attachment ({safeName})
                                </div>
                              );
                            }
                            return (
                              <div className="mb-1.5">
                                {msg.attachment.kind === 'image' && (
                                  <img
                                    src={safeMediaUrl}
                                    alt={safeName}
                                    className="max-h-64 rounded-xl object-cover border border-white/10"
                                  />
                                )}
                                {msg.attachment.kind === 'video' && (
                                  <video
                                    src={safeMediaUrl}
                                    controls
                                    className="max-h-64 rounded-xl border border-white/10"
                                  />
                                )}
                                {(msg.attachment.kind === 'voice' || msg.attachment.kind === 'audio') && (
                                  <div className={`p-2 rounded-xl border ${isSelf ? 'bg-black/20 border-white/15' : 'bg-slate-50 dark:bg-black/25 border-slate-200 dark:border-white/10'}`}>
                                    <div className={`text-[11px] mb-1 flex items-center justify-between gap-2 ${isSelf ? 'text-white/85' : 'text-slate-700 dark:text-slate-300'}`}>
                                      <span>{msg.attachment.kind === 'voice' ? 'Voice note' : safeName}</span>
                                      {msg.attachment.durationSec && (
                                        <span className="font-mono tabular-nums">{msg.attachment.durationSec}s</span>
                                      )}
                                    </div>
                                    <audio src={safeMediaUrl} controls className="h-8 max-w-[240px]" />
                                  </div>
                                )}
                                {msg.attachment.kind === 'document' && (
                                  <button
                                    type="button"
                                    onClick={() => safeDownloadDataUrl(safeMediaUrl, safeName)}
                                    className={`w-full text-left flex items-center gap-2.5 p-2.5 rounded-xl border ${isSelf ? 'bg-black/20 border-white/15 hover:border-white/30' : 'bg-slate-50 dark:bg-black/25 border-slate-200 dark:border-white/10 hover:border-violet-400/50'}`}
                                  >
                                    <FileText className={`w-5 h-5 shrink-0 ${isSelf ? 'text-sky-200' : 'text-sky-500 dark:text-sky-400'}`} />
                                    <div className="min-w-0">
                                      <div className="text-xs font-medium truncate">{safeName}</div>
                                      <div className={`text-[11px] tabular-nums ${isSelf ? 'text-white/75' : 'text-slate-500 dark:text-slate-400'}`}>
                                        {(msg.attachment.byteSize / 1024).toFixed(1)} KB
                                      </div>
                                    </div>
                                  </button>
                                )}
                              </div>
                            );
                          })()}

                          {msg.text && (
                            <p className="text-sm leading-relaxed whitespace-pre-wrap break-words">{msg.text}</p>
                          )}
                        </>
                      )}

                      <div
                        className={`mt-1 flex items-center justify-end gap-1.5 text-[10px] tabular-nums ${
                          isSelf ? 'text-white/75' : 'text-slate-500 dark:text-slate-400'
                        }`}
                      >
                        {msg.expiresAt && <Clock className="w-2.5 h-2.5 text-amber-400" />}
                        {msg.editedAt && <span>edited</span>}
                        <span>{new Date(msg.createdAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</span>
                        {isSelf && (
                          <span title={msg.status === 'read' ? copy.readLabel : msg.status === 'delivered' ? copy.deliveredLabel : copy.sentLabel}>
                            {msg.status === 'read' ? (
                              <CheckCheck className="w-3.5 h-3.5 text-sky-300" />
                            ) : msg.status === 'delivered' ? (
                              <CheckCheck className="w-3.5 h-3.5 text-white/85" />
                            ) : (
                              <Check className="w-3.5 h-3.5 text-white/60" />
                            )}
                          </span>
                        )}
                      </div>
                    </div>

                    {/* Reactions */}
                    {reactionEntries.length > 0 && (
                      <div className="flex flex-wrap gap-1 mt-1 px-1">
                        {reactionEntries.map(([emoji, actors]) => (
                          <motion.button
                            key={emoji}
                            whileTap={{ scale: 0.92 }}
                            type="button"
                            onClick={() => {
                              triggerHaptic(hapticsEnabled, 'light');
                              onReactMessage(msg.id, emoji);
                            }}
                            className={`px-2 py-0.5 rounded-xl text-xs border transition-colors ${
                              actors.includes(selfSignPubB64)
                                ? 'bg-violet-600/15 border-violet-500/40 text-violet-800 dark:text-white'
                                : 'bg-white dark:bg-[#12121C] border-slate-200 dark:border-[#242436] text-slate-700 dark:text-slate-300'
                            }`}
                          >
                            {emoji} <span className="font-mono text-[10px]">{actors.length}</span>
                          </motion.button>
                        ))}
                      </div>
                    )}

                    {/* Message action toolbar on hover */}
                    {!msg.deletedForEveryone && (
                      <div className="opacity-0 group-hover:opacity-100 focus-within:opacity-100 transition-opacity flex items-center gap-1 mt-1">
                        <button
                          type="button"
                          onClick={() => setReactPickerForId(reactPickerForId === msg.id ? null : msg.id)}
                          className="p-1.5 rounded-lg hover:bg-slate-200 dark:hover:bg-[#191928] text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white"
                          aria-label="React"
                        >
                          <Smile className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            setReplyTo({
                              messageId: msg.id,
                              senderName: msg.senderName,
                              preview: msg.text || msg.attachment?.fileName || 'Attachment',
                            })
                          }
                          className="p-1.5 rounded-lg hover:bg-slate-200 dark:hover:bg-[#191928] text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white"
                          aria-label="Reply"
                        >
                          <Reply className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => setForwardingMsg(msg)}
                          className="p-1.5 rounded-lg hover:bg-slate-200 dark:hover:bg-[#191928] text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white"
                          aria-label="Forward"
                        >
                          <Forward className="w-3.5 h-3.5" />
                        </button>
                        {!disableCopy && msg.text && (
                          <button
                            type="button"
                            onClick={() => {
                              triggerHaptic(hapticsEnabled, 'light');
                              void navigator.clipboard?.writeText(msg.text);
                            }}
                            className="p-1.5 rounded-lg hover:bg-slate-200 dark:hover:bg-[#191928] text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white"
                            aria-label="Copy"
                          >
                            <Copy className="w-3.5 h-3.5" />
                          </button>
                        )}
                        {isSelf && msg.kind === 'text' && (
                          <button
                            type="button"
                            onClick={() => {
                              setEditingId(msg.id);
                              setDraft(msg.text);
                            }}
                            className="p-1.5 rounded-lg hover:bg-slate-200 dark:hover:bg-[#191928] text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white"
                            aria-label="Edit"
                          >
                            <Edit3 className="w-3.5 h-3.5" />
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => {
                            triggerHaptic(hapticsEnabled, 'warning');
                            onDeleteMessage(msg.id, isSelf);
                          }}
                          className="p-1.5 rounded-lg hover:bg-rose-500/15 text-slate-500 dark:text-slate-400 hover:text-rose-600 dark:hover:text-rose-300"
                          aria-label="Delete"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    )}

                    {reactPickerForId === msg.id && (
                      <motion.div
                        initial={{ opacity: 0, scale: 0.94 }}
                        animate={{ opacity: 1, scale: 1 }}
                        className="flex items-center gap-1 p-1.5 mt-1 rounded-2xl bg-white dark:bg-[#151524] border border-slate-200 dark:border-[#272740] shadow-lg"
                      >
                        {QUICK_EMOJIS.map((em) => (
                          <button
                            key={em}
                            type="button"
                            onClick={() => {
                              triggerHaptic(hapticsEnabled, 'light');
                              onReactMessage(msg.id, em);
                              setReactPickerForId(null);
                            }}
                            className="w-8 h-8 rounded-xl hover:bg-slate-100 dark:hover:bg-[#24243A] text-sm transition-transform active:scale-90"
                          >
                            {em}
                          </button>
                        ))}
                      </motion.div>
                    )}
                  </motion.div>
                );
              })
            )}

            {isPeerTyping && (
              <div className="flex items-center gap-2 px-1 py-1">
                <div className="px-3 py-2 rounded-2xl rounded-bl-md bg-white dark:bg-[#13131E] border border-slate-200 dark:border-[#242438] inline-flex items-center gap-1.5">
                  <motion.span
                    animate={{ opacity: [0.3, 1, 0.3] }}
                    transition={{ repeat: Infinity, duration: 1.1, delay: 0 }}
                    className="w-1.5 h-1.5 rounded-full bg-violet-500"
                  />
                  <motion.span
                    animate={{ opacity: [0.3, 1, 0.3] }}
                    transition={{ repeat: Infinity, duration: 1.1, delay: 0.2 }}
                    className="w-1.5 h-1.5 rounded-full bg-violet-500"
                  />
                  <motion.span
                    animate={{ opacity: [0.3, 1, 0.3] }}
                    transition={{ repeat: Infinity, duration: 1.1, delay: 0.4 }}
                    className="w-1.5 h-1.5 rounded-full bg-violet-500"
                  />
                </div>
              </div>
            )}

            <div ref={bottomRef} />
          </div>

          {/* Composer */}
          {isRevoked ? (
            <div className="p-4 border-t border-slate-200 dark:border-[#1D1D2E] bg-white dark:bg-[#0C0C14] text-center text-xs text-rose-600 dark:text-rose-300">
              This thread is locked or revoked. Encryption keys have been scrubbed from your device.
            </div>
          ) : (
            <form
              onSubmit={handleSubmit}
              className="p-3 sm:p-4 border-t border-slate-200 dark:border-[#1D1D2E] bg-white/85 dark:bg-[#0C0C14]/90 backdrop-blur-md space-y-2"
            >
              {(replyTo || editingId) && (
                <div className="flex items-center justify-between gap-2 px-3 py-2 rounded-2xl bg-slate-100 dark:bg-[#141422] border border-slate-200 dark:border-[#25253B] text-xs">
                  <div className="min-w-0">
                    <span className="text-sky-600 dark:text-sky-300 font-medium">
                      {editingId ? 'Editing message' : `Replying to ${replyTo?.senderName}`}
                    </span>
                    {replyTo && <div className="text-slate-600 dark:text-slate-400 truncate">{replyTo.preview}</div>}
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setReplyTo(null);
                      setEditingId(null);
                      setDraft('');
                    }}
                    className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-white"
                  >
                    <X className="w-4 h-4" />
                  </button>
                </div>
              )}

              <div className="flex items-center gap-2">
                <input
                  ref={fileInputRef}
                  type="file"
                  accept="image/*,video/*,audio/*,.pdf,.txt,.doc,.docx"
                  onChange={handleFilePicked}
                  className="hidden"
                />
                <button
                  type="button"
                  disabled={!canSendMediaInGroup}
                  onClick={() => fileInputRef.current?.click()}
                  className="w-10 h-10 rounded-2xl bg-slate-100 dark:bg-[#141422] hover:bg-slate-200 dark:hover:bg-[#1D1D30] border border-slate-200 dark:border-[#25253B] disabled:opacity-40 flex items-center justify-center text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white shrink-0 transition-colors"
                  aria-label="Attach encrypted file"
                >
                  <Paperclip className="w-4 h-4" />
                </button>

                <button
                  type="button"
                  disabled={!canSendMediaInGroup}
                  onClick={toggleVoiceRecording}
                  className={`w-10 h-10 rounded-2xl border flex items-center justify-center shrink-0 transition-colors ${
                    recording
                      ? 'bg-rose-600 border-rose-500 text-white'
                      : 'bg-slate-100 dark:bg-[#141422] hover:bg-slate-200 dark:hover:bg-[#1D1D30] border-slate-200 dark:border-[#25253B] text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
                  }`}
                  aria-label={recording ? 'Stop voice recording' : 'Record voice message'}
                >
                  {recording ? <Square className="w-4 h-4" /> : <Mic className="w-4 h-4" />}
                </button>

                <select
                  value={msgTtlPreset}
                  onChange={(e) => setMsgTtlPreset(e.target.value as typeof msgTtlPreset)}
                  className="hidden sm:block h-10 px-2.5 rounded-2xl bg-slate-100 dark:bg-[#141422] border border-slate-200 dark:border-[#25253B] text-xs text-slate-700 dark:text-slate-300 shrink-0"
                  aria-label="Disappearing message timer"
                >
                  <option value="default">Timer: Default</option>
                  <option value="1h">Timer: 1h</option>
                  <option value="24h">Timer: 24h</option>
                  <option value="7d">Timer: 7d</option>
                  <option value="off">Timer: Off</option>
                </select>

                <input
                  type="text"
                  value={draft}
                  onChange={(e) => {
                    setDraft(e.target.value);
                    onSendTyping(e.target.value.length > 0);
                  }}
                  placeholder={recording ? `Recording (${recordSeconds}s)...` : copy.composerPlaceholder}
                  className="flex-1 h-10 px-4 rounded-2xl bg-slate-50 dark:bg-[#08080E] border border-slate-200 dark:border-[#25253B] text-sm text-slate-900 dark:text-white placeholder-slate-400 dark:placeholder-slate-500 focus:outline-none focus:border-violet-500 min-w-0"
                />

                <button
                  type="submit"
                  disabled={!draft.trim()}
                  className="w-10 h-10 rounded-2xl bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 disabled:opacity-40 text-white flex items-center justify-center shrink-0 transition-all active:scale-95"
                  aria-label="Send message"
                >
                  <Send className="w-4 h-4" />
                </button>
              </div>
            </form>
          )}
        </div>

        {/* Group Management Drawer */}
        {activeGroup && showGroupDrawer && (
          <aside className="w-72 border-l border-slate-200 dark:border-[#1D1D2E] bg-white dark:bg-[#0C0C14] p-4 overflow-y-auto space-y-5 shrink-0">
            <div className="flex items-center justify-between">
              <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-white">Group encryption</h3>
              <button
                type="button"
                onClick={() => setShowGroupDrawer(false)}
                className="text-slate-500 hover:text-slate-900 dark:hover:text-white"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-3 rounded-2xl bg-slate-50 dark:bg-[#131320] border border-slate-200 dark:border-[#242438] text-xs space-y-1">
              <div className="text-slate-500 dark:text-slate-400">Active key epoch</div>
              <div className="font-mono text-sky-600 dark:text-sky-300">Epoch #{activeGroup.epoch}</div>
              <div className="text-[11px] text-slate-500">Rotates whenever members change</div>
            </div>

            <div>
              <div className="text-xs font-medium text-slate-700 dark:text-slate-300 mb-2">
                Members ({activeGroup.members.length})
              </div>
              <div className="space-y-2">
                {activeGroup.members.map((m) => (
                  <div
                    key={m.signPublicKeyB64}
                    className="flex items-center justify-between gap-2 p-2.5 rounded-2xl bg-slate-50 dark:bg-[#12121C] border border-slate-200 dark:border-[#1E1E30]"
                  >
                    <div className="min-w-0">
                      <div className="text-xs font-medium text-slate-900 dark:text-white truncate">
                        {m.displayName} {m.signPublicKeyB64 === selfSignPubB64 ? '(You)' : ''}
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">
                        {m.role === 'admin' ? 'Admin' : 'Member'}
                      </div>
                    </div>
                    {isGroupAdmin(activeGroup, selfSignPubB64) && m.signPublicKeyB64 !== selfSignPubB64 && (
                      <button
                        type="button"
                        onClick={() => onRemoveGroupMember(activeGroup.groupId, m.signPublicKeyB64)}
                        className="p-1.5 rounded-lg text-rose-500 hover:bg-rose-500/15"
                        title="Remove member & rotate epoch key"
                      >
                        <UserMinus className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>

            {allContacts.filter(
              (c) => !c.blocked && !c.revoked && !activeGroup.members.some((m) => m.signPublicKeyB64 === c.signPublicKeyB64)
            ).length > 0 && (
              <div>
                <div className="text-xs font-medium text-slate-700 dark:text-slate-300 mb-2">{copy.addYourPeople}</div>
                <div className="space-y-1.5">
                  {allContacts
                    .filter(
                      (c) =>
                        !c.blocked &&
                        !c.revoked &&
                        !activeGroup.members.some((m) => m.signPublicKeyB64 === c.signPublicKeyB64)
                    )
                    .map((c) => (
                      <button
                        key={c.id}
                        type="button"
                        onClick={() => onAddGroupMember(activeGroup.groupId, c.id)}
                        className="w-full p-2.5 rounded-2xl bg-slate-50 dark:bg-[#12121C] hover:bg-slate-100 dark:hover:bg-[#1B1B2B] border border-slate-200 dark:border-[#242438] flex items-center justify-between text-xs text-slate-800 dark:text-slate-200"
                      >
                        <span className="truncate">{c.displayName}</span>
                        <UserPlus className="w-3.5 h-3.5 text-violet-500 dark:text-violet-400 shrink-0" />
                      </button>
                    ))}
                </div>
              </div>
            )}

            <button
              type="button"
              onClick={() => {
                onLeaveGroup(activeGroup.groupId);
                setShowGroupDrawer(false);
              }}
              className="w-full h-10 rounded-2xl bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/30 text-xs font-medium text-rose-600 dark:text-rose-300"
            >
              Leave group & erase keys
            </button>
          </aside>
        )}
      </div>

      {/* Confirm Destructive Action Modal */}
      <AnimatePresence>
        {confirmAction && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 z-50 bg-slate-950/50 dark:bg-black/75 backdrop-blur-sm flex items-center justify-center p-4"
          >
            <motion.div
              initial={{ opacity: 0, scale: 0.96 }}
              animate={{ opacity: 1, scale: 1 }}
              exit={{ opacity: 0, scale: 0.96 }}
              className="w-full max-w-sm bg-white dark:bg-[#101018] border border-slate-200 dark:border-[#242438] rounded-3xl p-6 space-y-4 shadow-2xl"
            >
              <h3 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                {copy.waitYouSure}
              </h3>
              <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                {confirmAction === 'end_chat' &&
                  'This clears the decrypted conversation history from your device only. Other participants keep their local copies.'}
                {confirmAction === 'block_person' &&
                  `Blocking ${title} revokes your shared session keys and rejects future messages or calls on this device.`}
                {confirmAction === 'report_person' &&
                  'This sends the public identity fingerprint to the relay for abuse review. Zero message contents or keys are shared.'}
              </p>
              <div className="flex items-center gap-2.5 pt-1">
                <button
                  type="button"
                  onClick={() => setConfirmAction(null)}
                  className="flex-1 h-10 rounded-2xl bg-slate-100 dark:bg-[#181828] hover:bg-slate-200 dark:hover:bg-[#222236] text-xs font-medium text-slate-800 dark:text-slate-200"
                >
                  {copy.keepChatting}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    triggerHaptic(hapticsEnabled, 'warning');
                    if (confirmAction === 'end_chat') onClearLocalChat();
                    else if (confirmAction === 'block_person' && activeContact) onBlockContact(activeContact.id);
                    else if (confirmAction === 'report_person' && activeContact)
                      onReportContact(activeContact.id, 'spam_or_abuse');
                    setConfirmAction(null);
                  }}
                  className="flex-1 h-10 rounded-2xl bg-rose-600 hover:bg-rose-500 text-xs font-medium text-white"
                >
                  {confirmAction === 'end_chat'
                    ? copy.endThisChat
                    : confirmAction === 'block_person'
                      ? copy.blockPerson
                      : copy.reportAccount}
                </button>
              </div>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Forward Message Modal */}
      {forwardingMsg && (
        <div className="fixed inset-0 z-50 bg-slate-950/50 dark:bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-sm bg-white dark:bg-[#101018] border border-slate-200 dark:border-[#242438] rounded-3xl p-5 space-y-4 shadow-2xl">
            <div className="flex items-center justify-between">
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">Forward message</h3>
              <button
                type="button"
                onClick={() => setForwardingMsg(null)}
                className="text-slate-500 hover:text-slate-900 dark:hover:text-white"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="space-y-1.5 max-h-60 overflow-y-auto">
              {allContacts
                .filter((c) => !c.blocked && !c.revoked)
                .map((c) => (
                  <button
                    key={c.id}
                    type="button"
                    onClick={() => {
                      onForwardMessage(forwardingMsg, c.id, 'direct');
                      setForwardingMsg(null);
                    }}
                    className="w-full p-2.5 rounded-2xl bg-slate-50 dark:bg-[#08080E] hover:bg-slate-100 dark:hover:bg-[#181826] border border-slate-200 dark:border-[#242438] flex items-center gap-2.5 text-xs text-slate-900 dark:text-white"
                  >
                    <Identicon seed={c.signPublicKeyB64} label={c.displayName} avatarDataUrl={c.avatarDataUrl} size={30} />
                    <span className="truncate">{c.displayName}</span>
                  </button>
                ))}
              {allGroups
                .filter((g) => !g.revoked)
                .map((g) => (
                  <button
                    key={g.groupId}
                    type="button"
                    onClick={() => {
                      onForwardMessage(forwardingMsg, g.groupId, 'group');
                      setForwardingMsg(null);
                    }}
                    className="w-full p-2.5 rounded-2xl bg-slate-50 dark:bg-[#08080E] hover:bg-slate-100 dark:hover:bg-[#181826] border border-slate-200 dark:border-[#242438] flex items-center gap-2.5 text-xs text-slate-900 dark:text-white"
                  >
                    <Identicon seed={g.groupId} label={g.name} size={30} isGroup />
                    <span className="truncate">{g.name} (Group)</span>
                  </button>
                ))}
            </div>
          </div>
        </div>
      )}

      {/* Propose Mutual Extension Modal */}
      {showExtendModal && (
        <div className="fixed inset-0 z-50 bg-slate-950/50 dark:bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-sm bg-white dark:bg-[#101018] border border-slate-200 dark:border-[#242438] rounded-3xl p-5 space-y-4 shadow-2xl">
            <div className="flex items-center justify-between">
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                Extend chat expiration
              </h3>
              <button
                type="button"
                onClick={() => setShowExtendModal(false)}
                className="text-slate-500 hover:text-slate-900 dark:hover:text-white"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
              Expiration timers can&apos;t be changed by one side alone. A signature from your peer (or group approval threshold) is required.
            </p>
            <select
              value={extendPreset}
              onChange={(e) => setExtendPreset(e.target.value as ExpirationPreset)}
              className="w-full h-10 px-3 rounded-2xl bg-slate-50 dark:bg-[#08080E] border border-slate-200 dark:border-[#26263C] text-xs text-slate-900 dark:text-white"
            >
              <option value="1h">Extend by 1 hour</option>
              <option value="24h">Extend by 24 hours</option>
              <option value="7d">Extend by 7 days</option>
              <option value="30d">Extend by 30 days</option>
              <option value="unlimited">Make unlimited</option>
            </select>
            <button
              type="button"
              onClick={() => {
                const ttl = presetToMs(extendPreset);
                if (activeContact) onProposeRelationshipExtension(activeContact.id, ttl);
                else if (activeGroup) onProposeGroupExtension(activeGroup.groupId, ttl);
                setShowExtendModal(false);
              }}
              className="w-full h-10 rounded-2xl bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 text-white text-xs font-medium"
            >
              Send signed request
            </button>
          </div>
        </div>
      )}
    </div>
  );
};
