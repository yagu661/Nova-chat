import React, { useEffect, useState } from 'react';
import { motion, AnimatePresence } from 'motion/react';
import {
  KeyRound,
  Link2,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Users,
  X,
} from 'lucide-react';
import {
  ContactRelationship,
  ExpirationPreset,
  InvitationCommitment,
  LocalPendingInvitation,
  presetToMs,
} from '../modules/connection/invitation';
import { GroupExtensionPolicy } from '../modules/group/group';
import { NovaCopy } from '../modules/ui/copy';
import { triggerHaptic } from '../modules/ui/feedback';
import { Identicon, QrDisplay } from './Identicon';
import { KeyBackupWarning } from './KeyBackupWarning';

export type ActiveModalType =
  | null
  | 'create_connection'
  | 'join_connection'
  | 'qr_verify'
  | 'create_group'
  | 'recover_relationship';

interface ConnectionModalsProps {
  modal: ActiveModalType;
  onClose: () => void;
  copy: NovaCopy;
  hapticsEnabled: boolean;
  selfFingerprint: string;
  selfSignPubB64: string;
  contacts: ContactRelationship[];
  pendingInvitations: LocalPendingInvitation[];
  selectedContactForVerify: ContactRelationship | null;
  onCreateInvitation: (opts: {
    label: string;
    inviteTtlMs: number | null;
    relationshipTtlMs: number | null;
    reusable: boolean;
  }) => Promise<{ inviteSecret: string; commitment: InvitationCommitment }>;
  onLookupInvitation: (inviteSecret: string) => Promise<InvitationCommitment>;
  onAcceptInvitation: (inviteSecret: string, commitment: InvitationCommitment) => Promise<void>;
  onToggleVerifyContact: (contactId: string, verified: boolean) => void;
  onRevokeContact: (contactId: string) => void;
  onCreateGroup: (opts: {
    name: string;
    description: string;
    memberIds: string[];
    expiresAt: number | null;
    extensionPolicy: GroupExtensionPolicy;
  }) => Promise<void>;
  onReestablishViaRecovery: (params: {
    peerSignPubB64: string;
    peerDhPubB64: string;
    peerName: string;
    recoverySecretB64: string;
  }) => Promise<void>;
  onOpenRecoveryBackup?: (contact: ContactRelationship) => void;
  onSensitiveKeyViewChange?: (active: boolean) => void;
}

const EXP_PRESETS: Array<{ value: ExpirationPreset; label: string }> = [
  { value: '1h', label: '1 hour' },
  { value: '24h', label: '24 hours' },
  { value: '7d', label: '7 days' },
  { value: '30d', label: '30 days' },
  { value: 'custom', label: 'Custom' },
  { value: 'unlimited', label: 'Unlimited' },
];

export const ConnectionModals: React.FC<ConnectionModalsProps> = ({
  modal,
  onClose,
  copy,
  hapticsEnabled,
  selfFingerprint,
  contacts,
  pendingInvitations,
  selectedContactForVerify,
  onCreateInvitation,
  onLookupInvitation,
  onAcceptInvitation,
  onToggleVerifyContact,
  onRevokeContact,
  onCreateGroup,
  onReestablishViaRecovery,
  onOpenRecoveryBackup,
  onSensitiveKeyViewChange,
}) => {
  // Create connection state
  const [label, setLabel] = useState('');
  const [invitePreset, setInvitePreset] = useState<ExpirationPreset>('24h');
  const [inviteCustomMins, setInviteCustomMins] = useState(120);
  const [relPreset, setRelPreset] = useState<ExpirationPreset>('unlimited');
  const [relCustomMins, setRelCustomMins] = useState(1440);
  const [reusable, setReusable] = useState(true);
  const [createdSecret, setCreatedSecret] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);

  // Join connection state
  const [joinSecret, setJoinSecret] = useState('');
  const [lookedUpCommitment, setLookedUpCommitment] = useState<InvitationCommitment | null>(null);
  const [joinError, setJoinError] = useState<string | null>(null);
  const [joining, setJoining] = useState(false);

  // Create group state
  const [groupName, setGroupName] = useState('');
  const [groupDesc, setGroupDesc] = useState('');
  const [selectedMembers, setSelectedMembers] = useState<string[]>([]);
  const [groupExpPreset, setGroupExpPreset] = useState<ExpirationPreset>('unlimited');
  const [groupCustomMins, setGroupCustomMins] = useState(1440);
  const [groupExtPolicy, setGroupExtPolicy] = useState<GroupExtensionPolicy>('majority');

  // Recovery re-establishment state
  const [recPeerSign, setRecPeerSign] = useState('');
  const [recPeerDh, setRecPeerDh] = useState('');
  const [recPeerName, setRecPeerName] = useState('');
  const [recSecret, setRecSecret] = useState('');
  const [recError, setRecError] = useState<string | null>(null);

  const isMandatoryBackupLocked = modal === 'create_connection' && createdSecret !== null;

  useEffect(() => {
    onSensitiveKeyViewChange?.(isMandatoryBackupLocked);
  }, [isMandatoryBackupLocked, onSensitiveKeyViewChange]);

  const copyText = (id: string, txt: string) => {
    void navigator.clipboard?.writeText(txt);
    triggerHaptic(hapticsEnabled, 'light');
    setCopiedId(id);
    setTimeout(() => setCopiedId((cur) => (cur === id ? null : cur)), 1800);
  };

  const inputClass =
    'w-full h-11 px-3.5 rounded-2xl bg-slate-50 dark:bg-[#08080E] border border-slate-200 dark:border-[#26263C] text-sm text-slate-900 dark:text-white placeholder-slate-400 dark:placeholder-slate-500 focus:outline-none focus:border-violet-500 transition-colors';

  return (
    <AnimatePresence>
      {modal && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          className="fixed inset-0 z-50 bg-slate-950/50 dark:bg-black/75 backdrop-blur-md flex items-center justify-center p-4 overflow-y-auto"
        >
          <motion.div
            initial={{ opacity: 0, scale: 0.96, y: 10 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.96, y: 10 }}
            transition={{ duration: 0.2, ease: [0.16, 1, 0.3, 1] }}
            className="w-full max-w-lg bg-white dark:bg-[#101018] border border-slate-200 dark:border-[#242438] rounded-3xl p-6 my-auto max-h-[92vh] overflow-y-auto shadow-2xl"
          >
            <div className="flex items-center justify-between gap-4 pb-4 border-b border-slate-200 dark:border-[#1E1E30]">
              <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                {modal === 'create_connection' && copy.createConnectionTitle}
                {modal === 'join_connection' && copy.joinConnectionTitle}
                {modal === 'qr_verify' && copy.qrVerifyTitle}
                {modal === 'create_group' && copy.makeAGroup}
                {modal === 'recover_relationship' && 'Re-establish connection'}
              </h2>
              {!isMandatoryBackupLocked && (
                <button
                  type="button"
                  onClick={onClose}
                  className="w-10 h-10 rounded-xl hover:bg-slate-100 dark:hover:bg-[#1B1B2B] flex items-center justify-center text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white transition-colors"
                  aria-label="Close modal"
                >
                  <X className="w-5 h-5" />
                </button>
              )}
            </div>

            {modal === 'create_connection' && (
              <div className="mt-5 space-y-5">
                {!createdSecret ? (
                  <>
                    <div>
                      <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                        Label (local only)
                      </label>
                      <input
                        type="text"
                        value={label}
                        onChange={(e) => setLabel(e.target.value)}
                        placeholder="e.g. Alex · Studio"
                        className={inputClass}
                      />
                    </div>

                    <div>
                      <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-2">
                        Invite link lifetime
                      </label>
                      <div className="grid grid-cols-3 gap-2">
                        {EXP_PRESETS.map((opt) => (
                          <button
                            key={opt.value}
                            type="button"
                            onClick={() => setInvitePreset(opt.value)}
                            className={`h-9 rounded-xl text-xs font-medium border transition-colors ${
                              invitePreset === opt.value
                                ? 'bg-violet-600/15 border-violet-500 text-violet-700 dark:text-violet-200'
                                : 'bg-slate-50 dark:bg-[#08080E] border-slate-200 dark:border-[#242438] text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                            }`}
                          >
                            {opt.label}
                          </button>
                        ))}
                      </div>
                      {invitePreset === 'custom' && (
                        <div className="mt-2 flex items-center gap-2">
                          <input
                            type="number"
                            min={1}
                            max={525600}
                            value={inviteCustomMins}
                            onChange={(e) => setInviteCustomMins(Number(e.target.value) || 60)}
                            className="w-28 h-9 px-3 rounded-xl bg-slate-50 dark:bg-[#08080E] border border-slate-200 dark:border-[#26263C] text-xs text-slate-900 dark:text-white font-mono"
                          />
                          <span className="text-xs text-slate-500 dark:text-slate-400">minutes</span>
                        </div>
                      )}
                    </div>

                    <div>
                      <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-2">
                        Chat expiration timer
                      </label>
                      <div className="grid grid-cols-3 gap-2">
                        {EXP_PRESETS.map((opt) => (
                          <button
                            key={opt.value}
                            type="button"
                            onClick={() => setRelPreset(opt.value)}
                            className={`h-9 rounded-xl text-xs font-medium border transition-colors ${
                              relPreset === opt.value
                                ? 'bg-sky-500/15 border-sky-500 text-sky-700 dark:text-sky-200'
                                : 'bg-slate-50 dark:bg-[#08080E] border-slate-200 dark:border-[#242438] text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                            }`}
                          >
                            {opt.label}
                          </button>
                        ))}
                      </div>
                      {relPreset === 'custom' && (
                        <div className="mt-2 flex items-center gap-2">
                          <input
                            type="number"
                            min={1}
                            max={525600}
                            value={relCustomMins}
                            onChange={(e) => setRelCustomMins(Number(e.target.value) || 60)}
                            className="w-28 h-9 px-3 rounded-xl bg-slate-50 dark:bg-[#08080E] border border-slate-200 dark:border-[#26263C] text-xs text-slate-900 dark:text-white font-mono"
                          />
                          <span className="text-xs text-slate-500 dark:text-slate-400">minutes</span>
                        </div>
                      )}
                      <p className="mt-1.5 text-[11px] text-slate-500 dark:text-slate-400">
                        When a thread expires, session keys are scrubbed and extending it requires both people to agree.
                      </p>
                    </div>

                    <label className="flex items-center justify-between p-3.5 rounded-2xl bg-slate-50 dark:bg-[#08080E] border border-slate-200 dark:border-[#242438] cursor-pointer">
                      <div>
                        <div className="text-xs font-medium text-slate-900 dark:text-white">Reusable invite key</div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400">
                          Allow multiple peers or fresh device sessions until expiry
                        </div>
                      </div>
                      <input
                        type="checkbox"
                        checked={reusable}
                        onChange={(e) => setReusable(e.target.checked)}
                        className="w-4 h-4 accent-violet-500"
                      />
                    </label>

                    {createError && (
                      <p className="text-xs text-rose-600 dark:text-rose-400 bg-rose-500/10 border border-rose-500/20 rounded-xl px-3 py-2">
                        {createError}
                      </p>
                    )}

                    <button
                      type="button"
                      disabled={creating}
                      onClick={async () => {
                        setCreating(true);
                        setCreateError(null);
                        try {
                          const res = await onCreateInvitation({
                            label,
                            inviteTtlMs: presetToMs(invitePreset, inviteCustomMins),
                            relationshipTtlMs: presetToMs(relPreset, relCustomMins),
                            reusable,
                          });
                          triggerHaptic(hapticsEnabled, 'success');
                          setCreatedSecret(res.inviteSecret);
                        } catch (err) {
                          setCreateError(err instanceof Error ? err.message : copy.genericError);
                        } finally {
                          setCreating(false);
                        }
                      }}
                      className="w-full h-11 rounded-2xl bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 disabled:opacity-50 text-white text-sm font-medium inline-flex items-center justify-center gap-2 transition-all active:scale-[0.99]"
                    >
                      <Link2 className="w-4 h-4" />
                      {creating ? copy.loadingLabel : 'Generate 256-bit invite'}
                    </button>
                  </>
                ) : (
                  <KeyBackupWarning
                    key={createdSecret}
                    keyValue={createdSecret}
                    keyKind="invitation"
                    showQr={true}
                    copy={copy}
                    hapticsEnabled={hapticsEnabled}
                    onConfirmSaved={() => {
                      setCreatedSecret(null);
                      onClose();
                    }}
                  />
                )}

                {pendingInvitations.length > 0 && !createdSecret && (
                  <div className="pt-4 border-t border-slate-200 dark:border-[#1E1E30]">
                    <div className="text-xs font-medium text-slate-700 dark:text-slate-300 mb-2">
                      Active local invites
                    </div>
                    <div className="space-y-2 max-h-40 overflow-y-auto">
                      {pendingInvitations.map((inv) => (
                        <div
                          key={inv.inviteId}
                          className="p-3 rounded-2xl bg-slate-50 dark:bg-[#08080E] border border-slate-200 dark:border-[#222236] flex items-center justify-between gap-2"
                        >
                          <div className="min-w-0">
                            <div className="text-xs font-medium text-slate-900 dark:text-white truncate">{inv.label}</div>
                            <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate">
                              {inv.inviteSecret}
                            </div>
                          </div>
                          <button
                            type="button"
                            onClick={() => copyText(inv.inviteId, inv.inviteSecret)}
                            className="px-2.5 py-1.5 rounded-xl bg-white dark:bg-[#161624] border border-slate-200 dark:border-[#272740] text-xs text-slate-700 dark:text-slate-200 hover:text-slate-900 dark:hover:text-white shrink-0"
                          >
                            {copiedId === inv.inviteId ? 'Copied' : 'Copy'}
                          </button>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}

            {modal === 'join_connection' && (
              <div className="mt-5 space-y-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                    Paste 256-bit invite key
                  </label>
                  <div className="flex gap-2">
                    <input
                      type="text"
                      value={joinSecret}
                      onChange={(e) => {
                        setJoinSecret(e.target.value);
                        setLookedUpCommitment(null);
                        setJoinError(null);
                      }}
                      placeholder="nova-inv-..."
                      className="flex-1 h-11 px-3.5 rounded-2xl bg-slate-50 dark:bg-[#08080E] border border-slate-200 dark:border-[#26263C] font-mono text-xs text-slate-900 dark:text-white placeholder-slate-400 dark:placeholder-slate-600 focus:outline-none focus:border-violet-500"
                    />
                    <button
                      type="button"
                      disabled={!joinSecret.trim() || joining}
                      onClick={async () => {
                        setJoinError(null);
                        setJoining(true);
                        try {
                          const c = await onLookupInvitation(joinSecret.trim());
                          triggerHaptic(hapticsEnabled, 'light');
                          setLookedUpCommitment(c);
                        } catch (err) {
                          const msg = err instanceof Error ? err.message : copy.genericError;
                          setJoinError(msg.toLowerCase().includes('expired') ? copy.inviteExpired : msg);
                        } finally {
                          setJoining(false);
                        }
                      }}
                      className="h-11 px-4 rounded-2xl bg-slate-100 dark:bg-[#181828] hover:bg-slate-200 dark:hover:bg-[#222238] border border-slate-200 dark:border-[#2C2C44] text-xs font-medium text-slate-900 dark:text-white whitespace-nowrap"
                    >
                      Inspect
                    </button>
                  </div>
                </div>

                {lookedUpCommitment && (
                  <div className="p-4 rounded-2xl bg-slate-50 dark:bg-[#08080E] border border-slate-200 dark:border-[#26263C] space-y-3">
                    <div className="flex items-center gap-3">
                      <Identicon
                        seed={lookedUpCommitment.creatorSignPubB64}
                        label={lookedUpCommitment.creatorDisplayName}
                        size={42}
                      />
                      <div className="min-w-0">
                        <div className="text-sm font-medium text-slate-900 dark:text-white">
                          {lookedUpCommitment.creatorDisplayName}
                        </div>
                        <div className="font-mono text-[11px] text-sky-600 dark:text-sky-300 truncate">
                          {lookedUpCommitment.creatorFingerprint}
                        </div>
                      </div>
                    </div>

                    <div className="grid grid-cols-2 gap-2 pt-2 border-t border-slate-200 dark:border-[#1E1E30] text-xs">
                      <div>
                        <div className="text-slate-500">Invite expires</div>
                        <div className="text-slate-800 dark:text-slate-200 font-mono tabular-nums mt-0.5">
                          {lookedUpCommitment.inviteExpiresAt
                            ? new Date(lookedUpCommitment.inviteExpiresAt).toLocaleString()
                            : 'Unlimited'}
                        </div>
                      </div>
                      <div>
                        <div className="text-slate-500">Thread timer</div>
                        <div className="text-slate-800 dark:text-slate-200 font-mono tabular-nums mt-0.5">
                          {lookedUpCommitment.relationshipExpiresAt
                            ? `Expires ${new Date(lookedUpCommitment.relationshipExpiresAt).toLocaleString()}`
                            : 'No expiration'}
                        </div>
                      </div>
                    </div>

                    <button
                      type="button"
                      disabled={joining}
                      onClick={async () => {
                        setJoining(true);
                        setJoinError(null);
                        try {
                          await onAcceptInvitation(joinSecret.trim(), lookedUpCommitment);
                          triggerHaptic(hapticsEnabled, 'success');
                          onClose();
                        } catch (err) {
                          setJoinError(err instanceof Error ? err.message : copy.genericError);
                        } finally {
                          setJoining(false);
                        }
                      }}
                      className="w-full h-11 rounded-2xl bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 disabled:opacity-50 text-white text-sm font-medium inline-flex items-center justify-center gap-2"
                    >
                      <KeyRound className="w-4 h-4" />
                      {joining ? copy.loadingLabel : copy.connect}
                    </button>
                  </div>
                )}

                {joinError && (
                  <p className="text-xs text-rose-600 dark:text-rose-400 bg-rose-500/10 border border-rose-500/20 rounded-xl px-3 py-2">
                    {joinError}
                  </p>
                )}
              </div>
            )}

            {modal === 'qr_verify' && selectedContactForVerify && (
              <div className="mt-5 space-y-5">
                <div className="flex items-center gap-3.5">
                  <Identicon
                    seed={selectedContactForVerify.signPublicKeyB64}
                    label={selectedContactForVerify.displayName}
                    avatarDataUrl={selectedContactForVerify.avatarDataUrl}
                    isOnline={selectedContactForVerify.peerOnline}
                    size={46}
                  />
                  <div className="min-w-0">
                    <div className="text-base font-medium text-slate-900 dark:text-white">
                      {selectedContactForVerify.displayName}
                    </div>
                    <div className="text-xs text-slate-500 dark:text-slate-400">
                      {selectedContactForVerify.verified ? 'Verified key match' : 'Not verified in person yet'}
                    </div>
                  </div>
                </div>

                <div className="flex flex-col items-center p-4 rounded-2xl bg-slate-50 dark:bg-[#08080E] border border-slate-200 dark:border-[#242438]">
                  <QrDisplay
                    value={JSON.stringify({
                      v: 1,
                      sn: selectedContactForVerify.safetyNumber,
                      peer: selectedContactForVerify.fingerprint,
                      self: selfFingerprint,
                    })}
                    size={172}
                  />
                  <div className="mt-4 text-xs text-slate-500 dark:text-slate-400">60-digit safety number</div>
                  <div className="mt-1.5 font-mono text-sm text-sky-600 dark:text-sky-300 text-center tracking-wider leading-relaxed tabular-nums">
                    {selectedContactForVerify.safetyNumber}
                  </div>
                </div>

                <div className="p-3.5 rounded-2xl bg-slate-50 dark:bg-[#08080E] border border-slate-200 dark:border-[#222236] text-xs space-y-1.5">
                  <div className="text-slate-500 dark:text-slate-400">Peer identity fingerprint</div>
                  <div className="font-mono text-slate-800 dark:text-slate-200 break-all">
                    {selectedContactForVerify.fingerprint}
                  </div>
                </div>

                {onOpenRecoveryBackup && (
                  <div className="p-3.5 rounded-2xl bg-amber-500/10 border border-amber-500/25 flex items-center justify-between gap-3 text-xs">
                    <div className="min-w-0">
                      <div className="font-medium text-slate-900 dark:text-white">Connection recovery key</div>
                      <div className="text-[11px] text-slate-600 dark:text-slate-300 mt-0.5">
                        {selectedContactForVerify.recoveryKeyBackedUp
                          ? 'Confirmed saved locally. Keep your external copy safe.'
                          : 'Not confirmed backed up yet — save it before reinstalling.'}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        const target = selectedContactForVerify;
                        onClose();
                        onOpenRecoveryBackup(target);
                      }}
                      className="px-3 py-1.5 rounded-xl bg-white dark:bg-[#19192A] border border-slate-200 dark:border-[#2C2C44] font-medium text-slate-900 dark:text-white shrink-0"
                    >
                      View key
                    </button>
                  </div>
                )}

                <div className="flex flex-col sm:flex-row gap-2.5">
                  <button
                    type="button"
                    onClick={() => {
                      triggerHaptic(hapticsEnabled, 'success');
                      onToggleVerifyContact(selectedContactForVerify.id, !selectedContactForVerify.verified);
                    }}
                    className={`flex-1 h-11 rounded-2xl text-sm font-medium inline-flex items-center justify-center gap-2 ${
                      selectedContactForVerify.verified
                        ? 'bg-slate-100 dark:bg-[#191928] text-slate-800 dark:text-slate-200 border border-slate-200 dark:border-[#2C2C44]'
                        : 'bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 text-white'
                    }`}
                  >
                    <ShieldCheck className="w-4 h-4" />
                    {selectedContactForVerify.verified ? 'Mark unverified' : 'Mark as verified'}
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      triggerHaptic(hapticsEnabled, 'warning');
                      onRevokeContact(selectedContactForVerify.id);
                      onClose();
                    }}
                    className="h-11 px-4 rounded-2xl bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/30 text-rose-600 dark:text-rose-300 text-sm font-medium inline-flex items-center justify-center gap-2"
                  >
                    <ShieldAlert className="w-4 h-4" />
                    Revoke keys
                  </button>
                </div>
              </div>
            )}

            {modal === 'create_group' && (
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  const ttl = presetToMs(groupExpPreset, groupCustomMins);
                  await onCreateGroup({
                    name: groupName,
                    description: groupDesc,
                    memberIds: selectedMembers,
                    expiresAt: ttl !== null ? Date.now() + ttl : null,
                    extensionPolicy: groupExtPolicy,
                  });
                  triggerHaptic(hapticsEnabled, 'success');
                  onClose();
                }}
                className="mt-5 space-y-4"
              >
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                    Group name
                  </label>
                  <input
                    type="text"
                    required
                    value={groupName}
                    onChange={(e) => setGroupName(e.target.value)}
                    placeholder="e.g. Late Night Crew"
                    className={inputClass}
                  />
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                    Description (optional)
                  </label>
                  <input
                    type="text"
                    value={groupDesc}
                    onChange={(e) => setGroupDesc(e.target.value)}
                    placeholder="Encrypted private group"
                    className={inputClass}
                  />
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-2">
                    {copy.addYourPeople} ({selectedMembers.length} selected)
                  </label>
                  {contacts.filter((c) => !c.blocked && !c.revoked).length === 0 ? (
                    <div className="p-3 rounded-2xl bg-slate-50 dark:bg-[#08080E] border border-slate-200 dark:border-[#242438] text-xs text-slate-500 dark:text-slate-400">
                      No active contacts yet. You can still create the group and add people later.
                    </div>
                  ) : (
                    <div className="space-y-1.5 max-h-40 overflow-y-auto">
                      {contacts
                        .filter((c) => !c.blocked && !c.revoked)
                        .map((c) => {
                          const checked = selectedMembers.includes(c.id);
                          return (
                            <label
                              key={c.id}
                              className="flex items-center justify-between p-2.5 rounded-2xl bg-slate-50 dark:bg-[#08080E] border border-slate-200 dark:border-[#222236] cursor-pointer hover:border-violet-500/40"
                            >
                              <div className="flex items-center gap-2.5 min-w-0">
                                <Identicon
                                  seed={c.signPublicKeyB64}
                                  label={c.displayName}
                                  avatarDataUrl={c.avatarDataUrl}
                                  size={32}
                                />
                                <span className="text-xs text-slate-900 dark:text-white truncate">{c.displayName}</span>
                              </div>
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={(e) => {
                                  setSelectedMembers((prev) =>
                                    e.target.checked ? [...prev, c.id] : prev.filter((id) => id !== c.id)
                                  );
                                }}
                                className="w-4 h-4 accent-violet-500"
                              />
                            </label>
                          );
                        })}
                    </div>
                  )}
                </div>

                <div className="grid sm:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      Group expiration
                    </label>
                    <select
                      value={groupExpPreset}
                      onChange={(e) => setGroupExpPreset(e.target.value as ExpirationPreset)}
                      className="w-full h-10 px-3 rounded-2xl bg-slate-50 dark:bg-[#08080E] border border-slate-200 dark:border-[#26263C] text-xs text-slate-900 dark:text-white"
                    >
                      {EXP_PRESETS.map((p) => (
                        <option key={p.value} value={p.value}>
                          {p.label}
                        </option>
                      ))}
                    </select>
                    {groupExpPreset === 'custom' && (
                      <input
                        type="number"
                        min={1}
                        value={groupCustomMins}
                        onChange={(e) => setGroupCustomMins(Number(e.target.value) || 60)}
                        className="mt-2 w-full h-9 px-3 rounded-xl bg-slate-50 dark:bg-[#08080E] border border-slate-200 dark:border-[#26263C] text-xs text-slate-900 dark:text-white font-mono"
                        placeholder="Minutes"
                      />
                    )}
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      Extension vote rule
                    </label>
                    <select
                      value={groupExtPolicy}
                      onChange={(e) => setGroupExtPolicy(e.target.value as GroupExtensionPolicy)}
                      className="w-full h-10 px-3 rounded-2xl bg-slate-50 dark:bg-[#08080E] border border-slate-200 dark:border-[#26263C] text-xs text-slate-900 dark:text-white"
                    >
                      <option value="majority">Majority of members</option>
                      <option value="unanimous">Unanimous approval</option>
                      <option value="admin_only">Group admins only</option>
                    </select>
                  </div>
                </div>

                <button
                  type="submit"
                  className="w-full h-11 rounded-2xl bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 text-white text-sm font-medium inline-flex items-center justify-center gap-2"
                >
                  <Users className="w-4 h-4" />
                  {copy.makeAGroup}
                </button>
              </form>
            )}

            {modal === 'recover_relationship' && (
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  setRecError(null);
                  try {
                    await onReestablishViaRecovery({
                      peerSignPubB64: recPeerSign.trim(),
                      peerDhPubB64: recPeerDh.trim(),
                      peerName: recPeerName.trim() || 'Recovered Peer',
                      recoverySecretB64: recSecret.trim(),
                    });
                    triggerHaptic(hapticsEnabled, 'success');
                    onClose();
                  } catch (err) {
                    setRecError(err instanceof Error ? err.message : copy.genericError);
                  }
                }}
                className="mt-5 space-y-4"
              >
                <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                  After reinstalling and importing your cryptographic identity, enter your contact&apos;s public keys and
                  your saved Connection Recovery Key to start a fresh forward-secret session (chat history is never
                  restored). If you lost your Connection Recovery Key, NOVA cannot recover or replace it — you will need
                  to create a new connection invitation with your contact instead.
                </p>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">Peer name</label>
                  <input
                    type="text"
                    required
                    value={recPeerName}
                    onChange={(e) => setRecPeerName(e.target.value)}
                    placeholder="Contact name"
                    className={inputClass}
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Peer Ed25519 Public Key (Base64)
                  </label>
                  <input
                    type="text"
                    required
                    value={recPeerSign}
                    onChange={(e) => setRecPeerSign(e.target.value)}
                    className={`${inputClass} font-mono text-xs`}
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Peer X25519 Public Key (Base64)
                  </label>
                  <input
                    type="text"
                    required
                    value={recPeerDh}
                    onChange={(e) => setRecPeerDh(e.target.value)}
                    className={`${inputClass} font-mono text-xs`}
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Relationship Recovery Secret (Base64)
                  </label>
                  <input
                    type="text"
                    required
                    value={recSecret}
                    onChange={(e) => setRecSecret(e.target.value)}
                    className={`${inputClass} font-mono text-xs`}
                  />
                </div>
                {recError && <p className="text-xs text-rose-600 dark:text-rose-400">{recError}</p>}
                <button
                  type="submit"
                  className="w-full h-11 rounded-2xl bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 text-white text-sm font-medium inline-flex items-center justify-center gap-2"
                >
                  <RefreshCw className="w-4 h-4" />
                  Establish fresh session
                </button>
              </form>
            )}
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
};
