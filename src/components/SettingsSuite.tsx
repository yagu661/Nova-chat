import React, { useState } from 'react';
import {
  Ban,
  Bell,
  Camera,
  Check,
  Clock,
  Copy,
  Download,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  Moon,
  QrCode,
  RefreshCw,
  Shield,
  ShieldCheck,
  Sun,
  Trash2,
  User,
  Users,
} from 'lucide-react';
import { ContactRelationship } from '../modules/connection/invitation';
import { NovaIdentity, exportEncryptedIdentity } from '../modules/identity/identity';
import { PLATFORM_CAPTURE_CAPABILITIES } from '../modules/security/screenshotGuard';
import { sanitizeAvatarDataUrl } from '../modules/security/sanitize';
import { NovaPrivacySettings } from '../modules/storage/vault';
import { NovaCopy } from '../modules/ui/copy';
import { triggerHaptic } from '../modules/ui/feedback';
import { Identicon, QrDisplay } from './Identicon';

export type SettingsSection =
  | 'contacts'
  | 'privacy'
  | 'expiration'
  | 'keys'
  | 'blocked'
  | 'notifications'
  | 'profile';

interface SettingsSuiteProps {
  section: SettingsSection;
  onSelectSection: (s: SettingsSection) => void;
  copy: NovaCopy;
  identity: NovaIdentity;
  contacts: ContactRelationship[];
  settings: NovaPrivacySettings;
  synchronizedNow: number;
  clockRollbackDetected: boolean;
  onUpdateSettings: (patch: Partial<NovaPrivacySettings>) => void;
  onUpdateProfile: (patch: { displayName: string; bio: string; statusText: string; avatarDataUrl?: string | null }) => void;
  onSelectChat: (contactId: string) => void;
  onVerifyContact: (contact: ContactRelationship) => void;
  onUnblockContact: (contactId: string) => void;
  onRevokeAndDeleteContact: (contactId: string) => void;
  onOpenRecoverModal: () => void;
  onLockVault: (passphrase?: string) => void;
  onWipeEverything: () => void;
}

export const SettingsSuite: React.FC<SettingsSuiteProps> = ({
  section,
  onSelectSection,
  copy,
  identity,
  contacts,
  settings,
  synchronizedNow,
  clockRollbackDetected,
  onUpdateSettings,
  onUpdateProfile,
  onSelectChat,
  onVerifyContact,
  onUnblockContact,
  onRevokeAndDeleteContact,
  onOpenRecoverModal,
  onLockVault,
  onWipeEverything,
}) => {
  const [exportPass, setExportPass] = useState('');
  const [exportMsg, setExportMsg] = useState<string | null>(null);
  const [showRecoverySeed, setShowRecoverySeed] = useState(false);
  const [vaultLockPass, setVaultLockPass] = useState('');
  const [profileName, setProfileName] = useState(identity.displayName);
  const [profileBio, setProfileBio] = useState(identity.bio ?? '');
  const [profileStatus, setProfileStatus] = useState(identity.statusText ?? '');
  const [profileAvatar, setProfileAvatar] = useState<string | null | undefined>(identity.avatarDataUrl);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [confirmWipe, setConfirmWipe] = useState(false);

  const sections: Array<{ id: SettingsSection; label: string; icon: React.ComponentType<{ className?: string }> }> = [
    { id: 'contacts', label: copy.contactsTitle, icon: Users },
    { id: 'privacy', label: copy.privacyTitle, icon: Shield },
    { id: 'expiration', label: copy.expirationTitle, icon: Clock },
    { id: 'keys', label: copy.keysTitle, icon: KeyRound },
    { id: 'blocked', label: copy.blockedTitle, icon: Ban },
    { id: 'notifications', label: copy.notificationsTitle, icon: Bell },
    { id: 'profile', label: copy.profileTitle, icon: User },
  ];

  const activeContacts = contacts.filter((c) => !c.blocked);
  const blockedContacts = contacts.filter((c) => c.blocked);

  const copyVal = (id: string, val: string) => {
    void navigator.clipboard?.writeText(val);
    triggerHaptic(settings.hapticsEnabled, 'light');
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1600);
  };

  const handleExportIdentity = (e: React.FormEvent) => {
    e.preventDefault();
    setExportMsg(null);
    try {
      const backup = exportEncryptedIdentity(identity, exportPass);
      const blob = new Blob([JSON.stringify(backup, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `nova-identity-${identity.fingerprint.slice(0, 11).toLowerCase()}.novakey`;
      a.click();
      URL.revokeObjectURL(url);
      setExportPass('');
      triggerHaptic(settings.hapticsEnabled, 'success');
      setExportMsg('Encrypted identity file exported. Chat history is never included.');
    } catch (err) {
      setExportMsg(err instanceof Error ? err.message : copy.genericError);
    }
  };

  const handleAvatarUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = () => {
        const size = 192;
        const canvas = document.createElement('canvas');
        canvas.width = size;
        canvas.height = size;
        const ctx = canvas.getContext('2d');
        if (!ctx) return;
        const minSide = Math.min(img.width, img.height);
        const sx = (img.width - minSide) / 2;
        const sy = (img.height - minSide) / 2;
        ctx.drawImage(img, sx, sy, minSide, minSide, 0, 0, size, size);
        setProfileAvatar(sanitizeAvatarDataUrl(canvas.toDataURL('image/webp', 0.86)));
      };
      img.src = sanitizeAvatarDataUrl(String(reader.result || '')) ?? '';
    };
    reader.readAsDataURL(file);
    e.target.value = '';
  };

  const cardClass =
    'rounded-3xl bg-white dark:bg-[#101018] border border-slate-200 dark:border-[#242438] shadow-sm';
  const inputClass =
    'w-full h-11 px-3.5 rounded-2xl bg-slate-50 dark:bg-[#08080E] border border-slate-200 dark:border-[#26263C] text-sm text-slate-900 dark:text-white placeholder-slate-400 dark:placeholder-slate-500 focus:outline-none focus:border-violet-500';

  return (
    <div className="flex-1 flex flex-col lg:flex-row bg-slate-50 dark:bg-[#07070B] h-full min-w-0 overflow-hidden">
      {/* Sub-navigation */}
      <nav className="lg:w-64 border-b lg:border-b-0 lg:border-r border-slate-200 dark:border-[#1D1D2E] bg-white/80 dark:bg-[#0C0C14] p-3 flex lg:flex-col gap-1 overflow-x-auto shrink-0">
        {sections.map((item) => {
          const Icon = item.icon;
          const active = section === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelectSection(item.id)}
              className={`h-10 px-3 rounded-2xl flex items-center gap-2.5 text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
                active
                  ? 'bg-violet-600/15 text-violet-700 dark:text-violet-200 border border-violet-500/30'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-[#151524] border border-transparent'
              }`}
            >
              <Icon className="w-4 h-4 shrink-0" />
              <span>{item.label}</span>
            </button>
          );
        })}
      </nav>

      {/* Active Settings Content */}
      <div className="flex-1 overflow-y-auto p-5 sm:p-8">
        <div className="max-w-2xl space-y-6">
          {section === 'contacts' && (
            <>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="font-display text-xl font-semibold text-slate-900 dark:text-white">
                    {copy.contactsTitle}
                  </h2>
                  <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
                    Each connection holds independent session keys and a recovery secret.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={onOpenRecoverModal}
                  className="h-10 px-3.5 rounded-2xl bg-white dark:bg-[#151524] hover:bg-slate-100 dark:hover:bg-[#1E1E32] border border-slate-200 dark:border-[#272740] text-xs font-medium text-slate-800 dark:text-slate-200 inline-flex items-center gap-2 whitespace-nowrap"
                >
                  <RefreshCw className="w-3.5 h-3.5 text-sky-500 dark:text-sky-400" />
                  Re-establish via recovery
                </button>
              </div>

              {activeContacts.length === 0 ? (
                <div className={`${cardClass} p-6 text-xs text-slate-600 dark:text-slate-400`}>
                  {copy.emptyChatsBody}
                </div>
              ) : (
                <div className="space-y-3">
                  {activeContacts.map((c) => {
                    const isOnline =
                      !!c.peerOnline && !!c.lastPresenceAt && Date.now() - c.lastPresenceAt < 180_000;
                    return (
                      <div
                        key={c.id}
                        className={`${cardClass} p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4`}
                      >
                        <div className="flex items-center gap-3.5 min-w-0">
                          <Identicon
                            seed={c.signPublicKeyB64}
                            label={c.displayName}
                            avatarDataUrl={c.avatarDataUrl}
                            isOnline={isOnline}
                            size={44}
                          />
                          <div className="min-w-0">
                            <div className="flex items-center gap-2">
                              <span className="text-sm font-medium text-slate-900 dark:text-white truncate">
                                {c.displayName}
                              </span>
                              {c.verified ? (
                                <ShieldCheck className="w-4 h-4 text-sky-500 dark:text-sky-400 shrink-0" />
                              ) : (
                                <span className="text-[11px] text-amber-600 dark:text-amber-300">Unverified</span>
                              )}
                            </div>
                            <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate mt-0.5">
                              {c.statusText ? `${c.statusText} · ${c.fingerprint.slice(0, 14)}` : c.fingerprint}
                            </div>
                          </div>
                        </div>
                        <div className="flex items-center gap-2 shrink-0">
                          <button
                            type="button"
                            onClick={() => onSelectChat(c.id)}
                            className="h-9 px-3.5 rounded-xl bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 text-xs font-medium text-white"
                          >
                            Message
                          </button>
                          <button
                            type="button"
                            onClick={() => onVerifyContact(c)}
                            className="h-9 px-3 rounded-xl bg-slate-100 dark:bg-[#181828] hover:bg-slate-200 dark:hover:bg-[#222236] border border-slate-200 dark:border-[#2B2B42] text-xs text-slate-800 dark:text-slate-200 inline-flex items-center gap-1.5"
                          >
                            <QrCode className="w-3.5 h-3.5" />
                            Verify
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </>
          )}

          {section === 'privacy' && (
            <>
              <div>
                <h2 className="font-display text-xl font-semibold text-slate-900 dark:text-white">
                  {copy.privacyTitle}
                </h2>
                <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
                  Customize appearance, tone, presence sharing, and on-device privacy defenses.
                </p>
              </div>

              {/* Appearance, Tone & Feedback Card */}
              <div className={`${cardClass} p-5 space-y-5`}>
                <div>
                  <div className="text-sm font-medium text-slate-900 dark:text-white mb-2">Theme</div>
                  <div className="grid grid-cols-2 gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        triggerHaptic(settings.hapticsEnabled, 'light');
                        onUpdateSettings({ theme: 'dark' });
                      }}
                      className={`h-11 px-4 rounded-2xl border flex items-center justify-center gap-2 text-xs font-medium transition-colors ${
                        settings.theme === 'dark'
                          ? 'bg-violet-600/15 border-violet-500 text-violet-700 dark:text-white'
                          : 'bg-slate-50 dark:bg-[#08080E] border-slate-200 dark:border-[#242438] text-slate-600 dark:text-slate-400'
                      }`}
                    >
                      <Moon className="w-4 h-4" />
                      Dark (Default)
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        triggerHaptic(settings.hapticsEnabled, 'light');
                        onUpdateSettings({ theme: 'light' });
                      }}
                      className={`h-11 px-4 rounded-2xl border flex items-center justify-center gap-2 text-xs font-medium transition-colors ${
                        settings.theme === 'light'
                          ? 'bg-violet-600/15 border-violet-500 text-violet-700 dark:text-white'
                          : 'bg-slate-50 dark:bg-[#08080E] border-slate-200 dark:border-[#242438] text-slate-600 dark:text-slate-400'
                      }`}
                    >
                      <Sun className="w-4 h-4" />
                      Light
                    </button>
                  </div>
                </div>

                <div className="pt-4 border-t border-slate-200 dark:border-[#1E1E30]">
                  <div className="text-sm font-medium text-slate-900 dark:text-white mb-2">Language style</div>
                  <div className="grid grid-cols-2 gap-2">
                    <button
                      type="button"
                      onClick={() => onUpdateSettings({ languageStyle: 'casual' })}
                      className={`p-3 rounded-2xl border text-left transition-colors ${
                        settings.languageStyle === 'casual'
                          ? 'bg-violet-600/15 border-violet-500 text-slate-900 dark:text-white'
                          : 'bg-slate-50 dark:bg-[#08080E] border-slate-200 dark:border-[#242438] text-slate-600 dark:text-slate-400'
                      }`}
                    >
                      <div className="text-xs font-medium">Casual</div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                        Expressive, warm & direct
                      </div>
                    </button>
                    <button
                      type="button"
                      onClick={() => onUpdateSettings({ languageStyle: 'classic' })}
                      className={`p-3 rounded-2xl border text-left transition-colors ${
                        settings.languageStyle === 'classic'
                          ? 'bg-violet-600/15 border-violet-500 text-slate-900 dark:text-white'
                          : 'bg-slate-50 dark:bg-[#08080E] border-slate-200 dark:border-[#242438] text-slate-600 dark:text-slate-400'
                      }`}
                    >
                      <div className="text-xs font-medium">Classic</div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                        Neutral & formal wording
                      </div>
                    </button>
                  </div>
                </div>
              </div>

              <div className={`${cardClass} divide-y divide-slate-200 dark:divide-[#1E1E30]`}>
                {[
                  {
                    key: 'sharePresence' as const,
                    title: 'Share online presence & status updates',
                    desc: 'Off by default. When enabled, sends encrypted active status and profile updates only to connected contacts.',
                  },
                  {
                    key: 'screenshotProtectionEnabled' as const,
                    title: 'Screen-capture detection & peer alerts',
                    desc: 'Detects browser capture shortcuts and sends an alert inside active threads when triggered.',
                  },
                  {
                    key: 'privacyCurtainOnBlur' as const,
                    title: 'Privacy curtain when switching apps',
                    desc: 'Blurs conversation contents whenever the app window loses focus.',
                  },
                  {
                    key: 'disableCopyOnSensitiveChats' as const,
                    title: 'Block text selection & copy actions',
                    desc: 'Disables clipboard copy buttons and message text selection.',
                  },
                  {
                    key: 'sendReadReceipts' as const,
                    title: 'Encrypted read receipts',
                    desc: 'Send authenticated E2EE seen confirmations when you view a thread.',
                  },
                  {
                    key: 'sendTypingIndicators' as const,
                    title: 'Encrypted typing indicators',
                    desc: 'Send ephemeral typing notices inside active sessions.',
                  },
                  {
                    key: 'hapticsEnabled' as const,
                    title: 'Subtle haptic feedback',
                    desc: 'Gentle vibration on message send, reactions, and key verification (where supported).',
                  },
                  {
                    key: 'reducedMotion' as const,
                    title: 'Reduce motion',
                    desc: 'Minimizes screen transitions and micro-animations for comfort.',
                  },
                ].map((toggle) => (
                  <label key={toggle.key} className="flex items-center justify-between gap-4 p-4 cursor-pointer">
                    <div>
                      <div className="text-sm font-medium text-slate-900 dark:text-white">{toggle.title}</div>
                      <div className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">{toggle.desc}</div>
                    </div>
                    <input
                      type="checkbox"
                      checked={settings[toggle.key]}
                      onChange={(e) => onUpdateSettings({ [toggle.key]: e.target.checked })}
                      className="w-4 h-4 accent-violet-500 shrink-0"
                    />
                  </label>
                ))}
              </div>

              <div className={`${cardClass} p-5 space-y-4`}>
                <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                  Honest Platform Security Capabilities & Limitations
                </h3>
                <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                  NOVA Chat never claims mathematically impossible guarantees. The temporary relay routes opaque ciphertext envelopes using public identity keys and timestamps, and deletes queued copies immediately upon authenticated delivery confirmation.
                </p>
                <div className="space-y-3">
                  {PLATFORM_CAPTURE_CAPABILITIES.map((cap) => (
                    <div
                      key={cap.platform}
                      className="p-3.5 rounded-2xl bg-slate-50 dark:bg-[#08080E] border border-slate-200 dark:border-[#1E1E30] text-xs"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-slate-900 dark:text-white">{cap.platform}</span>
                        <span className={cap.canBlockScreenshots ? 'text-sky-600 dark:text-sky-400' : 'text-amber-600 dark:text-amber-300'}>
                          {cap.canBlockScreenshots ? 'OS Capture Blocking Supported' : 'Detection / Curtain Only'}
                        </span>
                      </div>
                      <p className="mt-1 text-slate-700 dark:text-slate-300">{cap.mechanism}</p>
                      <p className="mt-1 text-slate-500">{cap.limitation}</p>
                    </div>
                  ))}
                </div>
              </div>
            </>
          )}

          {section === 'expiration' && (
            <>
              <div>
                <h2 className="font-display text-xl font-semibold text-slate-900 dark:text-white">
                  {copy.expirationTitle}
                </h2>
                <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
                  Set default disappearing timers and check relay-anchored clock integrity.
                </p>
              </div>

              <div className={`${cardClass} p-4 space-y-3`}>
                <div className="flex items-center justify-between text-xs">
                  <span className="text-slate-500 dark:text-slate-400">Synchronized relay time</span>
                  <span className="font-mono text-sky-600 dark:text-sky-300 tabular-nums">
                    {new Date(synchronizedNow).toLocaleString()}
                  </span>
                </div>
                <div className="flex items-center justify-between text-xs">
                  <span className="text-slate-500 dark:text-slate-400">Device clock check</span>
                  <span className={clockRollbackDetected ? 'text-rose-500 font-medium' : 'text-emerald-600 dark:text-emerald-400'}>
                    {clockRollbackDetected ? 'Clock rollback detected — using server time' : 'Nominal'}
                  </span>
                </div>
              </div>

              <div className={`${cardClass} p-4 space-y-3`}>
                <label className="block text-sm font-medium text-slate-900 dark:text-white">
                  Default disappearing message timer
                </label>
                <select
                  value={settings.defaultMessageTtlMs === null ? 'off' : String(settings.defaultMessageTtlMs)}
                  onChange={(e) =>
                    onUpdateSettings({
                      defaultMessageTtlMs: e.target.value === 'off' ? null : Number(e.target.value),
                    })
                  }
                  className={inputClass}
                >
                  <option value="off">Off (Keep locally until thread expires)</option>
                  <option value={String(3600_000)}>1 hour</option>
                  <option value={String(86_400_000)}>24 hours</option>
                  <option value={String(7 * 86_400_000)}>7 days</option>
                  <option value={String(30 * 86_400_000)}>30 days</option>
                </select>
                <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                  Expired messages and attachments are automatically scrubbed from your local encrypted vault. Copies made externally by a recipient cannot be remotely deleted.
                </p>
              </div>
            </>
          )}

          {section === 'keys' && (
            <>
              <div>
                <h2 className="font-display text-xl font-semibold text-slate-900 dark:text-white">{copy.keysTitle}</h2>
                <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
                  Your private keys live only on this device. No automatic cloud backup is ever performed.
                </p>
              </div>

              <div className={`${cardClass} p-5 flex flex-col sm:flex-row items-center gap-5`}>
                <QrDisplay
                  value={JSON.stringify({
                    v: 1,
                    fp: identity.fingerprint,
                    sign: identity.signPublicKeyB64,
                    dh: identity.dhPublicKeyB64,
                  })}
                  size={140}
                />
                <div className="min-w-0 flex-1 space-y-2.5 w-full">
                  <div>
                    <div className="text-xs text-slate-500 dark:text-slate-400">Your identity fingerprint</div>
                    <div className="font-mono text-xs text-sky-600 dark:text-sky-300 break-all mt-0.5">
                      {identity.fingerprint}
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      onClick={() => copyVal('sign', identity.signPublicKeyB64)}
                      className="h-8 px-3 rounded-xl bg-slate-100 dark:bg-[#181828] hover:bg-slate-200 dark:hover:bg-[#232338] text-xs text-slate-800 dark:text-slate-200 inline-flex items-center gap-1.5"
                    >
                      {copiedId === 'sign' ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
                      Copy Ed25519 Key
                    </button>
                    <button
                      type="button"
                      onClick={() => copyVal('dh', identity.dhPublicKeyB64)}
                      className="h-8 px-3 rounded-xl bg-slate-100 dark:bg-[#181828] hover:bg-slate-200 dark:hover:bg-[#232338] text-xs text-slate-800 dark:text-slate-200 inline-flex items-center gap-1.5"
                    >
                      {copiedId === 'dh' ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
                      Copy X25519 Key
                    </button>
                  </div>
                </div>
              </div>

              <form onSubmit={handleExportIdentity} className={`${cardClass} p-5 space-y-3`}>
                <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                  Export encrypted identity (.novakey)
                </h3>
                <p className="text-xs text-slate-600 dark:text-slate-400">
                  Seals your Ed25519/X25519 private keys with scrypt + XChaCha20-Poly1305. Does not include chat history.
                </p>
                <div className="flex flex-col sm:flex-row gap-2.5">
                  <input
                    type="password"
                    required
                    minLength={8}
                    value={exportPass}
                    onChange={(e) => setExportPass(e.target.value)}
                    placeholder="Passphrase (min 8 characters)"
                    className={`${inputClass} flex-1`}
                  />
                  <button
                    type="submit"
                    className="h-11 px-4 rounded-2xl bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 text-xs font-medium text-white inline-flex items-center justify-center gap-2 whitespace-nowrap"
                  >
                    <Download className="w-3.5 h-3.5" />
                    Export keys
                  </button>
                </div>
                {exportMsg && <p className="text-xs text-sky-600 dark:text-sky-300">{exportMsg}</p>}
              </form>

              <div className={`${cardClass} p-5 space-y-3`}>
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                      256-bit recovery seed
                    </h3>
                    <p className="text-xs text-slate-600 dark:text-slate-400">
                      Write down offline if you want to restore your identity after reinstalling.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => setShowRecoverySeed(!showRecoverySeed)}
                    className="h-9 px-3 rounded-xl bg-slate-100 dark:bg-[#181828] text-xs text-slate-800 dark:text-slate-200 inline-flex items-center gap-1.5 shrink-0"
                  >
                    {showRecoverySeed ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                    {showRecoverySeed ? 'Hide' : 'Reveal'}
                  </button>
                </div>
                {showRecoverySeed && (
                  <div className="p-3 rounded-2xl bg-slate-50 dark:bg-[#08080E] border border-amber-500/30 font-mono text-xs text-amber-700 dark:text-amber-200 break-all">
                    {identity.recoverySeedHex}
                  </div>
                )}
              </div>

              <div className={`${cardClass} p-5 space-y-3`}>
                <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                  Local vault passphrase lock
                </h3>
                <div className="flex flex-col sm:flex-row gap-2.5">
                  <input
                    type="password"
                    minLength={8}
                    value={vaultLockPass}
                    onChange={(e) => setVaultLockPass(e.target.value)}
                    placeholder="Passphrase (min 8 chars) to lock vault"
                    className={`${inputClass} flex-1`}
                  />
                  <button
                    type="button"
                    onClick={() => onLockVault(vaultLockPass.trim() || undefined)}
                    className="h-11 px-4 rounded-2xl bg-slate-100 dark:bg-[#181828] hover:bg-slate-200 dark:hover:bg-[#232338] border border-slate-200 dark:border-[#2C2C44] text-xs font-medium text-slate-900 dark:text-white inline-flex items-center justify-center gap-2 whitespace-nowrap"
                  >
                    <Lock className="w-3.5 h-3.5" />
                    Lock vault
                  </button>
                </div>
              </div>

              <div className="p-5 rounded-3xl bg-rose-500/5 border border-rose-500/25 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div>
                  <h3 className="font-display text-base font-semibold text-rose-700 dark:text-rose-200">
                    Erase local identity & vault
                  </h3>
                  <p className="text-xs text-rose-600/80 dark:text-rose-300/80 mt-0.5">
                    Permanently deletes private keys, sessions, and local chats from this device.
                  </p>
                </div>
                {!confirmWipe ? (
                  <button
                    type="button"
                    onClick={() => setConfirmWipe(true)}
                    className="h-10 px-4 rounded-2xl bg-rose-600 hover:bg-rose-500 text-xs font-medium text-white inline-flex items-center justify-center gap-2 shrink-0"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                    Erase everything
                  </button>
                ) : (
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => setConfirmWipe(false)}
                      className="h-10 px-3 rounded-2xl bg-white dark:bg-[#181828] border border-slate-200 dark:border-[#2C2C44] text-xs text-slate-700 dark:text-slate-200"
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      onClick={onWipeEverything}
                      className="h-10 px-4 rounded-2xl bg-rose-600 hover:bg-rose-500 text-xs font-medium text-white"
                    >
                      {copy.waitYouSure} Erase
                    </button>
                  </div>
                )}
              </div>
            </>
          )}

          {section === 'blocked' && (
            <>
              <div>
                <h2 className="font-display text-xl font-semibold text-slate-900 dark:text-white">
                  {copy.blockedTitle}
                </h2>
                <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
                  Blocked identities cannot deliver envelopes or ring you on this device.
                </p>
              </div>
              {blockedContacts.length === 0 ? (
                <div className={`${cardClass} p-6 text-xs text-slate-600 dark:text-slate-400`}>No blocked people.</div>
              ) : (
                <div className="space-y-3">
                  {blockedContacts.map((c) => (
                    <div key={c.id} className={`${cardClass} p-4 flex items-center justify-between gap-4`}>
                      <div className="min-w-0">
                        <div className="text-sm font-medium text-slate-900 dark:text-white truncate">{c.displayName}</div>
                        <div className="font-mono text-[11px] text-slate-500 truncate">{c.fingerprint}</div>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        <button
                          type="button"
                          onClick={() => onUnblockContact(c.id)}
                          className="h-9 px-3 rounded-xl bg-slate-100 dark:bg-[#1A1A28] text-xs text-slate-800 dark:text-slate-200"
                        >
                          Unblock
                        </button>
                        <button
                          type="button"
                          onClick={() => onRevokeAndDeleteContact(c.id)}
                          className="h-9 px-3 rounded-xl bg-rose-500/15 text-xs text-rose-600 dark:text-rose-300"
                        >
                          Purge
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </>
          )}

          {section === 'notifications' && (
            <>
              <div>
                <h2 className="font-display text-xl font-semibold text-slate-900 dark:text-white">
                  {copy.notificationsTitle}
                </h2>
                <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
                  Control how much detail shows up in local message notifications.
                </p>
              </div>
              <div className={`${cardClass} p-5 space-y-4`}>
                <div>
                  <label className="block text-sm font-medium text-slate-900 dark:text-white mb-2">
                    Alert preview style
                  </label>
                  <div className="grid sm:grid-cols-3 gap-2">
                    {[
                      { id: 'hidden', title: 'Hidden', desc: `Show "${copy.notifHiddenPreview}" only` },
                      { id: 'sender_only', title: 'Name only', desc: 'Show sender name, hide text' },
                      { id: 'full', title: 'Full preview', desc: 'Show sender and message preview' },
                    ].map((opt) => (
                      <button
                        key={opt.id}
                        type="button"
                        onClick={() =>
                          onUpdateSettings({
                            notificationPreview: opt.id as NovaPrivacySettings['notificationPreview'],
                          })
                        }
                        className={`p-3 rounded-2xl border text-left transition-colors ${
                          settings.notificationPreview === opt.id
                            ? 'bg-violet-600/15 border-violet-500 text-slate-900 dark:text-white'
                            : 'bg-slate-50 dark:bg-[#08080E] border-slate-200 dark:border-[#242438] text-slate-600 dark:text-slate-300'
                        }`}
                      >
                        <div className="text-xs font-medium">{opt.title}</div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">{opt.desc}</div>
                      </button>
                    ))}
                  </div>
                </div>

                <label className="flex items-center justify-between pt-3 border-t border-slate-200 dark:border-[#1E1E30] cursor-pointer">
                  <div>
                    <div className="text-sm font-medium text-slate-900 dark:text-white">In-app audio chime</div>
                    <div className="text-xs text-slate-600 dark:text-slate-400">
                      Play a subtle sound for unmuted incoming messages
                    </div>
                  </div>
                  <input
                    type="checkbox"
                    checked={settings.notificationSound}
                    onChange={(e) => onUpdateSettings({ notificationSound: e.target.checked })}
                    className="w-4 h-4 accent-violet-500"
                  />
                </label>
              </div>
            </>
          )}

          {section === 'profile' && (
            <>
              <div>
                <h2 className="font-display text-xl font-semibold text-slate-900 dark:text-white">
                  {copy.profileTitle}
                </h2>
                <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
                  Customize your avatar, bio, and status. Shared only inside encrypted handshakes or if you opt into presence sync.
                </p>
              </div>
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  if (profileName.trim()) {
                    triggerHaptic(settings.hapticsEnabled, 'success');
                    onUpdateProfile({
                      displayName: profileName.trim(),
                      bio: profileBio.trim(),
                      statusText: profileStatus.trim(),
                      avatarDataUrl: profileAvatar ?? null,
                    });
                  }
                }}
                className={`${cardClass} p-5 space-y-4`}
              >
                <div className="flex flex-wrap items-center gap-4">
                  <div className="relative">
                    <Identicon
                      seed={identity.signPublicKeyB64}
                      label={profileName || identity.displayName}
                      avatarDataUrl={profileAvatar}
                      isOnline={settings.sharePresence}
                      size={64}
                    />
                    <label
                      className="absolute -bottom-1 -right-1 w-7 h-7 rounded-xl bg-violet-600 hover:bg-violet-500 text-white flex items-center justify-center cursor-pointer shadow-md"
                      title="Upload avatar"
                    >
                      <Camera className="w-3.5 h-3.5" />
                      <input type="file" accept="image/*" onChange={handleAvatarUpload} className="hidden" />
                    </label>
                  </div>
                  <div className="min-w-0 flex-1">
                    <div className="text-sm font-medium text-slate-900 dark:text-white truncate">
                      {profileName || identity.displayName}
                    </div>
                    {profileStatus && (
                      <div className="text-xs text-violet-600 dark:text-violet-300 truncate">{profileStatus}</div>
                    )}
                    <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate mt-0.5">
                      {identity.fingerprint.slice(0, 23)}...
                    </div>
                  </div>
                  {profileAvatar && (
                    <button
                      type="button"
                      onClick={() => setProfileAvatar(null)}
                      className="text-xs text-slate-500 hover:text-rose-500"
                    >
                      Reset avatar
                    </button>
                  )}
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                    Display name
                  </label>
                  <input
                    type="text"
                    required
                    maxLength={40}
                    value={profileName}
                    onChange={(e) => setProfileName(e.target.value)}
                    className={inputClass}
                  />
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                    Bio (optional)
                  </label>
                  <input
                    type="text"
                    maxLength={80}
                    value={profileBio}
                    onChange={(e) => setProfileBio(e.target.value)}
                    placeholder="Say a little about yourself"
                    className={inputClass}
                  />
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                    Status line (optional)
                  </label>
                  <input
                    type="text"
                    maxLength={40}
                    value={profileStatus}
                    onChange={(e) => setProfileStatus(e.target.value)}
                    placeholder="e.g. deep work / around / dnd"
                    className={inputClass}
                  />
                </div>

                <button
                  type="submit"
                  className="h-10 px-5 rounded-2xl bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 text-xs font-medium text-white"
                >
                  Save profile
                </button>
              </form>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
