import React, { useEffect, useRef, useState } from 'react';
import { motion } from 'motion/react';
import {
  AlertTriangle,
  Check,
  Copy,
  Eye,
  EyeOff,
  Lock,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import { NovaCopy } from '../modules/ui/copy';
import { triggerHaptic } from '../modules/ui/feedback';
import { QrDisplay } from './Identicon';

export interface KeyBackupWarningProps {
  keyValue: string;
  keyKind: 'invitation' | 'recovery';
  peerName?: string;
  peerSignPubB64?: string;
  peerDhPubB64?: string;
  showQr?: boolean;
  copy: NovaCopy;
  hapticsEnabled: boolean;
  onConfirmSaved: () => void;
}

const CLIPBOARD_TTL_SECONDS = 45;

export const KeyBackupWarning: React.FC<KeyBackupWarningProps> = ({
  keyValue,
  keyKind,
  peerName,
  peerSignPubB64,
  peerDhPubB64,
  showQr = false,
  copy,
  hapticsEnabled,
  onConfirmSaved,
}) => {
  const [keyVisible, setKeyVisible] = useState(true);
  const [copiedKey, setCopiedKey] = useState(false);
  const [copiedPeerCard, setCopiedPeerCard] = useState(false);
  const [clipboardCountdown, setClipboardCountdown] = useState<number | null>(null);
  const [confirmedCheckbox, setConfirmedCheckbox] = useState(false);

  const clipboardTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);

  const clearClipboardNow = async (manual = false) => {
    if (clipboardTimerRef.current) {
      clearInterval(clipboardTimerRef.current);
      clipboardTimerRef.current = null;
    }
    setClipboardCountdown(null);
    setCopiedKey(false);
    setCopiedPeerCard(false);
    try {
      if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText('');
      }
    } catch {
      // Clipboard clearing may be blocked when window is unfocused or unsupported by browser
    }
    if (manual) {
      triggerHaptic(hapticsEnabled, 'light');
    }
  };

  useEffect(() => {
    return () => {
      if (clipboardTimerRef.current) {
        clearInterval(clipboardTimerRef.current);
      }
    };
  }, []);

  const handleCopyKey = async () => {
    try {
      await navigator.clipboard?.writeText(keyValue);
      triggerHaptic(hapticsEnabled, 'light');
      setCopiedKey(true);
      setClipboardCountdown(CLIPBOARD_TTL_SECONDS);

      if (clipboardTimerRef.current) clearInterval(clipboardTimerRef.current);
      clipboardTimerRef.current = setInterval(() => {
        setClipboardCountdown((prev) => {
          if (prev === null || prev <= 1) {
            void clearClipboardNow(false);
            return null;
          }
          return prev - 1;
        });
      }, 1000);
    } catch {
      // Ignore clipboard failure; user can still read/select key manually
    }
  };

  const handleCopyPeerCard = async () => {
    if (!peerSignPubB64 || !peerDhPubB64) return;
    const bundle = JSON.stringify(
      {
        peerName: peerName || 'NOVA Peer',
        peerEd25519PublicKey: peerSignPubB64,
        peerX25519PublicKey: peerDhPubB64,
      },
      null,
      2
    );
    try {
      await navigator.clipboard?.writeText(bundle);
      triggerHaptic(hapticsEnabled, 'light');
      setCopiedPeerCard(true);
      setTimeout(() => setCopiedPeerCard(false), 2200);
    } catch {
      // Ignore clipboard failure
    }
  };

  const handleContinue = async () => {
    if (!confirmedCheckbox) return;
    triggerHaptic(hapticsEnabled, 'success');
    await clearClipboardNow(false);
    onConfirmSaved();
  };

  return (
    <div className="space-y-4">
      {/* Serious Mandatory Warning Banner (Always Visible Above the Key) */}
      <div className="p-4 rounded-2xl bg-amber-500/12 dark:bg-amber-500/10 border border-amber-500/40 space-y-2.5">
        <div className="flex items-start gap-3">
          <div className="w-9 h-9 rounded-xl bg-amber-500/20 border border-amber-500/35 flex items-center justify-center shrink-0 mt-0.5">
            <AlertTriangle className="w-5 h-5 text-amber-600 dark:text-amber-300" />
          </div>
          <div className="min-w-0">
            <div className="text-[11px] font-bold tracking-wide uppercase text-rose-600 dark:text-rose-300">
              {copy.keyBackupAlertBadge}
            </div>
            <h3 className="font-display text-lg font-semibold text-slate-900 dark:text-white mt-0.5">
              {copy.keyBackupHeadline}
            </h3>
            <p className="text-xs font-medium text-slate-700 dark:text-slate-200 mt-0.5">
              {copy.keyBackupSubheadline}
            </p>
          </div>
        </div>

        <div className="pt-2 border-t border-amber-500/25 text-xs text-slate-800 dark:text-slate-200 space-y-1.5 leading-relaxed">
          <p className="font-semibold text-slate-900 dark:text-white">
            {keyKind === 'recovery'
              ? `This is your unique NOVA connection recovery key${peerName ? ` for ${peerName}` : ''}.`
              : 'This is your unique NOVA connection invitation key.'}
          </p>
          <p>
            Copy it and save it somewhere safe. If you lose this key, NOVA cannot recover it for you. If you uninstall
            the app, clear its data, or lose your device, you may permanently lose access to this connection. NOVA does
            not store a readable copy of your key. Your chat history cannot be restored using this key.
          </p>
          <p className="font-semibold text-rose-700 dark:text-rose-300">
            Lose the key = potentially lose this connection forever.
          </p>
        </div>
      </div>

      {/* Key Reveal / Conceal Card */}
      <div className="p-4 rounded-2xl bg-slate-50 dark:bg-[#08080E] border border-slate-200 dark:border-[#26263C] space-y-3">
        <div className="flex items-center justify-between gap-2">
          <span className="text-xs font-medium text-slate-700 dark:text-slate-300 flex items-center gap-1.5">
            <Lock className="w-3.5 h-3.5 text-violet-500 dark:text-violet-400" />
            {keyKind === 'recovery' ? 'Connection recovery key' : '256-bit invitation key'}
          </span>
          <button
            type="button"
            onClick={() => {
              triggerHaptic(hapticsEnabled, 'light');
              setKeyVisible((v) => !v);
            }}
            className="h-8 px-2.5 rounded-xl bg-white dark:bg-[#161624] hover:bg-slate-100 dark:hover:bg-[#1E1E32] border border-slate-200 dark:border-[#2C2C44] text-xs font-medium text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5"
          >
            {keyVisible ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
            {keyVisible ? 'Hide key' : 'Show key again'}
          </button>
        </div>

        {keyVisible ? (
          <div className="space-y-3">
            {showQr && (
              <div className="flex justify-center py-1">
                <QrDisplay value={keyValue} size={168} />
              </div>
            )}
            <div className="p-3 rounded-xl bg-white dark:bg-[#10101A] border border-slate-200 dark:border-[#26263C]">
              <code className="font-mono text-xs text-sky-700 dark:text-sky-300 break-all select-all leading-relaxed block">
                {keyValue}
              </code>
            </div>
          </div>
        ) : (
          <div className="p-4 rounded-xl bg-white dark:bg-[#10101A] border border-dashed border-slate-300 dark:border-[#2C2C44] text-center space-y-2">
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Key hidden from screen to protect against shoulder surfing.
            </p>
            <button
              type="button"
              onClick={() => setKeyVisible(true)}
              className="text-xs font-medium text-violet-600 dark:text-violet-300 hover:underline"
            >
              Show key again
            </button>
          </div>
        )}

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleCopyKey}
            className="flex-1 h-10 px-4 rounded-xl bg-slate-900 dark:bg-[#19192A] hover:bg-slate-800 dark:hover:bg-[#23233A] border border-slate-800 dark:border-[#2D2D48] text-xs font-medium text-white inline-flex items-center justify-center gap-2"
          >
            {copiedKey ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            {copiedKey ? 'Copied to clipboard' : 'Copy key'}
          </button>

          {clipboardCountdown !== null && (
            <button
              type="button"
              onClick={() => void clearClipboardNow(true)}
              className="h-10 px-3 rounded-xl bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/30 text-xs font-medium text-rose-700 dark:text-rose-300 inline-flex items-center gap-1.5"
            >
              <Trash2 className="w-3.5 h-3.5" />
              Clear ({clipboardCountdown}s)
            </button>
          )}
        </div>

        {copiedKey && (
          <p className="text-[11px] text-amber-700 dark:text-amber-300 leading-relaxed">
            Copying to your clipboard does not back up your key — move it into a safe place you control. NOVA clears
            temporary clipboard text after {CLIPBOARD_TTL_SECONDS}s where supported, but cannot guarantee removal from OS
            clipboard history or synced clipboards.
          </p>
        )}

        {keyKind === 'recovery' && peerSignPubB64 && peerDhPubB64 && (
          <div className="pt-2 border-t border-slate-200 dark:border-[#1E1E30] flex items-center justify-between gap-2 text-[11px]">
            <span className="text-slate-600 dark:text-slate-400">
              Also save your peer&apos;s public keys to reconnect after reinstall:
            </span>
            <button
              type="button"
              onClick={handleCopyPeerCard}
              className="px-2.5 py-1.5 rounded-lg bg-white dark:bg-[#151524] border border-slate-200 dark:border-[#282840] text-slate-800 dark:text-slate-200 hover:border-violet-500/50 shrink-0 font-medium"
            >
              {copiedPeerCard ? 'Copied peer keys' : 'Copy peer keys'}
            </button>
          </div>
        )}
      </div>

      {/* Architecture Rule & Loss Disclosure */}
      <div className="p-3.5 rounded-2xl bg-slate-100/80 dark:bg-[#12121D] border border-slate-200 dark:border-[#222236] text-[11px] text-slate-600 dark:text-slate-400 space-y-1 leading-relaxed">
        <div className="font-medium text-slate-800 dark:text-slate-200 flex items-center gap-1.5">
          <ShieldAlert className="w-3.5 h-3.5 text-sky-500 dark:text-sky-400 shrink-0" />
          Key separation &amp; capture protection
        </div>
        <p>
          This shared key never directly encrypts messages and is separate from your private identity keys. Messages use
          single-use forward-secret keys.
        </p>
        <p>
          If you lose this key, NOVA cannot generate a silent replacement. While this app install stays intact your
          active chat continues, but after an uninstall or device reset you must create a brand-new connection
          invitation. Screen-capture protections blur sensitive views on focus loss (OS-level blocking on Android native
          builds; detection and blur curtain on iOS and web).
        </p>
      </div>

      {/* Mandatory Confirmation Checkbox */}
      <label className="flex items-start gap-3 p-3.5 rounded-2xl bg-white dark:bg-[#0B0B13] border border-slate-200 dark:border-[#26263C] cursor-pointer hover:border-violet-500/50 transition-colors">
        <input
          type="checkbox"
          checked={confirmedCheckbox}
          onChange={(e) => {
            triggerHaptic(hapticsEnabled, 'light');
            setConfirmedCheckbox(e.target.checked);
          }}
          className="mt-0.5 w-4 h-4 accent-violet-600 shrink-0"
        />
        <span className="text-xs font-medium text-slate-800 dark:text-slate-200 leading-relaxed">
          {copy.keyBackupCheckboxLabel}
        </span>
      </label>

      {/* Disabled Until Confirmed */}
      <button
        type="button"
        disabled={!confirmedCheckbox}
        onClick={() => void handleContinue()}
        className="w-full h-11 rounded-2xl bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 disabled:opacity-40 disabled:cursor-not-allowed text-white text-sm font-medium transition-all active:scale-[0.99]"
      >
        {copy.keyBackupConfirmBtn} — Continue
      </button>
    </div>
  );
};

interface RecoveryBackupModalProps {
  contact: {
    id: string;
    displayName: string;
    recoverySecretB64: string;
    signPublicKeyB64: string;
    dhPublicKeyB64: string;
  } | null;
  copy: NovaCopy;
  hapticsEnabled: boolean;
  onConfirmBackedUp: (contactId: string) => void;
}

export const RecoveryBackupModal: React.FC<RecoveryBackupModalProps> = ({
  contact,
  copy,
  hapticsEnabled,
  onConfirmBackedUp,
}) => {
  if (!contact) return null;

  return (
    <motion.div
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      className="fixed inset-0 z-[55] bg-slate-950/70 dark:bg-black/85 backdrop-blur-md flex items-center justify-center p-4 overflow-y-auto"
    >
      <motion.div
        initial={{ opacity: 0, scale: 0.96, y: 12 }}
        animate={{ opacity: 1, scale: 1, y: 0 }}
        transition={{ duration: 0.2, ease: [0.16, 1, 0.3, 1] }}
        className="w-full max-w-lg bg-white dark:bg-[#101018] border border-amber-500/35 rounded-3xl p-6 my-auto max-h-[92vh] overflow-y-auto shadow-2xl"
      >
        <div className="pb-4 mb-4 border-b border-slate-200 dark:border-[#1E1E30]">
          <div className="text-xs font-medium text-emerald-600 dark:text-emerald-400">
            {copy.connectedSuccessTitle}
          </div>
          <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white mt-0.5">
            Back up your connection recovery key ({contact.displayName})
          </h2>
        </div>

        <KeyBackupWarning
          key={contact.id}
          keyValue={contact.recoverySecretB64}
          keyKind="recovery"
          peerName={contact.displayName}
          peerSignPubB64={contact.signPublicKeyB64}
          peerDhPubB64={contact.dhPublicKeyB64}
          showQr={false}
          copy={copy}
          hapticsEnabled={hapticsEnabled}
          onConfirmSaved={() => onConfirmBackedUp(contact.id)}
        />
      </motion.div>
    </motion.div>
  );
};
