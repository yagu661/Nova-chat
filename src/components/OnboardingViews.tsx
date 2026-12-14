import React, { useState } from 'react';
import { motion } from 'motion/react';
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Eye,
  EyeOff,
  Fingerprint,
  KeyRound,
  Lock,
  Moon,
  RefreshCw,
  ShieldCheck,
  Sun,
  Upload,
} from 'lucide-react';
import {
  EncryptedIdentityExport,
  NovaIdentity,
  generateFreshIdentity,
  importEncryptedIdentity,
  importIdentityFromRecoverySeed,
} from '../modules/identity/identity';
import { LanguageStyle, NovaCopy } from '../modules/ui/copy';
import { Identicon } from './Identicon';

export type OnboardingStep = 'splash' | 'unlock_vault' | 'welcome' | 'create' | 'import';

interface OnboardingViewsProps {
  step: OnboardingStep;
  setStep: (step: OnboardingStep) => void;
  copy: NovaCopy;
  theme: 'dark' | 'light';
  languageStyle: LanguageStyle;
  onToggleTheme: () => void;
  onToggleLanguageStyle: () => void;
  onUnlockVault: (passphrase: string) => void;
  onWipeVault: () => void;
  unlockError: string | null;
  onCompleteIdentity: (identity: NovaIdentity, vaultPassphrase?: string) => void;
}

export const OnboardingViews: React.FC<OnboardingViewsProps> = ({
  step,
  setStep,
  copy,
  theme,
  languageStyle,
  onToggleTheme,
  onToggleLanguageStyle,
  onUnlockVault,
  onWipeVault,
  unlockError,
  onCompleteIdentity,
}) => {
  const [alias, setAlias] = useState('');
  const [bio, setBio] = useState('');
  const [vaultPass, setVaultPass] = useState('');
  const [showPass, setShowPass] = useState(false);
  const [previewIdentity, setPreviewIdentity] = useState<NovaIdentity | null>(null);

  const [importMode, setImportMode] = useState<'file' | 'seed'>('file');
  const [backupFileJson, setBackupFileJson] = useState('');
  const [backupPassphrase, setBackupPassphrase] = useState('');
  const [seedHex, setSeedHex] = useState('');
  const [importAlias, setImportAlias] = useState('');
  const [importError, setImportError] = useState<string | null>(null);
  const [unlockPass, setUnlockPass] = useState('');

  const topQuickControls = (
    <div className="fixed top-4 right-4 z-30 flex items-center gap-2">
      <button
        type="button"
        onClick={onToggleLanguageStyle}
        className="h-9 px-3 rounded-xl bg-white/90 dark:bg-[#131320]/90 backdrop-blur-md border border-slate-200 dark:border-[#26263C] text-xs font-medium text-slate-700 dark:text-slate-200 hover:border-violet-500/40 transition-colors"
      >
        {languageStyle === 'casual' ? 'Tone: Casual' : 'Tone: Classic'}
      </button>
      <button
        type="button"
        onClick={onToggleTheme}
        className="w-9 h-9 rounded-xl bg-white/90 dark:bg-[#131320]/90 backdrop-blur-md border border-slate-200 dark:border-[#26263C] flex items-center justify-center text-slate-700 dark:text-slate-200 hover:border-violet-500/40 transition-colors"
        aria-label="Toggle theme"
      >
        {theme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
      </button>
    </div>
  );

  if (step === 'splash') {
    return (
      <div className="min-h-screen bg-slate-50 dark:bg-[#07070B] flex flex-col items-center justify-center px-6">
        <motion.div
          initial={{ opacity: 0, scale: 0.94 }}
          animate={{ opacity: 1, scale: 1 }}
          transition={{ duration: 0.28, ease: [0.16, 1, 0.3, 1] }}
          className="flex flex-col items-center text-center max-w-sm"
        >
          <div className="w-16 h-16 rounded-2xl bg-gradient-to-br from-violet-600/20 to-sky-500/20 border border-violet-500/30 flex items-center justify-center mb-6 shadow-lg shadow-violet-950/20">
            <ShieldCheck className="w-8 h-8 text-violet-500 dark:text-violet-400" />
          </div>
          <h1 className="font-display text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
            NOVA Chat
          </h1>
          <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">{copy.splashSub}</p>
          <div className="mt-8 w-44 h-1.5 rounded-full bg-slate-200 dark:bg-[#181826] overflow-hidden">
            <motion.div
              initial={{ x: '-100%' }}
              animate={{ x: '100%' }}
              transition={{ repeat: Infinity, duration: 1.1, ease: 'easeInOut' }}
              className="h-full w-1/2 bg-gradient-to-r from-violet-500 to-sky-400 rounded-full"
            />
          </div>
        </motion.div>
      </div>
    );
  }

  if (step === 'unlock_vault') {
    return (
      <div className="min-h-screen bg-slate-50 dark:bg-[#07070B] flex items-center justify-center px-4 py-10">
        {topQuickControls}
        <motion.div
          initial={{ opacity: 0, y: 12 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.22 }}
          className="w-full max-w-md bg-white dark:bg-[#101018] border border-slate-200 dark:border-[#242438] rounded-3xl p-6 sm:p-8 shadow-xl shadow-slate-900/5 dark:shadow-black/40"
        >
          <div className="flex items-center gap-3.5 mb-6">
            <div className="w-12 h-12 rounded-2xl bg-violet-500/10 border border-violet-500/25 flex items-center justify-center">
              <Lock className="w-5 h-5 text-violet-500 dark:text-violet-400" />
            </div>
            <div>
              <h1 className="font-display text-xl font-semibold text-slate-900 dark:text-white">
                {copy.unlockTitle}
              </h1>
              <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">{copy.unlockSub}</p>
            </div>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              onUnlockVault(unlockPass);
            }}
            className="space-y-4"
          >
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                Vault Passphrase
              </label>
              <input
                type="password"
                value={unlockPass}
                onChange={(e) => setUnlockPass(e.target.value)}
                placeholder="Enter your local vault passphrase"
                className="w-full h-11 px-3.5 rounded-2xl bg-slate-50 dark:bg-[#08080E] border border-slate-200 dark:border-[#26263B] text-sm text-slate-900 dark:text-white placeholder-slate-400 dark:placeholder-slate-500 focus:outline-none focus:border-violet-500"
                autoFocus
              />
            </div>

            {unlockError && (
              <p className="text-xs text-rose-600 dark:text-rose-400 bg-rose-500/10 border border-rose-500/20 rounded-xl px-3 py-2.5">
                {copy.unlockErrorPrefix} {unlockError}
              </p>
            )}

            <button
              type="submit"
              className="w-full h-11 rounded-2xl bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 text-white text-sm font-medium transition-all active:scale-[0.99] whitespace-nowrap"
            >
              {copy.unlockButton}
            </button>
          </form>

          <div className="mt-6 pt-5 border-t border-slate-200 dark:border-[#1E1E30] flex items-center justify-between text-xs">
            <span className="text-slate-500">Forgot passphrase?</span>
            <button
              type="button"
              onClick={onWipeVault}
              className="text-rose-600 dark:text-rose-400 hover:underline font-medium whitespace-nowrap"
            >
              Erase Local Vault
            </button>
          </div>
        </motion.div>
      </div>
    );
  }

  if (step === 'welcome') {
    return (
      <div className="min-h-screen bg-slate-50 dark:bg-[#07070B] flex items-center justify-center px-4 py-12">
        {topQuickControls}
        <motion.div
          initial={{ opacity: 0, y: 12 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.25 }}
          className="w-full max-w-4xl grid lg:grid-cols-12 gap-8 items-stretch"
        >
          <div className="lg:col-span-7 flex flex-col justify-center">
            <div className="text-xs font-medium text-sky-600 dark:text-sky-400 tracking-wide mb-3">
              {copy.welcomeEyebrow}
            </div>
            <h1 className="font-display text-3xl sm:text-4xl font-semibold tracking-tight text-slate-900 dark:text-white leading-tight [text-wrap:balance]">
              {copy.welcomeHeadline}
            </h1>
            <p className="mt-4 text-sm sm:text-base text-slate-600 dark:text-slate-400 leading-relaxed max-w-xl">
              {copy.welcomeSub}
            </p>

            <div className="mt-8 grid sm:grid-cols-2 gap-4">
              <div className="p-4 rounded-2xl bg-white dark:bg-[#101018] border border-slate-200 dark:border-[#242438]">
                <div className="text-sm font-medium text-slate-900 dark:text-white">Forward-Secret Ratchet</div>
                <p className="mt-1 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                  Every message uses a single-use XChaCha20-Poly1305 key derived from ephemeral X25519 exchanges.
                </p>
              </div>
              <div className="p-4 rounded-2xl bg-white dark:bg-[#101018] border border-slate-200 dark:border-[#242438]">
                <div className="text-sm font-medium text-slate-900 dark:text-white">Ephemeral Ciphertext Relay</div>
                <p className="mt-1 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                  Offline envelopes are purged immediately after authenticated recipient confirmation.
                </p>
              </div>
            </div>

            <div className="mt-8 flex flex-col sm:flex-row gap-3">
              <button
                type="button"
                onClick={() => {
                  const fresh = generateFreshIdentity('Peer');
                  setPreviewIdentity(fresh);
                  setStep('create');
                }}
                className="h-12 px-6 rounded-2xl bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 text-white text-sm font-medium inline-flex items-center justify-center gap-2 transition-all active:scale-[0.98] shadow-lg shadow-violet-600/20 whitespace-nowrap"
              >
                {copy.createIdentityBtn}
                <ArrowRight className="w-4 h-4" />
              </button>
              <button
                type="button"
                onClick={() => setStep('import')}
                className="h-12 px-6 rounded-2xl bg-white dark:bg-[#141422] hover:bg-slate-100 dark:hover:bg-[#1B1B2D] border border-slate-200 dark:border-[#27273F] text-slate-800 dark:text-slate-200 text-sm font-medium inline-flex items-center justify-center gap-2 transition-colors active:scale-[0.98] whitespace-nowrap"
              >
                {copy.importIdentityBtn}
              </button>
            </div>
          </div>

          <div className="lg:col-span-5 bg-white dark:bg-[#101018] border border-slate-200 dark:border-[#242438] rounded-3xl p-6 flex flex-col justify-between">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                How NOVA Protects You
              </h2>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                Real cryptography, zero smoke and mirrors
              </p>

              <ul className="mt-6 space-y-4 text-xs text-slate-700 dark:text-slate-300">
                <li className="pb-3 border-b border-slate-200 dark:border-[#1E1E30]">
                  <div className="font-medium text-slate-900 dark:text-white">Zero Developer Plaintext Access</div>
                  <div className="mt-0.5 text-slate-600 dark:text-slate-400">
                    Private keys and invite secrets never leave your device.
                  </div>
                </li>
                <li className="pb-3 border-b border-slate-200 dark:border-[#1E1E30]">
                  <div className="font-medium text-slate-900 dark:text-white">No Cloud Chat Backups</div>
                  <div className="mt-0.5 text-slate-600 dark:text-slate-400">
                    Importing keys restores your cryptographic identity only, never old history.
                  </div>
                </li>
                <li className="pb-3 border-b border-slate-200 dark:border-[#1E1E30]">
                  <div className="font-medium text-slate-900 dark:text-white">Mutual Timer Extensions</div>
                  <div className="mt-0.5 text-slate-600 dark:text-slate-400">
                    Extending an expiring relationship requires co-signatures from both people.
                  </div>
                </li>
                <li>
                  <div className="font-medium text-slate-900 dark:text-white">Honest Metadata Disclosure</div>
                  <div className="mt-0.5 text-slate-600 dark:text-slate-400">
                    The temporary relay routes ciphertext using public identity keys and timestamps.
                  </div>
                </li>
              </ul>
            </div>

            <div className="mt-6 pt-4 border-t border-slate-200 dark:border-[#1E1E30] text-xs text-slate-500">
              Zero AI bots, tracking, or conversation scanning.
            </div>
          </div>
        </motion.div>
      </div>
    );
  }

  if (step === 'create') {
    const activePreview = previewIdentity ?? generateFreshIdentity(alias || 'Peer');

    return (
      <div className="min-h-screen bg-slate-50 dark:bg-[#07070B] flex items-center justify-center px-4 py-10">
        {topQuickControls}
        <motion.div
          initial={{ opacity: 0, y: 12 }}
          animate={{ opacity: 1, y: 0 }}
          className="w-full max-w-lg bg-white dark:bg-[#101018] border border-slate-200 dark:border-[#242438] rounded-3xl p-6 sm:p-8 shadow-xl shadow-slate-900/5 dark:shadow-black/40"
        >
          <button
            type="button"
            onClick={() => setStep('welcome')}
            className="inline-flex items-center gap-1.5 text-xs text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white mb-6"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            Back
          </button>

          <h1 className="font-display text-2xl font-semibold text-slate-900 dark:text-white">
            {copy.createIdentityTitle}
          </h1>
          <p className="mt-1.5 text-xs text-slate-600 dark:text-slate-400">{copy.createIdentitySub}</p>

          <div className="mt-6 p-4 rounded-2xl bg-slate-50 dark:bg-[#08080E] border border-slate-200 dark:border-[#202034] flex items-center gap-4">
            <Identicon seed={activePreview.signPublicKeyB64} label={alias || 'Peer'} size={50} />
            <div className="min-w-0 flex-1">
              <div className="text-xs text-slate-500 dark:text-slate-400">Ed25519 + X25519 Fingerprint</div>
              <div className="mt-1 font-mono text-xs text-sky-600 dark:text-sky-300 break-all leading-relaxed">
                {activePreview.fingerprint}
              </div>
            </div>
            <button
              type="button"
              onClick={() => setPreviewIdentity(generateFreshIdentity(alias || 'Peer'))}
              className="h-9 px-3 rounded-xl bg-white dark:bg-[#151524] hover:bg-slate-100 dark:hover:bg-[#1E1E33] border border-slate-200 dark:border-[#272740] text-xs text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              New
            </button>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              const finalIdentity: NovaIdentity = {
                ...activePreview,
                displayName: alias.trim() || 'Private Peer',
                bio: bio.trim(),
                statusText: '',
              };
              onCompleteIdentity(finalIdentity, vaultPass.trim() || undefined);
            }}
            className="mt-6 space-y-4"
          >
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                Display Name
              </label>
              <input
                type="text"
                required
                maxLength={40}
                value={alias}
                onChange={(e) => setAlias(e.target.value)}
                placeholder="How your people see you"
                className="w-full h-11 px-3.5 rounded-2xl bg-slate-50 dark:bg-[#08080E] border border-slate-200 dark:border-[#25253B] text-sm text-slate-900 dark:text-white placeholder-slate-400 dark:placeholder-slate-500 focus:outline-none focus:border-violet-500"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                Short Bio (Optional)
              </label>
              <input
                type="text"
                maxLength={80}
                value={bio}
                onChange={(e) => setBio(e.target.value)}
                placeholder="A line about you (stays local unless shared)"
                className="w-full h-11 px-3.5 rounded-2xl bg-slate-50 dark:bg-[#08080E] border border-slate-200 dark:border-[#25253B] text-sm text-slate-900 dark:text-white placeholder-slate-400 dark:placeholder-slate-500 focus:outline-none focus:border-violet-500"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                Vault Passphrase (Optional, min 8 characters if set)
              </label>
              <div className="relative">
                <input
                  type={showPass ? 'text' : 'password'}
                  minLength={vaultPass.trim().length > 0 ? 8 : undefined}
                  value={vaultPass}
                  onChange={(e) => setVaultPass(e.target.value)}
                  placeholder="Recommended: min 8 chars to lock your local vault"
                  className="w-full h-11 pl-3.5 pr-10 rounded-2xl bg-slate-50 dark:bg-[#08080E] border border-slate-200 dark:border-[#25253B] text-sm text-slate-900 dark:text-white placeholder-slate-400 dark:placeholder-slate-500 focus:outline-none focus:border-violet-500"
                />
                <button
                  type="button"
                  onClick={() => setShowPass(!showPass)}
                  className="absolute right-2 top-1/2 -translate-y-1/2 p-2 text-slate-400 hover:text-slate-900 dark:hover:text-white"
                  aria-label="Toggle passphrase visibility"
                >
                  {showPass ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            <button
              type="submit"
              className="w-full h-12 rounded-2xl bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 text-white text-sm font-medium transition-all active:scale-[0.99]"
            >
              {copy.letsGo}
            </button>
          </form>
        </motion.div>
      </div>
    );
  }

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setBackupFileJson(text);
    setImportError(null);
  };

  const handleImportSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setImportError(null);
    try {
      if (importMode === 'file') {
        const parsed = JSON.parse(backupFileJson) as EncryptedIdentityExport;
        const restored = importEncryptedIdentity(parsed, backupPassphrase);
        onCompleteIdentity(restored);
      } else {
        const restored = importIdentityFromRecoverySeed(seedHex, importAlias || 'Restored Peer');
        onCompleteIdentity(restored);
      }
    } catch (err) {
      setImportError(err instanceof Error ? err.message : copy.genericError);
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-[#07070B] flex items-center justify-center px-4 py-10">
      {topQuickControls}
      <motion.div
        initial={{ opacity: 0, y: 12 }}
        animate={{ opacity: 1, y: 0 }}
        className="w-full max-w-lg bg-white dark:bg-[#101018] border border-slate-200 dark:border-[#242438] rounded-3xl p-6 sm:p-8 shadow-xl shadow-slate-900/5 dark:shadow-black/40"
      >
        <button
          type="button"
          onClick={() => setStep('welcome')}
          className="inline-flex items-center gap-1.5 text-xs text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white mb-6"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          Back
        </button>

        <h1 className="font-display text-2xl font-semibold text-slate-900 dark:text-white">
          {copy.importIdentityTitle}
        </h1>
        <div className="mt-3 p-3.5 rounded-2xl bg-amber-500/10 border border-amber-500/25 flex gap-3">
          <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
          <p className="text-xs text-amber-900 dark:text-amber-200/90 leading-relaxed">
            {copy.importIdentityWarning}
          </p>
        </div>

        <div className="mt-5 grid grid-cols-2 gap-1 p-1 rounded-2xl bg-slate-100 dark:bg-[#08080E] border border-slate-200 dark:border-[#202034]">
          <button
            type="button"
            onClick={() => setImportMode('file')}
            className={`h-9 rounded-xl text-xs font-medium transition-colors ${
              importMode === 'file'
                ? 'bg-white dark:bg-[#19192A] text-slate-900 dark:text-white shadow-sm'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            Encrypted .novakey File
          </button>
          <button
            type="button"
            onClick={() => setImportMode('seed')}
            className={`h-9 rounded-xl text-xs font-medium transition-colors ${
              importMode === 'seed'
                ? 'bg-white dark:bg-[#19192A] text-slate-900 dark:text-white shadow-sm'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            256-Bit Recovery Seed
          </button>
        </div>

        <form onSubmit={handleImportSubmit} className="mt-5 space-y-4">
          {importMode === 'file' ? (
            <>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Select Backup File or Paste JSON
                </label>
                <label className="flex items-center justify-center gap-2 h-11 px-4 rounded-2xl bg-slate-50 dark:bg-[#08080E] border border-dashed border-slate-300 dark:border-[#2C2C46] hover:border-violet-500/60 text-xs text-slate-700 dark:text-slate-300 cursor-pointer mb-2">
                  <Upload className="w-4 h-4 text-violet-500 dark:text-violet-400" />
                  Choose .novakey backup file
                  <input type="file" accept=".novakey,.json" onChange={handleFileUpload} className="hidden" />
                </label>
                <textarea
                  rows={4}
                  required
                  value={backupFileJson}
                  onChange={(e) => setBackupFileJson(e.target.value)}
                  placeholder='{"format":"NOVA-IDENTITY-BACKUP-v1",...}'
                  className="w-full p-3 rounded-2xl bg-slate-50 dark:bg-[#08080E] border border-slate-200 dark:border-[#25253B] font-mono text-xs text-slate-900 dark:text-slate-200 placeholder-slate-400 dark:placeholder-slate-600 focus:outline-none focus:border-violet-500"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Backup Passphrase
                </label>
                <input
                  type="password"
                  required
                  value={backupPassphrase}
                  onChange={(e) => setBackupPassphrase(e.target.value)}
                  placeholder="Enter export passphrase"
                  className="w-full h-11 px-3.5 rounded-2xl bg-slate-50 dark:bg-[#08080E] border border-slate-200 dark:border-[#25253B] text-sm text-slate-900 dark:text-white placeholder-slate-400 dark:placeholder-slate-500 focus:outline-none focus:border-violet-500"
                />
              </div>
            </>
          ) : (
            <>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  256-Bit Recovery Seed (64 Hex Characters)
                </label>
                <div className="relative">
                  <KeyRound className="w-4 h-4 text-slate-400 absolute left-3.5 top-3.5" />
                  <textarea
                    rows={3}
                    required
                    value={seedHex}
                    onChange={(e) => setSeedHex(e.target.value)}
                    placeholder="64-character hexadecimal recovery seed"
                    className="w-full pl-10 pr-3 py-3 rounded-2xl bg-slate-50 dark:bg-[#08080E] border border-slate-200 dark:border-[#25253B] font-mono text-xs text-slate-900 dark:text-slate-200 placeholder-slate-400 dark:placeholder-slate-600 focus:outline-none focus:border-violet-500"
                  />
                </div>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Display Name
                </label>
                <input
                  type="text"
                  required
                  value={importAlias}
                  onChange={(e) => setImportAlias(e.target.value)}
                  placeholder="Your display name"
                  className="w-full h-11 px-3.5 rounded-2xl bg-slate-50 dark:bg-[#08080E] border border-slate-200 dark:border-[#25253B] text-sm text-slate-900 dark:text-white placeholder-slate-400 dark:placeholder-slate-500 focus:outline-none focus:border-violet-500"
                />
              </div>
            </>
          )}

          {importError && (
            <p className="text-xs text-rose-600 dark:text-rose-400 bg-rose-500/10 border border-rose-500/20 rounded-xl px-3 py-2">
              {importError}
            </p>
          )}

          <button
            type="submit"
            className="w-full h-12 rounded-2xl bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 text-white text-sm font-medium inline-flex items-center justify-center gap-2 transition-all active:scale-[0.99]"
          >
            <Fingerprint className="w-4 h-4" />
            {copy.restoreIdentityBtn}
          </button>
        </form>
      </motion.div>
    </div>
  );
};
