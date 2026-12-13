/**
 * Centralized NOVA Chat Localization & Tone System
 *
 * Supports two user-selectable styles in Settings -> Language Style:
 * - 'casual': Modern Gen Z-inspired voice — warm, crisp, human, minimal, never forced.
 * - 'classic': Clean, neutral standard copy.
 *
 * Security, encryption, expiry, deletion, and permission explanations remain
 * unambiguous and technically accurate in both modes.
 */

export type LanguageStyle = 'casual' | 'classic';

export interface NovaCopy {
  splashSub: string;
  unlockTitle: string;
  unlockSub: string;
  unlockButton: string;
  unlockErrorPrefix: string;
  welcomeEyebrow: string;
  welcomeHeadline: string;
  welcomeSub: string;
  welcomeBack: string;
  createIdentityBtn: string;
  importIdentityBtn: string;
  letsGo: string;
  createIdentityTitle: string;
  createIdentitySub: string;
  importIdentityTitle: string;
  importIdentityWarning: string;
  restoreIdentityBtn: string;
  newChat: string;
  connect: string;
  inviteYourPeople: string;
  createGroup: string;
  makeAGroup: string;
  addYourPeople: string;
  startAChat: string;
  emptyChatsTitle: string;
  emptyChatsBody: string;
  emptyMessages: string;
  emptySelectChatTitle: string;
  emptySelectChatBody: string;
  composerPlaceholder: string;
  searchMessages: string;
  searchChats: string;
  sentLabel: string;
  deliveredLabel: string;
  readLabel: string;
  offlineBanner: string;
  loadingLabel: string;
  genericError: string;
  tryAgain: string;
  gotIt: string;
  keepChatting: string;
  waitYouSure: string;
  endThisChat: string;
  blockPerson: string;
  reportAccount: string;
  inviteExpired: string;
  connectedSuccessTitle: string;
  connectedSuccessBody: string;
  settingsTitle: string;
  privacyTitle: string;
  expirationTitle: string;
  keysTitle: string;
  blockedTitle: string;
  notificationsTitle: string;
  profileTitle: string;
  contactsTitle: string;
  notifHiddenPreview: string;
  notifSenderPreviewPrefix: string;
  typingText: string;
  createConnectionTitle: string;
  joinConnectionTitle: string;
  qrVerifyTitle: string;
  keyBackupAlertBadge: string;
  keyBackupHeadline: string;
  keyBackupSubheadline: string;
  keyBackupCheckboxLabel: string;
  keyBackupConfirmBtn: string;
}

const CASUAL_COPY: NovaCopy = {
  splashSub: 'Warming up your keys and local vault...',
  unlockTitle: "You're back ✨",
  unlockSub: 'Drop your vault passphrase to unlock your local keys.',
  unlockButton: 'Unlock NOVA',
  unlockErrorPrefix: "Oops, that didn't work.",
  welcomeEyebrow: 'Private by architecture · Zero AI · Zero cloud history',
  welcomeHeadline: 'Your space to talk freely. Keys stay with you.',
  welcomeSub:
    'NOVA creates an independent cryptographic identity right on your device. No phone number, no server-side chat history, and no one reading your threads.',
  welcomeBack: "You're back ✨",
  createIdentityBtn: "Let's go",
  importIdentityBtn: 'Import existing keys',
  letsGo: "Let's go",
  createIdentityTitle: 'Claim your identity',
  createIdentitySub: 'Generated on-device with OS CSPRNG. Private keys never touch our relay.',
  importIdentityTitle: 'Bring your keys back',
  importIdentityWarning:
    'Restoring an identity brings back your cryptographic keys so contacts can verify you and start fresh sessions. Old chat history is never backed up or restored.',
  restoreIdentityBtn: 'Restore keys',
  newChat: 'New chat',
  connect: 'Connect',
  inviteYourPeople: 'Invite your people',
  createGroup: 'Create group',
  makeAGroup: 'Make a group',
  addYourPeople: 'Add your people',
  startAChat: 'Start a chat',
  emptyChatsTitle: "It's quiet here 👀",
  emptyChatsBody: 'Create an invite key or join one from a friend to start a private thread.',
  emptyMessages: "It's quiet here 👀 Say hey — everything is end-to-end encrypted before it leaves your device.",
  emptySelectChatTitle: 'Pick a chat to jump in',
  emptySelectChatBody:
    'Your conversations are encrypted locally with single-use keys. Tap a thread or start a new connection.',
  composerPlaceholder: 'Say something...',
  searchMessages: 'Find that message...',
  searchChats: 'Find a chat or message...',
  sentLabel: 'Sent ✓',
  deliveredLabel: 'Delivered ✓✓',
  readLabel: 'Seen',
  offlineBanner: "You're offline. We'll keep trying.",
  loadingLabel: 'One sec...',
  genericError: "Oops, that didn't work. Try again.",
  tryAgain: 'Try again',
  gotIt: 'Got it',
  keepChatting: 'Keep chatting',
  waitYouSure: 'Wait, you sure?',
  endThisChat: 'End this chat',
  blockPerson: 'Block this person',
  reportAccount: 'Report this account',
  inviteExpired: 'This invite has expired',
  connectedSuccessTitle: "You're connected ✨",
  connectedSuccessBody: 'Keys matched and verified. Your thread is live with forward secrecy.',
  settingsTitle: 'Your space',
  privacyTitle: 'Your privacy',
  expirationTitle: 'Timers & expiry',
  keysTitle: 'Keys & vault',
  blockedTitle: 'Blocked people',
  notificationsTitle: 'Alerts',
  profileTitle: 'Your profile',
  contactsTitle: 'Your people',
  notifHiddenPreview: 'New encrypted message',
  notifSenderPreviewPrefix: 'New message from',
  typingText: 'typing...',
  createConnectionTitle: 'Invite your people',
  joinConnectionTitle: 'Join with an invite key',
  qrVerifyTitle: 'Verify safety number',
  keyBackupAlertBadge: '⚠️ WAIT! SAVE THIS KEY BEFORE YOU CONTINUE.',
  keyBackupHeadline: "Don't lose this. Seriously. ⚠️",
  keyBackupSubheadline: "Save your key somewhere safe. We can't bring it back if it's gone.",
  keyBackupCheckboxLabel:
    'I understand that if I lose this key, I may permanently lose access to this connection, and NOVA cannot recover it.',
  keyBackupConfirmBtn: "I've saved my key",
};

const CLASSIC_COPY: NovaCopy = {
  splashSub: 'Initializing cryptographic primitives and local encrypted vault...',
  unlockTitle: 'Welcome back',
  unlockSub: 'Enter your passphrase to decrypt your local vault.',
  unlockButton: 'Unlock Vault',
  unlockErrorPrefix: 'Authentication failed.',
  welcomeEyebrow: 'Private human-to-human messaging · Zero centralized storage',
  welcomeHeadline: 'Conversations governed by keys you hold, never servers.',
  welcomeSub:
    'NOVA generates an independent Ed25519 and X25519 identity on your device. No phone number, no cloud chat backup, and no plaintext relay access.',
  welcomeBack: 'Welcome back',
  createIdentityBtn: 'Create New Identity',
  importIdentityBtn: 'Import Existing Identity',
  letsGo: 'Continue',
  createIdentityTitle: 'Create Cryptographic Identity',
  createIdentitySub: 'Generated locally using your OS CSPRNG. Private keys never leave your device.',
  importIdentityTitle: 'Import Existing Identity',
  importIdentityWarning:
    'Importing an identity restores your cryptographic keys so contacts can verify you and establish fresh sessions. Previous chat history is never backed up or restored.',
  restoreIdentityBtn: 'Restore Identity',
  newChat: 'New Chat',
  connect: 'Connect',
  inviteYourPeople: 'Create Invitation',
  createGroup: 'Create Group',
  makeAGroup: 'Create Group',
  addYourPeople: 'Add Participants',
  startAChat: 'Start a new conversation',
  emptyChatsTitle: 'No conversations yet',
  emptyChatsBody: 'Generate a 256-bit invitation secret or enter one from a contact to establish a session.',
  emptyMessages: 'No messages yet. Everything sent here is end-to-end encrypted on your device.',
  emptySelectChatTitle: 'Select a Conversation',
  emptySelectChatBody:
    'All messages are end-to-end encrypted before touching the temporary relay. Create or join an invitation to begin.',
  composerPlaceholder: 'Write an encrypted message...',
  searchMessages: 'Search messages...',
  searchChats: 'Search chats & messages...',
  sentLabel: 'Sent',
  deliveredLabel: 'Delivered',
  readLabel: 'Read',
  offlineBanner: 'Offline — messages queued for retry.',
  loadingLabel: 'Loading...',
  genericError: 'Operation failed. Please try again.',
  tryAgain: 'Try again',
  gotIt: 'Got it',
  keepChatting: 'Keep chatting',
  waitYouSure: 'Are you sure?',
  endThisChat: 'Delete conversation',
  blockPerson: 'Block user',
  reportAccount: 'Report user',
  inviteExpired: 'This invitation has expired',
  connectedSuccessTitle: 'Connection Established',
  connectedSuccessBody: 'Key agreement and identity verification succeeded.',
  settingsTitle: 'Settings',
  privacyTitle: 'Privacy Settings',
  expirationTitle: 'Expiration Policy',
  keysTitle: 'Key Management',
  blockedTitle: 'Blocked Users',
  notificationsTitle: 'Notification Settings',
  profileTitle: 'Profile Settings',
  contactsTitle: 'Contacts',
  notifHiddenPreview: 'New encrypted message received',
  notifSenderPreviewPrefix: 'New encrypted message from',
  typingText: 'Typing...',
  createConnectionTitle: 'Create Secure Connection',
  joinConnectionTitle: 'Join via Invitation Key',
  qrVerifyTitle: 'Verify Identity & Safety Number',
  keyBackupAlertBadge: '⚠️ WAIT! SAVE THIS KEY BEFORE YOU CONTINUE.',
  keyBackupHeadline: 'Critical Connection Key Backup ⚠️',
  keyBackupSubheadline: 'Save your key somewhere safe. NOVA cannot recover it if it is lost.',
  keyBackupCheckboxLabel:
    'I understand that if I lose this key, I may permanently lose access to this connection, and NOVA cannot recover it.',
  keyBackupConfirmBtn: "I've saved my key",
};

export function getNovaCopy(style: LanguageStyle): NovaCopy {
  return style === 'classic' ? CLASSIC_COPY : CASUAL_COPY;
}
