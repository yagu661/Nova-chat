/**
 * Forward-Secret Double Ratchet Session Engine
 *
 * Security design:
 * - Root key + asymmetric DH ratchet step on turn changes provides post-compromise security.
 * - Symmetric KDF chain advances on every sent/received message; old chain/message keys are
 *   discarded immediately after encryption/decryption (forward secrecy).
 * - Out-of-order messages are handled via a bounded skipped-key cache (max 200 keys).
 * - Replay attacks are blocked via monotonic counters, consumed skipped keys, and seen message IDs.
 */

import {
  base64ToBytes,
  bytesToBase64,
  concatBytes,
  utf8ToBytes,
  wipeBytes,
} from './encoding';
import {
  AeadBox,
  canonicalJson,
  computeX25519SharedSecret,
  decryptAead,
  deriveKeyHkdf,
  encryptAead,
  generateX25519KeyPair,
} from './primitives';

const MAX_SKIP = 200;
const MAX_SEEN_IDS = 1000;

export interface RatchetHeader {
  dhPubB64: string;
  pn: number; // previous sending chain length
  n: number; // message number in current sending chain
  messageId: string;
}

export interface RatchetPacket {
  header: RatchetHeader;
  box: AeadBox;
}

export interface RatchetState {
  rootKeyB64: string;
  dhSelfPrivB64: string;
  dhSelfPubB64: string;
  dhRemotePubB64: string | null;
  sendChainKeyB64: string | null;
  recvChainKeyB64: string | null;
  sendN: number;
  recvN: number;
  prevSendN: number;
  skippedKeys: Record<string, string>; // `${dhPubB64}:${n}` -> messageKeyB64
  seenMessageIds: string[];
}

function kdfRoot(rootKey: Uint8Array, dhOut: Uint8Array): { newRoot: Uint8Array; newChain: Uint8Array } {
  const derived = deriveKeyHkdf(dhOut, rootKey, 'NOVA-RATCHET-ROOT-v1', 64);
  return {
    newRoot: derived.slice(0, 32),
    newChain: derived.slice(32, 64),
  };
}

function kdfChain(chainKey: Uint8Array): { nextChain: Uint8Array; msgKey: Uint8Array } {
  const nextChain = deriveKeyHkdf(chainKey, undefined, 'NOVA-RATCHET-CHAIN-STEP', 32);
  const msgKey = deriveKeyHkdf(chainKey, undefined, 'NOVA-RATCHET-MSG-KEY', 32);
  return { nextChain, msgKey };
}

export function initRatchetInitiator(rootKey: Uint8Array, remoteRatchetPub: Uint8Array): RatchetState {
  const dhSelf = generateX25519KeyPair();
  const dhOut = computeX25519SharedSecret(dhSelf.secretKey, remoteRatchetPub);
  const { newRoot, newChain } = kdfRoot(rootKey, dhOut);
  wipeBytes(dhOut);

  return {
    rootKeyB64: bytesToBase64(newRoot),
    dhSelfPrivB64: bytesToBase64(dhSelf.secretKey),
    dhSelfPubB64: bytesToBase64(dhSelf.publicKey),
    dhRemotePubB64: bytesToBase64(remoteRatchetPub),
    sendChainKeyB64: bytesToBase64(newChain),
    recvChainKeyB64: null,
    sendN: 0,
    recvN: 0,
    prevSendN: 0,
    skippedKeys: {},
    seenMessageIds: [],
  };
}

export function initRatchetResponder(
  rootKey: Uint8Array,
  selfRatchetSecretKey: Uint8Array,
  selfRatchetPublicKey: Uint8Array
): RatchetState {
  return {
    rootKeyB64: bytesToBase64(rootKey),
    dhSelfPrivB64: bytesToBase64(selfRatchetSecretKey),
    dhSelfPubB64: bytesToBase64(selfRatchetPublicKey),
    dhRemotePubB64: null,
    sendChainKeyB64: null,
    recvChainKeyB64: null,
    sendN: 0,
    recvN: 0,
    prevSendN: 0,
    skippedKeys: {},
    seenMessageIds: [],
  };
}

function buildHeaderAad(header: RatchetHeader, contextTag: string): Uint8Array {
  return utf8ToBytes(canonicalJson({ contextTag, ...header }));
}

export function ratchetEncrypt(
  state: RatchetState,
  plaintext: Uint8Array,
  messageId: string,
  contextTag = 'NOVA-1TO1-MSG-v1'
): { nextState: RatchetState; packet: RatchetPacket } {
  let rootKey = base64ToBytes(state.rootKeyB64);
  let dhSelfPriv = base64ToBytes(state.dhSelfPrivB64);
  let dhSelfPub = base64ToBytes(state.dhSelfPubB64);
  let sendChainKey = state.sendChainKeyB64 ? base64ToBytes(state.sendChainKeyB64) : null;
  let sendN = state.sendN;
  let prevSendN = state.prevSendN;

  // If we do not yet have a sending chain (e.g., responder replying after receiving),
  // perform a fresh DH ratchet step using a newly generated ephemeral keypair.
  if (!sendChainKey) {
    if (!state.dhRemotePubB64) {
      throw new Error('Cannot encrypt before remote ratchet key is known');
    }
    prevSendN = sendN;
    sendN = 0;
    const freshDh = generateX25519KeyPair();
    dhSelfPriv = freshDh.secretKey;
    dhSelfPub = freshDh.publicKey;
    const remotePub = base64ToBytes(state.dhRemotePubB64);
    const dhOut = computeX25519SharedSecret(dhSelfPriv, remotePub);
    const stepped = kdfRoot(rootKey, dhOut);
    wipeBytes(dhOut);
    wipeBytes(rootKey);
    rootKey = stepped.newRoot;
    sendChainKey = stepped.newChain;
  }

  const { nextChain, msgKey } = kdfChain(sendChainKey);
  wipeBytes(sendChainKey);

  const header: RatchetHeader = {
    dhPubB64: bytesToBase64(dhSelfPub),
    pn: prevSendN,
    n: sendN,
    messageId,
  };

  const aad = buildHeaderAad(header, contextTag);
  const box = encryptAead(msgKey, plaintext, aad);
  wipeBytes(msgKey);

  const nextState: RatchetState = {
    ...state,
    rootKeyB64: bytesToBase64(rootKey),
    dhSelfPrivB64: bytesToBase64(dhSelfPriv),
    dhSelfPubB64: bytesToBase64(dhSelfPub),
    sendChainKeyB64: bytesToBase64(nextChain),
    sendN: sendN + 1,
    prevSendN,
  };

  return { nextState, packet: { header, box } };
}

function skipMessageKeys(
  recvChainKeyB64: string | null,
  recvN: number,
  until: number,
  dhRemotePubB64: string,
  skippedKeys: Record<string, string>
): { nextRecvChainKeyB64: string | null; nextRecvN: number; nextSkipped: Record<string, string> } {
  if (recvN + MAX_SKIP < until) {
    throw new Error('Too many skipped messages in ratchet chain');
  }
  const nextSkipped = { ...skippedKeys };
  let curChain = recvChainKeyB64 ? base64ToBytes(recvChainKeyB64) : null;
  let curN = recvN;
  while (curN < until) {
    if (!curChain) {
      throw new Error('Missing receiving chain key while skipping messages');
    }
    const { nextChain, msgKey } = kdfChain(curChain);
    wipeBytes(curChain);
    curChain = nextChain;
    nextSkipped[`${dhRemotePubB64}:${curN}`] = bytesToBase64(msgKey);
    wipeBytes(msgKey);
    curN += 1;
  }

  // Enforce bounded cache size
  const keys = Object.keys(nextSkipped);
  if (keys.length > MAX_SKIP) {
    const excess = keys.length - MAX_SKIP;
    for (let i = 0; i < excess; i++) {
      delete nextSkipped[keys[i]];
    }
  }

  return {
    nextRecvChainKeyB64: curChain ? bytesToBase64(curChain) : null,
    nextRecvN: curN,
    nextSkipped,
  };
}

export function ratchetDecrypt(
  state: RatchetState,
  packet: RatchetPacket,
  contextTag = 'NOVA-1TO1-MSG-v1'
): { nextState: RatchetState; plaintext: Uint8Array } {
  const { header, box } = packet;
  if (state.seenMessageIds.includes(header.messageId)) {
    throw new Error(`Replay detected: duplicate messageId ${header.messageId}`);
  }

  const aad = buildHeaderAad(header, contextTag);
  const skipId = `${header.dhPubB64}:${header.n}`;

  // 1. Check skipped-message key cache (out-of-order delivery)
  if (state.skippedKeys[skipId]) {
    const msgKey = base64ToBytes(state.skippedKeys[skipId]);
    const plaintext = decryptAead(msgKey, box, aad);
    wipeBytes(msgKey);
    const nextSkipped = { ...state.skippedKeys };
    delete nextSkipped[skipId];
    const nextSeen = [...state.seenMessageIds, header.messageId].slice(-MAX_SEEN_IDS);
    return {
      nextState: {
        ...state,
        skippedKeys: nextSkipped,
        seenMessageIds: nextSeen,
      },
      plaintext,
    };
  }

  let nextRootKeyB64 = state.rootKeyB64;
  let nextDhSelfPrivB64 = state.dhSelfPrivB64;
  let nextDhSelfPubB64 = state.dhSelfPubB64;
  let nextDhRemotePubB64 = state.dhRemotePubB64;
  let nextSendChainKeyB64 = state.sendChainKeyB64;
  let nextRecvChainKeyB64 = state.recvChainKeyB64;
  let nextSendN = state.sendN;
  let nextRecvN = state.recvN;
  let nextPrevSendN = state.prevSendN;
  let nextSkipped = { ...state.skippedKeys };

  // 2. If peer rotated their ephemeral DH ratchet public key, step the DH ratchet
  if (header.dhPubB64 !== state.dhRemotePubB64) {
    if (nextDhRemotePubB64 && nextRecvChainKeyB64) {
      const skipped = skipMessageKeys(
        nextRecvChainKeyB64,
        nextRecvN,
        header.pn,
        nextDhRemotePubB64,
        nextSkipped
      );
      nextRecvChainKeyB64 = skipped.nextRecvChainKeyB64;
      nextRecvN = skipped.nextRecvN;
      nextSkipped = skipped.nextSkipped;
    }

    const peerDhPub = base64ToBytes(header.dhPubB64);
    const selfDhPriv = base64ToBytes(nextDhSelfPrivB64);
    const rootKey = base64ToBytes(nextRootKeyB64);

    // Receiving step
    const dhIn = computeX25519SharedSecret(selfDhPriv, peerDhPub);
    const recvStep = kdfRoot(rootKey, dhIn);
    wipeBytes(dhIn);
    wipeBytes(rootKey);

    nextRootKeyB64 = bytesToBase64(recvStep.newRoot);
    nextRecvChainKeyB64 = bytesToBase64(recvStep.newChain);
    nextDhRemotePubB64 = header.dhPubB64;
    nextRecvN = 0;

    // Reset sending chain so our next reply generates a fresh ephemeral DH key
    nextPrevSendN = nextSendN;
    nextSendN = 0;
    nextSendChainKeyB64 = null;
  }

  // 3. Reject replayed counter in current chain
  if (header.n < nextRecvN) {
    throw new Error(`Replay detected: counter ${header.n} already consumed (recvN=${nextRecvN})`);
  }

  // 4. Advance receiving chain up to header.n
  if (header.n > nextRecvN) {
    const skipped = skipMessageKeys(
      nextRecvChainKeyB64,
      nextRecvN,
      header.n,
      nextDhRemotePubB64!,
      nextSkipped
    );
    nextRecvChainKeyB64 = skipped.nextRecvChainKeyB64;
    nextRecvN = skipped.nextRecvN;
    nextSkipped = skipped.nextSkipped;
  }

  if (!nextRecvChainKeyB64) {
    throw new Error('Missing receiving chain key for decryption');
  }

  const curChain = base64ToBytes(nextRecvChainKeyB64);
  const { nextChain, msgKey } = kdfChain(curChain);
  wipeBytes(curChain);

  const plaintext = decryptAead(msgKey, box, aad);
  wipeBytes(msgKey);

  const nextSeen = [...state.seenMessageIds, header.messageId].slice(-MAX_SEEN_IDS);

  return {
    nextState: {
      rootKeyB64: nextRootKeyB64,
      dhSelfPrivB64: nextDhSelfPrivB64,
      dhSelfPubB64: nextDhSelfPubB64,
      dhRemotePubB64: nextDhRemotePubB64,
      sendChainKeyB64: nextSendChainKeyB64,
      recvChainKeyB64: bytesToBase64(nextChain),
      sendN: nextSendN,
      recvN: nextRecvN + 1,
      prevSendN: nextPrevSendN,
      skippedKeys: nextSkipped,
      seenMessageIds: nextSeen,
    },
    plaintext,
  };
}
