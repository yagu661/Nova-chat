import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { WebSocket } from 'ws';
import {
  exportEncryptedIdentity,
  generateFreshIdentity,
  importEncryptedIdentity,
  importIdentityFromRecoverySeed,
  signObject,
} from '../src/modules/identity/identity.ts';
import {
  completeInvitationAsJoiner,
  createConnectionInvitation,
  finalizeInvitationAsCreator,
  prepareJoinHandshake,
  reestablishSessionFromRecoverySecret,
} from '../src/modules/connection/invitation.ts';
import { ratchetDecrypt, ratchetEncrypt } from '../src/modules/crypto/ratchet.ts';
import { base64ToBytes, bytesToBase64, bytesToHex, bytesToUtf8, utf8ToBytes } from '../src/modules/crypto/encoding.ts';
import {
  computeX25519SharedSecret,
  encryptAead,
  generateRandomId,
  generateX25519KeyPair,
  hashSha256,
  randomBytes,
} from '../src/modules/crypto/primitives.ts';
import {
  approveExtensionProposal,
  createClockAnchor,
  createExtensionProposal,
  detectClockRollback,
  getSynchronizedTime,
  isRelationshipExpired,
  scrubExpiredContactSecrets,
  verifyMutualExtensionApproval,
  verifySignedRelayTime,
} from '../src/modules/expiration/expiration.ts';
import {
  createGroupChat,
  decryptGroupMessage,
  encryptGroupMessage,
  removeGroupMember,
  rotateGroupEpoch,
  validateIncomingGroupSync,
} from '../src/modules/group/group.ts';
import {
  sanitizeAvatarDataUrl,
  sanitizeFileName,
  sanitizeMediaDataUrl,
  sanitizeSafeText,
} from '../src/modules/security/sanitize.ts';
import {
  createEmptyVaultState,
  getVaultUnlockCooldownMs,
  loadVaultFromBrowserAsync,
  resetVaultUnlockFailures,
  sealVaultToBrowserAsync,
  sealVaultToRecord,
  unsealVaultFromRecord,
} from '../src/modules/storage/vault.ts';
import { attachWebSocketRelay, createNovaRelayApp } from '../server.ts';

test('1. Identity generation produces unique keys and deterministic fingerprints', () => {
  const a = generateFreshIdentity('Alice');
  const b = generateFreshIdentity('Alice');
  assert.notEqual(a.signPublicKeyB64, b.signPublicKeyB64);
  assert.notEqual(a.dhPublicKeyB64, b.dhPublicKeyB64);
  assert.notEqual(a.fingerprint, b.fingerprint);
  assert.match(a.fingerprint, /^[0-9A-F]{5}(-[0-9A-F]{5}){7}$/);
});

test('2. Key export/import encrypts private keys and restores identity without chat history', () => {
  const alice = generateFreshIdentity('Alice');
  const backup = exportEncryptedIdentity(alice, 'Strong-Passphrase-2026');
  assert.equal(backup.format, 'NOVA-IDENTITY-BACKUP-v1');
  assert.ok(backup.note.includes('zero chat history'));

  // Wrong passphrase must fail AEAD decryption
  assert.throws(() => importEncryptedIdentity(backup, 'Wrong-Passphrase'));

  // Correct passphrase restores exact identity keys
  const restored = importEncryptedIdentity(backup, 'Strong-Passphrase-2026');
  assert.equal(restored.signPublicKeyB64, alice.signPublicKeyB64);
  assert.equal(restored.dhPublicKeyB64, alice.dhPublicKeyB64);
  assert.equal(restored.fingerprint, alice.fingerprint);

  // Recovery seed restoration matches fingerprint
  const seedRestored = importIdentityFromRecoverySeed(alice.recoverySeedHex, 'Alice New Device');
  assert.equal(seedRestored.fingerprint, alice.fingerprint);
  assert.equal(seedRestored.signPublicKeyB64, alice.signPublicKeyB64);
});

test('3. Authenticated invitation key establishment blocks wrong secrets, tampering, and replay', () => {
  const alice = generateFreshIdentity('Alice');
  const bob = generateFreshIdentity('Bob');
  const eve = generateFreshIdentity('Eve');
  const now = 1_760_000_000_000;

  const { commitment, localState, inviteSecret } = createConnectionInvitation(alice, {
    label: 'Research',
    inviteTtlMs: 3600_000,
    relationshipTtlMs: 7 * 86_400_000,
    reusable: false,
    now,
  });

  // Ensure invitation secret is high-entropy (never a short numeric PIN)
  assert.ok(inviteSecret.startsWith('nova-inv-') && inviteSecret.length > 45);

  // Tampered commitment signature must be rejected
  const tamperedCommitment = { ...commitment, creatorDisplayName: 'Eve Impersonator' };
  assert.throws(() => prepareJoinHandshake(bob, inviteSecret, tamperedCommitment, now + 1000));

  // Wrong invitation secret must fail
  assert.throws(() =>
    prepareJoinHandshake(eve, 'nova-inv-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', commitment, now + 1000)
  );

  // Valid handshake by Bob
  const { joinPayload, pendingJoinState } = prepareJoinHandshake(bob, inviteSecret, commitment, now + 1000);
  const { updatedInvite, contact: bobFromAlicePerspective, ackPayload } = finalizeInvitationAsCreator(
    alice,
    localState,
    joinPayload,
    now + 2000
  );
  const aliceFromBobPerspective = completeInvitationAsJoiner(bob, pendingJoinState, ackPayload, now + 2500);

  assert.equal(bobFromAlicePerspective.safetyNumber, aliceFromBobPerspective.safetyNumber);
  assert.equal(bobFromAlicePerspective.recoverySecretB64, aliceFromBobPerspective.recoverySecretB64);

  // Replay of single-use invitation or duplicate join nonce must be rejected
  assert.throws(() => finalizeInvitationAsCreator(alice, updatedInvite, joinPayload, now + 3000));
});

test('4. Forward-secret ratchet encrypts/decrypts, rejects tampering, and blocks replay attacks', () => {
  const alice = generateFreshIdentity('Alice');
  const bob = generateFreshIdentity('Bob');
  const now = 1_760_000_000_000;

  const { commitment, localState, inviteSecret } = createConnectionInvitation(alice, {
    inviteTtlMs: 3600_000,
    relationshipTtlMs: null,
    now,
  });
  const { joinPayload, pendingJoinState } = prepareJoinHandshake(bob, inviteSecret, commitment, now + 100);
  const { contact: alicePeerBob, ackPayload } = finalizeInvitationAsCreator(alice, localState, joinPayload, now + 200);
  const bobPeerAlice = completeInvitationAsJoiner(bob, pendingJoinState, ackPayload, now + 300);

  let bobRatchet = bobPeerAlice.ratchet;
  let aliceRatchet = alicePeerBob.ratchet;

  // Bob sends two messages (message 2 arrives before message 1 to test out-of-order skipped keys)
  const enc1 = ratchetEncrypt(bobRatchet, utf8ToBytes('Hello Alice #1'), 'm1');
  bobRatchet = enc1.nextState;
  const enc2 = ratchetEncrypt(bobRatchet, utf8ToBytes('Hello Alice #2'), 'm2');
  bobRatchet = enc2.nextState;

  const dec2 = ratchetDecrypt(aliceRatchet, enc2.packet);
  aliceRatchet = dec2.nextState;
  assert.equal(bytesToUtf8(dec2.plaintext), 'Hello Alice #2');

  const dec1 = ratchetDecrypt(aliceRatchet, enc1.packet);
  aliceRatchet = dec1.nextState;
  assert.equal(bytesToUtf8(dec1.plaintext), 'Hello Alice #1');

  // Replay of already-decrypted packet must throw
  assert.throws(() => ratchetDecrypt(aliceRatchet, enc1.packet), /Replay detected/);

  // Tampered ciphertext must fail AEAD verification
  const tamperedPacket = {
    ...enc1.packet,
    box: {
      ...enc1.packet.box,
      ciphertextB64: 'AAAA' + enc1.packet.box.ciphertextB64.slice(4),
    },
  };
  const enc3 = ratchetEncrypt(bobRatchet, utf8ToBytes('Tamper test'), 'm3');
  assert.throws(() =>
    ratchetDecrypt(aliceRatchet, {
      ...enc3.packet,
      box: tamperedPacket.box,
    })
  );

  // Alice replies (triggers DH ratchet turn-change)
  const reply = ratchetEncrypt(aliceRatchet, utf8ToBytes('Hi Bob, ratchet stepped!'), 'm4');
  const decReply = ratchetDecrypt(bobRatchet, reply.packet);
  assert.equal(bytesToUtf8(decReply.plaintext), 'Hi Bob, ratchet stepped!');
});

test('5. Relationship recovery secret re-establishes fresh session after reinstall', () => {
  const alice = generateFreshIdentity('Alice');
  const bob = generateFreshIdentity('Bob');
  const now = 1_760_000_000_000;

  const { commitment, localState, inviteSecret } = createConnectionInvitation(alice, {
    inviteTtlMs: 3600_000,
    relationshipTtlMs: null,
    now,
  });
  const { joinPayload, pendingJoinState } = prepareJoinHandshake(bob, inviteSecret, commitment, now + 100);
  const { contact: aliceContact, ackPayload } = finalizeInvitationAsCreator(alice, localState, joinPayload, now + 200);
  const bobContact = completeInvitationAsJoiner(bob, pendingJoinState, ackPayload, now + 300);

  const ephA = generateX25519KeyPair();
  const ephB = generateX25519KeyPair();
  const recA = reestablishSessionFromRecoverySecret(
    alice,
    {
      displayName: bob.displayName,
      fingerprint: bob.fingerprint,
      signPublicKeyB64: bob.signPublicKeyB64,
      dhPublicKeyB64: bob.dhPublicKeyB64,
    },
    aliceContact.recoverySecretB64,
    true,
    bytesToBase64(ephB.publicKey),
    ephA
  );
  const recB = reestablishSessionFromRecoverySecret(
    bob,
    {
      displayName: alice.displayName,
      fingerprint: alice.fingerprint,
      signPublicKeyB64: alice.signPublicKeyB64,
      dhPublicKeyB64: alice.dhPublicKeyB64,
    },
    bobContact.recoverySecretB64,
    false,
    bytesToBase64(ephA.publicKey),
    ephB
  );

  const msg = ratchetEncrypt(recA.ratchet, utf8ToBytes('Fresh post-reinstall session'), 'rec1');
  const dec = ratchetDecrypt(recB.ratchet, msg.packet);
  assert.equal(bytesToUtf8(dec.plaintext), 'Fresh post-reinstall session');
});

test('6. Expiration enforcement, clock-rollback detection, mutual extension, and key scrubbing', () => {
  const alice = generateFreshIdentity('Alice');
  const bob = generateFreshIdentity('Bob');
  const serverNow = Date.now() + 600_000; // Simulate device clock rolled back 10 minutes
  const anchor = createClockAnchor(serverNow);

  assert.equal(detectClockRollback(anchor), true);
  assert.ok(getSynchronizedTime(anchor) >= serverNow);
  assert.equal(isRelationshipExpired(serverNow - 10, getSynchronizedTime(anchor)), true);

  // Single-party extension must be rejected by verifyMutualExtensionApproval
  const proposal = createExtensionProposal(alice, bob.signPublicKeyB64, serverNow + 86_400_000, serverNow);
  const fakeSelfApproval = {
    type: 'rel_extend_approval' as const,
    relationshipPairKey: proposal.relationshipPairKey,
    proposedExpiresAt: proposal.proposedExpiresAt,
    proposerSignPubB64: alice.signPublicKeyB64,
    proposalCreatedAt: proposal.createdAt,
    proposerSigB64: proposal.proposerSigB64,
    approverSignPubB64: alice.signPublicKeyB64, // Same user trying to approve alone!
    approvedAt: serverNow + 100,
    approverSigB64: proposal.proposerSigB64,
  };
  assert.equal(
    verifyMutualExtensionApproval(alice.signPublicKeyB64, bob.signPublicKeyB64, fakeSelfApproval),
    false
  );

  // Mutual approval signed by Bob succeeds
  const mutualApproval = approveExtensionProposal(bob, proposal, alice.signPublicKeyB64, serverNow + 100);
  assert.equal(
    verifyMutualExtensionApproval(alice.signPublicKeyB64, bob.signPublicKeyB64, mutualApproval),
    true
  );

  // Scrubbing expired contact destroys keys
  const { commitment, localState, inviteSecret } = createConnectionInvitation(alice, {
    inviteTtlMs: 3600_000,
    relationshipTtlMs: 1000,
    now: serverNow,
  });
  const { joinPayload } = prepareJoinHandshake(bob, inviteSecret, commitment, serverNow + 10);
  const { contact } = finalizeInvitationAsCreator(alice, localState, joinPayload, serverNow + 20);
  scrubExpiredContactSecrets(contact);
  assert.equal(contact.revoked, true);
  assert.equal(contact.recoverySecretB64, '');
  assert.equal(contact.ratchet.rootKeyB64, '');
});

test('7. Group membership removal rotates epoch key and locks out removed member', () => {
  const alice = generateFreshIdentity('Alice');
  const bob = generateFreshIdentity('Bob');
  const carol = generateFreshIdentity('Carol');

  const grpEpoch1 = createGroupChat(alice, {
    name: 'Core Security',
    initialMembers: [
      {
        signPublicKeyB64: bob.signPublicKeyB64,
        dhPublicKeyB64: bob.dhPublicKeyB64,
        displayName: bob.displayName,
        fingerprint: bob.fingerprint,
      },
      {
        signPublicKeyB64: carol.signPublicKeyB64,
        dhPublicKeyB64: carol.dhPublicKeyB64,
        displayName: carol.displayName,
        fingerprint: carol.fingerprint,
      },
    ],
    expiresAt: null,
  });

  // Carol still holds Epoch 1 state
  const carolStaleGroup = structuredClone(grpEpoch1);

  // Alice removes Carol -> Epoch increments to 2 with fresh epochSecret
  const grpEpoch2 = removeGroupMember(grpEpoch1, alice.signPublicKeyB64, carol.signPublicKeyB64);
  assert.equal(grpEpoch2.epoch, 2);
  assert.notEqual(grpEpoch2.epochSecretB64, carolStaleGroup.epochSecretB64);

  // Bob receives Epoch 2 sync; Carol still holds Epoch 1 state
  const bobEpoch2Group = structuredClone(grpEpoch2);
  const encPostRemoval = encryptGroupMessage(grpEpoch2, alice, { text: 'Carol removed secret update' });
  const decByBob = decryptGroupMessage<{ text: string }>(bobEpoch2Group, encPostRemoval.packet);
  assert.equal(decByBob.payload.text, 'Carol removed secret update');
  assert.throws(() => decryptGroupMessage(carolStaleGroup, encPostRemoval.packet));
});

test('8. Temporary relay handles offline delivery, duplicate prevention, and ACK deletion', async () => {
  const app = createNovaRelayApp();
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const alice = generateFreshIdentity('Alice');
    const bob = generateFreshIdentity('Bob');
    const now = Date.now();

    const envId = generateRandomId('env');
    const unsignedEnv = {
      id: envId,
      toSignPubB64: bob.signPublicKeyB64,
      fromSignPubB64: alice.signPublicKeyB64,
      kind: 'ratchet_msg' as const,
      ciphertextPayload: { opaque: 'ciphertext_only' },
      createdAt: now,
      expiresAt: now + 60_000,
    };
    const envelope = {
      ...unsignedEnv,
      signatureB64: signObject(alice, unsignedEnv),
    };

    // Send offline envelope
    const sendRes1 = await fetch(`${baseUrl}/api/relay/send`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(envelope),
    });
    const sendData1 = (await sendRes1.json()) as { status: string };
    assert.equal(sendData1.status, 'queued');

    // Duplicate send must be detected
    const sendRes2 = await fetch(`${baseUrl}/api/relay/send`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(envelope),
    });
    const sendData2 = (await sendRes2.json()) as { status: string };
    assert.equal(sendData2.status, 'duplicate');

    // Bob polls offline queue
    const pollPayload = { action: 'poll', signPubB64: bob.signPublicKeyB64, timestamp: now };
    const pollRes = await fetch(`${baseUrl}/api/relay/poll`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ...pollPayload,
        signatureB64: signObject(bob, pollPayload),
      }),
    });
    const pollData = (await pollRes.json()) as { envelopes: Array<{ id: string }> };
    assert.equal(pollData.envelopes.length, 1);
    assert.equal(pollData.envelopes[0].id, envId);

    // Bob sends authenticated ACK -> relay deletes stored copy immediately
    const unsignedAck = {
      envelopeIds: [envId],
      recipientSignPubB64: bob.signPublicKeyB64,
      timestamp: now + 10,
    };
    const ackRes = await fetch(`${baseUrl}/api/relay/ack`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ...unsignedAck,
        signatureB64: signObject(bob, unsignedAck),
      }),
    });
    const ackData = (await ackRes.json()) as { deleted: number };
    assert.equal(ackData.deleted, 1);

    // Subsequent poll uses fresh timestamp/nonce and returns empty queue
    const pollPayload2 = { action: 'poll', signPubB64: bob.signPublicKeyB64, timestamp: now + 20, nonce: 'n2' };
    const pollResAfter = await fetch(`${baseUrl}/api/relay/poll`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ...pollPayload2,
        signatureB64: signObject(bob, pollPayload2),
      }),
    });
    const pollDataAfter = (await pollResAfter.json()) as { envelopes: Array<{ id: string }> };
    assert.equal(pollDataAfter.envelopes.length, 0);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('9. Security PoC: reject small-subgroup X25519 keys, invalid ratchet headers, and short recovery secrets', () => {
  const alice = generateFreshIdentity('Alice');
  const bob = generateFreshIdentity('Bob');
  const now = 1_760_000_000_000;

  // All-zero and low-order (u=1) X25519 public keys must be rejected
  const eph = generateX25519KeyPair();
  const zeroPub = new Uint8Array(32);
  const lowOrderPub = new Uint8Array(32);
  lowOrderPub[0] = 1;
  assert.throws(() => computeX25519SharedSecret(eph.secretKey, zeroPub), /all-zero|invalid/i);
  assert.throws(() => computeX25519SharedSecret(eph.secretKey, lowOrderPub), /all-zero|invalid/i);
  assert.throws(() => computeX25519SharedSecret(eph.secretKey, new Uint8Array(16)), /length/i);

  // Ratchet header poisoning (negative n, float pn, short DH key) must be rejected before chain advancement
  const { commitment, localState, inviteSecret } = createConnectionInvitation(alice, {
    inviteTtlMs: 3600_000,
    relationshipTtlMs: null,
    now,
  });
  const { joinPayload, pendingJoinState } = prepareJoinHandshake(bob, inviteSecret, commitment, now + 10);
  const { contact: alicePeerBob, ackPayload } = finalizeInvitationAsCreator(alice, localState, joinPayload, now + 20);
  const bobPeerAlice = completeInvitationAsJoiner(bob, pendingJoinState, ackPayload, now + 30);

  const validPacket = ratchetEncrypt(bobPeerAlice.ratchet, utf8ToBytes('ok'), 'valid-1').packet;
  assert.throws(() =>
    ratchetDecrypt(alicePeerBob.ratchet, {
      ...validPacket,
      header: { ...validPacket.header, n: -1 },
    })
  );
  assert.throws(() =>
    ratchetDecrypt(alicePeerBob.ratchet, {
      ...validPacket,
      header: { ...validPacket.header, pn: 1.5 },
    })
  );
  assert.throws(() =>
    ratchetDecrypt(alicePeerBob.ratchet, {
      ...validPacket,
      header: { ...validPacket.header, dhPubB64: bytesToBase64(new Uint8Array(8)) },
    })
  );

  // Recovery session re-establishment must reject self-recovery and short/low-entropy secrets
  const ephA = generateX25519KeyPair();
  const ephB = generateX25519KeyPair();
  assert.throws(() =>
    reestablishSessionFromRecoverySecret(
      alice,
      {
        displayName: alice.displayName,
        fingerprint: alice.fingerprint,
        signPublicKeyB64: alice.signPublicKeyB64,
        dhPublicKeyB64: alice.dhPublicKeyB64,
      },
      bytesToBase64(new Uint8Array(32)),
      true,
      bytesToBase64(ephB.publicKey),
      ephA
    )
  );
  assert.throws(() =>
    reestablishSessionFromRecoverySecret(
      alice,
      {
        displayName: bob.displayName,
        fingerprint: bob.fingerprint,
        signPublicKeyB64: bob.signPublicKeyB64,
        dhPublicKeyB64: bob.dhPublicKeyB64,
      },
      bytesToBase64(new Uint8Array(8)),
      true,
      bytesToBase64(ephB.publicKey),
      ephA
    )
  );
});

test('10. Security PoC: clock-skew tampering resistance and group authorization enforcement', () => {
  const alice = generateFreshIdentity('Alice');
  const bob = generateFreshIdentity('Bob');
  const carol = generateFreshIdentity('Carol');
  const relaySigner = generateFreshIdentity('Relay');

  // Relay time signature validation blocks forged relay timestamps
  const serverTimestamp = 1_760_000_000_000;
  const validTimeSig = signObject(relaySigner, {
    serverTimestamp,
    relaySignPubB64: relaySigner.signPublicKeyB64,
  });
  assert.equal(
    verifySignedRelayTime({
      serverTimestamp,
      relaySignPubB64: relaySigner.signPublicKeyB64,
      signatureB64: validTimeSig,
    }),
    true
  );
  assert.equal(
    verifySignedRelayTime({
      serverTimestamp: serverTimestamp + 9_999_999,
      relaySignPubB64: relaySigner.signPublicKeyB64,
      signatureB64: validTimeSig,
    }),
    false
  );
  const anchor = createClockAnchor(serverTimestamp, {
    relayServerPubB64: relaySigner.signPublicKeyB64,
    relayTimeSigB64: validTimeSig,
  });
  assert.equal(anchor.maxObservedTimestamp, serverTimestamp);

  // Group sync authorization checks
  const grp = createGroupChat(alice, {
    name: 'Auth Test',
    initialMembers: [
      {
        signPublicKeyB64: bob.signPublicKeyB64,
        dhPublicKeyB64: bob.dhPublicKeyB64,
        displayName: bob.displayName,
        fingerprint: bob.fingerprint,
      },
      {
        signPublicKeyB64: carol.signPublicKeyB64,
        dhPublicKeyB64: carol.dhPublicKeyB64,
        displayName: carol.displayName,
        fingerprint: carol.fingerprint,
      },
    ],
    expiresAt: serverTimestamp + 3600_000,
    extensionPolicy: 'unanimous',
  });

  // Non-admin Bob attempts to remove Carol or escalate himself to admin -> blocked
  const nonAdminRemoval = {
    ...grp,
    epoch: 2,
    epochSecretB64: bytesToBase64(new Uint8Array(32).fill(7)),
    members: grp.members.filter((m) => m.signPublicKeyB64 !== carol.signPublicKeyB64),
  };
  assert.equal(
    validateIncomingGroupSync({
      existing: grp,
      incoming: nonAdminRemoval,
      senderSignPubB64: bob.signPublicKeyB64,
      selfSignPubB64: alice.signPublicKeyB64,
      reason: 'epoch_rotate',
    }).accepted,
    false
  );

  const nonAdminEscalation = {
    ...grp,
    epoch: 2,
    epochSecretB64: bytesToBase64(new Uint8Array(32).fill(8)),
    members: grp.members.map((m) =>
      m.signPublicKeyB64 === bob.signPublicKeyB64 ? { ...m, role: 'admin' as const } : m
    ),
  };
  assert.equal(
    validateIncomingGroupSync({
      existing: grp,
      incoming: nonAdminEscalation,
      senderSignPubB64: bob.signPublicKeyB64,
      selfSignPubB64: alice.signPublicKeyB64,
      reason: 'epoch_rotate',
    }).accepted,
    false
  );

  // Forged extension approval signatures stripped; unanimous policy does NOT extend
  const proposalId = 'prop_1';
  const proposedExpiresAt = serverTimestamp + 86_400_000;
  const bobSig = signObject(bob, {
    groupId: grp.groupId,
    proposalId,
    proposedExpiresAt,
    voterSignPubB64: bob.signPublicKeyB64,
  });
  const forgedExtSync = {
    ...grp,
    pendingExtension: {
      proposalId,
      proposedExpiresAt,
      proposerSignPubB64: bob.signPublicKeyB64,
      approvals: {
        [bob.signPublicKeyB64]: bobSig,
        [alice.signPublicKeyB64]: bobSig, // Forged signature under Alice's pubkey!
        [carol.signPublicKeyB64]: bobSig, // Forged signature under Carol's pubkey!
      },
      createdAt: serverTimestamp,
    },
  };
  const extResult = validateIncomingGroupSync({
    existing: grp,
    incoming: forgedExtSync,
    senderSignPubB64: bob.signPublicKeyB64,
    selfSignPubB64: alice.signPublicKeyB64,
    reason: 'extension_vote',
  });
  assert.equal(extResult.accepted, true);
  assert.equal(extResult.sanitizedGroup?.expiresAt, grp.expiresAt);
  assert.deepEqual(Object.keys(extResult.sanitizedGroup?.pendingExtension?.approvals ?? {}), [
    bob.signPublicKeyB64,
  ]);
});

test('11. Security PoC: sanitization blocks XSS data URLs, remote tracking URLs, SVG scripts, and RTLO filenames', () => {
  assert.equal(sanitizeAvatarDataUrl('javascript:alert(1)'), null);
  assert.equal(sanitizeAvatarDataUrl('https://evil.example/tracker.png'), null);
  assert.equal(sanitizeAvatarDataUrl('data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+PC9zdmc+'), null);
  assert.equal(sanitizeMediaDataUrl('data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==', 'document'), null);

  const validPng = sanitizeAvatarDataUrl('data:image/png;base64,iVBORw0KGgo=');
  assert.equal(validPng, 'data:image/png;base64,iVBORw0KGgo=');
  const validPdf = sanitizeMediaDataUrl('data:application/pdf;base64,JVBERi0xLjQK', 'document');
  assert.equal(validPdf, 'data:application/pdf;base64,JVBERi0xLjQK');

  const safeName = sanitizeFileName('../../evil\u202Efdp.exe');
  assert.ok(!safeName.includes('..'));
  assert.ok(!safeName.includes('/'));
  assert.ok(!safeName.includes('\u202E'));

  const cleanText = sanitizeSafeText('hello\u202Eworld\u0000!');
  assert.equal(cleanText, 'helloworld!');
});

test('12. Security PoC: local vault enforces passphrase policy and brute-force backoff', () => {
  resetVaultUnlockFailures();
  const state = createEmptyVaultState();

  assert.throws(() => sealVaultToRecord(state, 'short'), /at least 8 characters/);
  const sealed = sealVaultToRecord(state, 'Correct-Passphrase-2026');
  assert.equal(sealed.passphraseProtected, true);
  assert.equal(sealed.deviceKeyB64, undefined);

  // Trigger 3 failed unlock attempts to engage exponential backoff
  for (let i = 0; i < 3; i++) {
    assert.throws(() => unsealVaultFromRecord(sealed, 'wrong-passphrase'));
  }
  assert.ok(getVaultUnlockCooldownMs() > 0);
  assert.throws(() => unsealVaultFromRecord(sealed, 'Correct-Passphrase-2026'), /Too many failed unlock attempts/);
  resetVaultUnlockFailures();

  const unlocked = unsealVaultFromRecord(sealed, 'Correct-Passphrase-2026');
  assert.deepEqual(unlocked.settings, state.settings);
});

test('13. Security PoC: relay auth binding, legacy ACK blocking, replay rejection, headers, and WS spoofing defense', async () => {
  const app = createNovaRelayApp();
  const server = http.createServer(app);
  attachWebSocketRelay(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  const wsUrl = `ws://127.0.0.1:${addr.port}/ws`;

  try {
    const alice = generateFreshIdentity('Alice');
    const bob = generateFreshIdentity('Bob');
    const eve = generateFreshIdentity('Eve');
    const now = Date.now();

    // 1. Security headers check on /api/time + signed relay time check
    const timeRes = await fetch(`${baseUrl}/api/time`);
    assert.equal(timeRes.status, 200);
    assert.equal(timeRes.headers.get('x-powered-by'), null);
    assert.equal(timeRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(timeRes.headers.get('referrer-policy'), 'no-referrer');
    assert.equal(timeRes.headers.get('cache-control'), 'no-store');
    const timeBody = (await timeRes.json()) as {
      serverTimestamp: number;
      relaySignPubB64: string;
      signatureB64: string;
    };
    assert.equal(verifySignedRelayTime(timeBody), true);

    // 2. Invitation ACK privacy & owner binding
    const { commitment, localState, inviteSecret } = createConnectionInvitation(alice, {
      inviteTtlMs: 3600_000,
      relationshipTtlMs: null,
      now,
    });
    const pubRes = await fetch(`${baseUrl}/api/invitations`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(commitment),
    });
    assert.equal(pubRes.status, 200);

    const { joinPayload } = prepareJoinHandshake(bob, inviteSecret, commitment, now + 100);
    const joinRes = await fetch(`${baseUrl}/api/invitations/${commitment.inviteId}/join`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(joinPayload),
    });
    assert.equal(joinRes.status, 200);

    // Attacker tries to ACK Alice's invitation as Eve -> 403
    const { ackPayload: validAliceAck } = finalizeInvitationAsCreator(alice, localState, joinPayload, now + 200);
    const spoofedUnsignedAck = {
      ...validAliceAck,
      creatorSignPubB64: eve.signPublicKeyB64,
    };
    const { signatureB64: _droppedSig, ...eveAckUnsigned } = spoofedUnsignedAck;
    const eveAckRes = await fetch(`${baseUrl}/api/invitations/${commitment.inviteId}/ack`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ackPayload: { ...eveAckUnsigned, signatureB64: signObject(eve, eveAckUnsigned) },
        joinerSignPubB64: bob.signPublicKeyB64,
      }),
    });
    assert.equal(eveAckRes.status, 403);

    // Alice stores legitimate ACK
    const aliceAckRes = await fetch(`${baseUrl}/api/invitations/${commitment.inviteId}/ack`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ackPayload: validAliceAck,
        joinerSignPubB64: bob.signPublicKeyB64,
      }),
    });
    assert.equal(aliceAckRes.status, 200);

    // Legacy unauthenticated GET ACK endpoint must be rejected (401)
    const legacyAckGet = await fetch(
      `${baseUrl}/api/invitations/${commitment.inviteId}/ack/${joinPayload.joinNonce}`
    );
    assert.equal(legacyAckGet.status, 401);

    // Eve trying to poll Bob's ACK via signed POST must be rejected (403)
    const evePollObj = {
      action: 'ack_poll',
      inviteId: commitment.inviteId,
      joinNonce: joinPayload.joinNonce,
      joinerSignPubB64: eve.signPublicKeyB64,
      timestamp: Date.now(),
      nonce: 'eve-nonce-1',
    };
    const eveAckPoll = await fetch(
      `${baseUrl}/api/invitations/${commitment.inviteId}/ack/${joinPayload.joinNonce}/poll`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...evePollObj, signatureB64: signObject(eve, evePollObj) }),
      }
    );
    assert.equal(eveAckPoll.status, 403);

    // Bob polls legitimately (200), and replay of Bob's signed poll fails (401)
    const bobPollObj = {
      action: 'ack_poll',
      inviteId: commitment.inviteId,
      joinNonce: joinPayload.joinNonce,
      joinerSignPubB64: bob.signPublicKeyB64,
      timestamp: Date.now(),
      nonce: 'bob-nonce-1',
    };
    const bobAckPollBody = JSON.stringify({ ...bobPollObj, signatureB64: signObject(bob, bobPollObj) });
    const bobAckPoll = await fetch(
      `${baseUrl}/api/invitations/${commitment.inviteId}/ack/${joinPayload.joinNonce}/poll`,
      { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: bobAckPollBody }
    );
    assert.equal(bobAckPoll.status, 200);

    const bobAckReplay = await fetch(
      `${baseUrl}/api/invitations/${commitment.inviteId}/ack/${joinPayload.joinNonce}/poll`,
      { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: bobAckPollBody }
    );
    assert.equal(bobAckReplay.status, 401);

    // 3. Replay & stale timestamp rejection on /api/relay/poll & /api/relay/purge
    const stalePoll = { action: 'poll', signPubB64: alice.signPublicKeyB64, timestamp: now - 10 * 60_000, nonce: 'old' };
    const staleRes = await fetch(`${baseUrl}/api/relay/poll`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...stalePoll, signatureB64: signObject(alice, stalePoll) }),
    });
    assert.equal(staleRes.status, 401);

    const purgeUnsigned = {
      type: 'purge_peer_state' as const,
      fromSignPubB64: alice.signPublicKeyB64,
      toSignPubB64: bob.signPublicKeyB64,
      reason: 'manual_delete',
      timestamp: Date.now(),
      nonce: bytesToHex(hashSha256(utf8ToBytes('purge-1')).slice(0, 8)),
    };
    const purgeBody = JSON.stringify({ ...purgeUnsigned, signatureB64: signObject(alice, purgeUnsigned) });
    const purge1 = await fetch(`${baseUrl}/api/relay/purge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: purgeBody,
    });
    assert.equal(purge1.status, 200);
    const purgeReplay = await fetch(`${baseUrl}/api/relay/purge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: purgeBody,
    });
    assert.equal(purgeReplay.status, 401);

    // 4. WebSocket sender-identity spoofing & stale auth rejection
    const ws = new WebSocket(wsUrl);
    const challengeMsg = await new Promise<{ nonce: string; serverTimestamp: number }>((resolve, reject) => {
      ws.once('error', reject);
      ws.once('message', (data) => resolve(JSON.parse(data.toString())));
    });
    const authPayload = {
      nonce: challengeMsg.nonce,
      signPubB64: eve.signPublicKeyB64,
      timestamp: Date.now(),
    };
    ws.send(
      JSON.stringify({
        type: 'auth',
        ...authPayload,
        signatureB64: signObject(eve, authPayload),
      })
    );
    const authed = await new Promise<{ type: string }>((resolve) => {
      ws.once('message', (data) => resolve(JSON.parse(data.toString())));
    });
    assert.equal(authed.type, 'authenticated');

    // Authenticated as Eve, send envelope claiming fromSignPubB64 = Alice -> rejected
    const spoofEnvUnsigned = {
      id: generateRandomId('spoof'),
      toSignPubB64: bob.signPublicKeyB64,
      fromSignPubB64: alice.signPublicKeyB64,
      kind: 'ratchet_msg' as const,
      ciphertextPayload: {},
      createdAt: Date.now(),
      expiresAt: Date.now() + 60_000,
    };
    ws.send(
      JSON.stringify({
        type: 'send_envelope',
        envelope: {
          ...spoofEnvUnsigned,
          signatureB64: signObject(alice, spoofEnvUnsigned),
        },
      })
    );
    const errMsg = await new Promise<{ type: string; message: string }>((resolve) => {
      ws.once('message', (data) => resolve(JSON.parse(data.toString())));
    });
    assert.equal(errMsg.type, 'error');
    assert.match(errMsg.message, /Sender identity|rejected/i);
    ws.close();
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('14. Double Ratchet Security PoC: immediate DHs rotation on receive and reflection attack rejection', () => {
  const alice = generateFreshIdentity('Alice');
  const bob = generateFreshIdentity('Bob');
  const now = 1_760_000_000_000;

  const { commitment, localState, inviteSecret } = createConnectionInvitation(alice, {
    inviteTtlMs: 3600_000,
    relationshipTtlMs: null,
    now,
  });
  const { joinPayload, pendingJoinState } = prepareJoinHandshake(bob, inviteSecret, commitment, now + 10);
  const { contact: alicePeerBob, ackPayload } = finalizeInvitationAsCreator(alice, localState, joinPayload, now + 20);
  const bobPeerAlice = completeInvitationAsJoiner(bob, pendingJoinState, ackPayload, now + 30);

  const initialAliceDhPub = alicePeerBob.ratchet.dhSelfPubB64;
  const pkt1 = ratchetEncrypt(bobPeerAlice.ratchet, utf8ToBytes('Step test #1'), 'step-1').packet;

  // Forged AEAD packet with new DH key MUST fail and MUST NOT rotate Alice's DHs
  assert.throws(() =>
    ratchetDecrypt(alicePeerBob.ratchet, {
      ...pkt1,
      box: { ...pkt1.box, ciphertextB64: 'AAAA' + pkt1.box.ciphertextB64.slice(4) },
    })
  );

  // Valid packet triggers 2-step DHRatchet immediately: Alice's ephemeral DHs key rotates on decrypt
  const dec1 = ratchetDecrypt(alicePeerBob.ratchet, pkt1);
  assert.equal(bytesToUtf8(dec1.plaintext), 'Step test #1');
  assert.notEqual(dec1.nextState.dhSelfPubB64, initialAliceDhPub);
  assert.ok(dec1.nextState.sendChainKeyB64);

  // Attacker reflecting Alice's own current dhSelfPubB64 back must be rejected
  assert.throws(
    () =>
      ratchetDecrypt(dec1.nextState, {
        ...pkt1,
        header: {
          ...pkt1.header,
          dhPubB64: dec1.nextState.dhSelfPubB64,
          messageId: 'reflected-id',
          n: 0,
        },
      }),
    /reflected/i
  );
});

test('15. Group Security PoC: intra-epoch forward ratcheting, seq replay blocking, and self-leave epoch rotation', () => {
  const alice = generateFreshIdentity('Alice');
  const bob = generateFreshIdentity('Bob');
  const carol = generateFreshIdentity('Carol');

  let aliceGrp = createGroupChat(alice, {
    name: 'Ratcheted Group',
    initialMembers: [
      {
        signPublicKeyB64: bob.signPublicKeyB64,
        dhPublicKeyB64: bob.dhPublicKeyB64,
        displayName: bob.displayName,
        fingerprint: bob.fingerprint,
      },
      {
        signPublicKeyB64: carol.signPublicKeyB64,
        dhPublicKeyB64: carol.dhPublicKeyB64,
        displayName: carol.displayName,
        fingerprint: carol.fingerprint,
      },
    ],
    expiresAt: null,
  });
  let bobGrp = structuredClone(aliceGrp);

  const initialAliceChain = aliceGrp.senderChainKeys?.[alice.signPublicKeyB64];
  const m1 = encryptGroupMessage(aliceGrp, alice, { text: 'msg 1' }, 'g1');
  aliceGrp = m1.nextGroup;
  const m2 = encryptGroupMessage(aliceGrp, alice, { text: 'msg 2' }, 'g2');
  aliceGrp = m2.nextGroup;

  // Sender chain key advances and overwrites old state on every message
  assert.notEqual(aliceGrp.senderChainKeys?.[alice.signPublicKeyB64], initialAliceChain);

  // Out-of-order delivery: m2 arrives before m1
  const decM2 = decryptGroupMessage<{ text: string }>(bobGrp, m2.packet);
  bobGrp = decM2.nextGroup;
  assert.equal(decM2.payload.text, 'msg 2');

  const decM1 = decryptGroupMessage<{ text: string }>(bobGrp, m1.packet);
  bobGrp = decM1.nextGroup;
  assert.equal(decM1.payload.text, 'msg 1');

  // Monotonic seq replay blocked even with a brand-new messageId & valid signature
  const forgedReplayM1 = {
    ...m1.packet,
    messageId: 'g1-replay-new-id',
  };
  const { signatureB64: _sig, ...unsignedReplay } = forgedReplayM1;
  assert.throws(
    () =>
      decryptGroupMessage(bobGrp, {
        ...unsignedReplay,
        signatureB64: signObject(alice, unsignedReplay),
      }),
    /Replay detected/i
  );

  // Bob voluntarily leaves the group -> Alice validates self-exit epoch_rotate cleanly
  const remaining = bobGrp.members.filter((m) => m.signPublicKeyB64 !== bob.signPublicKeyB64);
  const rotatedByBob = rotateGroupEpoch(bobGrp, remaining);
  const leaveRes = validateIncomingGroupSync({
    existing: aliceGrp,
    incoming: rotatedByBob,
    senderSignPubB64: bob.signPublicKeyB64,
    selfSignPubB64: alice.signPublicKeyB64,
    reason: 'epoch_rotate',
  });
  assert.equal(leaveRes.accepted, true);
  assert.equal(leaveRes.sanitizedGroup?.epoch, aliceGrp.epoch + 1);

  // Duplicate member key injection in group_sync must be rejected
  const dupRes = validateIncomingGroupSync({
    existing: aliceGrp,
    incoming: {
      ...rotatedByBob,
      members: [...remaining, remaining[0]],
    },
    senderSignPubB64: alice.signPublicKeyB64,
    selfSignPubB64: bob.signPublicKeyB64,
    reason: 'epoch_rotate',
  });
  assert.equal(dupRes.accepted, false);
});

test('16. Vault Security PoC: eliminates deviceKeyB64 in localStorage, wraps via IndexedDB CryptoKey, and migrates legacy vaults', async () => {
  const state = createEmptyVaultState();
  state.identity = generateFreshIdentity('VaultUser');

  // 1. sealVaultToRecord always enforces >=8 char passphrase and never emits deviceKeyB64
  const record = sealVaultToRecord(state, 'StrongVaultPass1!');
  assert.equal((record as { deviceKeyB64?: string }).deviceKeyB64, undefined);
  assert.equal(record.passphraseProtected, true);

  // 2. Simulated browser globals: without IndexedDB/WebCrypto, un-passphrased sealVaultToBrowserAsync fails closed
  const storageMap = new Map<string, string>();
  const origLS = (globalThis as Record<string, unknown>).localStorage;
  const origIDB = (globalThis as Record<string, unknown>).indexedDB;
  (globalThis as Record<string, unknown>).localStorage = {
    getItem: (k: string) => storageMap.get(k) ?? null,
    setItem: (k: string, v: string) => storageMap.set(k, v),
    removeItem: (k: string) => storageMap.delete(k),
  };

  try {
    await assert.rejects(() => sealVaultToBrowserAsync(state), /IndexedDB|passphrase/i);
    assert.equal(storageMap.size, 0);

    // 3. With IndexedDB + WebCrypto non-extractable key present, vault wraps key as version 2 (NO deviceKeyB64)
    const idbStore = new Map<string, unknown>();
    (globalThis as Record<string, unknown>).indexedDB = {
      open: () => {
        const req: Record<string, unknown> = {};
        queueMicrotask(() => {
          const fakeDb = {
            objectStoreNames: { contains: () => true },
            createObjectStore: () => ({}),
            close: () => {},
            transaction: () => {
              const tx: Record<string, unknown> = {
                objectStore: () => ({
                  get: (key: string) => {
                    const getReq: Record<string, unknown> = { result: idbStore.get(key) };
                    queueMicrotask(() => (getReq.onsuccess as (() => void) | undefined)?.());
                    return getReq;
                  },
                  put: (val: unknown, key: string) => {
                    idbStore.set(key, val);
                    queueMicrotask(() => (tx.oncomplete as (() => void) | undefined)?.());
                  },
                }),
              };
              return tx;
            },
          };
          req.result = fakeDb;
          (req.onsuccess as (() => void) | undefined)?.();
        });
        return req;
      },
      deleteDatabase: () => {
        idbStore.clear();
      },
    };

    await sealVaultToBrowserAsync(state);
    const savedRaw = storageMap.get('nova_chat_encrypted_vault_v1');
    assert.ok(savedRaw);
    const parsedSaved = JSON.parse(savedRaw) as Record<string, unknown>;
    assert.equal(parsedSaved.version, 2);
    assert.equal(parsedSaved.deviceKeyB64, undefined);
    assert.ok(typeof parsedSaved.wrappedKeyB64 === 'string' && parsedSaved.wrappedKeyB64.length > 0);
    assert.ok(typeof parsedSaved.wrappedKeyIvB64 === 'string' && parsedSaved.wrappedKeyIvB64.length > 0);

    const unlocked = await loadVaultFromBrowserAsync();
    assert.equal(unlocked?.identity?.signPublicKeyB64, state.identity.signPublicKeyB64);

    // 4. Legacy v1 vault containing plaintext deviceKeyB64 automatically migrates to v2 & scrubs deviceKeyB64
    const legacyKey = randomBytes(32);
    const legacyBox = encryptAead(
      legacyKey,
      utf8ToBytes(JSON.stringify(state)),
      utf8ToBytes('NOVA-LOCAL-VAULT-v1')
    );
    storageMap.set(
      'nova_chat_encrypted_vault_v1',
      JSON.stringify({
        version: 1,
        passphraseProtected: false,
        saltB64: bytesToBase64(randomBytes(16)),
        deviceKeyB64: bytesToBase64(legacyKey),
        box: legacyBox,
      })
    );
    const migrated = await loadVaultFromBrowserAsync();
    assert.equal(migrated?.identity?.signPublicKeyB64, state.identity.signPublicKeyB64);
    const postMigration = JSON.parse(storageMap.get('nova_chat_encrypted_vault_v1')!) as Record<string, unknown>;
    assert.equal(postMigration.version, 2);
    assert.equal(postMigration.deviceKeyB64, undefined);
  } finally {
    if (origLS === undefined) delete (globalThis as Record<string, unknown>).localStorage;
    else (globalThis as Record<string, unknown>).localStorage = origLS;
    if (origIDB === undefined) delete (globalThis as Record<string, unknown>).indexedDB;
    else (globalThis as Record<string, unknown>).indexedDB = origIDB;
  }
});

test('17. Relay Security PoC: rejects already-expired envelopes over HTTP and WebSocket', async () => {
  const app = createNovaRelayApp();
  const server = http.createServer(app);
  attachWebSocketRelay(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  const wsUrl = `ws://127.0.0.1:${addr.port}/ws`;

  try {
    const alice = generateFreshIdentity('Alice');
    const bob = generateFreshIdentity('Bob');
    const past = Date.now() - 10_000;

    const expiredUnsigned = {
      id: generateRandomId('exp'),
      toSignPubB64: bob.signPublicKeyB64,
      fromSignPubB64: alice.signPublicKeyB64,
      kind: 'ratchet_msg' as const,
      ciphertextPayload: { opaque: 'old' },
      createdAt: past - 5000,
      expiresAt: past,
    };
    const expiredEnv = { ...expiredUnsigned, signatureB64: signObject(alice, expiredUnsigned) };

    const httpRes = await fetch(`${baseUrl}/api/relay/send`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(expiredEnv),
    });
    assert.equal(httpRes.status, 400);

    const ws = new WebSocket(wsUrl);
    const challenge = await new Promise<{ nonce: string }>((resolve, reject) => {
      ws.once('error', reject);
      ws.once('message', (data) => resolve(JSON.parse(data.toString())));
    });
    const authPayload = { nonce: challenge.nonce, signPubB64: alice.signPublicKeyB64, timestamp: Date.now() };
    ws.send(JSON.stringify({ type: 'auth', ...authPayload, signatureB64: signObject(alice, authPayload) }));
    await new Promise<void>((resolve) => ws.once('message', () => resolve()));

    ws.send(JSON.stringify({ type: 'send_envelope', envelope: expiredEnv }));
    const errMsg = await new Promise<{ type: string; message: string }>((resolve) => {
      ws.once('message', (data) => resolve(JSON.parse(data.toString())));
    });
    assert.equal(errMsg.type, 'error');
    assert.match(errMsg.message, /rejected/i);
    ws.close();
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});


