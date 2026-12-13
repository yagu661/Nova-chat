import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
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
import { bytesToBase64, bytesToUtf8, utf8ToBytes } from '../src/modules/crypto/encoding.ts';
import { generateRandomId, generateX25519KeyPair } from '../src/modules/crypto/primitives.ts';
import {
  approveExtensionProposal,
  createClockAnchor,
  createExtensionProposal,
  detectClockRollback,
  getSynchronizedTime,
  isRelationshipExpired,
  scrubExpiredContactSecrets,
  verifyMutualExtensionApproval,
} from '../src/modules/expiration/expiration.ts';
import {
  createGroupChat,
  decryptGroupMessage,
  encryptGroupMessage,
  removeGroupMember,
} from '../src/modules/group/group.ts';
import { createNovaRelayApp } from '../server.ts';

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

    // Subsequent poll returns empty queue
    const pollResAfter = await fetch(`${baseUrl}/api/relay/poll`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ...pollPayload,
        signatureB64: signObject(bob, pollPayload),
      }),
    });
    const pollDataAfter = (await pollResAfter.json()) as { envelopes: Array<{ id: string }> };
    assert.equal(pollDataAfter.envelopes.length, 0);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
