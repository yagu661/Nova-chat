# Security Summary

**Reviewed Files**: 26
**Issues Resolved**: 20

### Issues Resolved
| Area | File | Line | What Was Happening | Impact | Status | How It Was Fixed |
|---|---|---|---|---|---|---|
| Plaintext Vault Key Fallback & Missing Migration | `src/modules/storage/vault.ts`, `src/App.tsx` | 196 | Browser vault persistence fell back to writing plaintext `deviceKeyB64` into `localStorage` and lacked automatic migration from legacy v1 records. | High | Fixed | Eliminated `deviceKeyB64` emission in all browser save/sync paths, enforced IndexedDB non-extractable AES-GCM wrapping or >=8-char passphrase sealing, and added automatic v1-to-v2 scrubbing migration on load. |
| Lazy Ratchet DH Rotation & Key Reflection | `src/modules/crypto/ratchet.ts` | 238 | `ratchetDecrypt` left previous `dhSelfPrivB64` in state until a reply was encrypted and did not block own-key reflection. | High | Fixed | Implemented immediate 2-step DH rotation (`DHRatchet` step 2) with previous `dhSelfPriv` wiping strictly after AEAD auth passes, and rejected reflected own `dhSelfPubB64` headers. |
| Weak X25519 Curve Check | `src/modules/crypto/primitives.ts` | 54 | `computeX25519SharedSecret` did not validate 32-byte key lengths or reject all-zero shared secrets produced by low-order points. | High | Fixed | Enforced exact 32-byte lengths and constant-pass zero-check rejecting any all-zero X25519 shared secret. |
| Ratchet Header Validation | `src/modules/crypto/ratchet.ts` | 220 | `ratchetDecrypt` accepted negative, floating-point, or malformed header sequence numbers and DH keys before advancing chain state. | High | Fixed | Enforced 32-byte decoded `dhPubB64`, non-negative safe integers for `n`/`pn`, and bounded `messageId` checks before key derivation. |
| Missing Intra-Epoch Group Forward Secrecy & Replay Bound | `src/modules/group/group.ts` | 150 | Group encryption derived every message key from static `epochSecret` and relied only on a 1000-ID cache; self-leave rotations also tripped member checks. | High | Fixed | Added per-member forward-ratcheted `senderChainKeys`, monotonic `senderSeqs` anti-replay enforcement, bounded out-of-order skipped keys, duplicate member key rejection, and safe self-exit validation. |
| Group Authorization & Extension Signatures | `src/modules/group/group.ts` | 387 | Extension votes stored approval strings without checking voter Ed25519 signatures, and incoming `group_sync` payloads lacked epoch/admin checks. | High | Fixed | Added `verifyGroupExtensionApprovals`, wired `checkGroupExtensionThresholdMet` through it, and added `validateIncomingGroupSync` checking monotonic epochs, invite privileges, and admin rights. |
| Handshake Key & Recovery Binding | `src/modules/connection/invitation.ts` | 150 | Creator ACK identity checks lacked commitment-key enforcement and self-join / weak recovery secret length guards. | High | Fixed | Enforced 32-byte key lengths, blocked self-join/self-recovery, verified `creatorSignPubB64`/`creatorDhPubB64` against the original commitment, enforced 32-byte `recoverySecretB64`, and wiped buffers. |
| Unverified Time Anchor & Skew Poisoning | `src/modules/expiration/expiration.ts` | 25 | Relay server timestamps were accepted unsigned and initialized `maxObservedTimestamp = Math.max(serverTimestamp, Date.now())`, allowing local clock skew manipulation. | High | Fixed | Added `verifySignedRelayTime` Ed25519 signature checks and anchored `maxObservedTimestamp` solely to verified server time. |
| Unauthenticated Invitation ACK Endpoint | `server.ts` | 509 | `GET /api/invitations/:inviteId/ack/:joinNonce` returned handshake ACK payloads without authenticating the requester, and creator ACKs were not owner-bound. | High | Fixed | Disabled unauthenticated `GET` access (`401`), added signed `POST /api/invitations/:inviteId/ack/:joinNonce/poll` verifying joiner identity (`403` on mismatch), and bound `POST /ack` to commitment owner keys. |
| Control Request Replay, Expired Envelopes & Flood Exposure | `server.ts` | 104 | Signed HTTP relay control requests lacked single-use replay rejection, per-IP/WebSocket rate limits, and expired-envelope filtering on ingress. | High | Fixed | Added timestamp freshness checks (±5 min), single-use `seenControlDigests` replay tracking with nonces, `expiresAt > Date.now()` ingress validation, tiered IP HTTP limits, and 120 frames/10s WebSocket limits. |
| Missing HTTP Security Headers | `server.ts`, `index.html` | 269 | Relay HTTP responses exposed `X-Powered-By` and lacked hardened cache, frame, referrer, and content-type headers. | Medium | Fixed | Disabled `X-Powered-By` and applied `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `no-store` on `/api/*`, and production CSP/frame headers. |
| Unsanitized Media, Avatars & File Downloads | `src/modules/security/sanitize.ts` | 48 | Incoming avatars, attachments, and `<a href="data:...">` downloads allowed remote URLs, executable SVG/HTML payloads, and deceptive bidi filenames. | High | Fixed | Enforced strict base64 image/media MIME allowlists rejecting remote URLs and SVGs, neutralized RTLO/path characters in filenames, and routed downloads through safe non-executable `Blob` URLs (`safeDownloadDataUrl`). |
| Wire Event Authorization & Spoofing | `src/App.tsx` | 420 | Incoming `message_reaction`, `profile_sync`, `rel_extend_proposal`, and `group_sync` events did not strictly bind actor fields to authenticated sender keys or verify relay time signatures. | High | Fixed | Enforced sender identity binding, sanitized incoming profiles/attachments/text, routed `group_sync` through `validateIncomingGroupSync`, verified relay time signatures, and throttled recovery attempts. |
| Vault Passphrase Policy & Unlock Throttling | `src/modules/storage/vault.ts` | 106 | Vault locks lacked minimum passphrase enforcement and failed-attempt exponential backoff. | Medium | Fixed | Enforced an 8-character minimum passphrase and exponential cooldown after 3 consecutive failed unlock attempts. |
| Android Backup, Cleartext & WebView Exposure | `scripts/patch-native-builds.mjs` | 45 | Android Capacitor native config needed explicit cleartext blocking, backup exclusion, R8 shrinking, and hardened WebView file-access/debugging flags. | High | Fixed | Enforced `allowBackup="false"`, `cleartextTrafficPermitted="false"`, network security/data extraction configs, R8 minification, `FLAG_SECURE`, and hardened `MainActivity` WebView settings. |
| iOS Backup, Privacy Manifest & Screen-Capture Curtain | `scripts/patch-native-builds.mjs` | 190 | iOS builds lacked programmatic `isExcludedFromBackup`, `PrivacyInfo.xcprivacy`, ATS/file-sharing lockdowns, and native capture-detection overlay hooks. | Medium | Fixed | Added iOS `Info.plist` lockdowns, `PrivacyInfo.xcprivacy`, backup exclusion for app storage paths, and app-switcher/screen-capture blur curtains bridging to JS. |
| Unpinned CI Actions & Lockfile Sync Drift | `.github/workflows/*.yml`, `package-lock.json` | 1 | Workflows used mutable action tags without audit/SBOM steps, and `package-lock.json` had stale `esbuild` entries that broke `npm ci`. | Medium | Fixed | Pinned all 8 GitHub Actions to commit SHAs, added `npm audit --omit=dev --audit-level=high`, attached CycloneDX SBOM + SHA-256 sums, and resynced `package-lock.json` cleanly for `npm ci --legacy-peer-deps`. |

### Safeguards Verified
| Area | File | How It's Protected |
|---|---|---|
| Local Vault Key Wrapping | `src/modules/storage/vault.ts` | Uses passphrase scrypt+AEAD or a non-extractable AES-GCM `CryptoKey` in IndexedDB (`version: 2`), failing closed rather than writing `deviceKeyB64` in `localStorage`. |
| End-to-End 1:1 Encryption | `src/modules/crypto/ratchet.ts` | Custom X25519 + HKDF-SHA256 + XChaCha20-Poly1305 Double Ratchet with immediate 2-step `DHRatchet` rotation, self-key reflection checks, and replay guards (not wire-compatible with `libsignal`). |
| Group Messaging Chains | `src/modules/group/group.ts` | Per-sender forward-ratcheted HKDF chains, monotonic sequence anti-replay, and epoch rotation on membership edits (custom protocol, not MLS RFC 9420 TreeKEM). |
| Zero-Plaintext Relay | `server.ts` | Holds ephemeral ciphertext envelopes in memory only, rejects expired submissions, binds ACKs to verified owners/joiners, and deletes queued copies immediately on verified ACK. |

## PoC Verification

### Local Vault Zero-Plaintext-Key Persistence & Legacy Migration

#### Summary
| Field | Value |
|---|---|
| Issue Type | Plaintext Device Key Fallback in Browser Storage |
| Impact | High |
| Affected File | `src/modules/storage/vault.ts:275-345` |
| Test Scenario | Save un-passphrased vault without IndexedDB/WebCrypto (must reject); save with mocked IndexedDB + non-extractable `CryptoKey` (`version: 2`, no `deviceKeyB64`); load legacy v1 vault with `deviceKeyB64` (must auto-migrate and strip `deviceKeyB64`). |

#### How It Was Fixed
Removed `saveVaultToBrowser`/`loadVaultFromBrowser`, made `sealVaultToBrowserAsync` fail closed if secure WebCrypto/IndexedDB key wrapping is unavailable without a passphrase, and added legacy v1 record re-sealing inside `loadVaultFromBrowserAsync`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | `sealVaultToBrowserAsync(state)` runs without IndexedDB or passphrase (`vault.ts:285`) | Throws keystore error; `localStorage` remains empty |
| 2 | `sealVaultToBrowserAsync(state)` runs with IndexedDB + non-extractable `CryptoKey` (`vault.ts:289-325`) | Stores `version: 2` record with `wrappedKeyB64`; `deviceKeyB64` is `undefined` |
| 3 | `loadVaultFromBrowserAsync()` reads legacy v1 record containing `deviceKeyB64` (`vault.ts:335-342`) | Decrypts once and immediately rewrites `localStorage` as `version: 2` without `deviceKeyB64` |

#### Conclusion
**Fix Verified** - Confirmed by Test #16 in `tests/nova.test.ts`.

### Double Ratchet Immediate DH Rotation & Key Reflection Defense

#### Summary
| Field | Value |
|---|---|
| Issue Type | Delayed Ephemeral DH Key Rotation & Reflected Key Header |
| Impact | High |
| Affected File | `src/modules/crypto/ratchet.ts:238-368` |
| Test Scenario | Decrypt tampered packet (must not rotate state), decrypt valid peer packet (must rotate `dhSelfPubB64` immediately), then inject header reflecting `state.dhSelfPubB64`. |

#### How It Was Fixed
Moved Step 2 of `DHRatchet` (generating fresh `dhSelf` and wiping old `dhSelfPriv`) directly into `ratchetDecrypt` strictly after `decryptAead` succeeds, and added an explicit guard rejecting reflected `header.dhPubB64 === state.dhSelfPubB64`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Tampered packet fails `decryptAead` at `ratchet.ts:334` | Throws prior to state rotation |
| 2 | Valid peer turn-change packet succeeds AEAD check | Immediately generates fresh `dhSelf`, derives new sending chain, wipes old `dhSelfPriv` |
| 3 | Reflected `dhPubB64 === state.dhSelfPubB64` reaches `ratchet.ts:238` | Rejected immediately with reflection error |

#### Conclusion
**Fix Verified** - Confirmed by Test #14 in `tests/nova.test.ts`.

### Intra-Epoch Group Forward Secrecy & Monotonic Replay Blocking

#### Summary
| Field | Value |
|---|---|
| Issue Type | Static Epoch Key Derivation & Sequence Replay |
| Impact | High |
| Affected File | `src/modules/group/group.ts:152-415` |
| Test Scenario | Encrypt two messages (`g1`, `g2`), deliver `g2` out of order before `g1`, then replay `seq=1` signed with a fresh `messageId`. Also validate self-exit `epoch_rotate` and duplicate member injection. |

#### How It Was Fixed
Added per-member forward-ratcheted `senderChainKeys`, highest-consumed `senderSeqs`, bounded `skippedSenderKeys`, and duplicate/malformed member checks inside `validateIncomingGroupSync`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | `encryptGroupMessage` advances Alice's chain key per message | Previous chain key overwritten; `senderChainKeys` changes |
| 2 | Out-of-order `g2` caches `g1` key in `skippedSenderKeys`, then `g1` consumes & deletes it | Both decrypt cleanly |
| 3 | Replayed `seq=1` with new `messageId` hits `packet.seq <= currentSenderSeq` (`group.ts:384`) | Rejected as monotonic sequence replay |

#### Conclusion
**Fix Verified** - Confirmed by Test #15 in `tests/nova.test.ts`.

### Unauthenticated Invitation ACK, Replay, and Expired Envelope Blocking

#### Summary
| Field | Value |
|---|---|
| Issue Type | Missing Caller Authentication, Replay Protection & Expired Submission |
| Impact | High |
| Affected File | `server.ts:509-585` |
| Test Scenario | Unauthenticated `GET .../ack/:joinNonce`, cross-identity `POST .../ack/:joinNonce/poll`, replayed signed poll/purge, and expired envelopes (`expiresAt <= Date.now()`). |

#### How It Was Fixed
Blocked legacy `GET` (`401`), authenticated `POST .../ack/:joinNonce/poll` against stored joiner keys (`403` on mismatch), tracked single-use nonces/digests (`401`), and rejected expired envelopes (`400`/WS error).

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Legacy `GET .../ack/:joinNonce` (`server.ts:509`) | Returns `401` |
| 2 | Signed `POST` poll mismatch / replay (`server.ts:524-546`) | Returns `403` / `401` |
| 3 | Envelope with `expiresAt <= Date.now()` on `/api/relay/send` or WS | Rejected (`400` / WS `error`) |

#### Conclusion
**Fix Verified** - Confirmed by Tests #13 and #17 in `tests/nova.test.ts`.
