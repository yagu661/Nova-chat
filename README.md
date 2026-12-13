# NOVA Chat

Privacy-first, end-to-end encrypted human-to-human messaging with user-controlled Ed25519/X25519 identities, forward-secret Double Ratchet sessions, epoch-ratcheted group encryption, mutual expiration controls, and a temporary ciphertext-only relay.

## Security Architecture Summary
- **Identity & Local Vault**: Every installation generates fresh Ed25519 (signing) and X25519 (Diffie-Hellman) keys locally using OS CSPRNG. Private keys never leave your device. Optional `.novakey` backups are encrypted with `scrypt` + `XChaCha20-Poly1305` and contain identity material only—never chat history.
- **Authenticated Connections**: Invitations use 256-bit CSPRNG secrets (`nova-inv-...`) bound as a PSK into dual X25519 + Ed25519 + HMAC key confirmation handshakes.
- **Forward-Secret Messaging & Groups**: 1:1 conversations use a Double Ratchet (`XChaCha20-Poly1305` + `HKDF-SHA256`) with replay/out-of-order protection. Group chats rotate a 256-bit epoch secret across remaining members on every membership change.
- **Temporary Ciphertext Relay**: Express + WebSocket relay authenticates peers via Ed25519 challenge-response, stores only opaque ciphertext envelopes with TTL expiration, and deletes queued copies upon authenticated delivery receipts. The relay observes routing metadata (public keys, timestamps, ciphertext size) and discloses this transparently.
- **Expiration & Mutual Extension**: Synchronized UTC timestamps defend against local clock rollbacks. Extending an expiring 1:1 relationship requires Ed25519 co-signatures from both participants.

## Local Setup & Development

```bash
npm install
npm run lint
npm test
npm run dev
```

The development server runs on `http://localhost:3000` (Express API + WebSocket `/ws` + Vite frontend).

## GitHub Repository & Release Setup

Google AI Studio does not hold your personal GitHub credentials, so connect this project to your GitHub repository with:

```bash
git init
git add .
git commit -m "chore: initial NOVA Chat release setup"
git branch -M main
git remote add origin https://github.com/<your-username>/<your-repo>.git
git push -u origin main
```

### Required GitHub Actions Secrets

Configure these under **GitHub Repository → Settings → Secrets and variables → Actions**:

#### Android Signed Release APK (`android-build.yml`)
| Secret | Description |
| --- | --- |
| `ANDROID_KEYSTORE_BASE64` | Base64-encoded `.jks` / `.keystore` signing file (`base64 -w0 release.keystore`) |
| `ANDROID_KEYSTORE_PASSWORD` | Keystore password |
| `ANDROID_KEY_ALIAS` | Key alias inside the keystore |
| `ANDROID_KEY_PASSWORD` | Key password |

> Debug APKs build automatically without signing secrets for testing. Production releases require all four Android signing secrets so an installable, properly signed APK is published.

#### iOS Archive, Signed IPA & TestFlight (`ios-build.yml`)
Apple requires valid code signing and provisioning to produce an installable `.ipa`:

| Secret | Description |
| --- | --- |
| `APPLE_CERTIFICATE_P12_BASE64` | Base64-encoded Apple Distribution `.p12` certificate |
| `APPLE_CERTIFICATE_PASSWORD` | Password for the `.p12` certificate |
| `APPLE_PROVISIONING_PROFILE_BASE64` | Base64-encoded `.mobileprovision` profile (App Store / Ad Hoc) |
| `APPLE_TEAM_ID` | 10-character Apple Developer Team ID |
| `APPLE_EXPORT_METHOD` | Optional: `app-store-connect`, `ad-hoc`, or `release-testing` (defaults to `app-store-connect`) |
| `APP_STORE_CONNECT_API_KEY_ID` | Optional (for TestFlight upload): App Store Connect API Key ID |
| `APP_STORE_CONNECT_ISSUER_ID` | Optional (for TestFlight upload): App Store Connect Issuer ID |
| `APP_STORE_CONNECT_API_KEY_BASE64` | Optional (for TestFlight upload): Base64-encoded `.p8` key |

### Native Screenshot Protection Setup
In the generated Capacitor native projects (`android/` and `ios/`), `android-build.yml` injects `WindowManager.LayoutParams.FLAG_SECURE` into Android `MainActivity.java` for release/debug builds. On iOS, native screenshot blocking is not universally permitted by Apple; the web/Capacitor layer uses `userDidTakeScreenshotNotification` / `UIScreen.isCaptured` detection patterns and focus-loss privacy curtains.

## Semantic Versioning & Publishing Releases

Trigger automated tests, Android APK + signed release builds, iOS macOS archive/IPA builds, and GitHub Release publishing by pushing a semantic version tag (`v1.0.0`, `v1.0.1`, `v1.1.0`, `v2.0.0`):

```bash
git tag v1.0.0
git push origin v1.0.0
```

Once `release.yml` succeeds, open **GitHub → Repository → Releases → Latest Release → Assets** to download the signed Android APK, debug APK, build manifest/checksums, and signed iOS IPA (when Apple signing secrets are configured).
