# OpenVault

OpenVault is a native Swift 6.2 client for self-hosted [Vaultwarden](https://github.com/dani-garcia/vaultwarden) and Bitwarden-compatible servers across macOS, iOS, and iPadOS. It implements the Bitwarden client protocol directly without embedding the Bitwarden SDK and is independent of Bitwarden, Inc.

## Highlights

- **Full Protocol Support**: PBKDF2-HMAC-SHA256 and RFC 9106 Argon2id accounts, multi-account sessions, organizations and collections (RSA-2048 OAEP key hierarchy), per-item cipher keys, file attachments, Bitwarden Send (text and streaming encrypted file uploads), SignalR WebSocket push with lightweight `/api/accounts/revision-date` polling, and WebAuthn Level 3 passkeys (`BE`/`BS` backup flags, ES256/EdDSA/RS256).
- **Summary-First, Just-In-Time Decryption**: Vault lists and search operate exclusively on lightweight `CipherSummary` metadata; passwords, notes, TOTP seeds, and private keys are decrypted strictly on demand.
- **Process-Isolated macOS Core (`OpenVaultCore.xpc`)**: On macOS, key material (`~Copyable` zeroing buffers in `VaultKeyring`), SQLCipher storage, sync, and `SSHAgentCore` (with `LOCAL_PEERTOKEN` `audit_token_t` peer authentication) run inside an embedded XPC service. Locking tears down the XPC instance so macOS reclaims its memory pages directly.
- **Blind-Indexed O(1) AutoFill**: Synced credentials and passkeys are indexed with HKDF-scoped truncated HMAC-SHA256 blind tokens so the read-only AutoFill extension discovers credentials and checks `excludeCredentials` in O(1) across arbitrarily large vaults while staying well under the 120 MB extension memory budget.
- **Dual Export Profiles**: The architecture is always built complete; signing differences are isolated to the outer composition root via `--profile local` (no Apple Developer account required) and `--profile signed` (Apple Developer Team ID unlocking Data Protection Keychain and macOS/iOS system AutoFill & Passkeys).

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full module graph and security invariants.

## Build & Test

### Run the Full Swift Testing Suite

```sh
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
swift test
```

### Generate Xcode Project & Build

**Local profile (no Apple Developer account required):**

```sh
xcodegen generate --spec Config/profile.local.yml --project .
xcodebuild -project OpenVault.xcodeproj -scheme OpenVault -configuration Release \
  -destination 'platform=macOS' -derivedDataPath build/mac build
```

**Signed profile (Apple Developer Team ID — enables Data Protection Keychain and system AutoFill on macOS & iOS):**

```sh
OPENVAULT_DEVELOPMENT_TEAM=<YOUR_TEAM_ID> \
  xcodegen generate --spec Config/profile.signed.yml --project .
xcodebuild -project OpenVault.xcodeproj -scheme OpenVault -configuration Release \
  -destination 'platform=macOS' -derivedDataPath build/mac build
```

### Export Verified macOS & iOS Builds

You can place local defaults in a gitignored `.openvault.signing.local` file at the repository root (`OPENVAULT_DEVELOPMENT_TEAM=...`, optional `OPENVAULT_BUNDLE_ID=...`, `OPENVAULT_SIGN_IDENTITY=...`, and optional manual provisioning profile specifiers `OPENVAULT_MACOS_APP_PROFILE`, `OPENVAULT_MACOS_AUTOFILL_PROFILE`, `OPENVAULT_MACOS_CORE_PROFILE`, `OPENVAULT_IOS_APP_PROFILE`, `OPENVAULT_IOS_AUTOFILL_PROFILE`) so signed build commands work with either Automatic or Manual provisioning without repeating flags.

```sh
# Local unsigned / ad-hoc macOS archive (runs swift test gate automatically)
./Scripts/export-macos.sh --profile local

# Local self-signed macOS archive reusing your local signing keychain
./Scripts/export-macos.sh --profile local --self-signed

# Signed macOS archive with optional install to /Applications and notarization
./Scripts/export-macos.sh --profile signed --team <YOUR_TEAM_ID> --install
./Scripts/export-macos.sh --profile signed --team <YOUR_TEAM_ID> --notarize-profile <PROFILE>

# Build signed iOS/iPadOS app (including AutoFill extension) and install to a connected device
./Scripts/build-ios.sh --profile signed --team <YOUR_TEAM_ID> --install

# Build unsigned iOS Simulator app
./Scripts/build-ios.sh --profile local --destination simulator
```

### Local Vaultwarden Integration Tests

```sh
./Scripts/test-integration.sh
```

### Dual-Platform UI Automation & Screenshot Regression

```sh
# Run macOS offscreen Light/Dark captures + behavioral checks and iPhone/iPad XCUITests
./Scripts/test-ui-regression.sh

# Preserve exported PNG boards for visual review
./Scripts/test-ui-regression.sh --output-dir build/ui-review
```

## License

[MIT](LICENSE). The bundled EFF passphrase wordlist has [separate attribution](Sources/VaultGenerators/Resources/README.md).
