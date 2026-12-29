# OpenVault

OpenVault is a native Swift 6.2 personal client for self-hosted [Vaultwarden](https://github.com/dani-garcia/vaultwarden) servers across **macOS 26.0**, **iOS 26.0**, and **iPadOS 26.0**. It implements the Bitwarden E2EE client protocol directly without embedding the Bitwarden SDK and relies on a single external SwiftPM dependency ([GRDB.swift](https://github.com/groue/GRDB.swift) over Apple's system `libsqlite3`).

## Architecture & Capabilities

- **4-library clean topology (9 SwiftPM targets).** `CArgon2` (vendored upstream reference C) -> `VaultBase` (strictly zero-I/O crypto, FIDO2, generators, generic Bitwarden payload DTOs, `VaultItemIndex`) -> `VaultCore` (3-table GRDB `VaultDatabase` with `local_rev` cross-process invalidation, shared Data Protection `KeychainStore`, `VaultCrypto`, single-origin `ServerEnvironment` with Homelab custom HTTP headers, redirect-blocking incrementally-capped `HTTPTransport`, consolidated `BitwardenAPIClient`, unified `VaultEngine` serving `.app` and `.autoFill` modes) -> `VaultSSHAgent` (macOS-only pure CryptoKit) & `VaultUI` (OS 26 DesignSystem + Store-First `VaultStore` with pure `VaultQuery` + single shared `Localizable.xcstrings`).
- **Single personal account · unified `VaultEngine` with 3-table GRDB storage.** Single monotonic `epoch` and cancellation-aware FIFO serial barrier prevent sync-vs-CRUD clobbering. Pre-sync `/api/accounts/revision-date` short-circuits unchanged full syncs. Shared App Group SQLite (`openvault.sqlite3`, `0o600`, `journal_mode=DELETE`, `synchronous=FULL`, `busyMode = .timeout(5.0)`) closes deterministically on iOS background and `protectedDataWillBecomeUnavailable` to eliminate `0xdead10cc`.
- **Direct-network AutoFill (`OpenVaultAutoFill.appex`).** Runs unified `VaultEngine(mode: .autoFill)` for password, passkey, and TOTP fill plus iOS password save against Vaultwarden REST API, updating GRDB `ciphers` + `local_rev` atomically so host apps pick up new credentials immediately on foreground return.
- **Pure CryptoKit in-process macOS SSH Agent (`VaultSSHAgent`).** Served directly from menu-bar-resident `OpenVault.app` at `~/.openvault/agent.sock` supporting Ed25519 and ECDSA (P-256 / P-384 / P-521), public-key indexing without decrypting private keys, zeroized `SecretBox` private-key PEM parsing, `LOCAL_PEERTOKEN` peer checks, and cancellation-aware Touch ID presence + ephemeral Keychain biometric unwrap when locked.
- **Store-First OS 26 SwiftUI (`VaultUI`).** Single `@MainActor @Observable VaultStore` driven by `VaultEngine`'s event stream owns session phase, projections, O(1) lookup caches, pure `VaultQuery` filtering, CRUD, unified Copy+Toast, error reporting, Master Password Reprompt, and a single shared localization catalog (`Bundle.vaultUI`) across macOS, iOS, iPadOS, and AutoFill.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full system architecture.

## Build & Test

### Prerequisites

- macOS 26.0+ with Xcode 26+ (Swift 6.2)
- `xcodegen` (`brew install xcodegen`)
- An Apple Developer Team ID for signed macOS/iOS builds (Data Protection Keychain, App Groups, and system AutoFill/Passkeys)

### Run the Full Swift Testing Suite

```sh
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
swift test
```

### Verify Static Security Boundaries

```sh
./Scripts/verify-security-boundaries.sh
```

To inspect a built macOS `.app` bundle's live signed entitlements and embedded `OpenVaultAutoFill.appex`:

```sh
./Scripts/verify-security-boundaries.sh --app /path/to/OpenVault.app
```

### Generate the Unified Xcode Project

OpenVault uses a single XcodeGen specification (`project.yml`) targeting iOS 26.0 and macOS 26.0:

```sh
OPENVAULT_DEVELOPMENT_TEAM=<YOUR_TEAM_ID> xcodegen generate
```

### Build & Install macOS / iOS Apps

```sh
# macOS signed build + security boundary check + install into /Applications
./Scripts/build.sh macos --install

# iOS / iPadOS signed device build + install onto connected iPhone/iPad
./Scripts/build.sh ios --install
./Scripts/build.sh ios --simulator
```

### Repeatable iOS Simulator UI Tests

With Xcode, XcodeGen, `jq`, and an installed iOS simulator runtime:

```sh
./Scripts/test-simulator.sh
```

This runs XCUITest against a simulator-only fixture app that uses the production SwiftUI workspace, vault engine, and encrypted SQLite storage. It verifies editing and reopening after relaunch, moving an item to Trash, and restoring it with an Undo banner that leaves the navigation controls usable. The fixture uses synthetic data, an in-memory Keychain, and intercepted API responses. It does not need signing credentials or contact Vaultwarden, and does not exercise system AutoFill.

The script creates and deletes its own simulator. To choose another device or runtime, pass the identifiers from `xcrun simctl list devicetypes` and `xcrun simctl list runtimes`. Set `OPENVAULT_SIM_LANDSCAPE=1` with an iPad device type to verify the workflow in landscape:

```sh
OPENVAULT_SIM_LANDSCAPE=1 ./Scripts/test-simulator.sh com.apple.CoreSimulator.SimDeviceType.iPad-Pro-13-inch-M5-12GB
```

For a native narrow window, run this on an iPad simulator (verified on iPadOS 27.2):

```sh
OPENVAULT_SIM_NARROW_WINDOW=1 ./Scripts/test-simulator.sh com.apple.CoreSimulator.SimDeviceType.iPad-Pro-13-inch-M5-12GB
```

This mode enables Windowed Apps on the disposable simulator, rotates the display, and drags the system resize handle. It asserts the app window is at most 430 points wide and runs the same edit and Undo workflow. This checks a single native window, not two apps tiled side by side.

To retain the test report and screenshots, set `OPENVAULT_SIM_RESULT` to a new `.xcresult` path before running.

### System AutoFill Acceptance

Use the separate **OpenVault AutoFill Lab** app on an unlocked, developer-enabled iPhone or iPad. The lab builds the production app and extension under new identities; it does not install over OpenVault or use its App Group or keychain. The simulator fixture does not exercise this flow.

Install Apple Development provisioning profiles for the test device. Set `OPENVAULT_DEVELOPMENT_TEAM` and the following profile names or UUIDs:

| Variable | App ID suffix |
| --- | --- |
| `OPENVAULT_LAB_APP_PROFILE` | `dev.moooyo.openvault.autofill-lab` |
| `OPENVAULT_LAB_EXTENSION_PROFILE` | `dev.moooyo.openvault.autofill-lab.autofill` |
| `OPENVAULT_LAB_RUNNER_PROFILE` | `dev.moooyo.openvault.autofill-lab.uitests.xctrunner` |

The app and extension profiles must allow `group.dev.moooyo.openvault.autofill-lab` and the team-prefixed keychain group `dev.moooyo.openvault.autofill-lab.shared`. Enable AutoFill Credential Provider on both the app and extension App IDs. The runner needs neither shared group. The script checks the signed bundles before deploying. It does not create App IDs or profiles.

1. Run `./Scripts/test-system-autofill.sh prepare "$DEVICE_UDID"`. Sign in to the lab app with a disposable Vaultwarden account, enable biometric unlock there, and enable **OpenVault AutoFill Lab** in **Settings → General → AutoFill & Passwords**. Leave the production provider and app as they are.
2. Serve [the test form](Tests/SystemAutoFill/form.html) on the trusted LAN-only host `openvault-lab.zshrc.dev`. Seed a synthetic login named `OpenVault Lab Login` with an exact URI match for that form and the fixture username and password defined in the HTML. Do not use real credentials; the expected fixture values are part of the static form.
3. Set `OPENVAULT_AUTOFILL_FORM_URL` to that HTTPS form URL and run `./Scripts/test-system-autofill.sh test "$DEVICE_UDID"`. XCTest opens the form, checks it starts empty, and focuses the password field. Use the system picker to choose the lab provider and item; complete Face ID when prompted. Do not type the fixture values. The test only passes the fill step if the form detects that both expected values arrived. For the cancellation step, open the picker again, cancel it, and tap **Verify locally**. Both fields must stay empty.
4. Disable the lab provider, uninstall only the lab app and its test runner, and retire the disposable backend when finished. Safari does not submit the form or send credential values back to the server.

### Local Vaultwarden Integration Tests

```sh
./Scripts/test-integration.sh
./Scripts/test-integration.sh --ssh-host test-env
```

## License

[MIT](LICENSE). The bundled EFF passphrase wordlist has [separate attribution](Sources/VaultBase/Resources/README.md), and `Sources/CArgon2` vendors unmodified upstream [phc-winner-argon2](https://github.com/P-H-C/phc-winner-argon2) (`20190702`, CC0 / Apache-2.0).
