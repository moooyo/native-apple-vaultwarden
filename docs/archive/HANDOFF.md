# OpenVault v2 Signing & Device Installation Handoff

Date: 2026-12-09
Baseline commit before handoff: `54ce082` (`main`)

## Completed Changes

- **Dual-profile signing expansion (`fc26793`)**: Parameterized `OpenVaultAppGroupID`, `OpenVaultKeychainAccessGroup`, `OpenVaultKeychainService`, and `OpenVaultXPCServiceName` via `Info.plist` and `OPENVAULT_BUNDLE_ID` across all 5 macOS/iOS targets.
- **Build & device-install scripts (`54ce082`)**:
  - Updated `Scripts/export-macos.sh` to read gitignored `.openvault.signing.local` defaults, enable `-allowProvisioningUpdates` for automatic signed builds (with `--no-provisioning-updates` opt-out), and support `--install` to `/Applications`.
  - Added `Scripts/build-ios.sh` supporting `signed` / `local` profiles, `device` / `simulator` destinations, signature verification, and `xcrun devicectl` physical device installation.
  - Added `.openvault.signing.local` and Apple signing file extensions (`*.cer`, `*.p12`, `*.mobileprovision`, `*.provisionprofile`, `*.certSigningRequest`) to `.gitignore`.
  - Removed an unused legacy `keychainService` constant in `App/iOS/App/IOSCompositionRoot.swift`.
- **Local workstation signing setup (machine-local, not committed)**:
  - Imported Xcode-bundled Apple WWDR G3 intermediate certificate (`AppleWWDRCA-2030.cer`) into `login.keychain-db`.
  - Generated local RSA-2048 key + CSR and imported the team-signed `Apple Development` certificate into `login.keychain-db`; verified live `codesign --verify --strict`.
  - Cleaned invalid/mismatched certificates from `login.keychain-db` and created local `.openvault.signing.local`.

## Verified Results

- `DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer swift test`: all 16 Swift Testing targets passed (0 failures).
- `./Scripts/build-ios.sh --profile local --destination simulator --skip-tests`: succeeded and verified embedded `OpenVaultAutoFill.appex`.
- Live `codesign --force --sign` + `codesign --verify --strict` with the local `Apple Development` identity: passed.
- `./Scripts/export-macos.sh --profile signed --skip-tests`: project generation and `.openvault.signing.local` loading succeeded; failed as expected at provisioning profile lookup because the linked Apple Developer team is an Individual account where only the Account Holder can access `Certificates, Identifiers & Profiles`.

## Remaining Work & Blockers

- **Blocker for full `signed` builds (system AutoFill & Passkeys)**: The team's Apple Developer account is an Individual membership, so non-holder members cannot access `Certificates, Identifiers & Profiles` in the portal or auto-provision profiles in Xcode.
- **Unblocked path A (macOS immediate install without AutoFill)**: Build and install the `local` macOS app directly to `/Applications/OpenVault.app` (zero provisioning profiles required).
- **Unblocked path B (iOS standalone without AutoFill)**: Add a standalone iOS build profile (omitting `OpenVaultAutoFill-iOS`, `com.apple.security.application-groups`, and explicit shared `keychain-access-groups` in `DataProtectionKeychainItemStore` when `accessGroup` is empty) so it can install onto physical iOS devices using either a single wildcard `.mobileprovision` from the Account Holder (1-year validity) or a free Personal Team (7-day renewal).
- **Full path C (with system AutoFill & Passkeys)**: Obtain explicit App IDs, App Group, and manual development provisioning profiles from the Account Holder (2 iOS `.mobileprovision` files for iPhone-only AutoFill, or +3 macOS `.provisionprofile` files for dual-platform AutoFill), install them locally, and build with `--no-provisioning-updates`.
- **Pending runtime verification**: Physical Touch ID cross-XPC `LAContext.externalizedContext` verification on macOS and on-device Face ID / AutoFill verification on iOS once installed.

## How to Continue Next Session

1. Pull latest `main` and check installed identities / profiles:
   ```sh
   git pull --ff-only
   security find-identity -v -p codesigning
   ```
2. To install the macOS `local` app immediately (no provisioning profile needed):
   ```sh
   ./Scripts/export-macos.sh --profile local --install --skip-tests
   ```
3. To build a full `signed` macOS or iOS app once manual provisioning profiles are installed (or portal access is available):
   ```sh
   ./Scripts/export-macos.sh --profile signed --no-provisioning-updates --install
   ./Scripts/build-ios.sh --profile signed --no-provisioning-updates --install
   ```
4. If proceeding without AutoFill on iOS first, update `Sources/VaultSecurityBridge/KeychainBackend.swift` (`baseQuery` omitting `kSecAttrAccessGroup` when `accessGroup.isEmpty`) and add a standalone iOS target/profile without `OpenVaultAutoFill-iOS` and App Groups, then run `swift test` and install via `Scripts/build-ios.sh`.
