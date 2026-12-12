# macOS XPC Trust Boundary Redesign (Option A)

Status: Approved Design
Decision: **Option A — Zero-Keychain, Zero-App-Group macOS UI process (`OpenVaultCore.xpc` owns all Touch ID & Secure Enclave operations)**
Scope: `VaultProtocol`, `VaultCoreAPI`, `VaultStorage`, `VaultSecurityBridge`, `VaultCore`, `VaultViewModels`, `VaultSharedUI`, `App/macOS`, `App/iOS`, `Config/`, `Scripts/`

---

## 1. Context & Threat Model

On macOS, `OpenVault.app` hosts the high-attack-surface presentation layer (SwiftUI/AppKit rendering, website icon decoding, file pickers, clipboard, Accessibility tree, menu bar popover) and remains resident after the vault locks.

Today, the `signed` macOS trust boundary has four structural holes:
1. **Shared data & keychain entitlements**: `OpenVault.app` holds the exact same `com.apple.security.application-groups` and `keychain-access-groups` as `OpenVaultCore.xpc`, giving the UI process direct access to `openvault.sqlite`, the non-biometry-gated SQLCipher database key, and OAuth refresh tokens.
2. **Raw `UserKey` inside the UI process**: `MacBiometricAuth.unwrapSignedBiometricUserKey` decrypts the 64-byte `UserKey` inside `OpenVault.app` and transmits it over XPC to `unlockWithPreverifiedBiometricUserKey`, which installs it without independent verification.
3. **Unredacted `PlaintextCipher` over XPC**: `cipherDetail` returns every decrypted field (passwords, TOTP seeds, CVVs, SSNs, SSH private keys, WebAuthn PKCS#8 passkey private keys, password history) into the long-lived UI heap, bypassing `viewPassword == false` at the core API boundary. `importVault` similarly returns `[PlaintextCipher]` in `TransferImportResultWireDTO`.
4. **Lock-time lifecycle thrash**: `XPCVaultCoreClient.lockAll()` exits `OpenVaultCore.xpc`, `AppSessionViewModel.lockAll()` immediately calls `refreshAccounts()` (respawning the XPC service), and the respawned process resets `sshAgentEnabled = false`, breaking locked-vault SSH approval.

### Security Invariants (Target State)

1. **Static isolation**: A compromised `OpenVault.app` cannot read `openvault.sqlite`, cannot access the SQLCipher passphrase or OAuth refresh tokens, and cannot make outbound network connections (`com.apple.security.network.client` remains absent).
2. **Zero key material in UI address space**: `UserKey`, organization keys, per-item keys, SSH private keys, and passkey private keys never enter `OpenVault.app` memory.
3. **Core-enforced least-privilege disclosure**: `OpenVault.app` receives redacted projections for viewing and editing; sensitive fields cross XPC only one field at a time upon explicit user action, with `viewPassword` and `reprompt` strictly enforced inside `OpenVaultCore.xpc`.
4. **Physical memory reclamation on lock**: Locking the final unlocked account terminates `OpenVaultCore.xpc` so the kernel reclaims all anonymous heap pages; UI state updates never respawn it unnecessarily, and locked-vault SSH listening (when enabled) runs in a fresh clean PID with an empty `VaultKeyring`.

---

## 2. Architecture Decision: Option A over Option B

Two biometric designs were evaluated:
- **Option A (Selected)**: Remove `keychain-access-groups` entirely from `OpenVault.app`. `OpenVaultCore.xpc` owns `LAContext` evaluation (standard macOS system Touch ID dialog via `coreauthd`) and Secure Enclave unwrapping inside the core process.
- **Option B (Rejected)**: Keep embedded `LAAuthenticationView` in `OpenVault.app` via a 2-of-2 split-key envelope (`S_ui` in a dedicated `.ui-auth` Keychain Access Group + `S_core` in Core).

### Rationale for Option A
- **Prevents silent post-lock unlock replay**: Under Option B, a compromised UI that observes a single Touch ID unlock captures `S_ui` and can silently replay `unlockWithBiometricShare` after the vault locks without another physical Touch ID gesture. Under Option A, `OpenVault.app` never sees any unlock credential; every post-lock biometric unlock requires a fresh physical `coreauthd` Touch ID verification.
- **Single cross-platform biometric protocol**: macOS `signed`, macOS AutoFill, and iOS all use one AAD-authenticated Secure Enclave envelope format instead of maintaining a macOS-only split-key state machine and three separate persisted states.
- **Eliminates `LAAuthenticationView` fragility**: Removes `-1007` / `invalidDimensions` fallback paths, fixed `64×64` AppKit frame workarounds, and layout-turn timing hacks.
- **Minimal signing & provisioning surface**: Remains at **3 App IDs** (unchanged) with zero new Keychain Access Groups. Because `OpenVault.app` retains only unrestricted entitlements (`app-sandbox` + `files.user-selected.read-write`), manual signed macOS builds require only **2** macOS provisioning profiles (`OpenVaultCore.xpc` and `OpenVaultAutoFill-macOS`).

### Target Entitlements & App ID Matrix (3 App IDs Unchanged)

| App ID | Targets | `network.client` | `application-groups` | `keychain-access-groups` | AutoFill Capability |
|---|---|---|---|---|---|
| `dev.moooyo.openvault` | `OpenVault` (macOS) | No | **Removed** | **Removed** | No |
| `dev.moooyo.openvault` | `OpenVault-iOS` (iOS) | Yes (iOS default) | `group.$(OPENVAULT_BUNDLE_ID)` | `$(AppIdentifierPrefix)$(OPENVAULT_BUNDLE_ID).shared` | No |
| `dev.moooyo.openvault.core` | `OpenVaultCore.xpc` (macOS) | Yes | `$(TeamIdentifierPrefix)$(OPENVAULT_BUNDLE_ID).shared` | `$(AppIdentifierPrefix)$(OPENVAULT_BUNDLE_ID).shared` | No |
| `dev.moooyo.openvault.autofill` | `OpenVaultAutoFill-macOS` / `-iOS` | No | Shared App Group | `$(AppIdentifierPrefix)$(OPENVAULT_BUNDLE_ID).shared` | Yes |

> Note on Portal App ID sharing: Keeping App Groups enabled on the unified `dev.moooyo.openvault` Portal App ID (required by `OpenVault-iOS`) does not grant App Group access to macOS `OpenVault.app`, because provisioning profiles are an upper-bound allowlist and `OpenVault-macOS-signed.entitlements` omits both `application-groups` and `keychain-access-groups`.

> Note on the unsigned `local` profile: Ad-hoc macOS builds cannot use the Data Protection Keychain, so `LocalDatabaseKeyLoader` in `OpenVault.app` remains a profile-specific fallback for loading the 32-byte SQLCipher key from the legacy Login Keychain (with CoW-safe zeroization fixed in Step 3). `OpenVaultCore-xpc-local.entitlements` retains `Libraries.coderequirement` pinning Zetetic's `SQLCipher.framework`.

---

## 3. Step 1 — Unified XPC Contract & Redacted Data Plane

This step hardens both iOS and macOS memory boundaries without touching entitlements or signing profiles.

### 3.1 Single-Source XPC Contract & Lean `VaultCoreAPI`

1. **Merge duplicated ObjC XPC interfaces & callback DTOs**:
   - Delete the copy-pasted protocols and DTOs in `App/macOS/CoreService/XPCServiceProtocol.swift` and `App/macOS/App/XPCVaultCoreClient.swift`.
   - Move `OpenVaultCoreXPCProtocol`, `OpenVaultClientCallbackXPCProtocol`, `XPCSSHPeerIdentityDTO`, `XPCSSHApprovalRequestDTO`, `XPCSSHApprovalDurationDTO`, `XPCSSHApprovalDecisionDTO`, `XPCCredentialIdentityDTO`, and `XPCCredentialIdentityCommandDTO` into `Sources/VaultCoreAPI/MacXPCTransportContract.swift` guarded with `#if os(macOS)`.
2. **Drop `VaultTransfer` from `VaultCoreAPI` and L3**:
   - Move `TransferImportFormat`, `TransferExportFormat`, and `TransferExportPayload` into `Sources/VaultProtocol/TransferModels.swift` with synthesized `Codable`.
   - Replace `TransferImportResult` on `VaultCoreServicing.importVault(...)` with `TransferImportSummary`:
     ```swift
     public struct TransferImportSummary: Codable, Sendable, Equatable {
         public let importedFolderCount: Int
         public let importedCipherCount: Int
         public let skippedCount: Int
         public let warnings: [String]
     }
     ```
     This removes `VaultTransfer` (CSV/1Password/JSON parsers) from `OpenVault.app` and prevents imported `[PlaintextCipher]` records from crossing XPC back to the UI.
   - Conform `SyncOutcome` directly to `Codable`, deleting `SyncOutcomeWireDTO`, `TransferImportResultWireDTO`, `TransferExportPayloadWireDTO`, and ~260 LOC of manual `Codable` boilerplate in `VaultCoreModels.swift` and `XPCWireProtocol.swift`.
3. **Remove iOS-only SQLCipher lifecycle hooks from `VaultCoreServicing`**:
   - Extract `suspendForBackground()` and `resumeFromBackground(passphrase: Data)` into `public protocol VaultBackgroundLifecycle: Sendable`, implemented by `VaultContainer` and called only by `IOSCompositionRoot`.
   - Remove both cases from `XPCRequestEnvelope` and `XPCVaultCoreClient`.
4. **Decompose `VaultCoreServicing` into domain sub-protocols**:
   - `VaultSessionServicing`, `VaultItemServicing`, `VaultSyncServicing`, `VaultSendServicing`, `VaultToolsServicing`, `VaultSSHAgentServicing`, composed via `public typealias VaultCoreServicing = ...`.

### 3.2 Redacted View, Draft, and Patch Models

`PlaintextCipher` becomes strictly an internal Core/Keyring/Reader/Transfer domain model and is removed from `VaultCoreServicing` and `XPCWireProtocol`.

New types in `Sources/VaultProtocol/CipherBoundaryModels.swift`:

```swift
/// Read-only detail projection safe to hold in long-lived UI memory.
/// Never carries passwords, TOTP seeds, CVVs, hidden field values, SSNs,
/// passport/license numbers, SSH private keys, passkey private keys, or password history strings.
public struct CipherDetailView: Codable, Sendable, Equatable {
    public let id: String
    public let type: CipherType
    public let name: String
    public let folderID: String?
    public let organizationID: String?
    public let collectionIDs: [String]
    public let favorite: Bool
    public let reprompt: Int
    public let edit: Bool
    public let viewPassword: Bool
    public let usesPerItemKey: Bool
    public let hasNotes: Bool
    public let login: LoginDetailView?
    public let card: CardDetailView?
    public let identity: IdentityDetailView?
    public let secureNote: PlaintextSecureNote?
    public let sshKey: SSHKeyDetailView?
    public let fields: [FieldDetailView]
    public let attachments: [PlaintextAttachment]
    public let passwordHistoryDates: [Date]
    public let revisionDate: Date?
    public let creationDate: Date?
    public let deletedDate: Date?
    public let archivedDate: Date?
}

public struct LoginDetailView: Codable, Sendable, Equatable {
    public let username: String?
    public let hasPassword: Bool
    public let passwordLength: Int? // nil when !viewPassword
    public let hasTOTP: Bool
    public let uris: [PlaintextUri]
    public let passkeys: [PasskeyPublicView]
    public let passwordRevisionDate: Date?
}

public struct PasskeyPublicView: Codable, Sendable, Equatable, Hashable {
    public let credentialID: String?
    public let rpID: String?
    public let rpName: String?
    public let userName: String?
    public let userDisplayName: String?
    public let creationDate: Date?
}

public struct CardDetailView: Codable, Sendable, Equatable {
    public let cardholderName: String?
    public let brand: String?
    public let maskedNumber: String? // e.g. "•••• 4242"
    public let hasNumber: Bool
    public let expMonth: String?
    public let expYear: String?
    public let hasCode: Bool
}

public struct IdentityDetailView: Codable, Sendable, Equatable {
    public let title: String?
    public let firstName: String?
    public let middleName: String?
    public let lastName: String?
    public let username: String?
    public let company: String?
    public let email: String?
    public let phone: String?
    public let address1: String?
    public let address2: String?
    public let address3: String?
    public let city: String?
    public let state: String?
    public let postalCode: String?
    public let country: String?
    public let hasSSN: Bool
    public let hasPassportNumber: Bool
    public let hasLicenseNumber: Bool
}

public struct SSHKeyDetailView: Codable, Sendable, Equatable {
    public let publicKey: String?
    public let keyFingerprint: String?
    public let hasPrivateKey: Bool
}

public struct FieldDetailView: Codable, Sendable, Equatable, Hashable {
    public let index: Int
    public let type: FieldType
    public let name: String?
    public let plainValue: String? // populated ONLY for .text / .boolean / .linked
    public let hasHiddenValue: Bool
    public let linkedID: Int?
}
```

Field-level reveal and tri-state edit contracts:

```swift
public enum SecretFieldKind: Codable, Sendable, Equatable, Hashable {
    case password
    case totp
    case notes
    case cardNumber
    case cardCode
    case identitySSN
    case identityPassportNumber
    case identityLicenseNumber
    case sshPrivateKey
    case customField(index: Int)
    case passwordHistory(index: Int)
}

public enum EditableSecretValue: Codable, Sendable, Equatable {
    case value(String)
    case empty
    case redacted // field exists on item but caller lacks viewPassword permission
}

public enum SecretPatch<Value: Codable & Sendable & Equatable>: Codable, Sendable, Equatable {
    case unchanged
    case replace(Value)
    case clear
}

/// Returned by `cipherEditDraft(accountID:cipherID:repromptPassword:)`.
/// Never carries `passkeys[].keyValue` or `passwordHistory` strings.
/// Restricted fields arrive as `.redacted` when `viewPassword == false`.
public struct CipherEditDraft: Codable, Sendable, Equatable {
    public let cipherID: String
    public let type: CipherType
    public let name: String
    public let folderID: String?
    public let organizationID: String?
    public let collectionIDs: [String]
    public let favorite: Bool
    public let reprompt: Int
    public let edit: Bool
    public let viewPassword: Bool
    public let notes: EditableSecretValue
    public let login: LoginEditDraft?
    public let card: CardEditDraft?
    public let identity: IdentityEditDraft?
    public let secureNote: PlaintextSecureNote?
    public let sshKey: SSHKeyEditDraft?
    public let fields: [FieldEditDraft]
}

public struct CipherCreateInput: Codable, Sendable, Equatable { ... }

public struct CipherPatch: Codable, Sendable, Equatable {
    public let cipherID: String
    public var name: String?
    public var folderID: SecretPatch<String>?
    public var favorite: Bool?
    public var reprompt: Int?
    public var notes: SecretPatch<String>?
    public var login: LoginPatch?
    public var card: CardPatch?
    public var identity: IdentityPatch?
    public var sshKey: SSHKeyPatch?
    public var fields: [FieldPatch]?
}
```

### 3.3 Core Policy Enforcement & ViewModel Fixes

- `cipherDetail(accountID:cipherID:) -> CipherDetailView`: projects inside `VaultContainer`; sensitive strings never leave Core.
- `revealSecret(accountID:cipherID:field:repromptPassword:) -> String`: enforces `!viewPassword` on `.password`, `.totp`, `.cardCode`, `.passwordHistory`, and hidden `.customField`; verifies master password inside Core whenever `row.reprompt != 0`.
- `cipherEditDraft(accountID:cipherID:repromptPassword:) -> CipherEditDraft`: enforces `row.edit == true` and `reprompt`; redacts restricted fields when `!viewPassword`; omits passkey private keys and password history.
- `patchCipher(accountID:patch:) -> CipherSummary`: decrypts authoritative cipher inside Core, applies `SecretPatch` deltas, rejects `.replace`/`.clear` on restricted fields when `!viewPassword`, preserves `passkeys` and `passwordHistory` intact, and re-encrypts.
- `VaultListViewModel.toggleFavorite`: calls `patchCipher(patch: CipherPatch(cipherID: cipherID, favorite: !isFavorite))` instead of fetching a full cipher detail.
- `ItemDetailViewModel.revealSecret`: throws `VaultCoreError.locked` if `currentRequestID != loadRequestID` (eliminating the post-lock plaintext return race).
- `ItemEditViewModel`: adds `clear()` and a `contentGeneration` fence on `save(accountID:)`.

### 3.4 Transport Size Limits & Streaming Staging

- Enforce a **4 MiB** maximum on `XPCServiceExportedObject.invoke(_ requestData:)` before JSON decoding.
- Route `XPCVaultCoreClient.importVault` through `FileHandle` streaming (matching existing server support in `main.swift:213-222`) instead of base64-inlining entire vault exports in JSON.
- Sweep `temporaryDirectory/openvault-xpc-staging` at `CoreServiceCompositionRoot` startup so crash-orphaned files are removed automatically.

---

## 4. Step 2 — Strip App Group from `OpenVault.app` & Core-Owned Preference Sync

### 4.1 Entitlements & Local Constants Cleanup

- Remove `com.apple.security.application-groups` from `Config/Entitlements/OpenVault-macOS-signed.entitlements`.
- Fix `OpenVaultConstants.appGroupID` (`Sources/VaultProtocol/AppConstants.swift`) so unconfigured/local builds without a `TeamIdentifierPrefix` return `nil` instead of creating a bogus `UserDefaults(suiteName: "dev.moooyo.openvault.shared")`.

### 4.2 Preference Ownership & Schema V2 Migration

- **UI-local preferences** (`UserDefaults.standard` in `OpenVault.app`): appearance theme, language override, list sort/UI state, auto-lock timeout policy, last login server URL.
- **Core/AutoFill policy preferences** (owned by `OpenVaultCore.xpc` / `VaultContainer`, persisted in SQLCipher V2):

```sql
-- SchemaMigrations V2 (PRAGMA user_version = 2)
CREATE TABLE IF NOT EXISTS app_preference (
    key TEXT PRIMARY KEY NOT NULL,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
```

New `VaultCoreServicing` RPCs:

```swift
public struct CorePolicySnapshot: Codable, Sendable, Equatable {
    public var autoFillIndependentBiometric: Bool
    public var conditionalPasskeyUpgradeEnabled: Bool
    public var copyCodeAfterFill: Bool
    public var sshAgentEnabled: Bool
    public var sshAgentUseCompatPath: Bool
    public var sshApprovalPolicy: SSHApprovalPolicyPreference
}

public struct CorePolicyPatch: Codable, Sendable, Equatable {
    public var autoFillIndependentBiometric: Bool?
    public var conditionalPasskeyUpgradeEnabled: Bool?
    public var copyCodeAfterFill: Bool?
    public var sshAgentEnabled: Bool?
    public var sshAgentUseCompatPath: Bool?
    public var sshApprovalPolicy: SSHApprovalPolicyPreference?
}

func corePolicyPreferences() async throws -> CorePolicySnapshot
func updateCorePolicyPreferences(_ patch: CorePolicyPatch) async throws -> CorePolicySnapshot
```

- Whenever `OpenVaultCore.xpc` commits `copyCodeAfterFill` or `conditionalPasskeyUpgradeEnabled` to `app_preference`, Core mirrors those two booleans into App Group `UserDefaults(suiteName: appGroupID)` so `OpenVaultAutoFill.appex` continues reading them with zero latency.
- `sshApprovalPolicy` is wired end-to-end into `SSHAgentServer` / `MacSSHApprovalPanel`, eliminating the currently dead Settings picker.

---

## 5. Step 3 — Zero-Keychain UI, Core-Owned Touch ID & XPC Code Signing (Option A)

### 5.1 Entitlements & Dead-Path Removal

- Remove `keychain-access-groups` from `Config/Entitlements/OpenVault-macOS-signed.entitlements`. Final signed macOS UI entitlements contain **only**:
  - `com.apple.security.app-sandbox = true`
  - `com.apple.security.files.user-selected.read-write = true`
- Delete:
  - `unlockWithPreverifiedBiometricUserKey` from XPC contract, `main.swift`, `XPCVaultCoreClient`, and `AuthCoordinator`.
  - `MacBiometricAuth.unwrapSignedBiometricUserKey`, `evaluatedContexts`, and all `SecItemCopyMatching` code in `App/macOS/App/MacBiometricAuth.swift`.
  - `MacEmbeddedTouchIDView` usage in `UnlockScreen.swift`, `MacSSHApprovalPanel.swift`, and `PlatformBridge.swift` (and remove the now-unused `MacEmbeddedTouchIDView.swift`).
  - All dynamic `NSSelectorFromString` + `unsafeBitCast` `IMP` calls in `LocalBiometricKeyWrapping.swift` and `MacBiometricAuth.swift`, replacing any remaining `LAContext` usage with standard typed Swift APIs.

### 5.2 Unified Secure Enclave Biometric Envelope

Standardize macOS `signed`, macOS AutoFill, macOS `local`, and iOS on one hardware-backed envelope in `VaultSecurityBridge`:
- Hardware key: `SecureEnclave.P256.KeyAgreement.PrivateKey` protected by `SecAccessControlCreateWithFlags(..., kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, ...)`.
- Envelope: `ECDH + HKDF-SHA256 + AES-256-GCM` with length-prefixed AAD binding `(accountID, envelopeID)`.
- Storage:
  - `signed` profile (macOS `OpenVaultCore.xpc`, macOS/iOS AutoFill, iOS app): stored in the shared `.shared` Data Protection Keychain.
  - `local` profile: stored in SQLCipher `account_session`.
- Key rotation on enrollment: `enableBiometricUnlock` **always deletes and creates a fresh SE key + fresh `envelopeID`**, eliminating the `.biometryCurrentSet` re-enrollment dead-key trap where `hasKey` previously returned `true` for a permanently invalidated key.
- CoW-safe local bootstrap: fix `XPCVaultCoreClient.ensureBootstrapped` (`local` profile) so the 32-byte DB passphrase is never aliased across `defer` zeroization.

### 5.3 Option A Touch ID UX Mitigations

Because `OpenVaultCore.xpc` presents the macOS system Touch ID dialog directly via `coreauthd`, all four macOS UX details are explicitly engineered:

1. **Dialog branding**:
   - Set `CFBundleDisplayName = OpenVault` in `App/macOS/CoreService/Info-CoreService.plist` and include the app icon resource in `OpenVaultCore.xpc` so `CoreServicesUIAgent` displays the proper product name and icon (verified on physical macOS hardware).
2. **Unambiguous fallback action**:
   - In `OpenVaultCore.xpc`, configure every unlock `LAContext` with `touchIDAuthenticationAllowableReuseDuration = 0` and `localizedFallbackTitle = NSLocalizedString("Use Master Password", ...)` (never exposing macOS login password fallback for a `.biometryCurrentSet`-gated SE key).
   - Map `LAError.userFallback` to a distinct `VaultCoreError.biometricFallbackToPassword` so `UnlockScreen` and `MacSSHApprovalPanel` immediately focus the master password field.
3. **Deterministic cross-process cancellation**:
   - Signature:
     ```swift
     func unlockWithBiometrics(
         accountID: String,
         reason: String,
         authRequestID: UUID
     ) async throws -> AccountInfo
     ```
   - Add an out-of-band XPC method `cancelBiometricAuth(_ requestID: String)` on `OpenVaultCoreXPCProtocol`.
   - `OpenVaultCore.xpc` registers each active `LAContext` in an `OSAllocatedUnfairLock<[UUID: LAContext]>` registry; `withTaskCancellationHandler` in `XPCVaultCoreClient`, window close, account switch, or SSH approval timeout immediately invokes `cancelBiometricAuth`, calling `context.invalidate()` so no orphaned Touch ID dialog remains on screen.
4. **Surface-specific flows**:
   - **Main `UnlockScreen`**: Does **not** auto-pop a focus-stealing modal on window appear; displays a prominent "Unlock with Touch ID" primary button (plus `⌘↩` / Touch ID shortcut) alongside the immediately focusable Master Password field.
   - **Menu bar popover**: Captures popover open state before triggering Touch ID and re-shows the unlocked popover upon completion if macOS transiently dismissed it on focus transfer.
   - **`MacSSHApprovalPanel` (locked vault / biometric-required SSH)**: Uses an explicit, non-overlapping two-step flow:
     1. Panel displays peer code-signing identity, verified host fingerprint (or unbound warning), and payload classification, with "Unlock with Touch ID & Approve" and "Deny" actions.
     2. Clicking approve immediately invokes `onApprovalCommitted()` (canceling the panel timeout before auth begins), steps the panel out of center screen / dims it, and calls `OpenVaultCore.xpc` to present the system Touch ID dialog (zero double-modal occlusion). Upon auth success, the signing approval commits immediately while the panel dismisses in parallel.

### 5.4 XPC Peer Authentication & Optional 2-Profile Manual Signing

- In `CoreServiceDelegate.listener(_:shouldAcceptNewConnection:)`:
  - Retain `newConnection.effectiveUserIdentifier == Darwin.geteuid()`.
  - Under `#if OPENVAULT_SIGNED_PROFILE`, enforce macOS code-signing verification:
    ```swift
    let requirement = """
    anchor apple generic and identifier "\(OpenVaultConstants.hostBundleIdentifier)" \
    and certificate leaf[subject.OU] = "\(OpenVaultConstants.developmentTeamID)"
    """
    newConnection.setCodeSigningRequirement(requirement)
    ```
  - Track the active host PID and reject connections from a different PID while the primary host connection is live.
- Update `Scripts/export-macos.sh` so manual signed macOS builds accept `OPENVAULT_MACOS_CORE_PROFILE` + `OPENVAULT_MACOS_AUTOFILL_PROFILE` with `OPENVAULT_MACOS_APP_PROFILE` optional (since `OpenVault.app` no longer requests restricted entitlements).

---

## 6. Step 4 — Lock Lifecycle, Locked-Vault SSH Listener & L4 XPC Contract Tests

### 6.1 Atomic `LockResult` & Event-Driven `AppSessionViewModel`

```swift
public struct LockResult: Codable, Sendable, Equatable {
    public let accounts: [AccountInfo]
    public let activeAccountID: String?
    public let anyAccountRemainsUnlocked: Bool
    public let sshAgentShouldStayListening: Bool
}
```

- `lock(accountID:) async -> LockResult` and `lockAll() async -> LockResult` return the post-lock account snapshot directly from Core before teardown.
- `AppSessionViewModel.lock()` and `lockAll()` apply `LockResult` and rotate `contentGeneration` once — **never calling `refreshAccounts()` afterward** — eliminating the immediate XPC respawn after lock.
- Add `VaultSessionEvent.coreConnectionInterrupted` and replace `activeAccount?.id == accountID || phase.isUnlocked` in `AppSessionViewModel.handleEvent(.locked)` with `activeAccount?.id == accountID`, preventing a background account lock from wiping the active account's UI.
- Coalesce multi-event session updates so sign-in triggers a single state refresh instead of 3 rounds (6 XPC roundtrips).

### 6.2 Deterministic Exit, Connection Epoch & Clean-PID SSH Recovery

1. **Invalidation-driven exit**:
   - Client receives `LockResult(anyAccountRemainsUnlocked: false, ...)`, sends `shutdownForLock()`, waits for ack, then immediately calls `connection.invalidate()` and increments `connectionEpoch`.
   - `OpenVaultCore.xpc` calls `Darwin._exit(0)` from `invalidationHandler` once all active connections have closed (with a 500 ms fallback timer), replacing the racy 25–250 ms blind sleep.
2. **Dying-PID retry**:
   - If a concurrent idempotent RPC hits a rejecting/dying XPC instance during shutdown, `XPCVaultCoreClient` backs off 40 ms and reconnects once under a new `connectionEpoch` so `launchd` spawns a fresh PID.
3. **Locked-vault SSH Agent listening**:
   - When `sshAgentShouldStayListening == false`, `OpenVault.app` does not reconnect — zero background XPC process remains until the user interacts again.
   - When `sshAgentShouldStayListening == true`, after the old key-bearing PID exits (kernel reclaims all dirty heap pages), `OpenVault.app` waits 50 ms and triggers a clean cold-start `ensureSSHListenerReady()`. The fresh PID reads `app_preference` + public `ssh_agent_public_identity` rows and resumes Unix socket listening with an **empty `VaultKeyring`**. Incoming `SIGN_REQUEST` callbacks open `MacSSHApprovalPanel` for Option A Touch ID / master-password unlock.
   - *Future extension seam*: If even a zero-key cold-start XPC is undesired, `SSHAgentServer`'s socket listener can later be moved into a minimal `OpenVaultSSHBridge.xpc` without changing `LockResult` or the approval callback contract.
4. **Callback liveness**:
   - Add task cancellation + 10 s timeout to `XPCCredentialIdentityPublisher.send` so a stalled UI cannot deadlock `SyncEngine`.

### 6.3 L4 Automated XPC Contract Test Suite

Add a dedicated macOS test target using `NSXPCListener.anonymous()` to exercise real `NSXPCConnection` + `XPCServiceExportedObject` + `XPCVaultCoreClient` roundtrips in-process:

1. **`XPCDataPlaneRedactionTests`**:
   - Assert encoded `XPCResponseEnvelope` bytes for `cipherDetail`, `cipherEditDraft`, and `importVault` contain zero passwords, TOTP seeds, CVVs, SSNs, SSH private keys, or passkey private keys.
   - Verify Core rejects `revealSecret` and `patchCipher` overrides on restricted fields when `viewPassword == false`, and enforces `reprompt != 0`.
2. **`XPCBiometricOptionATests`**:
   - Verify `unlockWithBiometrics(authRequestID:)` + `cancelBiometricAuth(requestID:)` invalidates the in-flight `LAContext` promptly.
   - Verify `LAError.userFallback` maps cleanly to `.biometricFallbackToPassword`.
   - Verify `enableBiometricUnlock` rotates the SE key and `envelopeID`.
3. **`XPCEnvelopeAndLimitsTests`**:
   - Exhaustive roundtrip matrix across all `XPCRequestEnvelope` and `XPCResponseEnvelope` cases.
   - Verify `> 4 MiB` JSON requests are rejected before decode, `> 100 MiB` `FileHandle` streams are rejected and deleted, and leftover `openvault-xpc-staging` files are swept on startup.
4. **`XPCLockLifecycleTests`**:
   - Verify `lockAll()` emits zero follow-up `accounts()` RPCs.
   - Verify concurrent RPC during `shutdownForLock` recovers cleanly via `connectionEpoch` retry.
   - Verify `sshAgentEnabled == true` cold-start restores public key listing with an empty `VaultKeyring` and invokes the SSH approval callback on sign request.

---

## 7. Rollout & Verification Checklist

| Phase | Deliverables | Verification |
|---|---|---|
| **Step 1** | Unified `MacXPCTransportContract`, `VaultCoreAPI` decoupled from `VaultTransfer`, `CipherDetailView` / `CipherEditDraft` / `CipherPatch`, 4 MiB cap & streaming `importVault` | `swift test` (all targets); `grep PlaintextCipher Sources/VaultCoreAPI` returns 0 matches; macOS + iOS simulator builds |
| **Step 2** | Strip `application-groups` from `OpenVault-macOS-signed.entitlements`, SQLCipher V2 `app_preference`, `CorePolicySnapshot` RPCs + App Group mirror, fix `local` `appGroupID` | `swift test`; `codesign -d --entitlements :- OpenVault.app` confirms no `application-groups`; verify AutoFill reads mirrored prefs |
| **Step 3** | Strip `keychain-access-groups` from `OpenVault-macOS-signed.entitlements`, remove `unlockWithPreverifiedBiometricUserKey` & `MacEmbeddedTouchIDView`, unified SE envelope + Option A Touch ID (`cancelBiometricAuth`, `CFBundleDisplayName`, fallback mapping), `setCodeSigningRequirement`, 2-profile `export-macos.sh` support | `swift test`; `codesign -d --entitlements :- OpenVault.app` shows only `app-sandbox` + `files.user-selected.read-write`; physical Mac Touch ID verification (main window, menu bar, locked SSH approval) |
| **Step 4** | `LockResult`, single-pass `AppSessionViewModel`, invalidation-driven `_exit(0)`, `connectionEpoch`, clean-PID SSH listener restore, `NSXPCListener.anonymous()` L4 test target | Full `swift test` + L4 XPC contract tests; verify locked-vault SSH sign prompt & memory reclamation after lock |
