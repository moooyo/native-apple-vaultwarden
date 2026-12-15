import CryptoKit
import Foundation

/// Cross-target constants shared by the main app and AutoFill credential provider extension.
public enum OpenVaultConstants {
    /// Configured shared App Group container identifier read from Info.plist when valid,
    /// or `nil` when running in unsigned local/unit-test environments without a `TeamIdentifierPrefix`.
    public static var configuredAppGroupID: String? {
        guard let configured = Bundle.main.object(forInfoDictionaryKey: "OpenVaultAppGroupID") as? String,
              !configured.isEmpty,
              !configured.contains("$(") else {
            return nil
        }
        #if os(macOS)
        // macOS App Group identifiers must carry a Team ID prefix (e.g. "ABCDE12345.dev.moooyo.openvault.shared").
        // Reject unprefixed values produced when $(TeamIdentifierPrefix) expands empty in local builds.
        if configured.hasPrefix("dev.") || configured.hasPrefix(".") {
            return nil
        }
        #endif
        return configured
    }

    /// Shared App Group container identifier read from Info.plist when present
    /// (expands `$(TeamIdentifierPrefix)<bundleID>.shared` on macOS and `group.<bundleID>` on iOS).
    public static var appGroupID: String {
        configuredAppGroupID ?? "group.dev.moooyo.openvault"
    }

    /// Shared Keychain access group read from Info.plist when present (signed profile),
    /// falling back to the canonical logical identifier.
    public static var keychainAccessGroup: String {
        if let configured = Bundle.main.object(forInfoDictionaryKey: "OpenVaultKeychainAccessGroup") as? String,
           !configured.isEmpty,
           !configured.contains("$(") {
            return configured
        }
        return "dev.moooyo.openvault.shared"
    }

    /// Process-private Keychain access group (`$(AppIdentifierPrefix)$(PRODUCT_BUNDLE_IDENTIFIER)`)
    /// exclusively owned by the host Core/App process and NEVER granted to AutoFill extensions.
    /// Used for long-lived OAuth refresh tokens and 2FA remembered-device tokens.
    public static var privateKeychainAccessGroup: String {
        if let configured = Bundle.main.object(forInfoDictionaryKey: "OpenVaultPrivateKeychainAccessGroup") as? String,
           !configured.isEmpty,
           !configured.contains("$(") {
            return configured
        }
        return Bundle.main.bundleIdentifier ?? "dev.moooyo.openvault.private"
    }

    /// Shared Keychain service namespace across the main app and AutoFill extension.
    public static var keychainService: String {
        if let configured = Bundle.main.object(forInfoDictionaryKey: "OpenVaultKeychainService") as? String,
           !configured.isEmpty,
           !configured.contains("$(") {
            return configured
        }
        return "dev.moooyo.openvault"
    }

    /// Background task identifiers registered by the iOS app shell.
    public enum BackgroundTask {
        public static var inboxSyncIdentifier: String {
            let bundleID = Bundle.main.bundleIdentifier ?? "dev.moooyo.openvault"
            return "\(bundleID).inbox-sync"
        }
    }

    /// Default server URL; empty requires the user to configure their self-hosted server.
    public static let defaultServerURL = ""

    /// Canonical Keychain generic-password item names shared across the main app and AutoFill extension.
    public enum KeychainAccount {
        public static let databasePassphrase = "openvault.db-passphrase"
        public static let activeAccountID = "openvault.active-account-id"
        public static let activeSessionID = "openvault.active-session-id"
        public static let biometricAccountID = "openvault.biometric-account-id"
        public static let passkeyRegistrationPrefix = "openvault.passkey-registration."
        public static let passwordSavePrefix = "openvault.password-save."
        public static let credentialUpdatePrefix = "openvault.credential-update."
        public static let conditionalPasskeyUpgradeTicket = "openvault.autofill.conditional-passkey-ticket"

        public static func autoFillWriteOnlyPublicKey(accountID: String) -> String {
            "openvault.autofill-write-only.pub|\(accountID)"
        }

        public static func autoFillWriteOnlyPrivateKey(accountID: String) -> String {
            "openvault.autofill-write-only.priv|\(accountID)"
        }

        public static func refreshToken(accountID: String) -> String {
            "openvault.refresh-token|\(accountID)"
        }

        public static func rememberedDevice(accountID: String) -> String {
            "openvault.remembered-device|\(accountID)"
        }

        public static func homelabSecrets(accountID: String) -> String {
            "openvault.homelab-secrets|\(accountID)"
        }
    }

    /// Shared `UserDefaults` preference keys and helpers.
    public enum Preference {
        private static let providerPolicyKey = "openvault.autofill.policy.v1"

        private struct ProviderPolicy: Codable {
            let revision: UInt64
            let copyCode: Bool
            let conditionalUpgrade: Bool
        }

        package static func publishProviderPolicy(revision: UInt64, copyCode: Bool, conditionalUpgrade: Bool,
                                                  in defaults: UserDefaults) throws {
            let policy = ProviderPolicy(revision: revision, copyCode: copyCode, conditionalUpgrade: conditionalUpgrade)
            defaults.set(try JSONEncoder().encode(policy), forKey: providerPolicyKey)
        }

        private static func providerPolicy(in defaults: UserDefaults) -> ProviderPolicy? {
            guard let data = defaults.data(forKey: providerPolicyKey) else { return nil }
            return try? JSONDecoder().decode(ProviderPolicy.self, from: data)
        }

        public static let clipboardTimeout = "openvault.security.clipboardTimeout"
        public static let autoLockPolicy = "openvault.security.autoLockPolicy"
        public static let timeoutAction = "openvault.security.timeoutAction"
        public static let customIdentityURL = "openvault.server.customIdentityURL"
        public static let customAPIURL = "openvault.server.customAPIURL"

        public static var defaults: UserDefaults {
            if let groupID = OpenVaultConstants.configuredAppGroupID,
               let suite = UserDefaults(suiteName: groupID) {
                return suite
            }
            return .standard
        }

        public static func shouldCopyCodeAfterFill(in defaults: UserDefaults = defaults) -> Bool {
            providerPolicy(in: defaults)?.copyCode == true
        }

        public static func isConditionalPasskeyUpgradeEnabled(in defaults: UserDefaults = defaults) -> Bool {
            providerPolicy(in: defaults)?.conditionalUpgrade == true
        }

        public static func clipboardLifetime(in defaults: UserDefaults) -> TimeInterval? {
            guard let seconds = defaults.object(forKey: clipboardTimeout) as? NSNumber else { return 60 }
            switch seconds.doubleValue {
            case 0: return nil
            case 10, 20, 30, 60, 120, 300: return seconds.doubleValue
            default: return 60
            }
        }
    }
}

/// Stable per-install device metadata sent to Bitwarden/Vaultwarden servers.
public struct DeviceMetadata: Codable, Sendable, Equatable, Hashable {
    /// Bitwarden `DeviceType` raw values used by OpenVault.
    public enum DeviceType {
        public static let iOS = 1
        public static let macOSDesktop = 7
    }

    /// Bitwarden `DeviceType` integer (`1` for iOS, `7` for macOS Desktop).
    public let type: Int
    /// Stable UUID persisted per installation.
    public let identifier: String
    /// Human-readable device name.
    public let name: String

    public init(type: Int, identifier: String, name: String) {
        self.type = type
        self.identifier = identifier
        self.name = name
    }
}

/// Session incarnation lease used for ABA fencing across auth refresh retries
/// and lock-free AutoFill extension validation.
public struct AccountSessionLease: Codable, Sendable, Equatable, Hashable {
    public let accountID: String
    public let sessionID: UUID
    public let generation: UInt64
    public let issuedAt: Date

    public init(
        accountID: String,
        sessionID: UUID = UUID(),
        generation: UInt64 = 0,
        issuedAt: Date = Date()
    ) {
        self.accountID = accountID
        self.sessionID = sessionID
        self.generation = generation
        self.issuedAt = issuedAt
    }

    /// Returns `true` when both leases belong to the exact same account incarnation.
    public func matches(_ other: AccountSessionLease) -> Bool {
        accountID == other.accountID
            && sessionID == other.sessionID
            && generation == other.generation
    }

    public static func == (lhs: AccountSessionLease, rhs: AccountSessionLease) -> Bool {
        lhs.matches(rhs)
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(accountID)
        hasher.combine(sessionID)
        hasher.combine(generation)
    }
}

/// Opaque, account-bound `ASCredentialIdentity.recordIdentifier` v4 codec.
///
/// Binds `accountID`, `cipherID`, credential `kind`, `serviceIdentifier`, and `user` via a
/// length-prefixed SHA-256 tag paired with the base64url-encoded `cipherID`.
/// Prevents cross-account, cross-cipher, or cross-domain replay without leaking account
/// identifiers in plaintext to the OS credential store.
public enum CredentialRecordIdentifier {
    public enum Kind: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
        case password
        case oneTimeCode
        case passkey
    }

    private static let version = "v4"

    public static func encode(
        accountID: String,
        cipherID: String,
        kind: Kind,
        serviceIdentifier: String,
        user: String
    ) -> String {
        let tag = bindingTag(
            accountID: accountID,
            cipherID: cipherID,
            kind: kind,
            serviceIdentifier: serviceIdentifier,
            user: user
        )
        return "\(version).\(Base64URL.encode(tag)).\(Base64URL.encode(Data(cipherID.utf8)))"
    }

    public static func decode(
        _ value: String,
        expectedAccountID: String,
        expectedKind: Kind,
        expectedServiceIdentifier: String,
        expectedUser: String
    ) -> String? {
        let parts = value.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3,
              parts[0] == Substring(version) else {
            return nil
        }

        let tagPart = String(parts[1])
        let cipherPart = String(parts[2])

        guard !tagPart.isEmpty,
              let tag = Base64URL.decode(tagPart),
              !cipherPart.isEmpty,
              let cipherData = Base64URL.decode(cipherPart),
              let cipherID = String(data: cipherData, encoding: .utf8),
              !cipherID.isEmpty else {
            return nil
        }

        let expectedTag = bindingTag(
            accountID: expectedAccountID,
            cipherID: cipherID,
            kind: expectedKind,
            serviceIdentifier: expectedServiceIdentifier,
            user: expectedUser
        )
        let tagMatches = tag.withUnsafeBytes { lhs in
            expectedTag.withUnsafeBytes { rhs in
                SecureBytes.constantTimeEqual(lhs, rhs)
            }
        }
        guard tagMatches else {
            return nil
        }

        return cipherID
    }

    private static func bindingTag(
        accountID: String,
        cipherID: String,
        kind: Kind,
        serviceIdentifier: String,
        user: String
    ) -> Data {
        var hasher = SHA256()
        for field in [accountID, cipherID, kind.rawValue, serviceIdentifier, user] {
            var length = UInt64(field.utf8.count).bigEndian
            withUnsafeBytes(of: &length) { hasher.update(bufferPointer: $0) }
            hasher.update(data: Data(field.utf8))
        }
        return Data(hasher.finalize())
    }
}

/// Conservative log redactor ensuring tokens, `EncString` values, JWTs, and raw key
/// material are stripped before strings reach unified logging or diagnostics.
public enum LogRedaction {
    private struct CompiledRule: @unchecked Sendable {
        let regex: NSRegularExpression
        let template: String
    }

    private static let placeholder = "<redacted>"

    private static let compiledRules: [CompiledRule] = {
        let definitions: [(pattern: String, template: String)] = [
            // EncString wire format: "<type>.<base64...>" optionally followed by "|<base64...>" segments.
            (#"\b[0-9]\.[A-Za-z0-9+/=]{12,}(?:\|[A-Za-z0-9+/=]+)*"#, placeholder),
            // Bearer / Basic authorization tokens.
            (#"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9\-._~+/]+=*"#, placeholder),
            // OAuth and 2FA query / form parameter secrets.
            (#"(?i)\b(access_token|refresh_token|twoFactorToken)=[^&\s"'<>]+"#, "$1=\(placeholder)"),
            // JWT-shaped tokens: three base64url segments separated by dots.
            (#"\beyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+"#, placeholder),
            // Long base64 / base64url / hex key material blobs.
            (#"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{40,}={0,2}"#, placeholder),
        ]
        return definitions.compactMap { entry in
            guard let regex = try? NSRegularExpression(pattern: entry.pattern) else {
                return nil
            }
            return CompiledRule(regex: regex, template: entry.template)
        }
    }()

    /// Returns a log-safe copy of `input` with likely secrets replaced by `<redacted>`.
    public static func redact(_ input: String) -> String {
        var result = input
        for rule in compiledRules {
            let range = NSRange(result.startIndex..<result.endIndex, in: result)
            result = rule.regex.stringByReplacingMatches(
                in: result,
                range: range,
                withTemplate: rule.template
            )
        }
        return result
    }
}
