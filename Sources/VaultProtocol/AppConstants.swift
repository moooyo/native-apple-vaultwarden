import CryptoKit
import Foundation

/// Cross-target constants shared by the main app, embedded XPC core service,
/// and AutoFill credential provider extension.
public enum OpenVaultConstants {
    /// Configured shared App Group container identifier read from Info.plist when valid,
    /// or `nil` when the current process does not hold an App Group (e.g. `OpenVault.app`
    /// on macOS or unsigned `local` builds without a `TeamIdentifierPrefix`).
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

    /// Shared Keychain service namespace across main app, XPC service, and AutoFill extension.
    public static var keychainService: String {
        if let configured = Bundle.main.object(forInfoDictionaryKey: "OpenVaultKeychainService") as? String,
           !configured.isEmpty,
           !configured.contains("$(") {
            return configured
        }
        return "dev.moooyo.openvault"
    }

    /// Mach/XPC bundle identifier for the embedded macOS `OpenVaultCore.xpc` service.
    public static var xpcServiceName: String {
        if let configured = Bundle.main.object(forInfoDictionaryKey: "OpenVaultXPCServiceName") as? String,
           !configured.isEmpty,
           !configured.contains("$(") {
            return configured
        }
        return "dev.moooyo.openvault.core"
    }

    /// Default server URL; empty requires the user to configure their self-hosted server.
    public static let defaultServerURL = ""

    /// Canonical Keychain generic-password item names shared across app, XPC, and AutoFill.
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
    }

    /// Shared `UserDefaults` preference keys and helpers.
    public enum Preference {
        public static let copyCodeAfterFill = "openvault.autofill.copyCode"
        public static let autoFillIndependentBiometric = "openvault.autofill.independentBiometric"
        public static let autoFillConditionalPasskeyUpgrade = "openvault.autofill.conditionalPasskeyUpgrade"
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

        public static func isIndependentBiometricAutoFillEnabled(in defaults: UserDefaults = defaults) -> Bool {
            defaults.bool(forKey: autoFillIndependentBiometric)
        }

        public static func isConditionalPasskeyUpgradeEnabled(in defaults: UserDefaults = defaults) -> Bool {
            if defaults.object(forKey: autoFillConditionalPasskeyUpgrade) == nil {
                return true
            }
            return defaults.bool(forKey: autoFillConditionalPasskeyUpgrade)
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
}

/// Opaque, account-bound `ASCredentialIdentity.recordIdentifier` v4 codec.
///
/// Binds `accountID`, credential `kind`, `serviceIdentifier`, and `user` via a
/// length-prefixed SHA-256 tag paired with the base64url-encoded `cipherID`.
/// Prevents cross-account or cross-domain replay without leaking account identifiers
/// in plaintext to the OS credential store.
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
            kind: kind,
            serviceIdentifier: serviceIdentifier,
            user: user
        )
        return "\(version).\(base64URL(tag)).\(base64URL(Data(cipherID.utf8)))"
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

        guard let tag = decodeBase64URL(tagPart),
              base64URL(tag) == tagPart else {
            return nil
        }

        let expectedTag = bindingTag(
            accountID: expectedAccountID,
            kind: expectedKind,
            serviceIdentifier: expectedServiceIdentifier,
            user: expectedUser
        )
        guard constantTimeEqual(tag, expectedTag) else {
            return nil
        }

        guard let cipherData = decodeBase64URL(cipherPart),
              base64URL(cipherData) == cipherPart,
              let cipherID = String(data: cipherData, encoding: .utf8),
              !cipherID.isEmpty else {
            return nil
        }

        return cipherID
    }

    private static func bindingTag(
        accountID: String,
        kind: Kind,
        serviceIdentifier: String,
        user: String
    ) -> Data {
        var hasher = SHA256()
        for field in [accountID, kind.rawValue, serviceIdentifier, user] {
            var length = UInt64(field.utf8.count).bigEndian
            withUnsafeBytes(of: &length) { hasher.update(bufferPointer: $0) }
            hasher.update(data: Data(field.utf8))
        }
        return Data(hasher.finalize())
    }

    private static func constantTimeEqual(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var diff: UInt8 = 0
        for (a, b) in zip(lhs, rhs) {
            diff |= (a ^ b)
        }
        return diff == 0
    }

    private static func base64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private static func decodeBase64URL(_ value: String) -> Data? {
        guard !value.isEmpty,
              value.utf8.allSatisfy({ byte in
                  (byte >= 65 && byte <= 90)
                      || (byte >= 97 && byte <= 122)
                      || (byte >= 48 && byte <= 57)
                      || byte == 45 || byte == 95
              }) else {
            return nil
        }
        let remainder = value.utf8.count % 4
        guard remainder != 1 else { return nil }
        var base64 = value
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        if remainder != 0 {
            base64 += String(repeating: "=", count: 4 - remainder)
        }
        return Data(base64Encoded: base64)
    }
}

/// Conservative log redactor ensuring tokens, `EncString` values, JWTs, and raw key
/// material are stripped before strings reach unified logging or diagnostics.
public enum LogRedaction {
    private static let placeholder = "<redacted>"

    private static let patterns: [(pattern: String, template: String)] = [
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

    /// Returns a log-safe copy of `input` with likely secrets replaced by `<redacted>`.
    public static func redact(_ input: String) -> String {
        var result = input
        for entry in patterns {
            result = redact(result, matching: entry.pattern, template: entry.template)
        }
        return result
    }

    private static func redact(_ input: String, matching pattern: String, template: String) -> String {
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return input }
        let range = NSRange(input.startIndex..<input.endIndex, in: input)
        return regex.stringByReplacingMatches(in: input, range: range, withTemplate: template)
    }
}
