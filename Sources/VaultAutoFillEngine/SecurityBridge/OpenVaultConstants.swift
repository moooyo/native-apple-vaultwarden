import Foundation

/// Cross-target constants shared by the main app and AutoFill credential provider extension.
///
/// Lives in `VaultAutoFillEngine` (not `VaultPrimitives`) so `VaultPrimitives` remains strictly
/// zero-I/O with no `Bundle.main` or `UserDefaults` access.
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
        package static let providerPolicyKey = "openvault.autofill.policy.v1"

        private struct ProviderPolicy: Codable {
            let revision: UInt64
            let copyCode: Bool
            let conditionalUpgrade: Bool
        }

        package static func encodeProviderPolicy(
            revision: UInt64,
            copyCode: Bool,
            conditionalUpgrade: Bool
        ) throws -> Data {
            let policy = ProviderPolicy(revision: revision, copyCode: copyCode, conditionalUpgrade: conditionalUpgrade)
            return try JSONEncoder().encode(policy)
        }

        package static func publishProviderPolicy(
            revision: UInt64,
            copyCode: Bool,
            conditionalUpgrade: Bool,
            in defaults: UserDefaults
        ) throws {
            let data = try encodeProviderPolicy(
                revision: revision,
                copyCode: copyCode,
                conditionalUpgrade: conditionalUpgrade
            )
            defaults.set(data, forKey: providerPolicyKey)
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
