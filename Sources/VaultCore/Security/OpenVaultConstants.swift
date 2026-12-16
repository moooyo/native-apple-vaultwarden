import Foundation

/// Cross-target constants shared by the macOS/iOS host apps and AutoFill extension.
public enum OpenVaultConstants {
    /// Configured shared App Group container identifier read from Info.plist when valid,
    /// or `nil` in unsigned local/unit-test environments.
    public static var configuredAppGroupID: String? {
        guard let configured = Bundle.main.object(forInfoDictionaryKey: "OpenVaultAppGroupID") as? String,
              !configured.isEmpty,
              !configured.contains("$(") else {
            return nil
        }
        #if os(macOS)
        // macOS App Group identifiers require a 10-char Team ID prefix (e.g. "ABCDE12345.dev.moooyo.openvault.shared").
        guard let firstDot = configured.firstIndex(of: ".") else { return nil }
        let prefix = configured[..<firstDot]
        guard prefix.count == 10, prefix.allSatisfy({ $0.isASCII && ($0.isUppercase || $0.isNumber) }) else {
            return nil
        }
        #endif
        return configured
    }

    public static var appGroupID: String {
        configuredAppGroupID ?? "group.dev.moooyo.openvault"
    }

    /// Shared Data Protection Keychain access group used by both host app and AutoFill extension.
    public static var keychainAccessGroup: String {
        if let configured = Bundle.main.object(forInfoDictionaryKey: "OpenVaultKeychainAccessGroup") as? String,
           !configured.isEmpty,
           !configured.contains("$(") {
            return configured
        }
        return "dev.moooyo.openvault.shared"
    }

    public static var keychainService: String {
        if let configured = Bundle.main.object(forInfoDictionaryKey: "OpenVaultKeychainService") as? String,
           !configured.isEmpty,
           !configured.contains("$(") {
            return configured
        }
        return "dev.moooyo.openvault"
    }

    public static let defaultServerURL = ""

    /// Canonical single-account Keychain generic-password item names.
    public enum KeychainItem {
        public static let refreshToken = "openvault.v9.refresh-token"
        public static let rememberedDevice = "openvault.v9.remembered-device"
        public static let homelabSecrets = "openvault.v9.homelab-secrets"
        public static let biometricWrappedKey = "openvault.v9.biometric-userkey"
        public static let biometricSEKeyBaseTag = "openvault.v9.biometric-sekey"
        public static let headlessEventPublicKey = "openvault.v9.headless-event-pubkey"
        public static let conditionalPasskeyTicket = "openvault.v9.cond-passkey-ticket"
    }

    /// Minimal UI-only preference keys (core security/app policy lives in SQLite `preferences`).
    public enum Preference {
        public static let localeOverride = "openvault.ui.localeOverride"
        public static let customIdentityURL = "openvault.server.customIdentityURL"
        public static let customAPIURL = "openvault.server.customAPIURL"

        public static var defaults: UserDefaults {
            if let groupID = OpenVaultConstants.configuredAppGroupID,
               let suite = UserDefaults(suiteName: groupID) {
                return suite
            }
            return .standard
        }
    }

    public static func persistentDeviceIdentifier(key: String = "openvault.v9.device-identifier") -> String {
        let defaults = Preference.defaults
        if let existing = defaults.string(forKey: key), !existing.isEmpty {
            return existing
        }
        let generated = UUID().uuidString.lowercased()
        defaults.set(generated, forKey: key)
        return generated
    }

    #if os(macOS)
    public static func defaultSSHAgentSocketPath() -> String {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return "\(home)/.openvault/agent.sock"
    }
    #endif
}
