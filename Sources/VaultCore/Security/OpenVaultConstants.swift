import Foundation

/// Cross-target constants shared by the macOS/iOS host apps and AutoFill extension.
public enum OpenVaultConstants {
    public static var configuredAppGroupID: String? {
        guard let configured = Bundle.main.object(forInfoDictionaryKey: "OpenVaultAppGroupID") as? String,
              !configured.isEmpty,
              !configured.contains("$(") else {
            return nil
        }
        #if os(macOS)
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
        public static let refreshToken = "openvault.v10.refresh-token"
        public static let rememberedDevice = "openvault.v10.remembered-device"
        public static let homelabHeaders = "openvault.v10.homelab-headers"
        public static let biometricWrappedKey = "openvault.v10.biometric-userkey"
        public static let biometricSEKeyTag = "openvault.v10.biometric-sekey"
    }

    public enum Preference {
        public static var defaults: UserDefaults {
            if let groupID = OpenVaultConstants.configuredAppGroupID,
               let suite = UserDefaults(suiteName: groupID) {
                return suite
            }
            return .standard
        }
    }

    public static func persistentDeviceIdentifier(key: String = "openvault.v10.device-identifier") -> String {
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
