import Foundation

/// Cross-target constants shared by the macOS/iOS host apps and AutoFill extension.
public enum OpenVaultConstants {
    private static func hasValidTeamIDPrefix(_ value: String) -> Bool {
        guard let firstDot = value.firstIndex(of: ".") else { return false }
        let prefix = value[..<firstDot]
        return prefix.count == 10 && prefix.allSatisfy { $0.isASCII && ($0.isUppercase || $0.isNumber) }
    }

    public static var configuredAppGroupID: String? {
        guard let configured = Bundle.main.object(forInfoDictionaryKey: "OpenVaultAppGroupID") as? String,
              !configured.isEmpty,
              !configured.contains("$(") else {
            return nil
        }
        #if os(macOS)
        guard hasValidTeamIDPrefix(configured) else {
            return nil
        }
        #endif
        return configured
    }

    public static var keychainAccessGroup: String {
        if let raw = Bundle.main.object(forInfoDictionaryKey: "OpenVaultKeychainAccessGroup") as? String {
            let configured = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if !configured.isEmpty,
               !configured.contains("$("),
               !configured.hasPrefix("."),
               !configured.hasSuffix("."),
               !configured.contains(where: \.isWhitespace) {
                #if os(macOS)
                if hasValidTeamIDPrefix(configured) || !configured.contains(".") {
                    return configured
                }
                // Preserve non-Team-ID fallback only when no valid Team ID prefix is configured in App Group.
                if configuredAppGroupID == nil {
                    return configured
                }
                #else
                return configured
                #endif
            }
        }
        return "\(keychainService).shared"
    }

    public static var keychainService: String {
        if let raw = Bundle.main.object(forInfoDictionaryKey: "OpenVaultKeychainService") as? String {
            let configured = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if !configured.isEmpty, !configured.contains("$(") {
                return configured
            }
        }
        return "dev.moooyo.openvault"
    }

    public static let defaultServerURL = ""

    /// Canonical single-account Keychain generic-password item names.
    public enum KeychainItem {
        public static let refreshToken = "openvault.refresh-token"
        public static let rememberedDevice = "openvault.remembered-device"
        public static let homelabHeaders = "openvault.homelab-headers"
        public static let biometricWrappedKey = "openvault.biometric-userkey"
        public static let biometricSEKeyTag = "openvault.biometric-sekey"
        public static let autoFillSessionKey = "openvault.autofill-session"
    }

    #if os(macOS)
    /// Short filename for the in-memory App Group AutoFill IPC socket (`sun_path` <= 104 bytes).
    public static let autoFillSessionSocketFilename = "af.sock"
    #endif

    public enum Preference {
        /// Thread-safe per Apple Foundation documentation (`NSUserDefaults`).
        public nonisolated(unsafe) static let defaults: UserDefaults = {
            if let groupID = OpenVaultConstants.configuredAppGroupID,
               let suite = UserDefaults(suiteName: groupID) {
                return suite
            }
            return .standard
        }()
    }

    public static func persistentDeviceIdentifier(key: String = "openvault.device-identifier") -> String {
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

    public static func defaultBitwardenSSHAgentSocketPath() -> String {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return "\(home)/.bitwarden-ssh-agent.sock"
    }
    #endif
}
