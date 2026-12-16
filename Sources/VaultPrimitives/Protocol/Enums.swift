import Foundation

/// Bitwarden cipher kind.
public enum CipherType: Int, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case login = 1
    case secureNote = 2
    case card = 3
    case identity = 4
    case sshKey = 5
}

/// Bitwarden secure-note kind.
public enum SecureNoteType: Int, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case generic = 0
}

/// Bitwarden custom-field kind.
public enum FieldType: Int, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case text = 0
    case hidden = 1
    case boolean = 2
    case linked = 3
}

/// Bitwarden login URI match strategy.
public enum UriMatchType: Int, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case domain = 0
    case host = 1
    case startsWith = 2
    case exact = 3
    case regex = 4
    case never = 5
}

/// Bitwarden Send content kind.
public enum SendType: Int, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case text = 0
    case file = 1
}

/// Bitwarden two-factor authentication provider identifier.
public enum TwoFactorProvider: Int, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case authenticator = 0
    case email = 1
    case duo = 2
    case yubikey = 3
    case u2f = 4
    case remember = 5
    case organizationDuo = 6
    case webAuthn = 7
}

/// File upload transport selected by the server for attachments and file Sends.
public enum FileUploadType: Int, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case direct = 0
    case azure = 1
}

/// Vault auto-lock trigger policy.
public enum AutoLockPolicy: Equatable, Hashable, Sendable, Codable {
    case immediately
    case minutes(Int)
    case onSystemIdle(Int)
    case onSleep
    case onScreenLock
    case onRestart
    case never
}

/// Action taken when the auto-lock timeout fires.
public enum TimeoutAction: String, Sendable, Codable, Equatable, Hashable, CaseIterable {
    case lock
    case signOut
}
