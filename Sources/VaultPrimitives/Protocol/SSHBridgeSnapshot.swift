import Foundation

/// Single non-secret SSH public identity published into `<AppGroup>/ssh/identities.bin`
/// so `OpenVaultSSHBridge` can answer `SSH_AGENTC_REQUEST_IDENTITIES` (`ssh-add -l`)
/// in < 1 ms without waking `OpenVaultCore.app` or opening SQLCipher.
public struct SSHPublicIdentityEntry: Codable, Sendable, Equatable, Hashable {
    public let accountID: String
    public let cipherID: String
    public let itemName: String
    public let publicKey: String
    public let publicKeyBlob: Data
    public let fingerprint: String

    public init(
        accountID: String,
        cipherID: String,
        itemName: String,
        publicKey: String,
        publicKeyBlob: Data,
        fingerprint: String
    ) {
        self.accountID = accountID
        self.cipherID = cipherID
        self.itemName = itemName
        self.publicKey = publicKey
        self.publicKeyBlob = publicKeyBlob
        self.fingerprint = fingerprint
    }
}

/// Atomic snapshot of public SSH key identities and listener policy published by Core
/// into the shared App Group for the zero-privilege `OpenVaultSSHBridge` LaunchAgent.
public struct SSHPublicIdentitySnapshot: Codable, Sendable, Equatable {
    public static let currentVersion = 1

    public let version: Int
    public let generation: UInt64
    /// Monotonically incremented whenever Core locks or signs out an account so
    /// `OpenVaultSSHBridge` immediately invalidates any cached signing approvals.
    public let lockEpoch: UInt64
    public let isEnabled: Bool
    /// Whether the active vault account was unlocked when this snapshot was written.
    /// When `false`, `OpenVaultSSHBridge` must emit empty comments in `IDENTITIES_ANSWER`
    /// so vault item titles (`itemName`) are never disclosed while the vault is locked.
    public var isVaultUnlocked: Bool
    public let useBitwardenCompatPath: Bool
    public let activeAccountID: String?
    public let identities: [SSHPublicIdentityEntry]
    public let updatedAtEpochSeconds: Int64

    private enum CodingKeys: String, CodingKey {
        case version
        case generation
        case lockEpoch
        case isEnabled
        case isVaultUnlocked
        case useBitwardenCompatPath
        case activeAccountID
        case identities
        case updatedAtEpochSeconds
    }

    public init(
        version: Int = Self.currentVersion,
        generation: UInt64,
        lockEpoch: UInt64,
        isEnabled: Bool,
        useBitwardenCompatPath: Bool,
        activeAccountID: String?,
        identities: [SSHPublicIdentityEntry],
        updatedAtEpochSeconds: Int64 = Int64(Date().timeIntervalSince1970),
        isVaultUnlocked: Bool = false
    ) {
        self.version = version
        self.generation = generation
        self.lockEpoch = lockEpoch
        self.isEnabled = isEnabled
        self.isVaultUnlocked = isVaultUnlocked
        self.useBitwardenCompatPath = useBitwardenCompatPath
        self.activeAccountID = activeAccountID
        self.identities = identities
        self.updatedAtEpochSeconds = updatedAtEpochSeconds
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.version = try container.decode(Int.self, forKey: .version)
        self.generation = try container.decode(UInt64.self, forKey: .generation)
        self.lockEpoch = try container.decode(UInt64.self, forKey: .lockEpoch)
        self.isEnabled = try container.decode(Bool.self, forKey: .isEnabled)
        self.isVaultUnlocked = try container.decodeIfPresent(Bool.self, forKey: .isVaultUnlocked) ?? false
        self.useBitwardenCompatPath = try container.decode(Bool.self, forKey: .useBitwardenCompatPath)
        self.activeAccountID = try container.decodeIfPresent(String.self, forKey: .activeAccountID)
        self.identities = try container.decode([SSHPublicIdentityEntry].self, forKey: .identities)
        self.updatedAtEpochSeconds = try container.decode(Int64.self, forKey: .updatedAtEpochSeconds)
    }
}
