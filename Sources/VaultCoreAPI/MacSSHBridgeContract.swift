import Foundation
import VaultPrimitives

/// Structured OpenSSH `SSH_AGENTC_SIGN_REQUEST` relayed directly from the zero-privilege
/// `OpenVaultSSHBridge` LaunchAgent to `OpenVaultCore.app` over the isolated `core-ssh`
/// Mach endpoint for Core-owned approval and single-item JIT signing.
public struct SSHBridgeSignRequest: Codable, Sendable, Equatable {
    public let requestID: UUID
    public let accountID: String
    public let cipherID: String
    public let itemName: String
    public let publicKeyBlob: Data
    public let publicKeyFingerprint: String
    public let dataToSign: Data
    public let flags: UInt32
    public let peerUID: UInt32
    public let peerPID: Int32
    public let peerSigningIdentifier: String?
    public let peerTeamIdentifier: String?
    public let peerExecutablePath: String?
    public let peerDisplayName: String
    public let peerIsCodeSigned: Bool
    public let verifiedHostKeyFingerprint: String?
    public let verifiedHostName: String?

    public init(
        requestID: UUID = UUID(),
        accountID: String,
        cipherID: String,
        itemName: String,
        publicKeyBlob: Data,
        publicKeyFingerprint: String,
        dataToSign: Data,
        flags: UInt32,
        peerUID: UInt32,
        peerPID: Int32,
        peerSigningIdentifier: String?,
        peerTeamIdentifier: String?,
        peerExecutablePath: String?,
        peerDisplayName: String,
        peerIsCodeSigned: Bool,
        verifiedHostKeyFingerprint: String?,
        verifiedHostName: String?
    ) {
        self.requestID = requestID
        self.accountID = accountID
        self.cipherID = cipherID
        self.itemName = itemName
        self.publicKeyBlob = publicKeyBlob
        self.publicKeyFingerprint = publicKeyFingerprint
        self.dataToSign = dataToSign
        self.flags = flags
        self.peerUID = peerUID
        self.peerPID = peerPID
        self.peerSigningIdentifier = peerSigningIdentifier
        self.peerTeamIdentifier = peerTeamIdentifier
        self.peerExecutablePath = peerExecutablePath
        self.peerDisplayName = peerDisplayName
        self.peerIsCodeSigned = peerIsCodeSigned
        self.verifiedHostKeyFingerprint = verifiedHostKeyFingerprint
        self.verifiedHostName = verifiedHostName
    }
}

/// Wire response for `SSHBridgeSignRequest` containing the OpenSSH signature blob on approval.
public struct SSHBridgeSignResponse: Codable, Sendable, Equatable {
    public let signatureBlob: Data?
    public let deniedReason: String?

    public init(signatureBlob: Data?, deniedReason: String? = nil) {
        self.signatureBlob = signatureBlob
        self.deniedReason = deniedReason
    }

    public static func approved(_ signatureBlob: Data) -> Self {
        Self(signatureBlob: signatureBlob, deniedReason: nil)
    }

    public static func denied(_ reason: String = "Signing request denied.") -> Self {
        Self(signatureBlob: nil, deniedReason: reason)
    }
}

/// Shared constants for the App-Group-free `OpenVaultSSHBridge` <-> `OpenVaultCore.app` (`core-ssh`) contract.
public enum SSHBridgeRuntimeContract {
    /// Primary home-relative Unix domain socket filename bound by `OpenVaultSSHBridge`.
    public static let primarySocketFilename = ".openvault-ssh-agent.sock"

    /// Bitwarden-compatible home-relative Unix domain symlink filename reconciled by `OpenVaultSSHBridge`.
    public static let compatSocketFilename = ".bitwarden-ssh-agent.sock"

    /// Zero-payload Darwin notification name posted by `OpenVaultCore.app` whenever SSH identity
    /// or compatibility-symlink state changes so `OpenVaultSSHBridge` refreshes over `core-ssh`.
    public static func configChangedNotificationName(bundleID: String) -> String {
        "\(bundleID).ssh-bridge.config-changed"
    }
}


