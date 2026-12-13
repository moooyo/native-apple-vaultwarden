import Foundation
import VaultProtocol

/// Structured OpenSSH `SSH_AGENTC_SIGN_REQUEST` relayed from the zero-privilege
/// `OpenVaultSSHBridge` LaunchAgent through `OpenVault.app` into `OpenVaultCore.xpc`
/// for interactive approval + single-item JIT signing.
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

#if os(macOS)
/// Mach XPC protocol exported by the `OpenVaultSSHBridge` LaunchAgent (`SMAppService`).
/// `OpenVault.app` connects to this Mach service and registers its signing callback interface.
@objc(OpenVaultSSHBridgeXPCProtocol)
public protocol OpenVaultSSHBridgeXPCProtocol {
    func registerHostSigner(_ reply: @escaping @Sendable (Bool) -> Void)
    func ping(_ reply: @escaping @Sendable (Bool) -> Void)
    func reloadIdentities(_ reply: @escaping @Sendable (Bool) -> Void)
}

/// Callback XPC protocol exported by `OpenVault.app` to `OpenVaultSSHBridge` for relaying
/// `SSH_AGENTC_SIGN_REQUEST` payloads to `OpenVaultCore.xpc` (with Option A Touch ID approval).
@objc(OpenVaultSSHBridgeHostCallbackXPCProtocol)
public protocol OpenVaultSSHBridgeHostCallbackXPCProtocol {
    func performSSHSign(
        _ requestData: Data,
        reply: @escaping @Sendable (Data) -> Void
    )
}
#endif
