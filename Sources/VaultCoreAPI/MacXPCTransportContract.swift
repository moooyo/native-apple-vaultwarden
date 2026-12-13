#if os(macOS)
import Foundation
import VaultPrimitives

// MARK: - Single-Source NSXPCInterface Protocols

/// Primary UI RPC interface exported by `OpenVaultCore` on `core-ui` to `OpenVault.app`.
@objc(OpenVaultCoreXPCProtocol)
public protocol OpenVaultCoreXPCProtocol {
    func invoke(
        _ requestData: Data,
        fileHandle: FileHandle?,
        reply: @escaping @Sendable (Data?, FileHandle?, String?) -> Void
    )

    func ping(_ reply: @escaping @Sendable (Bool) -> Void)

    /// Reports `(schemaVersion, schemaDigest, bundleVersion)` for upgrade & contract verification.
    func handshake(_ reply: @escaping @Sendable (UInt16, UInt64, String) -> Void)

    /// Cancels an in-flight core-owned biometric authentication dialog (`LAContext.invalidate()`).
    func cancelBiometricAuth(_ requestID: String)

    func shutdownForLock(_ reply: @escaping @Sendable () -> Void)
}

/// Dedicated SSH-signing RPC interface exported by `OpenVaultCore` on `core-ssh` strictly to `OpenVaultSSHBridge`.
@objc(OpenVaultCoreSSHXPCProtocol)
public protocol OpenVaultCoreSSHXPCProtocol {
    func invokeSSH(
        _ requestData: Data,
        reply: @escaping @Sendable (Data?, String?) -> Void
    )

    func cancelSSHRequest(_ requestID: String)
}

/// Callback interface exported by `OpenVault.app` to `OpenVaultCore`.
@objc(OpenVaultClientCallbackXPCProtocol)
public protocol OpenVaultClientCallbackXPCProtocol {
    func didEmitSessionEvent(_ eventData: Data)

    func requestSSHApproval(
        _ requestData: Data,
        reply: @escaping @Sendable (Data) -> Void
    )

    func cancelSSHApproval(_ requestID: String)

    func publishCredentialIdentities(
        _ commandData: Data,
        reply: @escaping @Sendable () -> Void
    )
}

// MARK: - Single-Source SSH Approval XPC Wire DTOs

public struct XPCSSHPeerIdentityDTO: Codable, Sendable, Equatable {
    public let uid: UInt32
    public let pid: Int32
    public let signingIdentifier: String?
    public let teamIdentifier: String?
    public let executablePath: String?
    public let displayName: String
    public let isCodeSigned: Bool

    public init(
        uid: UInt32,
        pid: Int32,
        signingIdentifier: String?,
        teamIdentifier: String?,
        executablePath: String?,
        displayName: String,
        isCodeSigned: Bool
    ) {
        self.uid = uid
        self.pid = pid
        self.signingIdentifier = signingIdentifier
        self.teamIdentifier = teamIdentifier
        self.executablePath = executablePath
        self.displayName = displayName
        self.isCodeSigned = isCodeSigned
    }
}

public struct XPCSSHApprovalRequestDTO: Codable, Sendable, Equatable {
    public let requestID: UUID
    public let accountID: String
    public let cipherID: String
    public let itemName: String
    public let publicKeyFingerprint: String
    public let peer: XPCSSHPeerIdentityDTO
    public let verifiedHostKeyFingerprint: String?
    public let verifiedHostName: String?
    public let isVaultLocked: Bool
    public let remainingTimeoutSeconds: TimeInterval

    public init(
        requestID: UUID,
        accountID: String,
        cipherID: String,
        itemName: String,
        publicKeyFingerprint: String,
        peer: XPCSSHPeerIdentityDTO,
        verifiedHostKeyFingerprint: String?,
        verifiedHostName: String?,
        isVaultLocked: Bool,
        remainingTimeoutSeconds: TimeInterval
    ) {
        self.requestID = requestID
        self.accountID = accountID
        self.cipherID = cipherID
        self.itemName = itemName
        self.publicKeyFingerprint = publicKeyFingerprint
        self.peer = peer
        self.verifiedHostKeyFingerprint = verifiedHostKeyFingerprint
        self.verifiedHostName = verifiedHostName
        self.isVaultLocked = isVaultLocked
        self.remainingTimeoutSeconds = remainingTimeoutSeconds
    }
}

public enum XPCSSHApprovalDurationDTO: Codable, Sendable, Equatable {
    case once
    case minutes(Int)
    case untilLock
}

public enum XPCSSHApprovalDecisionDTO: Codable, Sendable, Equatable {
    case approved(duration: XPCSSHApprovalDurationDTO)
    case denied
}

// MARK: - Single-Source AutoFill Credential Identity XPC Wire DTOs

public struct XPCCredentialIdentityDTO: Codable, Sendable, Equatable, Hashable {
    public let recordIdentifier: String
    public let kind: CredentialRecordIdentifier.Kind
    public let serviceIdentifier: String
    public let user: String
    public let rpID: String?
    public let credentialID: Data?
    public let userHandle: Data?
    public let rank: Int

    public init(
        recordIdentifier: String,
        kind: CredentialRecordIdentifier.Kind,
        serviceIdentifier: String,
        user: String,
        rpID: String?,
        credentialID: Data?,
        userHandle: Data?,
        rank: Int
    ) {
        self.recordIdentifier = recordIdentifier
        self.kind = kind
        self.serviceIdentifier = serviceIdentifier
        self.user = user
        self.rpID = rpID
        self.credentialID = credentialID
        self.userHandle = userHandle
        self.rank = rank
    }
}

public enum XPCCredentialIdentityCommandDTO: Codable, Sendable, Equatable {
    case replaceAll([XPCCredentialIdentityDTO])
    case applyIncremental(add: [XPCCredentialIdentityDTO], remove: [XPCCredentialIdentityDTO])
    case removeAll
}
#endif
