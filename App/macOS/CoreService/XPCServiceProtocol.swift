import Foundation
import SSHAgentCore
import VaultProtocol
import VaultSync

// MARK: - NSXPCInterface Protocols

/// Primary RPC interface exported by the embedded `OpenVaultCore.xpc` service
/// to the host `OpenVault.app` process.
///
/// The explicit `@objc(...)` names ensure strict Objective-C protocol ABI parity
/// when mirrored inside `App/macOS/App/XPCVaultCoreClient.swift`.
@objc(OpenVaultCoreXPCProtocol)
protocol OpenVaultCoreXPCProtocol {
    /// Executes a JSON-encoded `XPCRequestEnvelope` via `XPCRequestDispatcher` and replies with
    /// either a JSON-encoded `XPCResponseEnvelope` (`data`) or a transport/framing error (`errorMessage`).
    ///
    /// When `fileHandle` is provided (for sandbox-crossing file Send uploads or vault transfers),
    /// the XPC service streams it into a `0o600` temporary file inside its sandbox container and
    /// deletes that temporary file unconditionally on completion.
    func invoke(
        _ requestData: Data,
        fileHandle: FileHandle?,
        reply: @escaping @Sendable (Data?, String?) -> Void
    )

    /// Lightweight liveness probe for XPC connection health checks.
    func ping(_ reply: @escaping @Sendable (Bool) -> Void)

    /// Reports whether an encrypted SQLCipher database file already exists inside the
    /// XPC service's data directory so the foreground host app can guard against generating
    /// a mismatched key if a local Login Keychain entry is missing.
    func hasExistingDatabase(_ reply: @escaping @Sendable (Bool) -> Void)

    /// Supplies the 32-byte SQLCipher database passphrase loaded by the foreground host app
    /// (required for the unsigned `local` profile because sandboxed XPC services cannot
    /// interact with the legacy macOS Login Keychain).
    func bootstrapWithDatabasePassphrase(
        _ passphrase: Data,
        reply: @escaping @Sendable (String?) -> Void
    )

    /// Unlocks `accountID` using a 64-byte user key unwrapped by the foreground `OpenVault.app`
    /// process using the live `LAContext` that evaluated its embedded `LAAuthenticationView`.
    func unlockWithPreverifiedBiometricUserKey(
        _ accountID: String,
        userKeyData: Data,
        reply: @escaping @Sendable (Data?, String?) -> Void
    )

    /// Locks all accounts, erases in-memory key material, stops the SSH agent, checkpoints and
    /// closes SQLCipher cleanly, replies to the host app, and exits the XPC service process so
    /// the OS reclaims all virtual memory pages.
    func shutdownForLock(_ reply: @escaping @Sendable () -> Void)
}

/// Callback interface exported by the host `OpenVault.app` process to `OpenVaultCore.xpc`
/// over the connection's `remoteObjectInterface`.
@objc(OpenVaultClientCallbackXPCProtocol)
protocol OpenVaultClientCallbackXPCProtocol {
    /// Delivers a JSON-encoded `VaultSessionEvent` in real time from the XPC core service
    /// to the macOS UI process.
    func didEmitSessionEvent(_ eventData: Data)

    /// Forwards a JSON-encoded `XPCSSHApprovalRequestDTO` from `SSHAgentCore` to the UI process's
    /// floating SSH approval panel and awaits a JSON-encoded `XPCSSHApprovalDecisionDTO`.
    func requestSSHApproval(
        _ requestData: Data,
        reply: @escaping @Sendable (Data) -> Void
    )

    /// Forwards a JSON-encoded `XPCCredentialIdentityCommandDTO` from `OpenVaultCore.xpc`
    /// to the containing `OpenVault.app` process so `ASCredentialIdentityStore.shared` runs
    /// inside the app bundle that embeds `OpenVaultAutoFill.appex`.
    func publishCredentialIdentities(
        _ commandData: Data,
        reply: @escaping @Sendable () -> Void
    )
}

// MARK: - SSH Approval XPC Wire DTOs

/// Codable wire representation of `SSHPeerIdentity` sent across XPC for SSH approval prompts.
struct XPCSSHPeerIdentityDTO: Codable, Sendable, Equatable {
    let uid: UInt32
    let pid: Int32
    let signingIdentifier: String?
    let teamIdentifier: String?
    let executablePath: String?
    let displayName: String
    let isCodeSigned: Bool

    init(_ peer: SSHPeerIdentity) {
        self.uid = peer.uid
        self.pid = peer.pid
        self.signingIdentifier = peer.signingIdentifier
        self.teamIdentifier = peer.teamIdentifier
        self.executablePath = peer.executablePath
        self.displayName = peer.displayName
        self.isCodeSigned = peer.isCodeSigned
    }
}

/// Codable wire representation of `SSHApprovalRequest` forwarded from `OpenVaultCore.xpc`
/// to `OpenVault.app` over `OpenVaultClientCallbackXPCProtocol.requestSSHApproval(_:reply:)`.
struct XPCSSHApprovalRequestDTO: Codable, Sendable, Equatable {
    let requestID: UUID
    let accountID: String
    let cipherID: String
    let itemName: String
    let publicKeyFingerprint: String
    let peer: XPCSSHPeerIdentityDTO
    let verifiedHostKeyFingerprint: String?
    let verifiedHostName: String?
    let isVaultLocked: Bool
    let remainingTimeoutSeconds: TimeInterval

    init(_ request: SSHApprovalRequest, now: ContinuousClock.Instant = .now) {
        let remaining = now.duration(to: request.deadline)
        let (seconds, attoseconds) = remaining.components
        let timeoutSeconds = max(0, TimeInterval(seconds) + TimeInterval(attoseconds) / 1e18)

        self.requestID = request.requestID
        self.accountID = request.accountID
        self.cipherID = request.cipherID
        self.itemName = request.itemName
        self.publicKeyFingerprint = request.publicKeyFingerprint
        self.peer = XPCSSHPeerIdentityDTO(request.peer)
        self.verifiedHostKeyFingerprint = request.verifiedHostKeyFingerprint
        self.verifiedHostName = request.verifiedHostName
        self.isVaultLocked = request.isVaultLocked
        self.remainingTimeoutSeconds = timeoutSeconds
    }
}

/// Codable wire representation of `SSHApprovalDuration`.
enum XPCSSHApprovalDurationDTO: Codable, Sendable, Equatable {
    case once
    case minutes(Int)
    case untilLock

    var domainValue: SSHApprovalDuration {
        switch self {
        case .once:
            return .once
        case .minutes(let count):
            return .minutes(count)
        case .untilLock:
            return .untilLock
        }
    }
}

/// Codable wire representation of `SSHApprovalDecision` returned by `OpenVault.app`
/// in reply to `OpenVaultClientCallbackXPCProtocol.requestSSHApproval(_:reply:)`.
enum XPCSSHApprovalDecisionDTO: Codable, Sendable, Equatable {
    case approved(duration: XPCSSHApprovalDurationDTO)
    case denied

    var domainValue: SSHApprovalDecision {
        switch self {
        case .approved(let duration):
            return .approved(duration: duration.domainValue)
        case .denied:
            return .denied
        }
    }
}

// MARK: - AutoFill Credential Identity XPC Wire DTOs

/// Codable wire representation of `PublishedCredentialIdentity` forwarded from `OpenVaultCore.xpc`
/// to `OpenVault.app` so `ASCredentialIdentityStore.shared` executes inside the containing app.
struct XPCCredentialIdentityDTO: Codable, Sendable, Equatable, Hashable {
    let recordIdentifier: String
    let kind: CredentialRecordIdentifier.Kind
    let serviceIdentifier: String
    let user: String
    let rpID: String?
    let credentialID: Data?
    let userHandle: Data?
    let rank: Int

    init(_ identity: PublishedCredentialIdentity) {
        self.recordIdentifier = identity.recordIdentifier
        self.kind = identity.kind
        self.serviceIdentifier = identity.serviceIdentifier
        self.user = identity.user
        self.rpID = identity.rpID
        self.credentialID = identity.credentialID
        self.userHandle = identity.userHandle
        self.rank = identity.rank
    }
}

/// Codable command forwarded over `OpenVaultClientCallbackXPCProtocol.publishCredentialIdentities`.
enum XPCCredentialIdentityCommandDTO: Codable, Sendable, Equatable {
    case replaceAll([XPCCredentialIdentityDTO])
    case applyIncremental(add: [XPCCredentialIdentityDTO], remove: [XPCCredentialIdentityDTO])
    case removeAll
}
