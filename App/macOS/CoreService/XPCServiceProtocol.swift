import Foundation
import SSHAgentCore
import VaultCoreAPI
import VaultProtocol
import VaultSync

// MARK: - Extended Client Callback XPC Protocol

/// Extended callback interface exported by `OpenVault.app` to `OpenVaultCore.xpc`,
/// adding out-of-band SSH approval cancellation on top of `OpenVaultClientCallbackXPCProtocol`.
@objc(OpenVaultExtendedClientCallbackXPCProtocol)
protocol OpenVaultExtendedClientCallbackXPCProtocol: OpenVaultClientCallbackXPCProtocol {
    func cancelSSHApproval(_ requestID: String)
}

// MARK: - CoreService Domain Mappers for VaultCoreAPI Single-Source XPC DTOs

extension XPCSSHPeerIdentityDTO {
    init(_ peer: SSHPeerIdentity) {
        self.init(
            uid: peer.uid,
            pid: peer.pid,
            signingIdentifier: peer.signingIdentifier,
            teamIdentifier: peer.teamIdentifier,
            executablePath: peer.executablePath,
            displayName: peer.displayName,
            isCodeSigned: peer.isCodeSigned
        )
    }
}

extension XPCSSHApprovalRequestDTO {
    init(_ request: SSHApprovalRequest, now: ContinuousClock.Instant = .now) {
        let remaining = now.duration(to: request.deadline)
        let (seconds, attoseconds) = remaining.components
        let timeoutSeconds = max(0, TimeInterval(seconds) + TimeInterval(attoseconds) / 1e18)

        self.init(
            requestID: request.requestID,
            accountID: request.accountID,
            cipherID: request.cipherID,
            itemName: request.itemName,
            publicKeyFingerprint: request.publicKeyFingerprint,
            peer: XPCSSHPeerIdentityDTO(request.peer),
            verifiedHostKeyFingerprint: request.verifiedHostKeyFingerprint,
            verifiedHostName: request.verifiedHostName,
            isVaultLocked: request.isVaultLocked,
            remainingTimeoutSeconds: timeoutSeconds
        )
    }
}

extension XPCSSHApprovalDurationDTO {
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

extension XPCSSHApprovalDecisionDTO {
    var domainValue: SSHApprovalDecision {
        switch self {
        case .approved(let duration):
            return .approved(duration: duration.domainValue)
        case .denied:
            return .denied
        }
    }
}

extension XPCCredentialIdentityDTO {
    init(_ identity: PublishedCredentialIdentity) {
        self.init(
            recordIdentifier: identity.recordIdentifier,
            kind: identity.kind,
            serviceIdentifier: identity.serviceIdentifier,
            user: identity.user,
            rpID: identity.rpID,
            credentialID: identity.credentialID,
            userHandle: identity.userHandle,
            rank: identity.rank
        )
    }
}
