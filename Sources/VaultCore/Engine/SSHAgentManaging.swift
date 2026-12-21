import Foundation

/// Host-side hook allowing macOS to plug in the optional `VaultSSHAgent` module without
/// compiling or linking any SSH agent protocol/socket code into `VaultCore` or iOS.
public protocol SSHAgentManaging: Sendable {
    func status(approvalPolicy: SSHApprovalPolicyPreference) async -> SSHAgentStatus
    func applyEnabled(
        _ enabled: Bool,
        bitwardenCompatEnabled: Bool,
        approvalPolicy: SSHApprovalPolicyPreference
    ) async throws -> SSHAgentStatus
    func updateApprovalPolicy(_ policy: SSHApprovalPolicyPreference) async
    func clearApprovals() async
    func stopForTeardown() async
    func refreshPublicIdentities() async
}

/// Default no-op implementation used on iOS and headless tests where SSH agent is unavailable.
public struct NoopSSHAgentManager: SSHAgentManaging, Sendable {
    public init() {}

    public func status(approvalPolicy: SSHApprovalPolicyPreference) async -> SSHAgentStatus {
        SSHAgentStatus(approvalPolicy: approvalPolicy)
    }

    public func applyEnabled(
        _ enabled: Bool,
        bitwardenCompatEnabled: Bool,
        approvalPolicy: SSHApprovalPolicyPreference
    ) async throws -> SSHAgentStatus {
        SSHAgentStatus(approvalPolicy: approvalPolicy)
    }

    public func updateApprovalPolicy(_ policy: SSHApprovalPolicyPreference) async {}
    public func clearApprovals() async {}
    public func stopForTeardown() async {}
    public func refreshPublicIdentities() async {}
}
