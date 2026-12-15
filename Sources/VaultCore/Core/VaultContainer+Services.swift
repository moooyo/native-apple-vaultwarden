import Foundation
import VaultPrimitives
import VaultAutoFillEngine
import VaultCoreAPI

/// Thin `VaultHub` (`VaultContainer`) facade routing SSH Agent and online-only Sends
/// operations to their dedicated services via `AccountExecutionContext` and thin host delegates.
extension VaultContainer {
    // MARK: - SSH Agent (`SSHAgentController`)

    public func sshAgentStatus() async -> SSHAgentStatus {
        await sshAgentController.status()
    }

    public func setSSHAgentEnabled(
        _ enabled: Bool,
        useBitwardenCompatPath: Bool
    ) async throws -> SSHAgentStatus {
        try await requireAnyUnlockedAccount()
        return try await sshAgentController.applyEnabled(
            enabled,
            useBitwardenCompatPath: useBitwardenCompatPath,
            persistPolicy: true,
            host: self
        )
    }

    public func stopSSHAgentForTeardown() async {
        await sshAgentController.stopForTeardown()
    }

    public func restoreSSHAgentListenerIfPersisted() async {
        guard let policy = try? await corePolicyPreferences(),
              policy.sshAgentEnabled else {
            return
        }
        _ = try? await sshAgentController.applyEnabled(
            true,
            useBitwardenCompatPath: policy.sshAgentUseCompatPath,
            persistPolicy: false,
            host: self
        )
    }

    @discardableResult
    func refreshSSHPublicIdentitiesBestEffort(accountID: String) async -> Bool {
        await sshAgentController.refreshPublicIdentitiesBestEffort(
            accountID: accountID,
            host: self
        )
    }

    // MARK: - Online-Only Bitwarden Sends (`SendService`)

    public func listSendSummaries(accountID: String) async throws -> [SendSummary] {
        try await withExecutionContext(for: accountID) { context in
            try await self.sendService.listSendSummaries(context: context)
        }
    }

    public func sendDetail(accountID: String, sendID: String) async throws -> SendDetailView {
        try await withExecutionContext(for: accountID) { context in
            try await self.sendService.sendDetail(context: context, sendID: sendID)
        }
    }

    public func revealSendSecret(
        accountID: String,
        sendID: String,
        field: SendSecretFieldKind
    ) async throws -> String {
        try await withExecutionContext(for: accountID) { context in
            try await self.sendService.revealSendSecret(
                context: context,
                sendID: sendID,
                field: field
            )
        }
    }

    public func sendEditDraft(accountID: String, sendID: String) async throws -> SendEditDraft {
        try await withExecutionContext(for: accountID) { context in
            try await self.sendService.sendEditDraft(context: context, sendID: sendID)
        }
    }

    public func createSend(
        accountID: String,
        draft: SendDraftInput,
        fileURL: URL?
    ) async throws -> SendSummary {
        let created = try await withExecutionContext(for: accountID) { context in
            try await self.sendService.createSend(
                context: context,
                draft: draft,
                fileURL: fileURL
            )
        }
        emit(.sendsChanged(accountID: accountID))
        return created
    }

    public func updateSend(
        accountID: String,
        sendID: String,
        draft: SendDraftInput
    ) async throws -> SendSummary {
        let updated = try await withExecutionContext(for: accountID) { context in
            try await self.sendService.updateSend(
                context: context,
                sendID: sendID,
                draft: draft
            )
        }
        emit(.sendsChanged(accountID: accountID))
        return updated
    }

    public func removeSendPassword(
        accountID: String,
        sendID: String
    ) async throws -> SendSummary {
        let updated = try await withExecutionContext(for: accountID) { context in
            try await self.sendService.removeSendPassword(
                context: context,
                sendID: sendID
            )
        }
        emit(.sendsChanged(accountID: accountID))
        return updated
    }

    public func deleteSend(accountID: String, sendID: String) async throws {
        try await withExecutionContext(for: accountID) { context in
            try await self.sendService.deleteSend(context: context, sendID: sendID)
        }
        emit(.sendsChanged(accountID: accountID))
    }
}
