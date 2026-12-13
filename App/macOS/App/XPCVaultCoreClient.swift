import AuthenticationServices
import Darwin
import Distributed
import Foundation
import os
import VaultCoreAPI
import VaultProtocol

/// Host-app executor for `ASCredentialIdentityStore.shared`, running inside `OpenVault.app`
/// (the containing app bundle that embeds `OpenVaultAutoFill.appex`).
private final class MacHostCredentialIdentityStore: Sendable {
    private let cached = OSAllocatedUnfairLock(initialState: Set<XPCCredentialIdentityDTO>())
    private let logger = Logger(
        subsystem: Bundle.main.bundleIdentifier ?? "dev.moooyo.openvault",
        category: "AutoFillStore"
    )

    func execute(_ command: XPCCredentialIdentityCommandDTO) async {
        let store = ASCredentialIdentityStore.shared

        switch command {
        case .replaceAll(let identities):
            cached.withLock { $0 = Set(identities) }
            let state = await store.state()
            guard state.isEnabled else {
                logger.notice("AutoFill store disabled; deferred replaceAll (\(identities.count, privacy: .public) identities).")
                return
            }
            let entries = identities.compactMap(Self.makeASIdentity)
            do {
                try await store.replaceCredentialIdentities(entries)
                logger.notice("Published \(entries.count, privacy: .public) credential identities to macOS AutoFill store.")
            } catch {
                logger.error("Failed to publish AutoFill identities: \(LogRedaction.redact(error.localizedDescription), privacy: .public)")
            }

        case .applyIncremental(let add, let remove):
            let snapshot = cached.withLock { state -> [XPCCredentialIdentityDTO] in
                state.subtract(remove)
                state.formUnion(add)
                return Array(state)
            }
            let state = await store.state()
            guard state.isEnabled else {
                logger.notice("AutoFill store disabled; deferred incremental update.")
                return
            }
            do {
                if state.supportsIncrementalUpdates {
                    let toRemove = remove.compactMap(Self.makeASIdentity)
                    if !toRemove.isEmpty {
                        try await store.removeCredentialIdentities(toRemove)
                    }
                    let toAdd = add.compactMap(Self.makeASIdentity)
                    if !toAdd.isEmpty {
                        try await store.saveCredentialIdentities(toAdd)
                    }
                    logger.notice("Updated macOS AutoFill store incrementally (+\(toAdd.count, privacy: .public), -\(toRemove.count, privacy: .public)).")
                } else {
                    let entries = snapshot.compactMap(Self.makeASIdentity)
                    try await store.replaceCredentialIdentities(entries)
                    logger.notice("Replaced \(entries.count, privacy: .public) macOS AutoFill identities.")
                }
            } catch {
                logger.error("Failed to update AutoFill identities: \(LogRedaction.redact(error.localizedDescription), privacy: .public)")
            }

        case .removeAll:
            cached.withLock { $0.removeAll(keepingCapacity: false) }
            let state = await store.state()
            guard state.isEnabled else { return }
            do {
                try await store.removeAllCredentialIdentities()
                logger.notice("Cleared all macOS AutoFill credential identities.")
            } catch {
                logger.error("Failed to clear AutoFill identities: \(LogRedaction.redact(error.localizedDescription), privacy: .public)")
            }
        }
    }

    private static func makeASIdentity(_ identity: XPCCredentialIdentityDTO) -> (any ASCredentialIdentity)? {
        switch identity.kind {
        case .password:
            let serviceType: ASCredentialServiceIdentifier.IdentifierType =
                identity.serviceIdentifier.contains("://") ? .URL : .domain
            let serviceID = ASCredentialServiceIdentifier(
                identifier: identity.serviceIdentifier,
                type: serviceType
            )
            let passwordIdentity = ASPasswordCredentialIdentity(
                serviceIdentifier: serviceID,
                user: identity.user,
                recordIdentifier: identity.recordIdentifier
            )
            passwordIdentity.rank = identity.rank
            return passwordIdentity

        case .oneTimeCode:
            let serviceType: ASCredentialServiceIdentifier.IdentifierType =
                identity.serviceIdentifier.contains("://") ? .URL : .domain
            let serviceID = ASCredentialServiceIdentifier(
                identifier: identity.serviceIdentifier,
                type: serviceType
            )
            let otpIdentity = ASOneTimeCodeCredentialIdentity(
                serviceIdentifier: serviceID,
                label: identity.user,
                recordIdentifier: identity.recordIdentifier
            )
            otpIdentity.rank = identity.rank
            return otpIdentity

        case .passkey:
            guard let rpID = identity.rpID,
                  !rpID.isEmpty,
                  let credentialID = identity.credentialID,
                  !credentialID.isEmpty,
                  let userHandle = identity.userHandle else {
                return nil
            }
            let passkeyIdentity = ASPasskeyCredentialIdentity(
                relyingPartyIdentifier: rpID,
                userName: identity.user,
                credentialID: credentialID,
                userHandle: userHandle,
                recordIdentifier: identity.recordIdentifier
            )
            passkeyIdentity.rank = identity.rank
            return passkeyIdentity
        }
    }
}

// MARK: - Extended Client Callback XPC Protocol

/// Matching extended callback protocol negotiated with `OpenVaultCore.xpc` for out-of-band
/// SSH approval panel cancellation on top of `OpenVaultClientCallbackXPCProtocol`.
@objc(OpenVaultExtendedClientCallbackXPCProtocol)
private protocol OpenVaultExtendedClientCallbackXPCProtocol: OpenVaultClientCallbackXPCProtocol {
    func cancelSSHApproval(_ requestID: String)
}

// MARK: - XPC Vault Core Client

/// Host-app XPC client implementing `VaultCoreServicing` via a Swift `distributed actor`
/// (`VaultCoreDistributedActor` + `XPCDistributedActorSystem`) over the embedded
/// `OpenVaultCore.xpc` service with compact binary wire framing, push session events,
/// SSH approval callbacks, sandbox-crossing file-handle transfer, and immediate memory
/// reclamation on lock.
final class XPCVaultCoreClient: VaultCoreServicing, XPCDistributedTransport, @unchecked Sendable {
    typealias SSHApprovalHandler = @MainActor @Sendable (XPCSSHApprovalRequestDTO) async -> XPCSSHApprovalDecisionDTO
    typealias CancelSSHApprovalHandler = @MainActor @Sendable (String) -> Void

    private static let idempotentReconnectMethods: Set<String> = [
        "accounts",
        "activeAccount",
        "vaultSnapshot",
        "searchSummaries",
        "cipherDetail",
        "totpCode",
        "activeTOTPCodes",
        "pendingOutbox",
        "listSends",
        "healthReport",
        "generatorHistory",
        "corePolicyPreferences",
        "sshAgentStatus",
    ]

    private final class SendableXPCConnectionBox: @unchecked Sendable {
        let id = UUID()
        let connection: NSXPCConnection

        init(_ connection: NSXPCConnection) {
            self.connection = connection
        }
    }

    private struct State: Sendable {
        var connectionBox: SendableXPCConnectionBox?
        var connectionEpoch: UInt64 = 0
        var eventContinuations: [UUID: AsyncStream<VaultSessionEvent>.Continuation] = [:]
        var sshApprovalHandler: SSHApprovalHandler?
        var cancelSSHApprovalHandler: CancelSSHApprovalHandler?
    }

    /// Weak transport bridge preventing a retain cycle between `XPCVaultCoreClient` and
    /// its owned `XPCDistributedActorSystem`.
    private final class TransportBridge: XPCDistributedTransport, @unchecked Sendable {
        weak var client: XPCVaultCoreClient?

        func sendInvocation(
            _ data: Data,
            targetIdentifier: String,
            fileHandle: XPCSendableFileHandle?
        ) async throws -> Data {
            guard let client else {
                throw VaultCoreError.storage("XPCVaultCoreClient was deallocated before invocation completed.")
            }
            return try await client.sendInvocation(
                data,
                targetIdentifier: targetIdentifier,
                fileHandle: fileHandle
            )
        }
    }

    private final class CallbackExportedObject: NSObject, OpenVaultExtendedClientCallbackXPCProtocol, @unchecked Sendable {
        weak var client: XPCVaultCoreClient?

        func didEmitSessionEvent(_ eventData: Data) {
            client?.handleIncomingSessionEvent(eventData)
        }

        func requestSSHApproval(
            _ requestData: Data,
            reply: @escaping @Sendable (Data) -> Void
        ) {
            guard let client else {
                let denied = (try? XPCWireCodec.encode(XPCSSHApprovalDecisionDTO.denied)) ?? Data()
                reply(denied)
                return
            }
            client.handleIncomingSSHApproval(requestData, reply: reply)
        }

        func cancelSSHApproval(_ requestID: String) {
            client?.handleIncomingCancelSSHApproval(requestID)
        }

        func publishCredentialIdentities(
            _ commandData: Data,
            reply: @escaping @Sendable () -> Void
        ) {
            guard let client else {
                reply()
                return
            }
            client.handleIncomingCredentialIdentityPublish(commandData, reply: reply)
        }
    }

    private let state = OSAllocatedUnfairLock(initialState: State())
    private let callbackObject = CallbackExportedObject()
    private let hostCredentialStore = MacHostCredentialIdentityStore()
    private let actorSystem: XPCDistributedActorSystem
    private let remoteCore: VaultCoreDistributedActor
    private let logger = Logger(
        subsystem: Bundle.main.bundleIdentifier ?? "dev.moooyo.openvault",
        category: "XPCVaultCoreClient"
    )

    init(sshApprovalHandler: SSHApprovalHandler? = nil) {
        let bridge = TransportBridge()
        let system = XPCDistributedActorSystem(transport: bridge)
        self.actorSystem = system
        self.remoteCore = try! VaultCoreDistributedActor.resolve(id: .coreService, using: system)
        bridge.client = self
        callbackObject.client = self
        state.withLock { $0.sshApprovalHandler = sshApprovalHandler }
    }

    deinit {
        let (connectionBox, continuations) = state.withLock { s -> (SendableXPCConnectionBox?, [AsyncStream<VaultSessionEvent>.Continuation]) in
            let existing = s.connectionBox
            s.connectionBox = nil
            let streams = Array(s.eventContinuations.values)
            s.eventContinuations.removeAll()
            return (existing, streams)
        }
        connectionBox?.connection.invalidate()
        for continuation in continuations {
            continuation.finish()
        }
    }

    /// Registers or replaces the `@MainActor` presenter invoked when `OpenVaultCore.xpc`
    /// requests interactive SSH signing approval.
    func setSSHApprovalHandler(_ handler: SSHApprovalHandler?) {
        state.withLock { $0.sshApprovalHandler = handler }
    }

    /// Registers or replaces the `@MainActor` cancellation handler invoked when `OpenVaultCore.xpc`
    /// cancels or times out a pending SSH signing approval request.
    func setCancelSSHApprovalHandler(_ handler: CancelSSHApprovalHandler?) {
        state.withLock { $0.cancelSSHApprovalHandler = handler }
    }

    // MARK: - Events & Accounts

    func events() async -> AsyncStream<VaultSessionEvent> {
        let token = UUID()
        return AsyncStream { [weak self] continuation in
            guard let self else {
                continuation.finish()
                return
            }
            self.state.withLock { s in
                s.eventContinuations[token] = continuation
            }
            continuation.onTermination = { [weak self] _ in
                self?.state.withLock { s in
                    _ = s.eventContinuations.removeValue(forKey: token)
                }
            }
        }
    }

    func accounts() async throws -> [AccountInfo] {
        try await remoteCore.accounts()
    }

    func activeAccount() async throws -> AccountInfo? {
        try await remoteCore.activeAccount()
    }

    func switchActiveAccount(accountID: String) async throws -> AccountInfo {
        try await remoteCore.switchActiveAccount(accountID: accountID)
    }

    // MARK: - Auth & Unlock

    func signIn(_ request: LoginRequest) async throws -> LoginOutcome {
        try await remoteCore.signIn(request)
    }

    func sendTwoFactorEmailCode(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String,
        password: String
    ) async throws {
        try await remoteCore.sendTwoFactorEmailCode(
            serverURL: serverURL,
            identityURL: identityURL,
            apiURL: apiURL,
            email: email,
            password: password
        )
    }

    func requestPasswordHint(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String
    ) async throws {
        try await remoteCore.requestPasswordHint(
            serverURL: serverURL,
            identityURL: identityURL,
            apiURL: apiURL,
            email: email
        )
    }

    func unlockWithMasterPassword(accountID: String, password: String) async throws -> AccountInfo {
        try await remoteCore.unlockWithMasterPassword(accountID: accountID, password: password)
    }

    func unlockWithBiometrics(
        accountID: String,
        reason: String,
        externalizedContext: Data?
    ) async throws -> AccountInfo {
        let authRequestID = UUID()
        return try await withTaskCancellationHandler {
            try await XPCInvocationContext.$biometricRequestID.withValue(authRequestID) {
                try await remoteCore.unlockWithBiometrics(
                    accountID: accountID,
                    reason: reason,
                    externalizedContext: externalizedContext
                )
            }
        } onCancel: {
            self.sendCancelBiometricAuth(requestID: authRequestID)
        }
    }

    private func sendCancelBiometricAuth(requestID: UUID) {
        let connectionBox = state.withLock { $0.connectionBox }
        guard let proxy = connectionBox?.connection.remoteObjectProxyWithErrorHandler({ _ in })
            as? OpenVaultCoreXPCProtocol else {
            return
        }
        proxy.cancelBiometricAuth(requestID.uuidString)
    }

    func enableBiometricUnlock(accountID: String) async throws {
        try await remoteCore.enableBiometricUnlock(accountID: accountID)
    }

    func disableBiometricUnlock(accountID: String) async throws {
        try await remoteCore.disableBiometricUnlock(accountID: accountID)
    }

    @discardableResult
    func lock(accountID: String) async -> LockResult {
        let result = (try? await remoteCore.lock(accountID: accountID)) ?? LockResult()
        if !result.anyAccountRemainsUnlocked {
            await shutdownAndInvalidateForLock(restoreSSHListener: result.sshAgentShouldStayListening)
        }
        return result
    }

    @discardableResult
    func lockAll() async -> LockResult {
        let result = (try? await remoteCore.lockAll()) ?? LockResult()
        await shutdownAndInvalidateForLock(restoreSSHListener: result.sshAgentShouldStayListening)
        return result
    }

    func signOut(accountID: String) async throws {
        try await remoteCore.signOut(accountID: accountID)
    }

    // MARK: - Summary-First Vault & Unified Search

    func vaultSnapshot(accountID: String, scope: VaultScope) async throws -> VaultSnapshot {
        try await remoteCore.vaultSnapshot(accountID: accountID, scope: scope)
    }

    func searchSummaries(
        accountID: String,
        query: String,
        scope: VaultScope,
        typeFilter: CipherType?,
        folderID: String?
    ) async throws -> [CipherSummary] {
        try await remoteCore.searchSummaries(
            accountID: accountID,
            query: query,
            scope: scope,
            typeFilter: typeFilter,
            folderID: folderID
        )
    }

    // MARK: - Redacted JIT Single-Item Inspection & Mutations

    func cipherDetail(accountID: String, cipherID: String) async throws -> CipherDetailView {
        try await remoteCore.cipherDetail(accountID: accountID, cipherID: cipherID)
    }

    func cipherEditDraft(
        accountID: String,
        cipherID: String,
        repromptPassword: String?
    ) async throws -> CipherEditDraft {
        try await remoteCore.cipherEditDraft(
            accountID: accountID,
            cipherID: cipherID,
            repromptPassword: repromptPassword
        )
    }

    func revealSecret(
        accountID: String,
        cipherID: String,
        field: SecretFieldKind,
        repromptPassword: String?
    ) async throws -> String {
        try await remoteCore.revealSecret(
            accountID: accountID,
            cipherID: cipherID,
            field: field,
            repromptPassword: repromptPassword
        )
    }

    func totpCode(accountID: String, cipherID: String, at date: Date) async throws -> TOTPCodeSnapshot {
        try await remoteCore.totpCode(accountID: accountID, cipherID: cipherID, at: date)
    }

    func activeTOTPCodes(accountID: String, at date: Date) async throws -> [TOTPCodeSnapshot] {
        try await remoteCore.activeTOTPCodes(accountID: accountID, at: date)
    }

    func createCipher(accountID: String, draft: CipherCreateInput) async throws -> CipherSummary {
        try await remoteCore.createCipher(accountID: accountID, draft: draft)
    }

    func patchCipher(accountID: String, patch: CipherPatch) async throws -> CipherSummary {
        try await remoteCore.patchCipher(accountID: accountID, patch: patch)
    }

    func trashCipher(accountID: String, cipherID: String) async throws {
        try await remoteCore.trashCipher(accountID: accountID, cipherID: cipherID)
    }

    func restoreCipher(accountID: String, cipherID: String) async throws {
        try await remoteCore.restoreCipher(accountID: accountID, cipherID: cipherID)
    }

    func archiveCipher(accountID: String, cipherID: String) async throws {
        try await remoteCore.archiveCipher(accountID: accountID, cipherID: cipherID)
    }

    func unarchiveCipher(accountID: String, cipherID: String) async throws {
        try await remoteCore.unarchiveCipher(accountID: accountID, cipherID: cipherID)
    }

    func permanentlyDeleteCipher(accountID: String, cipherID: String) async throws {
        try await remoteCore.permanentlyDeleteCipher(accountID: accountID, cipherID: cipherID)
    }

    func emptyTrash(accountID: String) async throws -> Int {
        try await remoteCore.emptyTrash(accountID: accountID)
    }

    func recordUse(accountID: String, cipherID: String, context: String) async throws {
        try await remoteCore.recordUse(accountID: accountID, cipherID: cipherID, context: context)
    }

    // MARK: - Folders

    func createFolder(accountID: String, name: String) async throws -> FolderSummary {
        try await remoteCore.createFolder(accountID: accountID, name: name)
    }

    func renameFolder(accountID: String, folderID: String, name: String) async throws -> FolderSummary {
        try await remoteCore.renameFolder(accountID: accountID, folderID: folderID, name: name)
    }

    func deleteFolder(accountID: String, folderID: String) async throws {
        try await remoteCore.deleteFolder(accountID: accountID, folderID: folderID)
    }

    // MARK: - Sync & Outbox

    func sync(accountID: String, forceFullSync: Bool) async throws -> SyncOutcome {
        try await remoteCore.sync(accountID: accountID, forceFullSync: forceFullSync)
    }

    func pendingOutbox(accountID: String) async throws -> [OutboxRow] {
        try await remoteCore.pendingOutbox(accountID: accountID)
    }

    func resolveOutboxIssue(
        accountID: String,
        outboxID: Int64,
        action: OutboxResolutionAction
    ) async throws {
        try await remoteCore.resolveOutboxIssue(
            accountID: accountID,
            outboxID: outboxID,
            action: action
        )
    }

    func drainPasskeyHandoffs(accountID: String) async throws -> Int {
        try await remoteCore.drainPasskeyHandoffs(accountID: accountID)
    }

    // MARK: - Sends

    func listSends(accountID: String) async throws -> [PlaintextSend] {
        try await remoteCore.listSends(accountID: accountID)
    }

    func createSend(
        accountID: String,
        draft: SendDraftInput,
        fileURL: URL?
    ) async throws -> PlaintextSend {
        var didStartSecurityScope = false
        var openedHandle: FileHandle?
        if let fileURL {
            didStartSecurityScope = fileURL.startAccessingSecurityScopedResource()
            do {
                openedHandle = try FileHandle(forReadingFrom: fileURL)
            } catch {
                if didStartSecurityScope {
                    fileURL.stopAccessingSecurityScopedResource()
                }
                throw VaultCoreError.storage(
                    "Unable to open file for Send upload: \(LogRedaction.redact(error.localizedDescription))"
                )
            }
        }
        defer {
            try? openedHandle?.close()
            if didStartSecurityScope, let fileURL {
                fileURL.stopAccessingSecurityScopedResource()
            }
        }

        let sendableHandle = openedHandle.map(XPCSendableFileHandle.init)
        return try await XPCInvocationContext.$fileHandle.withValue(sendableHandle) {
            try await remoteCore.createSend(
                accountID: accountID,
                draft: draft,
                originalFileName: fileURL?.lastPathComponent
            )
        }
    }

    func updateSend(
        accountID: String,
        sendID: String,
        draft: SendDraftInput
    ) async throws -> PlaintextSend {
        try await remoteCore.updateSend(accountID: accountID, sendID: sendID, draft: draft)
    }

    func removeSendPassword(accountID: String, sendID: String) async throws -> PlaintextSend {
        try await remoteCore.removeSendPassword(accountID: accountID, sendID: sendID)
    }

    func deleteSend(accountID: String, sendID: String) async throws {
        try await remoteCore.deleteSend(accountID: accountID, sendID: sendID)
    }

    // MARK: - Transfer, Audit & Security Tools

    func importVault(
        accountID: String,
        data: Data,
        format: TransferImportFormat,
        password: String?,
        destinationFolderID: String?
    ) async throws -> TransferImportSummary {
        // Stream import payloads via FileHandle so large exports never inline into the 4 MiB XPC frame.
        var tempURL: URL?
        var fileHandle: FileHandle?
        defer {
            if let fileHandle {
                try? fileHandle.close()
            }
            if let tempURL {
                try? FileManager.default.removeItem(at: tempURL)
            }
        }

        let inlineData: Data
        if !data.isEmpty {
            let url = FileManager.default.temporaryDirectory
                .appendingPathComponent("openvault-import-\(UUID().uuidString.lowercased()).tmp", isDirectory: false)
            let fd = Darwin.open(url.path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
            guard fd >= 0 else {
                throw VaultCoreError.storage("Unable to stage import file for XPC transfer (errno=\(errno)).")
            }
            tempURL = url
            let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            try handle.write(contentsOf: data)
            try handle.seek(toOffset: 0)
            fileHandle = handle
            inlineData = Data()
        } else {
            inlineData = data
        }

        let sendableHandle = fileHandle.map(XPCSendableFileHandle.init)
        return try await XPCInvocationContext.$fileHandle.withValue(sendableHandle) {
            try await remoteCore.importVault(
                accountID: accountID,
                data: inlineData,
                format: format,
                password: password,
                destinationFolderID: destinationFolderID
            )
        }
    }

    func exportVault(
        accountID: String,
        masterPassword: String,
        format: TransferExportFormat,
        exportPassword: String?
    ) async throws -> TransferExportPayload {
        try await remoteCore.exportVault(
            accountID: accountID,
            masterPassword: masterPassword,
            format: format,
            exportPassword: exportPassword
        )
    }

    func healthReport(accountID: String) async throws -> VaultHealthReport {
        try await remoteCore.healthReport(accountID: accountID)
    }

    func upgradeLegacyCipherKeys(accountID: String) async throws -> CipherKeyUpgradeSummary {
        try await remoteCore.upgradeLegacyCipherKeys(accountID: accountID)
    }

    func generatorHistory(accountID: String) async throws -> [GeneratorHistoryItem] {
        try await remoteCore.generatorHistory(accountID: accountID)
    }

    func recordGeneratedSecret(accountID: String, value: String) async throws {
        try await remoteCore.recordGeneratedSecret(accountID: accountID, value: value)
    }

    func clearGeneratorHistory(accountID: String) async throws {
        try await remoteCore.clearGeneratorHistory(accountID: accountID)
    }

    // MARK: - AutoFill, SSH Agent & Lifecycle

    func setAutoFillIndependentBiometric(_ enabled: Bool, accountID: String?) async throws {
        try await remoteCore.setAutoFillIndependentBiometric(enabled, accountID: accountID)
    }

    func corePolicyPreferences() async throws -> CorePolicySnapshot {
        try await remoteCore.corePolicyPreferences()
    }

    func updateCorePolicyPreferences(_ patch: CorePolicyPatch) async throws -> CorePolicySnapshot {
        try await remoteCore.updateCorePolicyPreferences(patch)
    }

    func sshAgentStatus() async -> SSHAgentStatus {
        do {
            return try await remoteCore.sshAgentStatus()
        } catch {
            logger.notice("Unable to query SSH agent status: \(LogRedaction.redact(error.localizedDescription), privacy: .public)")
            return SSHAgentStatus(
                isEnabled: false,
                isRunning: false,
                socketPath: "",
                useBitwardenCompatPath: false,
                indexedKeyCount: 0
            )
        }
    }

    func setSSHAgentEnabled(
        _ enabled: Bool,
        useBitwardenCompatPath: Bool
    ) async throws -> SSHAgentStatus {
        let result = try await remoteCore.setSSHAgentEnabled(
            enabled,
            useBitwardenCompatPath: useBitwardenCompatPath
        )
        await MacSSHBridgeServiceController.syncRegistration(enabled: enabled)
        return result
    }

    func signSSHBridgeRequest(
        _ request: SSHBridgeSignRequest
    ) async throws -> SSHBridgeSignResponse {
        try await remoteCore.signSSHBridgeRequest(request)
    }

    // MARK: - XPCDistributedTransport & Connection Management

    func sendInvocation(
        _ data: Data,
        targetIdentifier: String,
        fileHandle: XPCSendableFileHandle?
    ) async throws -> Data {
        let allowDyingPIDRetry = Self.isIdempotentForReconnectRetry(targetIdentifier: targetIdentifier)
        do {
            let connectionBox = ensureConnection()
            return try await performInvoke(
                on: connectionBox,
                requestData: data,
                fileHandle: fileHandle?.handle
            )
        } catch let firstError where allowDyingPIDRetry && fileHandle == nil {
            // If an idempotent RPC landed while a previous XPC PID was finishing `shutdownForLock`,
            // invalidate the stale connection, back off 40ms, and retry once on a fresh launchd PID.
            let staleBox = state.withLock { s -> SendableXPCConnectionBox? in
                let box = s.connectionBox
                s.connectionBox = nil
                s.connectionEpoch &+= 1
                return box
            }
            staleBox?.connection.invalidate()
            try? await Task.sleep(for: .milliseconds(40))
            guard !Task.isCancelled else { throw firstError }
            let freshBox = ensureConnection()
            return try await performInvoke(
                on: freshBox,
                requestData: data,
                fileHandle: nil
            )
        }
    }

    private func ensureConnection() -> SendableXPCConnectionBox {
        state.withLock { s in
            if let existing = s.connectionBox {
                return existing
            }

            let connection = NSXPCConnection(serviceName: OpenVaultConstants.xpcServiceName)
            let box = SendableXPCConnectionBox(connection)
            let boxID = box.id

            connection.remoteObjectInterface = NSXPCInterface(with: OpenVaultCoreXPCProtocol.self)
            connection.exportedInterface = NSXPCInterface(with: OpenVaultExtendedClientCallbackXPCProtocol.self)
            connection.exportedObject = callbackObject

            connection.interruptionHandler = { [weak self] in
                guard let self else { return }
                let (wasActive, continuations) = self.state.withLock { inner -> (Bool, [AsyncStream<VaultSessionEvent>.Continuation]) in
                    guard inner.connectionBox?.id == boxID else {
                        return (false, [])
                    }
                    return (true, Array(inner.eventContinuations.values))
                }
                self.logger.notice("XPC connection to OpenVaultCore was interrupted")
                if wasActive {
                    // A respawned XPC service starts locked; emit explicit interruption event
                    // so the UI transitions cleanly without conflating with single-account lock.
                    for continuation in continuations {
                        continuation.yield(.coreConnectionInterrupted)
                    }
                }
            }

            connection.invalidationHandler = { [weak self] in
                guard let self else { return }
                self.state.withLock { inner in
                    if inner.connectionBox?.id == boxID {
                        inner.connectionBox = nil
                    }
                }
                self.logger.notice("XPC connection to OpenVaultCore was invalidated")
            }

            s.connectionBox = box
            connection.resume()
            return box
        }
    }

    private func performInvoke(
        on connectionBox: SendableXPCConnectionBox,
        requestData: Data,
        fileHandle: FileHandle?
    ) async throws -> Data {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data, Error>) in
            let finished = OSAllocatedUnfairLock(initialState: false)
            let resumeOnce: @Sendable (Result<Data, Error>) -> Void = { result in
                let shouldResume = finished.withLock { alreadyFinished -> Bool in
                    if alreadyFinished { return false }
                    alreadyFinished = true
                    return true
                }
                guard shouldResume else { return }
                continuation.resume(with: result)
            }

            guard let proxy = connectionBox.connection.remoteObjectProxyWithErrorHandler({ error in
                resumeOnce(
                    .failure(
                        VaultCoreError.storage(
                            "XPC transport error: \(LogRedaction.redact(error.localizedDescription))"
                        )
                    )
                )
            }) as? OpenVaultCoreXPCProtocol else {
                resumeOnce(.failure(VaultCoreError.storage("Unable to obtain OpenVaultCore XPC proxy.")))
                return
            }

            proxy.invoke(requestData, fileHandle: fileHandle) { responseData, errorMessage in
                if let errorMessage {
                    resumeOnce(.failure(VaultCoreError.storage(LogRedaction.redact(errorMessage))))
                    return
                }
                guard let responseData else {
                    resumeOnce(.failure(VaultCoreError.storage("Empty XPC response payload.")))
                    return
                }
                resumeOnce(.success(responseData))
            }
        }
    }

    private static func isIdempotentForReconnectRetry(targetIdentifier: String) -> Bool {
        idempotentReconnectMethods.contains(
            XPCDistributedActorSystem.methodName(for: targetIdentifier)
        )
    }

    /// Requests a clean memory-reclaiming shutdown of `OpenVaultCore.xpc` and invalidates
    /// the local `NSXPCConnection` so the OS immediately reclaims all XPC virtual memory pages.
    private func shutdownAndInvalidateForLock(restoreSSHListener: Bool = false) async {
        let (connectionBox, nextEpoch) = state.withLock { s -> (SendableXPCConnectionBox?, UInt64) in
            let current = s.connectionBox
            s.connectionBox = nil
            s.connectionEpoch &+= 1
            return (current, s.connectionEpoch)
        }

        guard let connectionBox else { return }

        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            let finished = OSAllocatedUnfairLock(initialState: false)
            let resumeOnce: @Sendable () -> Void = {
                let shouldResume = finished.withLock { alreadyFinished -> Bool in
                    if alreadyFinished { return false }
                    alreadyFinished = true
                    return true
                }
                guard shouldResume else { return }
                continuation.resume()
            }

            // Safety timeout so lock teardown can never stall the UI even if the XPC service exited early.
            DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + .seconds(2)) {
                resumeOnce()
            }

            guard let proxy = connectionBox.connection.remoteObjectProxyWithErrorHandler({ _ in
                resumeOnce()
            }) as? OpenVaultCoreXPCProtocol else {
                resumeOnce()
                return
            }

            proxy.shutdownForLock {
                resumeOnce()
            }
        }

        // Invalidating immediately triggers `CoreServiceDelegate`'s invalidationHandler -> `_exit(0)`.
        // Because `OpenVaultSSHBridge` LaunchAgent independently owns the SSH socket, Core never
        // cold-respawns after lock.
        _ = restoreSSHListener
        _ = nextEpoch
        connectionBox.connection.invalidate()
    }

    // MARK: - Incoming Push Callbacks

    private func handleIncomingSessionEvent(_ eventData: Data) {
        guard let event = try? XPCWireCodec.decode(VaultSessionEvent.self, from: eventData) else {
            logger.error("Dropped undecodable session event from OpenVaultCore.xpc")
            return
        }

        let continuations = state.withLock { Array($0.eventContinuations.values) }
        for continuation in continuations {
            continuation.yield(event)
        }
    }

    private func handleIncomingSSHApproval(
        _ requestData: Data,
        reply: @escaping @Sendable (Data) -> Void
    ) {
        let replyOnce = OSAllocatedUnfairLock(initialState: false)
        let sendDecision: @Sendable (XPCSSHApprovalDecisionDTO) -> Void = { decision in
            let shouldReply = replyOnce.withLock { alreadyReplied -> Bool in
                if alreadyReplied { return false }
                alreadyReplied = true
                return true
            }
            guard shouldReply else { return }
            let encoded = (try? XPCWireCodec.encode(decision))
                ?? (try? XPCWireCodec.encode(XPCSSHApprovalDecisionDTO.denied))
                ?? Data()
            reply(encoded)
        }

        guard let request = try? XPCWireCodec.decode(XPCSSHApprovalRequestDTO.self, from: requestData) else {
            logger.error("Rejected undecodable SSH approval request from OpenVaultCore.xpc")
            sendDecision(.denied)
            return
        }

        guard let handler = state.withLock({ $0.sshApprovalHandler }) else {
            logger.notice("Denied SSH approval request because no presenter is registered")
            sendDecision(.denied)
            return
        }

        Task { @MainActor in
            let decision = await handler(request)
            sendDecision(decision)
        }
    }

    private func handleIncomingCancelSSHApproval(_ requestID: String) {
        let handler = state.withLock { $0.cancelSSHApprovalHandler }
        Task { @MainActor in
            if let handler {
                handler(requestID)
            } else {
                MacSSHApprovalPresenter.cancelActive(requestID: requestID)
            }
        }
    }

    private func handleIncomingCredentialIdentityPublish(
        _ commandData: Data,
        reply: @escaping @Sendable () -> Void
    ) {
        let replyOnce = OSAllocatedUnfairLock(initialState: false)
        let finish: @Sendable () -> Void = {
            let shouldReply = replyOnce.withLock { alreadyReplied -> Bool in
                if alreadyReplied { return false }
                alreadyReplied = true
                return true
            }
            if shouldReply {
                reply()
            }
        }

        guard let command = try? XPCWireCodec.decode(XPCCredentialIdentityCommandDTO.self, from: commandData) else {
            logger.error("Dropped undecodable AutoFill identity command from OpenVaultCore.xpc")
            finish()
            return
        }

        let store = hostCredentialStore
        Task {
            await store.execute(command)
            finish()
        }
    }
}
