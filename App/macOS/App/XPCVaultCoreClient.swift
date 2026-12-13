import AuthenticationServices
import Darwin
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

/// Host-app XPC client implementing `VaultCoreServicing` over the embedded
/// `OpenVaultCore.xpc` service with push session events, SSH approval callbacks,
/// sandbox-crossing file-handle transfer, and immediate memory reclamation on lock.
final class XPCVaultCoreClient: VaultCoreServicing, @unchecked Sendable {
    typealias SSHApprovalHandler = @MainActor @Sendable (XPCSSHApprovalRequestDTO) async -> XPCSSHApprovalDecisionDTO
    typealias CancelSSHApprovalHandler = @MainActor @Sendable (String) -> Void

    private final class SendableMutableDataBox: @unchecked Sendable {
        let data: NSMutableData

        init(copying source: inout Data) {
            let buffer = NSMutableData(capacity: source.count) ?? NSMutableData()
            source.withUnsafeBytes { raw in
                if let base = raw.baseAddress, !raw.isEmpty {
                    buffer.append(base, length: raw.count)
                }
            }
            LocalDatabaseKeyLoader.erase(&source)
            self.data = buffer
        }

        func erase() {
            if data.length > 0 {
                _ = memset_s(data.mutableBytes, data.length, 0, data.length)
            }
        }

        deinit {
            erase()
        }
    }

    private final class SendableXPCConnectionBox: @unchecked Sendable {
        let id = UUID()
        let connection: NSXPCConnection

        init(_ connection: NSXPCConnection) {
            self.connection = connection
        }
    }

    private struct State: Sendable {
        var connectionBox: SendableXPCConnectionBox?
        var bootstrappedConnectionID: UUID?
        var connectionEpoch: UInt64 = 0
        var eventContinuations: [UUID: AsyncStream<VaultSessionEvent>.Continuation] = [:]
        var sshApprovalHandler: SSHApprovalHandler?
        var cancelSSHApprovalHandler: CancelSSHApprovalHandler?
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
    private let logger = Logger(
        subsystem: Bundle.main.bundleIdentifier ?? "dev.moooyo.openvault",
        category: "XPCVaultCoreClient"
    )

    init(sshApprovalHandler: SSHApprovalHandler? = nil) {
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
        switch try await send(.accounts) {
        case .accounts(let value):
            return value
        default:
            throw Self.unexpectedResponseError("accounts")
        }
    }

    func activeAccount() async throws -> AccountInfo? {
        switch try await send(.activeAccount) {
        case .activeAccount(let value):
            return value
        default:
            throw Self.unexpectedResponseError("activeAccount")
        }
    }

    func switchActiveAccount(accountID: String) async throws -> AccountInfo {
        switch try await send(.switchActiveAccount(accountID: accountID)) {
        case .account(let value):
            return value
        default:
            throw Self.unexpectedResponseError("switchActiveAccount")
        }
    }

    // MARK: - Auth & Unlock

    func signIn(_ request: LoginRequest) async throws -> LoginOutcome {
        switch try await send(.signIn(request: request)) {
        case .loginOutcome(let value):
            return value
        default:
            throw Self.unexpectedResponseError("signIn")
        }
    }

    func sendTwoFactorEmailCode(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String,
        password: String
    ) async throws {
        _ = try await send(
            .sendTwoFactorEmailCode(
                serverURL: serverURL,
                identityURL: identityURL,
                apiURL: apiURL,
                email: email,
                password: password
            )
        )
    }

    func requestPasswordHint(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String
    ) async throws {
        _ = try await send(
            .requestPasswordHint(
                serverURL: serverURL,
                identityURL: identityURL,
                apiURL: apiURL,
                email: email
            )
        )
    }

    func unlockWithMasterPassword(accountID: String, password: String) async throws -> AccountInfo {
        switch try await send(.unlockWithMasterPassword(accountID: accountID, password: password)) {
        case .account(let value):
            return value
        default:
            throw Self.unexpectedResponseError("unlockWithMasterPassword")
        }
    }

    func unlockWithBiometrics(
        accountID: String,
        reason: String,
        externalizedContext: Data?
    ) async throws -> AccountInfo {
        let authRequestID = UUID()
        return try await withTaskCancellationHandler {
            switch try await send(
                .unlockWithBiometrics(
                    accountID: accountID,
                    reason: reason,
                    externalizedContext: externalizedContext,
                    authRequestID: authRequestID
                )
            ) {
            case .account(let value):
                return value
            default:
                throw Self.unexpectedResponseError("unlockWithBiometrics")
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
        _ = try await send(.enableBiometricUnlock(accountID: accountID))
    }

    func disableBiometricUnlock(accountID: String) async throws {
        _ = try await send(.disableBiometricUnlock(accountID: accountID))
    }

    @discardableResult
    func lock(accountID: String) async -> LockResult {
        let result: LockResult
        if case .lockResult(let value) = try? await send(.lock(accountID: accountID)) {
            result = value
        } else {
            result = LockResult()
        }
        if !result.anyAccountRemainsUnlocked {
            await shutdownAndInvalidateForLock(restoreSSHListener: result.sshAgentShouldStayListening)
        }
        return result
    }

    @discardableResult
    func lockAll() async -> LockResult {
        let result: LockResult
        if case .lockResult(let value) = try? await send(.lockAll) {
            result = value
        } else {
            result = LockResult()
        }
        await shutdownAndInvalidateForLock(restoreSSHListener: result.sshAgentShouldStayListening)
        return result
    }

    func signOut(accountID: String) async throws {
        _ = try await send(.signOut(accountID: accountID))
    }

    // MARK: - Summary-First Vault & Unified Search

    func vaultSnapshot(accountID: String, scope: VaultScope) async throws -> VaultSnapshot {
        switch try await send(.vaultSnapshot(accountID: accountID, scope: scope)) {
        case .vaultSnapshot(let value):
            return value
        default:
            throw Self.unexpectedResponseError("vaultSnapshot")
        }
    }

    func searchSummaries(
        accountID: String,
        query: String,
        scope: VaultScope,
        typeFilter: CipherType?,
        folderID: String?
    ) async throws -> [CipherSummary] {
        switch try await send(
            .searchSummaries(
                accountID: accountID,
                query: query,
                scope: scope,
                typeFilter: typeFilter,
                folderID: folderID
            )
        ) {
        case .cipherSummaries(let value):
            return value
        default:
            throw Self.unexpectedResponseError("searchSummaries")
        }
    }

    // MARK: - Redacted JIT Single-Item Inspection & Mutations

    func cipherDetail(accountID: String, cipherID: String) async throws -> CipherDetailView {
        switch try await send(.cipherDetail(accountID: accountID, cipherID: cipherID)) {
        case .cipherDetail(let value):
            return value
        default:
            throw Self.unexpectedResponseError("cipherDetail")
        }
    }

    func cipherEditDraft(
        accountID: String,
        cipherID: String,
        repromptPassword: String?
    ) async throws -> CipherEditDraft {
        switch try await send(
            .cipherEditDraft(
                accountID: accountID,
                cipherID: cipherID,
                repromptPassword: repromptPassword
            )
        ) {
        case .cipherEditDraft(let value):
            return value
        default:
            throw Self.unexpectedResponseError("cipherEditDraft")
        }
    }

    func revealSecret(
        accountID: String,
        cipherID: String,
        field: SecretFieldKind,
        repromptPassword: String?
    ) async throws -> String {
        switch try await send(
            .revealSecret(
                accountID: accountID,
                cipherID: cipherID,
                field: field,
                repromptPassword: repromptPassword
            )
        ) {
        case .secret(let value):
            return value
        default:
            throw Self.unexpectedResponseError("revealSecret")
        }
    }

    func totpCode(accountID: String, cipherID: String, at date: Date) async throws -> TOTPCodeSnapshot {
        switch try await send(.totpCode(accountID: accountID, cipherID: cipherID, at: date)) {
        case .totpCode(let value):
            return value
        default:
            throw Self.unexpectedResponseError("totpCode")
        }
    }

    func activeTOTPCodes(accountID: String, at date: Date) async throws -> [TOTPCodeSnapshot] {
        switch try await send(.activeTOTPCodes(accountID: accountID, at: date)) {
        case .totpCodes(let value):
            return value
        default:
            throw Self.unexpectedResponseError("activeTOTPCodes")
        }
    }

    func createCipher(accountID: String, draft: CipherCreateInput) async throws -> CipherSummary {
        switch try await send(.createCipher(accountID: accountID, draft: draft)) {
        case .cipherSummary(let value):
            return value
        default:
            throw Self.unexpectedResponseError("createCipher")
        }
    }

    func patchCipher(accountID: String, patch: CipherPatch) async throws -> CipherSummary {
        switch try await send(.patchCipher(accountID: accountID, patch: patch)) {
        case .cipherSummary(let value):
            return value
        default:
            throw Self.unexpectedResponseError("patchCipher")
        }
    }

    func trashCipher(accountID: String, cipherID: String) async throws {
        _ = try await send(.trashCipher(accountID: accountID, cipherID: cipherID))
    }

    func restoreCipher(accountID: String, cipherID: String) async throws {
        _ = try await send(.restoreCipher(accountID: accountID, cipherID: cipherID))
    }

    func archiveCipher(accountID: String, cipherID: String) async throws {
        _ = try await send(.archiveCipher(accountID: accountID, cipherID: cipherID))
    }

    func unarchiveCipher(accountID: String, cipherID: String) async throws {
        _ = try await send(.unarchiveCipher(accountID: accountID, cipherID: cipherID))
    }

    func permanentlyDeleteCipher(accountID: String, cipherID: String) async throws {
        _ = try await send(.permanentlyDeleteCipher(accountID: accountID, cipherID: cipherID))
    }

    func emptyTrash(accountID: String) async throws -> Int {
        switch try await send(.emptyTrash(accountID: accountID)) {
        case .count(let value):
            return value
        default:
            throw Self.unexpectedResponseError("emptyTrash")
        }
    }

    func recordUse(accountID: String, cipherID: String, context: String) async throws {
        _ = try await send(.recordUse(accountID: accountID, cipherID: cipherID, context: context))
    }

    // MARK: - Folders

    func createFolder(accountID: String, name: String) async throws -> FolderSummary {
        switch try await send(.createFolder(accountID: accountID, name: name)) {
        case .folderSummary(let value):
            return value
        default:
            throw Self.unexpectedResponseError("createFolder")
        }
    }

    func renameFolder(accountID: String, folderID: String, name: String) async throws -> FolderSummary {
        switch try await send(.renameFolder(accountID: accountID, folderID: folderID, name: name)) {
        case .folderSummary(let value):
            return value
        default:
            throw Self.unexpectedResponseError("renameFolder")
        }
    }

    func deleteFolder(accountID: String, folderID: String) async throws {
        _ = try await send(.deleteFolder(accountID: accountID, folderID: folderID))
    }

    // MARK: - Sync & Outbox

    func sync(accountID: String, forceFullSync: Bool) async throws -> SyncOutcome {
        switch try await send(.sync(accountID: accountID, forceFullSync: forceFullSync)) {
        case .syncOutcome(let value):
            return value
        default:
            throw Self.unexpectedResponseError("sync")
        }
    }

    func pendingOutbox(accountID: String) async throws -> [OutboxRow] {
        switch try await send(.pendingOutbox(accountID: accountID)) {
        case .outboxRows(let value):
            return value
        default:
            throw Self.unexpectedResponseError("pendingOutbox")
        }
    }

    func resolveOutboxIssue(
        accountID: String,
        outboxID: Int64,
        action: OutboxResolutionAction
    ) async throws {
        _ = try await send(
            .resolveOutboxIssue(accountID: accountID, outboxID: outboxID, action: action)
        )
    }

    func drainPasskeyHandoffs(accountID: String) async throws -> Int {
        switch try await send(.drainPasskeyHandoffs(accountID: accountID)) {
        case .count(let value):
            return value
        default:
            throw Self.unexpectedResponseError("drainPasskeyHandoffs")
        }
    }

    // MARK: - Sends

    func listSends(accountID: String) async throws -> [PlaintextSend] {
        switch try await send(.listSends(accountID: accountID)) {
        case .sends(let value):
            return value
        default:
            throw Self.unexpectedResponseError("listSends")
        }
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

        switch try await send(
            .createSend(accountID: accountID, draft: draft, fileURL: fileURL),
            fileHandle: openedHandle
        ) {
        case .send(let value):
            return value
        default:
            throw Self.unexpectedResponseError("createSend")
        }
    }

    func updateSend(
        accountID: String,
        sendID: String,
        draft: SendDraftInput
    ) async throws -> PlaintextSend {
        switch try await send(.updateSend(accountID: accountID, sendID: sendID, draft: draft)) {
        case .send(let value):
            return value
        default:
            throw Self.unexpectedResponseError("updateSend")
        }
    }

    func removeSendPassword(accountID: String, sendID: String) async throws -> PlaintextSend {
        switch try await send(.removeSendPassword(accountID: accountID, sendID: sendID)) {
        case .send(let value):
            return value
        default:
            throw Self.unexpectedResponseError("removeSendPassword")
        }
    }

    func deleteSend(accountID: String, sendID: String) async throws {
        _ = try await send(.deleteSend(accountID: accountID, sendID: sendID))
    }

    // MARK: - Transfer, Audit & Security Tools

    func importVault(
        accountID: String,
        data: Data,
        format: TransferImportFormat,
        password: String?,
        destinationFolderID: String?
    ) async throws -> TransferImportSummary {
        // Stream import payloads via FileHandle so large exports never inline base64 into the 4 MiB JSON envelope.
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

        switch try await send(
            .importVault(
                accountID: accountID,
                data: inlineData,
                format: format,
                password: password,
                destinationFolderID: destinationFolderID
            ),
            fileHandle: fileHandle
        ) {
        case .importSummary(let value):
            return value
        default:
            throw Self.unexpectedResponseError("importVault")
        }
    }

    func exportVault(
        accountID: String,
        masterPassword: String,
        format: TransferExportFormat,
        exportPassword: String?
    ) async throws -> TransferExportPayload {
        switch try await send(
            .exportVault(
                accountID: accountID,
                masterPassword: masterPassword,
                format: format,
                exportPassword: exportPassword
            )
        ) {
        case .exportPayload(let value):
            return value
        default:
            throw Self.unexpectedResponseError("exportVault")
        }
    }

    func healthReport(accountID: String) async throws -> VaultHealthReport {
        switch try await send(.healthReport(accountID: accountID)) {
        case .healthReport(let value):
            return value
        default:
            throw Self.unexpectedResponseError("healthReport")
        }
    }

    func upgradeLegacyCipherKeys(accountID: String) async throws -> CipherKeyUpgradeSummary {
        switch try await send(.upgradeLegacyCipherKeys(accountID: accountID)) {
        case .cipherKeyUpgrade(let value):
            return value
        default:
            throw Self.unexpectedResponseError("upgradeLegacyCipherKeys")
        }
    }

    func generatorHistory(accountID: String) async throws -> [GeneratorHistoryItem] {
        switch try await send(.generatorHistory(accountID: accountID)) {
        case .generatorHistory(let value):
            return value
        default:
            throw Self.unexpectedResponseError("generatorHistory")
        }
    }

    func recordGeneratedSecret(accountID: String, value: String) async throws {
        _ = try await send(.recordGeneratedSecret(accountID: accountID, value: value))
    }

    func clearGeneratorHistory(accountID: String) async throws {
        _ = try await send(.clearGeneratorHistory(accountID: accountID))
    }

    // MARK: - AutoFill, SSH Agent & Lifecycle

    func setAutoFillIndependentBiometric(_ enabled: Bool, accountID: String?) async throws {
        _ = try await send(
            .setAutoFillIndependentBiometric(
                enabled: enabled,
                accountID: accountID
            )
        )
    }

    func corePolicyPreferences() async throws -> CorePolicySnapshot {
        switch try await send(.corePolicyPreferences) {
        case .corePolicy(let snapshot):
            return snapshot
        default:
            throw Self.unexpectedResponseError("corePolicyPreferences")
        }
    }

    func updateCorePolicyPreferences(_ patch: CorePolicyPatch) async throws -> CorePolicySnapshot {
        switch try await send(.updateCorePolicyPreferences(patch: patch)) {
        case .corePolicy(let snapshot):
            return snapshot
        default:
            throw Self.unexpectedResponseError("updateCorePolicyPreferences")
        }
    }

    func sshAgentStatus() async -> SSHAgentStatus {
        do {
            if case .sshAgentStatus(let status) = try await send(.sshAgentStatus) {
                return status
            }
        } catch {
            logger.notice("Unable to query SSH agent status: \(LogRedaction.redact(error.localizedDescription), privacy: .public)")
        }
        return SSHAgentStatus(
            isEnabled: false,
            isRunning: false,
            socketPath: "",
            useBitwardenCompatPath: false,
            indexedKeyCount: 0
        )
    }

    func setSSHAgentEnabled(
        _ enabled: Bool,
        useBitwardenCompatPath: Bool
    ) async throws -> SSHAgentStatus {
        switch try await send(
            .setSSHAgentEnabled(
                enabled: enabled,
                useBitwardenCompatPath: useBitwardenCompatPath
            )
        ) {
        case .sshAgentStatus(let status):
            return status
        default:
            throw Self.unexpectedResponseError("setSSHAgentEnabled")
        }
    }

    // MARK: - XPC Connection Management & Transport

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
                    // Clear bootstrap tracking so the next RPC re-bootstraps the freshly
                    // respawned XPC process (critical in the local profile).
                    inner.bootstrappedConnectionID = nil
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
                        inner.bootstrappedConnectionID = nil
                    }
                }
                self.logger.notice("XPC connection to OpenVaultCore was invalidated")
            }

            s.connectionBox = box
            connection.resume()
            return box
        }
    }

    private func send(
        _ envelope: XPCRequestEnvelope,
        fileHandle: FileHandle? = nil
    ) async throws -> XPCResponseEnvelope {
        let requestData: Data
        do {
            requestData = try XPCWireCodec.encode(envelope)
        } catch {
            throw VaultCoreError.invalidInput(
                "Failed to encode XPC request: \(LogRedaction.redact(error.localizedDescription))"
            )
        }

        let allowDyingPIDRetry = Self.isIdempotentForReconnectRetry(envelope)
        let responseData: Data
        do {
            let connectionBox = ensureConnection()
            try await ensureBootstrapped(on: connectionBox)
            responseData = try await performInvoke(
                on: connectionBox,
                requestData: requestData,
                fileHandle: fileHandle
            )
        } catch let firstError where allowDyingPIDRetry && fileHandle == nil {
            // If an idempotent RPC landed while a previous XPC PID was finishing `shutdownForLock`,
            // invalidate the stale connection, back off 40ms, and retry once on a fresh launchd PID.
            let staleBox = state.withLock { s -> SendableXPCConnectionBox? in
                let box = s.connectionBox
                s.connectionBox = nil
                s.bootstrappedConnectionID = nil
                s.connectionEpoch &+= 1
                return box
            }
            staleBox?.connection.invalidate()
            try? await Task.sleep(for: .milliseconds(40))
            guard !Task.isCancelled else { throw firstError }
            let freshBox = ensureConnection()
            try await ensureBootstrapped(on: freshBox)
            responseData = try await performInvoke(
                on: freshBox,
                requestData: requestData,
                fileHandle: nil
            )
        }

        let decoded: XPCResponseEnvelope
        do {
            decoded = try XPCWireCodec.decode(XPCResponseEnvelope.self, from: responseData)
        } catch {
            throw VaultCoreError.storage(
                "Failed to decode XPC response: \(LogRedaction.redact(error.localizedDescription))"
            )
        }

        if case .error(let coreError) = decoded {
            throw coreError
        }
        return decoded
    }

    private func ensureBootstrapped(on connectionBox: SendableXPCConnectionBox) async throws {
        #if OPENVAULT_SIGNED_PROFILE
        _ = connectionBox
        return
        #else
        let alreadyBootstrapped = state.withLock { $0.bootstrappedConnectionID == connectionBox.id }
        if alreadyBootstrapped {
            return
        }

        let dbExists: Bool = try await withCheckedThrowingContinuation { continuation in
            let finished = OSAllocatedUnfairLock(initialState: false)
            let resumeOnce: @Sendable (Result<Bool, Error>) -> Void = { result in
                let shouldResume = finished.withLock { done -> Bool in
                    if done { return false }
                    done = true
                    return true
                }
                if shouldResume { continuation.resume(with: result) }
            }
            guard let proxy = connectionBox.connection.remoteObjectProxyWithErrorHandler({ error in
                resumeOnce(.failure(VaultCoreError.storage("XPC transport error: \(LogRedaction.redact(error.localizedDescription))")))
            }) as? OpenVaultCoreXPCProtocol else {
                resumeOnce(.failure(VaultCoreError.storage("Unable to obtain OpenVaultCore XPC proxy.")))
                return
            }
            proxy.hasExistingDatabase { exists in
                resumeOnce(.success(exists))
            }
        }

        // M-13: Load into a mutable buffer, erase the intermediate Keychain Data copy immediately,
        // and pass a zero-copy Data view over the single NSMutableData backing storage so wiping
        // in `defer` zeroes the exact transmitted bytes in place.
        let passphraseBox: SendableMutableDataBox = try {
            var rawData = try LocalDatabaseKeyLoader.loadOrCreate(databaseAlreadyExists: dbExists)
            defer { LocalDatabaseKeyLoader.erase(&rawData) }
            return SendableMutableDataBox(copying: &rawData)
        }()
        defer { passphraseBox.erase() }

        let wirePassphrase: Data = passphraseBox.data.length > 0
            ? Data(
                bytesNoCopy: passphraseBox.data.mutableBytes,
                count: passphraseBox.data.length,
                deallocator: .custom { _, _ in
                    passphraseBox.erase()
                }
            )
            : Data()

        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let finished = OSAllocatedUnfairLock(initialState: false)
            let resumeOnce: @Sendable (Result<Void, Error>) -> Void = { result in
                let shouldResume = finished.withLock { done -> Bool in
                    if done { return false }
                    done = true
                    return true
                }
                if shouldResume { continuation.resume(with: result) }
            }
            guard let proxy = connectionBox.connection.remoteObjectProxyWithErrorHandler({ error in
                resumeOnce(.failure(VaultCoreError.storage("XPC transport error: \(LogRedaction.redact(error.localizedDescription))")))
            }) as? OpenVaultCoreXPCProtocol else {
                resumeOnce(.failure(VaultCoreError.storage("Unable to obtain OpenVaultCore XPC proxy.")))
                return
            }
            proxy.bootstrapWithDatabasePassphrase(wirePassphrase) { errorMessage in
                if let errorMessage {
                    resumeOnce(.failure(VaultCoreError.storage(LogRedaction.redact(errorMessage))))
                } else {
                    resumeOnce(.success(()))
                }
            }
        }

        state.withLock { s in
            if s.connectionBox?.id == connectionBox.id {
                s.bootstrappedConnectionID = connectionBox.id
            }
        }
        #endif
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

    private static func isIdempotentForReconnectRetry(_ envelope: XPCRequestEnvelope) -> Bool {
        switch envelope {
        case .accounts,
             .activeAccount,
             .vaultSnapshot,
             .searchSummaries,
             .cipherDetail,
             .totpCode,
             .activeTOTPCodes,
             .pendingOutbox,
             .listSends,
             .healthReport,
             .generatorHistory,
             .corePolicyPreferences,
             .sshAgentStatus:
            return true
        default:
            return false
        }
    }

    /// Requests a clean memory-reclaiming shutdown of `OpenVaultCore.xpc` and invalidates
    /// the local `NSXPCConnection` so the OS immediately reclaims all XPC virtual memory pages.
    /// When `restoreSSHListener` is `true`, schedules a clean cold-start ping so a fresh
    /// zero-key PID resumes SSH Unix-socket listening with an empty `VaultKeyring`.
    private func shutdownAndInvalidateForLock(restoreSSHListener: Bool = false) async {
        let (connectionBox, nextEpoch) = state.withLock { s -> (SendableXPCConnectionBox?, UInt64) in
            let current = s.connectionBox
            s.connectionBox = nil
            s.bootstrappedConnectionID = nil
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
        connectionBox.connection.invalidate()

        if restoreSSHListener {
            Task.detached(priority: .utility) { [weak self] in
                try? await Task.sleep(for: .milliseconds(60))
                guard let self else { return }
                let stillSameEpoch = self.state.withLock { $0.connectionEpoch == nextEpoch }
                guard stillSameEpoch else { return }
                _ = await self.sshAgentStatus()
            }
        }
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

    private static func unexpectedResponseError(_ operation: String) -> VaultCoreError {
        .storage("Unexpected XPC response envelope for \(operation).")
    }
}
