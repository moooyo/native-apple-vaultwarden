import AuthenticationServices
import Darwin
import Foundation
import os
import VaultCoreAPI
import VaultPrimitives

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

// MARK: - XPC Vault Core Client

/// Host-app XPC client implementing `VaultCoreServicing` via macro-generated `CoreUIServiceRPCClient`
/// over `OpenVaultCore` with `"OVRP"` binary Property List framing, push session events,
/// SSH approval callbacks, sandbox-crossing file-handle transfer, and immediate memory
/// reclamation on lock.
final class XPCVaultCoreClient: VaultCoreServicing, CoreRPCClientTransport, @unchecked Sendable {
    typealias SSHApprovalHandler = @MainActor @Sendable (XPCSSHApprovalRequestDTO) async -> XPCSSHApprovalDecisionDTO
    typealias CancelSSHApprovalHandler = @MainActor @Sendable (String) -> Void
    typealias PreflightIssueHandler = @MainActor @Sendable (CoreAgentPreflightIssue?) -> Void

    private final class SendableXPCConnectionBox: @unchecked Sendable {
        let id = UUID()
        let connection: NSXPCConnection
        private let verifiedFlag = OSAllocatedUnfairLock(initialState: false)

        init(_ connection: NSXPCConnection) {
            self.connection = connection
        }

        var isHandshakeVerified: Bool {
            verifiedFlag.withLock { $0 }
        }

        func markHandshakeVerified() {
            verifiedFlag.withLock { $0 = true }
        }
    }

    private struct State: Sendable {
        var connectionBox: SendableXPCConnectionBox?
        var connectionEpoch: UInt64 = 0
        var eventContinuations: [UUID: AsyncStream<VaultSessionEvent>.Continuation] = [:]
        var sshApprovalHandler: SSHApprovalHandler?
        var cancelSSHApprovalHandler: CancelSSHApprovalHandler?
        var preflightIssueHandler: PreflightIssueHandler?
    }

    /// Weak transport bridge preventing a retain cycle between `XPCVaultCoreClient` and
    /// its owned `CoreUIServiceRPCClient`.
    private final class TransportBridge: CoreRPCClientTransport, @unchecked Sendable {
        weak var client: XPCVaultCoreClient?

        func send(
            requestData: Data,
            metadata: CoreRPCMethodMetadata,
            schemaVersion: UInt16,
            schemaDigest: UInt64,
            biometricRequestID: UUID?
        ) async throws -> Data {
            guard let client else {
                throw VaultCoreError.storage("XPCVaultCoreClient was deallocated before invocation completed.")
            }
            return try await client.send(
                requestData: requestData,
                metadata: metadata,
                schemaVersion: schemaVersion,
                schemaDigest: schemaDigest,
                biometricRequestID: biometricRequestID
            )
        }

        func cancelBiometricAuth(requestID: UUID) {
            client?.cancelBiometricAuth(requestID: requestID)
        }
    }

    private final class CallbackExportedObject: NSObject, OpenVaultClientCallbackXPCProtocol, @unchecked Sendable {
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
    private let rpcClient: CoreUIServiceRPCClient
    private let logger = Logger(
        subsystem: Bundle.main.bundleIdentifier ?? "dev.moooyo.openvault",
        category: "XPCVaultCoreClient"
    )

    init(sshApprovalHandler: SSHApprovalHandler? = nil) {
        let bridge = TransportBridge()
        self.rpcClient = CoreUIServiceRPCClient(transport: bridge)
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

    /// Registers or replaces the `@MainActor` cancellation handler invoked when `OpenVaultCore.app`
    /// cancels or times out a pending SSH signing approval request.
    func setCancelSSHApprovalHandler(_ handler: CancelSSHApprovalHandler?) {
        state.withLock { $0.cancelSSHApprovalHandler = handler }
    }

    /// Registers or replaces the `@MainActor` preflight issue observer invoked when `SMAppService`
    /// registration requires user action (App Translocation, read-only volume, or Login Items approval).
    func setPreflightIssueHandler(_ handler: PreflightIssueHandler?) {
        state.withLock { $0.preflightIssueHandler = handler }
    }

    /// Establishes a verified `core-ui` Mach connection and pings `OpenVaultCore.app` so any
    /// pending `openvault://ssh-approval/<requestID>` prompt is delivered immediately.
    func connectForSSHApprovalWake() async {
        guard let box = try? await ensureVerifiedConnection() else {
            return
        }
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            let finished = OSAllocatedUnfairLock(initialState: false)
            let resumeOnce: @Sendable () -> Void = {
                let shouldResume = finished.withLock { done -> Bool in
                    if done { return false }
                    done = true
                    return true
                }
                if shouldResume {
                    continuation.resume()
                }
            }
            DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + .seconds(3)) {
                resumeOnce()
            }
            guard let proxy = box.connection.remoteObjectProxyWithErrorHandler({ _ in
                resumeOnce()
            }) as? OpenVaultCoreXPCProtocol else {
                resumeOnce()
                return
            }
            proxy.ping { _ in
                resumeOnce()
            }
        }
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
        try await rpcClient.accounts()
    }

    func activeAccount() async throws -> AccountInfo? {
        try await rpcClient.activeAccount()
    }

    func switchActiveAccount(accountID: String) async throws -> AccountInfo {
        try await rpcClient.switchActiveAccount(accountID: accountID)
    }

    // MARK: - Auth & Unlock

    func signIn(_ request: LoginRequest) async throws -> LoginOutcome {
        try await rpcClient.signIn(request)
    }

    func requestDeviceLogin(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String
    ) async throws -> PendingDeviceLoginRequest {
        try await rpcClient.requestDeviceLogin(
            serverURL: serverURL,
            identityURL: identityURL,
            apiURL: apiURL,
            email: email
        )
    }

    func pollDeviceLogin(
        requestID: String,
        twoFactorProvider: TwoFactorProvider?,
        twoFactorToken: String?,
        rememberTwoFactor: Bool
    ) async throws -> DeviceLoginPollOutcome {
        try await rpcClient.pollDeviceLogin(
            requestID: requestID,
            twoFactorProvider: twoFactorProvider,
            twoFactorToken: twoFactorToken,
            rememberTwoFactor: rememberTwoFactor
        )
    }

    func cancelDeviceLogin(requestID: String) async {
        await rpcClient.cancelDeviceLogin(requestID: requestID)
    }

    func pendingDeviceApprovals(accountID: String) async throws -> [PendingDeviceApproval] {
        try await rpcClient.pendingDeviceApprovals(accountID: accountID)
    }

    func respondToDeviceApproval(
        accountID: String,
        requestID: String,
        approve: Bool,
        expectedFingerprintPhrase: String?
    ) async throws {
        try await rpcClient.respondToDeviceApproval(
            accountID: accountID,
            requestID: requestID,
            approve: approve,
            expectedFingerprintPhrase: expectedFingerprintPhrase
        )
    }

    func twoFactorProviderStatuses(accountID: String) async throws -> [TwoFactorProviderStatus] {
        try await rpcClient.twoFactorProviderStatuses(accountID: accountID)
    }

    func beginAuthenticatorTwoFactorSetup(
        accountID: String,
        masterPassword: String
    ) async throws -> AuthenticatorTwoFactorSetup {
        try await rpcClient.beginAuthenticatorTwoFactorSetup(
            accountID: accountID,
            masterPassword: masterPassword
        )
    }

    func enableAuthenticatorTwoFactor(
        accountID: String,
        masterPassword: String,
        secretKey: String,
        verificationCode: String
    ) async throws {
        try await rpcClient.enableAuthenticatorTwoFactor(
            accountID: accountID,
            masterPassword: masterPassword,
            secretKey: secretKey,
            verificationCode: verificationCode
        )
    }

    func disableTwoFactorProvider(
        accountID: String,
        provider: TwoFactorProvider,
        masterPassword: String
    ) async throws {
        try await rpcClient.disableTwoFactorProvider(
            accountID: accountID,
            provider: provider,
            masterPassword: masterPassword
        )
    }

    func twoFactorRecoveryCode(
        accountID: String,
        masterPassword: String
    ) async throws -> TwoFactorRecoveryCode {
        try await rpcClient.twoFactorRecoveryCode(
            accountID: accountID,
            masterPassword: masterPassword
        )
    }

    func sendTwoFactorEmailCode(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String,
        password: String
    ) async throws {
        try await rpcClient.sendTwoFactorEmailCode(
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
        try await rpcClient.requestPasswordHint(
            serverURL: serverURL,
            identityURL: identityURL,
            apiURL: apiURL,
            email: email
        )
    }

    func unlockWithMasterPassword(accountID: String, password: String) async throws -> AccountInfo {
        try await rpcClient.unlockWithMasterPassword(accountID: accountID, password: password)
    }

    func unlockWithBiometrics(
        accountID: String,
        reason: String,
        externalizedContext: Data?
    ) async throws -> AccountInfo {
        try await rpcClient.unlockWithBiometrics(
            accountID: accountID,
            reason: reason,
            externalizedContext: externalizedContext
        )
    }

    func cancelBiometricAuth(requestID: UUID) {
        let connectionBox = state.withLock { $0.connectionBox }
        guard let proxy = connectionBox?.connection.remoteObjectProxyWithErrorHandler({ _ in })
            as? OpenVaultCoreXPCProtocol else {
            return
        }
        proxy.cancelBiometricAuth(requestID.uuidString)
    }

    func enableBiometricUnlock(accountID: String) async throws {
        try await rpcClient.enableBiometricUnlock(accountID: accountID)
    }

    func disableBiometricUnlock(accountID: String) async throws {
        try await rpcClient.disableBiometricUnlock(accountID: accountID)
    }

    @discardableResult
    func lock(accountID: String) async -> LockResult {
        let result = await rpcClient.lock(accountID: accountID)
        if !result.anyAccountRemainsUnlocked {
            await shutdownAndInvalidateForLock(restoreSSHListener: result.sshAgentShouldStayListening)
        }
        return result
    }

    @discardableResult
    func lockAll() async -> LockResult {
        let result = await rpcClient.lockAll()
        await shutdownAndInvalidateForLock(restoreSSHListener: result.sshAgentShouldStayListening)
        return result
    }

    func signOut(accountID: String) async throws {
        try await rpcClient.signOut(accountID: accountID)
    }

    // MARK: - Summary-First Vault & Unified Search

    func vaultOverview(accountID: String) async throws -> VaultOverview {
        try await rpcClient.vaultOverview(accountID: accountID)
    }

    func querySummaries(
        accountID: String,
        request: SummaryQueryRequest
    ) async throws -> SummaryPageResponse {
        try await rpcClient.querySummaries(accountID: accountID, request: request)
    }

    // MARK: - Redacted JIT Single-Item Inspection & Mutations

    func cipherDetail(accountID: String, cipherID: String) async throws -> CipherDetailView {
        try await rpcClient.cipherDetail(accountID: accountID, cipherID: cipherID)
    }

    func cipherEditDraft(
        accountID: String,
        cipherID: String,
        repromptPassword: String?
    ) async throws -> CipherEditDraft {
        try await rpcClient.cipherEditDraft(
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
        try await rpcClient.revealSecret(
            accountID: accountID,
            cipherID: cipherID,
            field: field,
            repromptPassword: repromptPassword
        )
    }

    func totpCode(accountID: String, cipherID: String, at date: Date) async throws -> TOTPCodeSnapshot {
        try await rpcClient.totpCode(accountID: accountID, cipherID: cipherID, at: date)
    }

    func activeTOTPCodes(accountID: String, at date: Date) async throws -> [TOTPCodeSnapshot] {
        try await rpcClient.activeTOTPCodes(accountID: accountID, at: date)
    }

    func createCipher(accountID: String, draft: CipherCreateInput) async throws -> CipherSummary {
        try await rpcClient.createCipher(accountID: accountID, draft: draft)
    }

    func patchCipher(accountID: String, patch: CipherPatch) async throws -> CipherSummary {
        try await rpcClient.patchCipher(accountID: accountID, patch: patch)
    }

    func updateCipherCollections(
        accountID: String,
        cipherID: String,
        collectionIDs: [String],
        repromptPassword: String?
    ) async throws -> CipherSummary {
        try await rpcClient.updateCipherCollections(
            accountID: accountID,
            cipherID: cipherID,
            collectionIDs: collectionIDs,
            repromptPassword: repromptPassword
        )
    }

    func cloneCipher(
        accountID: String,
        cipherID: String,
        repromptPassword: String?
    ) async throws -> CipherSummary {
        try await rpcClient.cloneCipher(
            accountID: accountID,
            cipherID: cipherID,
            repromptPassword: repromptPassword
        )
    }

    func deletePasskey(
        accountID: String,
        cipherID: String,
        credentialID: String,
        repromptPassword: String?
    ) async throws -> CipherDetailView {
        try await rpcClient.deletePasskey(
            accountID: accountID,
            cipherID: cipherID,
            credentialID: credentialID,
            repromptPassword: repromptPassword
        )
    }

    func trashCipher(accountID: String, cipherID: String) async throws {
        try await rpcClient.trashCipher(accountID: accountID, cipherID: cipherID)
    }

    func restoreCipher(accountID: String, cipherID: String) async throws {
        try await rpcClient.restoreCipher(accountID: accountID, cipherID: cipherID)
    }

    func archiveCipher(accountID: String, cipherID: String) async throws {
        try await rpcClient.archiveCipher(accountID: accountID, cipherID: cipherID)
    }

    func unarchiveCipher(accountID: String, cipherID: String) async throws {
        try await rpcClient.unarchiveCipher(accountID: accountID, cipherID: cipherID)
    }

    func permanentlyDeleteCipher(accountID: String, cipherID: String) async throws {
        try await rpcClient.permanentlyDeleteCipher(accountID: accountID, cipherID: cipherID)
    }

    func emptyTrash(accountID: String) async throws -> Int {
        try await rpcClient.emptyTrash(accountID: accountID)
    }

    func recordUse(accountID: String, cipherID: String, context: String) async throws {
        try await rpcClient.recordUse(accountID: accountID, cipherID: cipherID, context: context)
    }

    // MARK: - Cipher Attachments

    func uploadAttachment(
        accountID: String,
        cipherID: String,
        fileURL: URL,
        fileName: String?,
        repromptPassword: String?
    ) async throws -> CipherDetailView {
        let didStartSecurityScope = fileURL.startAccessingSecurityScopedResource()
        let openedHandle: FileHandle
        do {
            openedHandle = try FileHandle(forReadingFrom: fileURL)
        } catch {
            if didStartSecurityScope {
                fileURL.stopAccessingSecurityScopedResource()
            }
            throw VaultCoreError.storage(
                "Unable to open file for attachment upload: \(LogRedaction.redact(error.localizedDescription))"
            )
        }
        defer {
            try? openedHandle.close()
            if didStartSecurityScope {
                fileURL.stopAccessingSecurityScopedResource()
            }
        }

        let trimmed = fileName?.trimmingCharacters(in: .whitespacesAndNewlines)
        let resolvedName = (trimmed?.isEmpty == false) ? trimmed! : fileURL.lastPathComponent
        let sendableHandle = CoreRPCSendableFileHandle(openedHandle)
        return try await CoreRPCClientContext.$outgoingFileHandle.withValue(sendableHandle) {
            try await rpcClient.uploadAttachment(
                accountID: accountID,
                cipherID: cipherID,
                originalFileName: resolvedName,
                repromptPassword: repromptPassword
            )
        }
    }

    func downloadAttachment(
        accountID: String,
        cipherID: String,
        attachmentID: String,
        repromptPassword: String?
    ) async throws -> DownloadedAttachment {
        let incomingBox = CoreRPCFileHandleBox()
        let response = try await CoreRPCClientContext.$incomingFileHandleBox.withValue(incomingBox) {
            try await rpcClient.downloadAttachment(
                accountID: accountID,
                cipherID: cipherID,
                attachmentID: attachmentID,
                repromptPassword: repromptPassword
            )
        }
        if let streamedHandle = incomingBox.take()?.handle {
            let streamedData = try CoreRPCAnonymousFileHandle.readAll(from: streamedHandle)
            return DownloadedAttachment(
                id: response.id,
                fileName: response.fileName,
                data: streamedData
            )
        }
        return response
    }

    func deleteAttachment(
        accountID: String,
        cipherID: String,
        attachmentID: String,
        repromptPassword: String?
    ) async throws -> CipherDetailView {
        try await rpcClient.deleteAttachment(
            accountID: accountID,
            cipherID: cipherID,
            attachmentID: attachmentID,
            repromptPassword: repromptPassword
        )
    }

    // MARK: - Folders

    func createFolder(accountID: String, name: String) async throws -> FolderSummary {
        try await rpcClient.createFolder(accountID: accountID, name: name)
    }

    func renameFolder(accountID: String, folderID: String, name: String) async throws -> FolderSummary {
        try await rpcClient.renameFolder(accountID: accountID, folderID: folderID, name: name)
    }

    func deleteFolder(accountID: String, folderID: String) async throws {
        try await rpcClient.deleteFolder(accountID: accountID, folderID: folderID)
    }

    // MARK: - Sync & Outbox

    func sync(accountID: String, forceFullSync: Bool) async throws -> SyncOutcome {
        try await rpcClient.sync(accountID: accountID, forceFullSync: forceFullSync)
    }

    func pendingOutbox(accountID: String) async throws -> [OutboxRow] {
        try await rpcClient.pendingOutbox(accountID: accountID)
    }

    func resolveOutboxIssue(
        accountID: String,
        outboxID: Int64,
        action: OutboxResolutionAction
    ) async throws {
        try await rpcClient.resolveOutboxIssue(
            accountID: accountID,
            outboxID: outboxID,
            action: action
        )
    }

    func drainPasskeyHandoffs(accountID: String) async throws -> Int {
        try await rpcClient.drainPasskeyHandoffs(accountID: accountID)
    }

    // MARK: - Sends

    func listSends(accountID: String) async throws -> [PlaintextSend] {
        try await rpcClient.listSends(accountID: accountID)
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

        let sendableHandle = openedHandle.map(CoreRPCSendableFileHandle.init)
        return try await CoreRPCClientContext.$outgoingFileHandle.withValue(sendableHandle) {
            try await rpcClient.createSend(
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
        try await rpcClient.updateSend(accountID: accountID, sendID: sendID, draft: draft)
    }

    func removeSendPassword(accountID: String, sendID: String) async throws -> PlaintextSend {
        try await rpcClient.removeSendPassword(accountID: accountID, sendID: sendID)
    }

    func deleteSend(accountID: String, sendID: String) async throws {
        try await rpcClient.deleteSend(accountID: accountID, sendID: sendID)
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
        var fileHandle: FileHandle?
        defer {
            if let fileHandle {
                try? fileHandle.close()
            }
        }

        let inlineData: Data
        if !data.isEmpty {
            fileHandle = try CoreRPCAnonymousFileHandle.make(
                containing: data,
                prefix: "openvault-import"
            )
            inlineData = Data()
        } else {
            inlineData = data
        }

        let sendableHandle = fileHandle.map(CoreRPCSendableFileHandle.init)
        return try await CoreRPCClientContext.$outgoingFileHandle.withValue(sendableHandle) {
            try await rpcClient.importVault(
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
        let incomingBox = CoreRPCFileHandleBox()
        let response = try await CoreRPCClientContext.$incomingFileHandleBox.withValue(incomingBox) {
            try await rpcClient.exportVault(
                accountID: accountID,
                masterPassword: masterPassword,
                format: format,
                exportPassword: exportPassword
            )
        }
        if let streamedHandle = incomingBox.take()?.handle {
            let streamedData = try CoreRPCAnonymousFileHandle.readAll(from: streamedHandle)
            return TransferExportPayload(
                data: streamedData,
                suggestedFileExtension: response.suggestedFileExtension,
                isEncrypted: response.isEncrypted,
                excludedAttachmentsCount: response.excludedAttachmentsCount,
                excludedTrashCount: response.excludedTrashCount,
                excludedUnsupportedTypesCount: response.excludedUnsupportedTypesCount
            )
        }
        return response
    }

    func healthReport(accountID: String) async throws -> VaultHealthReport {
        try await rpcClient.healthReport(accountID: accountID)
    }

    func checkVaultBreaches(accountID: String) async throws -> VaultBreachReport {
        try await rpcClient.checkVaultBreaches(accountID: accountID)
    }

    func checkCipherPasswordBreach(
        accountID: String,
        cipherID: String,
        repromptPassword: String?
    ) async throws -> PasswordBreachCheckResult {
        try await rpcClient.checkCipherPasswordBreach(
            accountID: accountID,
            cipherID: cipherID,
            repromptPassword: repromptPassword
        )
    }

    func changeMasterPassword(
        accountID: String,
        currentPassword: String,
        newPassword: String,
        hint: String?
    ) async throws -> AccountCredentialChangeResult {
        try await rpcClient.changeMasterPassword(
            accountID: accountID,
            currentPassword: currentPassword,
            newPassword: newPassword,
            hint: hint
        )
    }

    func changeKDF(
        accountID: String,
        masterPassword: String,
        newParameters: KdfParameters
    ) async throws -> AccountCredentialChangeResult {
        try await rpcClient.changeKDF(
            accountID: accountID,
            masterPassword: masterPassword,
            newParameters: newParameters
        )
    }

    func upgradeLegacyCipherKeys(accountID: String) async throws -> CipherKeyUpgradeSummary {
        try await rpcClient.upgradeLegacyCipherKeys(accountID: accountID)
    }

    func generatorHistory(accountID: String) async throws -> [GeneratorHistoryItem] {
        try await rpcClient.generatorHistory(accountID: accountID)
    }

    func recordGeneratedSecret(accountID: String, value: String) async throws {
        try await rpcClient.recordGeneratedSecret(accountID: accountID, value: value)
    }

    func clearGeneratorHistory(accountID: String) async throws {
        try await rpcClient.clearGeneratorHistory(accountID: accountID)
    }

    // MARK: - AutoFill, SSH Agent & Lifecycle

    func setAutoFillIndependentBiometric(_ enabled: Bool, accountID: String?) async throws {
        try await rpcClient.setAutoFillIndependentBiometric(enabled, accountID: accountID)
    }

    func corePolicyPreferences() async throws -> CorePolicySnapshot {
        try await rpcClient.corePolicyPreferences()
    }

    func updateCorePolicyPreferences(_ patch: CorePolicyPatch) async throws -> CorePolicySnapshot {
        try await rpcClient.updateCorePolicyPreferences(patch)
    }

    func fetchWebsiteIcon(accountID: String, domain: String) async throws -> Data? {
        try await rpcClient.fetchWebsiteIcon(accountID: accountID, domain: domain)
    }

    func sshAgentStatus() async -> SSHAgentStatus {
        await rpcClient.sshAgentStatus()
    }

    func setSSHAgentEnabled(
        _ enabled: Bool,
        useBitwardenCompatPath: Bool
    ) async throws -> SSHAgentStatus {
        let result = try await rpcClient.setSSHAgentEnabled(
            enabled,
            useBitwardenCompatPath: useBitwardenCompatPath
        )
        await MacSSHBridgeServiceController.syncRegistration(enabled: enabled)
        return result
    }

    func signSSHBridgeRequest(
        _ request: SSHBridgeSignRequest
    ) async throws -> SSHBridgeSignResponse {
        _ = request
        return .denied("SSH bridge signing is served on core-ssh.")
    }

    // MARK: - CoreRPCClientTransport & Connection Management

    func send(
        requestData: Data,
        metadata: CoreRPCMethodMetadata,
        schemaVersion: UInt16,
        schemaDigest: UInt64,
        biometricRequestID: UUID?
    ) async throws -> Data {
        _ = schemaVersion
        _ = schemaDigest
        _ = biometricRequestID
        let fileHandle = metadata.stagedInputLimit > 0 ? CoreRPCClientContext.outgoingFileHandle : nil
        let allowDyingPIDRetry = metadata.isIdempotent
        do {
            let connectionBox = try await ensureVerifiedConnection()
            return try await performInvoke(
                on: connectionBox,
                requestData: requestData,
                fileHandle: fileHandle?.handle
            )
        } catch let firstError where allowDyingPIDRetry && fileHandle == nil {
            // If an idempotent RPC landed while a previous Mach Agent PID was finishing `shutdownForLock`,
            // invalidate the stale connection, back off 40ms, and retry once on a fresh launchd PID.
            invalidateCurrentConnection()
            try? await Task.sleep(for: .milliseconds(40))
            guard !Task.isCancelled else { throw firstError }
            let freshBox = try await ensureVerifiedConnection()
            return try await performInvoke(
                on: freshBox,
                requestData: requestData,
                fileHandle: nil
            )
        }
    }

    private func notifyPreflightIssue(_ issue: CoreAgentPreflightIssue?) {
        guard let handler = state.withLock({ $0.preflightIssueHandler }) else { return }
        Task { @MainActor in
            handler(issue)
        }
    }

    private func invalidateCurrentConnection(matchingID: UUID? = nil) {
        let staleBox = state.withLock { s -> SendableXPCConnectionBox? in
            if let matchingID, s.connectionBox?.id != matchingID {
                return nil
            }
            let box = s.connectionBox
            s.connectionBox = nil
            s.connectionEpoch &+= 1
            return box
        }
        staleBox?.connection.invalidate()
    }

    private func ensureVerifiedConnection(allowUpgradeRefresh: Bool = true) async throws -> SendableXPCConnectionBox {
        let box = try ensureConnection()
        if box.isHandshakeVerified {
            return box
        }

        let handshakeResult: (schemaVersion: UInt16, schemaDigest: UInt64, bundleVersion: String)
        do {
            handshakeResult = try await performHandshake(on: box)
        } catch {
            invalidateCurrentConnection(matchingID: box.id)
            throw error
        }

        let versionMatches = handshakeResult.schemaVersion == CoreUIServiceMethodDescriptor.schemaVersion
        let digestMatches = handshakeResult.schemaDigest == CoreUIServiceMethodDescriptor.schemaDigest
        let currentVersion = MacCoreAgentPreflight.currentBundleVersion
        let bundleMatches = handshakeResult.bundleVersion == currentVersion

        if versionMatches && digestMatches && bundleMatches {
            box.markHandshakeVerified()
            notifyPreflightIssue(nil)
            return box
        }

        invalidateCurrentConnection(matchingID: box.id)

        guard allowUpgradeRefresh else {
            throw VaultCoreError.storage(
                "OpenVault Core schema/version mismatch (expected v\(CoreUIServiceMethodDescriptor.schemaVersion)/\(currentVersion), got v\(handshakeResult.schemaVersion)/\(handshakeResult.bundleVersion))."
            )
        }

        let refreshStatus = MacCoreAgentPreflight.refreshRegistrationIfNeeded(
            currentBundleVersion: currentVersion,
            coreBundleVersion: handshakeResult.bundleVersion,
            schemaVersionMatches: versionMatches,
            schemaDigestMatches: digestMatches
        )
        if case .issue(let issue) = refreshStatus {
            notifyPreflightIssue(issue)
            throw VaultCoreError.storage(issue.message)
        }

        try? await Task.sleep(for: .milliseconds(100))
        return try await ensureVerifiedConnection(allowUpgradeRefresh: false)
    }

    private func performHandshake(
        on connectionBox: SendableXPCConnectionBox
    ) async throws -> (schemaVersion: UInt16, schemaDigest: UInt64, bundleVersion: String) {
        typealias HandshakeTuple = (schemaVersion: UInt16, schemaDigest: UInt64, bundleVersion: String)
        return try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<HandshakeTuple, Error>) in
            let finished = OSAllocatedUnfairLock(initialState: false)
            let resumeOnce: @Sendable (Result<HandshakeTuple, Error>) -> Void = { result in
                let shouldResume = finished.withLock { already -> Bool in
                    if already { return false }
                    already = true
                    return true
                }
                if shouldResume {
                    continuation.resume(with: result)
                }
            }

            DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + .seconds(5)) {
                resumeOnce(.failure(VaultCoreError.storage("Timed out waiting for OpenVaultCore handshake.")))
            }

            guard let proxy = connectionBox.connection.remoteObjectProxyWithErrorHandler({ error in
                resumeOnce(
                    .failure(
                        VaultCoreError.storage(
                            "OpenVaultCore handshake failed: \(LogRedaction.redact(error.localizedDescription))"
                        )
                    )
                )
            }) as? OpenVaultCoreXPCProtocol else {
                resumeOnce(.failure(VaultCoreError.storage("Unable to obtain OpenVaultCore XPC proxy.")))
                return
            }

            proxy.handshake { version, digest, bundleVersion in
                resumeOnce(.success((schemaVersion: version, schemaDigest: digest, bundleVersion: bundleVersion)))
            }
        }
    }

    private static func resolveCoreUIMachMetadata() throws -> (machService: String, requirement: String) {
        func validatedInfo(_ key: String) -> String? {
            guard let raw = Bundle.main.object(forInfoDictionaryKey: key) as? String else {
                return nil
            }
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty,
                  !trimmed.contains("$("),
                  !trimmed.contains("${"),
                  !trimmed.contains("__"),
                  !trimmed.contains("\""),
                  !trimmed.contains("'"),
                  !trimmed.contains("\\") else {
                return nil
            }
            return trimmed
        }

        guard let machService = validatedInfo("OpenVaultCoreUIMachService"),
              let coreBundleID = validatedInfo("OpenVaultXPCServiceName"),
              let teamID = validatedInfo("OpenVaultDevelopmentTeam"),
              teamID.count == 10,
              teamID.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) }) else {
            throw VaultCoreError.storage("Missing or invalid OpenVaultCore Mach service code-signing metadata.")
        }

        let requirement = "anchor apple generic and identifier \"\(coreBundleID)\" and certificate leaf[subject.OU] = \"\(teamID)\""
        return (machService, requirement)
    }

    private func ensureConnection() throws -> SendableXPCConnectionBox {
        if let existing = state.withLock({ $0.connectionBox }) {
            return existing
        }

        let preflight = MacCoreAgentPreflight.ensureRegistered()
        if case .issue(let issue) = preflight {
            notifyPreflightIssue(issue)
            throw VaultCoreError.storage(issue.message)
        }
        notifyPreflightIssue(nil)

        let (machService, requirement) = try Self.resolveCoreUIMachMetadata()

        return state.withLock { s in
            if let existing = s.connectionBox {
                return existing
            }

            let connection = NSXPCConnection(machServiceName: machService, options: [])
            connection.setCodeSigningRequirement(requirement)

            let box = SendableXPCConnectionBox(connection)
            let boxID = box.id

            connection.remoteObjectInterface = NSXPCInterface(with: OpenVaultCoreXPCProtocol.self)
            connection.exportedInterface = NSXPCInterface(with: OpenVaultClientCallbackXPCProtocol.self)
            connection.exportedObject = callbackObject

            connection.interruptionHandler = { [weak self] in
                guard let self else { return }
                let (wasActive, continuations) = self.state.withLock { inner -> (Bool, [AsyncStream<VaultSessionEvent>.Continuation]) in
                    guard inner.connectionBox?.id == boxID else {
                        return (false, [])
                    }
                    inner.connectionBox = nil
                    return (true, Array(inner.eventContinuations.values))
                }
                self.logger.notice("Mach XPC connection to OpenVaultCore.app was interrupted")
                if wasActive {
                    // A respawned Mach Agent starts locked; emit explicit interruption event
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
                self.logger.notice("Mach XPC connection to OpenVaultCore.app was invalidated")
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
        let incomingBox = CoreRPCClientContext.incomingFileHandleBox
        return try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data, Error>) in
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

            proxy.invoke(requestData, fileHandle: fileHandle) { responseData, responseFileHandle, errorMessage in
                if let errorMessage {
                    try? responseFileHandle?.close()
                    resumeOnce(.failure(VaultCoreError.storage(LogRedaction.redact(errorMessage))))
                    return
                }
                guard let responseData else {
                    try? responseFileHandle?.close()
                    resumeOnce(.failure(VaultCoreError.storage("Empty XPC response payload.")))
                    return
                }
                if let responseFileHandle {
                    if let incomingBox {
                        incomingBox.store(CoreRPCSendableFileHandle(responseFileHandle))
                    } else {
                        try? responseFileHandle.close()
                    }
                }
                resumeOnce(.success(responseData))
            }
        }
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
