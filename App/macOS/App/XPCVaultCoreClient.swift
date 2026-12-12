import AuthenticationServices
import Darwin
import Foundation
import os
import VaultCoreAPI
import VaultProtocol
import VaultTransfer

// MARK: - NSXPCInterface Protocols (Exact ABI Mirror of App/macOS/CoreService/XPCServiceProtocol.swift)

/// Primary RPC interface exported by the embedded `OpenVaultCore.xpc` service
/// to the host `OpenVault.app` process.
@objc(OpenVaultCoreXPCProtocol)
protocol OpenVaultCoreXPCProtocol {
    func invoke(
        _ requestData: Data,
        fileHandle: FileHandle?,
        reply: @escaping @Sendable (Data?, String?) -> Void
    )

    func ping(_ reply: @escaping @Sendable (Bool) -> Void)

    func hasExistingDatabase(_ reply: @escaping @Sendable (Bool) -> Void)

    func bootstrapWithDatabasePassphrase(
        _ passphrase: Data,
        reply: @escaping @Sendable (String?) -> Void
    )

    func unlockWithPreverifiedBiometricUserKey(
        _ accountID: String,
        userKeyData: Data,
        reply: @escaping @Sendable (Data?, String?) -> Void
    )

    func shutdownForLock(_ reply: @escaping @Sendable () -> Void)
}

/// Callback interface exported by the host `OpenVault.app` process to `OpenVaultCore.xpc`
/// over the connection's `remoteObjectInterface`.
@objc(OpenVaultClientCallbackXPCProtocol)
protocol OpenVaultClientCallbackXPCProtocol {
    func didEmitSessionEvent(_ eventData: Data)

    func requestSSHApproval(
        _ requestData: Data,
        reply: @escaping @Sendable (Data) -> Void
    )

    func publishCredentialIdentities(
        _ commandData: Data,
        reply: @escaping @Sendable () -> Void
    )
}

// MARK: - SSH Approval XPC Wire DTOs (Exact Wire Parity with CoreService)

/// Codable wire representation of `SSHPeerIdentity` sent across XPC for SSH approval prompts.
struct XPCSSHPeerIdentityDTO: Codable, Sendable, Equatable {
    let uid: UInt32
    let pid: Int32
    let signingIdentifier: String?
    let teamIdentifier: String?
    let executablePath: String?
    let displayName: String
    let isCodeSigned: Bool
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
}

/// Codable wire representation of `SSHApprovalDuration`.
enum XPCSSHApprovalDurationDTO: Codable, Sendable, Equatable {
    case once
    case minutes(Int)
    case untilLock
}

/// Codable wire representation of `SSHApprovalDecision` returned by `OpenVault.app`
/// in reply to `OpenVaultClientCallbackXPCProtocol.requestSSHApproval(_:reply:)`.
enum XPCSSHApprovalDecisionDTO: Codable, Sendable, Equatable {
    case approved(duration: XPCSSHApprovalDurationDTO)
    case denied
}

// MARK: - AutoFill Credential Identity XPC Wire DTOs (Exact Wire Parity with CoreService)

struct XPCCredentialIdentityDTO: Codable, Sendable, Equatable, Hashable {
    let recordIdentifier: String
    let kind: CredentialRecordIdentifier.Kind
    let serviceIdentifier: String
    let user: String
    let rpID: String?
    let credentialID: Data?
    let userHandle: Data?
    let rank: Int
}

enum XPCCredentialIdentityCommandDTO: Codable, Sendable, Equatable {
    case replaceAll([XPCCredentialIdentityDTO])
    case applyIncremental(add: [XPCCredentialIdentityDTO], remove: [XPCCredentialIdentityDTO])
    case removeAll
}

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

/// Host-app XPC client implementing `VaultCoreServicing` over the embedded
/// `OpenVaultCore.xpc` service with push session events, SSH approval callbacks,
/// sandbox-crossing file-handle transfer, and immediate memory reclamation on lock.
final class XPCVaultCoreClient: VaultCoreServicing, @unchecked Sendable {
    typealias SSHApprovalHandler = @MainActor @Sendable (XPCSSHApprovalRequestDTO) async -> XPCSSHApprovalDecisionDTO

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
        var eventContinuations: [UUID: AsyncStream<VaultSessionEvent>.Continuation] = [:]
        var sshApprovalHandler: SSHApprovalHandler?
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
        #if OPENVAULT_SIGNED_PROFILE
        if var rawUserKey = try await MacBiometricAuth.unwrapSignedBiometricUserKey(
            accountID: accountID,
            token: externalizedContext
        ) {
            defer {
                rawUserKey.withUnsafeMutableBytes { buf in
                    if let base = buf.baseAddress, buf.count > 0 {
                        _ = memset_s(base, buf.count, 0, buf.count)
                    }
                }
            }
            return try await sendPreverifiedBiometricUnlock(
                accountID: accountID,
                userKeyData: rawUserKey
            )
        }
        // Under the signed profile, non-nil `externalizedContext` is a 16-byte in-process
        // UUID token rather than a serialized `LAContext`. Never forward an expired/missing
        // token over XPC as `externalizedContext`.
        if externalizedContext != nil {
            throw VaultCoreError.biometricFailed
        }
        #endif

        switch try await send(
            .unlockWithBiometrics(
                accountID: accountID,
                reason: reason,
                externalizedContext: externalizedContext
            )
        ) {
        case .account(let value):
            return value
        default:
            throw Self.unexpectedResponseError("unlockWithBiometrics")
        }
    }

    #if OPENVAULT_SIGNED_PROFILE
    private func sendPreverifiedBiometricUnlock(
        accountID: String,
        userKeyData: Data
    ) async throws -> AccountInfo {
        let connectionBox = ensureConnection()
        try await ensureBootstrapped(on: connectionBox)

        let responseData: Data = try await withCheckedThrowingContinuation { continuation in
            let resumed = OSAllocatedUnfairLock(initialState: false)
            let resumeOnce: @Sendable (Result<Data, Error>) -> Void = { result in
                let shouldResume = resumed.withLock { alreadyResumed -> Bool in
                    if alreadyResumed { return false }
                    alreadyResumed = true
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

            proxy.unlockWithPreverifiedBiometricUserKey(accountID, userKeyData: userKeyData) { data, errorMessage in
                if let errorMessage {
                    resumeOnce(.failure(VaultCoreError.storage(LogRedaction.redact(errorMessage))))
                    return
                }
                guard let data else {
                    resumeOnce(.failure(VaultCoreError.storage("Empty XPC response payload.")))
                    return
                }
                resumeOnce(.success(data))
            }
        }

        let envelope: XPCResponseEnvelope
        do {
            envelope = try XPCWireCodec.decode(XPCResponseEnvelope.self, from: responseData)
        } catch {
            throw VaultCoreError.storage(
                "Failed to decode XPC response: \(LogRedaction.redact(error.localizedDescription))"
            )
        }

        switch envelope {
        case .account(let value):
            return value
        case .error(let coreError):
            throw coreError
        default:
            throw Self.unexpectedResponseError("unlockWithPreverifiedBiometricUserKey")
        }
    }
    #endif

    func enableBiometricUnlock(accountID: String) async throws {
        _ = try await send(.enableBiometricUnlock(accountID: accountID))
    }

    func disableBiometricUnlock(accountID: String) async throws {
        _ = try await send(.disableBiometricUnlock(accountID: accountID))
    }

    func lock(accountID: String) async {
        _ = try? await send(.lock(accountID: accountID))
        // Only terminate OpenVaultCore.xpc when no other signed-in account remains unlocked;
        // shutting down the process while another account is unlocked would lock all accounts.
        let remainingAccounts = try? await accounts()
        if remainingAccounts?.contains(where: \.isUnlocked) != true {
            await shutdownAndInvalidateForLock()
        }
    }

    func lockAll() async {
        _ = try? await send(.lockAll)
        await shutdownAndInvalidateForLock()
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

    // MARK: - JIT Single-Item Decryption & Mutations

    func cipherDetail(accountID: String, cipherID: String) async throws -> PlaintextCipher {
        switch try await send(.cipherDetail(accountID: accountID, cipherID: cipherID)) {
        case .cipherDetail(let value):
            return value
        default:
            throw Self.unexpectedResponseError("cipherDetail")
        }
    }

    func revealSecret(accountID: String, cipherID: String, field: SecretFieldKind) async throws -> String {
        switch try await send(.revealSecret(accountID: accountID, cipherID: cipherID, field: field)) {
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

    func createCipher(accountID: String, draft: PlaintextCipher) async throws -> CipherSummary {
        switch try await send(.createCipher(accountID: accountID, draft: draft)) {
        case .cipherSummary(let value):
            return value
        default:
            throw Self.unexpectedResponseError("createCipher")
        }
    }

    func updateCipher(accountID: String, cipher: PlaintextCipher) async throws -> CipherSummary {
        switch try await send(.updateCipher(accountID: accountID, cipher: cipher)) {
        case .cipherSummary(let value):
            return value
        default:
            throw Self.unexpectedResponseError("updateCipher")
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
    ) async throws -> TransferImportResult {
        switch try await send(
            .importVault(
                accountID: accountID,
                data: data,
                format: format,
                password: password,
                destinationFolderID: destinationFolderID
            )
        ) {
        case .importResult(let value):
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

    func suspendForBackground() async throws {
        _ = try await send(.suspendForBackground)
    }

    func resumeFromBackground(passphrase: Data) async throws {
        _ = try await send(.resumeFromBackground(passphrase: passphrase))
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
            connection.exportedInterface = NSXPCInterface(with: OpenVaultClientCallbackXPCProtocol.self)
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
                    // A respawned XPC service starts locked; force the UI out of `.unlocked`
                    // so stale decrypted state is never left on screen.
                    for continuation in continuations {
                        continuation.yield(.locked(accountID: ""))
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

        let connectionBox = ensureConnection()
        try await ensureBootstrapped(on: connectionBox)
        let responseData = try await performInvoke(
            on: connectionBox,
            requestData: requestData,
            fileHandle: fileHandle
        )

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

        var passphrase = try LocalDatabaseKeyLoader.loadOrCreate(databaseAlreadyExists: dbExists)
        defer { LocalDatabaseKeyLoader.erase(&passphrase) }

        let keyToSend = passphrase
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
            proxy.bootstrapWithDatabasePassphrase(keyToSend) { errorMessage in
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

    /// Requests a clean memory-reclaiming shutdown of `OpenVaultCore.xpc` and invalidates
    /// the local `NSXPCConnection` so the OS immediately reclaims all XPC virtual memory pages.
    /// The next RPC seamlessly spins up a fresh locked XPC service instance.
    private func shutdownAndInvalidateForLock() async {
        let connectionBox = state.withLock { s -> SendableXPCConnectionBox? in
            let current = s.connectionBox
            s.connectionBox = nil
            s.bootstrappedConnectionID = nil
            return current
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
