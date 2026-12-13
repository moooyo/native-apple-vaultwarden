import Foundation
import VaultProtocol

/// Shared transport framing limits enforced on the XPC boundary.
public enum XPCTransportLimits {
    /// Maximum JSON envelope size accepted by `OpenVaultCore.xpc` before decoding (4 MiB).
    /// Large file uploads and vault imports transfer via `FileHandle` streaming.
    public static let maximumRequestBytes = 4 * 1_024 * 1_024
    /// Maximum streamed `FileHandle` size accepted by `OpenVaultCore.xpc` (100 MiB).
    public static let maximumStagedFileBytes = 100 * 1_024 * 1_024
}

// MARK: - XPC Request Envelope

/// Single type-safe JSON-over-XPC request contract covering every `VaultCoreServicing` RPC
/// shared between `OpenVault.app` (macOS UI) and `OpenVaultCore.xpc` (embedded core service).
public enum XPCRequestEnvelope: Codable, Sendable, Equatable {
    // Accounts
    case accounts
    case activeAccount
    case switchActiveAccount(accountID: String)

    // Auth & Unlock
    case signIn(request: LoginRequest)
    case sendTwoFactorEmailCode(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String,
        password: String
    )
    case requestPasswordHint(serverURL: String, identityURL: String?, apiURL: String?, email: String)
    case unlockWithMasterPassword(accountID: String, password: String)
    case unlockWithBiometrics(
        accountID: String,
        reason: String,
        externalizedContext: Data?,
        authRequestID: UUID? = nil
    )
    case enableBiometricUnlock(accountID: String)
    case disableBiometricUnlock(accountID: String)
    case lock(accountID: String)
    case lockAll
    case signOut(accountID: String)

    // Summary-First Vault & Search
    case vaultSnapshot(accountID: String, scope: VaultScope)
    case searchSummaries(
        accountID: String,
        query: String,
        scope: VaultScope,
        typeFilter: CipherType?,
        folderID: String?
    )

    // Redacted JIT Detail & Cipher Mutations
    case cipherDetail(accountID: String, cipherID: String)
    case cipherEditDraft(accountID: String, cipherID: String, repromptPassword: String?)
    case revealSecret(
        accountID: String,
        cipherID: String,
        field: SecretFieldKind,
        repromptPassword: String?
    )
    case totpCode(accountID: String, cipherID: String, at: Date)
    case activeTOTPCodes(accountID: String, at: Date)
    case createCipher(accountID: String, draft: CipherCreateInput)
    case patchCipher(accountID: String, patch: CipherPatch)
    case trashCipher(accountID: String, cipherID: String)
    case restoreCipher(accountID: String, cipherID: String)
    case archiveCipher(accountID: String, cipherID: String)
    case unarchiveCipher(accountID: String, cipherID: String)
    case permanentlyDeleteCipher(accountID: String, cipherID: String)
    case emptyTrash(accountID: String)
    case recordUse(accountID: String, cipherID: String, context: String)

    // Folders
    case createFolder(accountID: String, name: String)
    case renameFolder(accountID: String, folderID: String, name: String)
    case deleteFolder(accountID: String, folderID: String)

    // Sync & Outbox
    case sync(accountID: String, forceFullSync: Bool)
    case pendingOutbox(accountID: String)
    case resolveOutboxIssue(accountID: String, outboxID: Int64, action: OutboxResolutionAction)
    case drainPasskeyHandoffs(accountID: String)

    // Sends
    case listSends(accountID: String)
    case createSend(accountID: String, draft: SendDraftInput, fileURL: URL?)
    case updateSend(accountID: String, sendID: String, draft: SendDraftInput)
    case removeSendPassword(accountID: String, sendID: String)
    case deleteSend(accountID: String, sendID: String)

    // Transfer, Audit & Security Tools
    case importVault(
        accountID: String,
        data: Data,
        format: TransferImportFormat,
        password: String?,
        destinationFolderID: String?
    )
    case exportVault(
        accountID: String,
        masterPassword: String,
        format: TransferExportFormat,
        exportPassword: String?
    )
    case healthReport(accountID: String)
    case upgradeLegacyCipherKeys(accountID: String)
    case generatorHistory(accountID: String)
    case recordGeneratedSecret(accountID: String, value: String)
    case clearGeneratorHistory(accountID: String)

    // AutoFill, Core Policy & SSH Agent
    case setAutoFillIndependentBiometric(enabled: Bool, accountID: String?)
    case corePolicyPreferences
    case updateCorePolicyPreferences(patch: CorePolicyPatch)
    case sshAgentStatus
    case setSSHAgentEnabled(enabled: Bool, useBitwardenCompatPath: Bool)
    case signSSHBridgeRequest(request: SSHBridgeSignRequest)
}

// MARK: - XPC Response Envelope

/// Single type-safe JSON-over-XPC response contract paired with `XPCRequestEnvelope`.
public enum XPCResponseEnvelope: Codable, Sendable, Equatable {
    case void
    case accounts([AccountInfo])
    case activeAccount(AccountInfo?)
    case account(AccountInfo)
    case loginOutcome(LoginOutcome)
    case vaultSnapshot(VaultSnapshot)
    case cipherSummaries([CipherSummary])
    case cipherSummary(CipherSummary)
    case cipherDetail(CipherDetailView)
    case cipherEditDraft(CipherEditDraft)
    case secret(String)
    case totpCode(TOTPCodeSnapshot)
    case totpCodes([TOTPCodeSnapshot])
    case count(Int)
    case folderSummary(FolderSummary)
    case syncOutcome(SyncOutcome)
    case outboxRows([OutboxRow])
    case sends([PlaintextSend])
    case send(PlaintextSend)
    case importSummary(TransferImportSummary)
    case exportPayload(TransferExportPayload)
    case healthReport(VaultHealthReport)
    case cipherKeyUpgrade(CipherKeyUpgradeSummary)
    case generatorHistory([GeneratorHistoryItem])
    case corePolicy(CorePolicySnapshot)
    case lockResult(LockResult)
    case sshAgentStatus(SSHAgentStatus)
    case sshBridgeSignResponse(SSHBridgeSignResponse)
    case event(VaultSessionEvent)
    case error(VaultCoreError)
}

// MARK: - JSON Codec & Service Dispatcher

/// Canonical JSON encoder/decoder for `XPCRequestEnvelope` and `XPCResponseEnvelope`.
public enum XPCWireCodec {
    public static func encode<T: Encodable>(_ value: T) throws -> Data {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .millisecondsSince1970
        return try encoder.encode(value)
    }

    public static func decode<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .millisecondsSince1970
        return try decoder.decode(type, from: data)
    }
}

/// Dispatches decoded `XPCRequestEnvelope` RPCs against any `VaultCoreServicing` implementation,
/// returning structured `XPCResponseEnvelope` values (never flattening `VaultCoreError`).
public enum XPCRequestDispatcher {
    public static func dispatch(
        _ request: XPCRequestEnvelope,
        using service: any VaultCoreServicing
    ) async -> XPCResponseEnvelope {
        do {
            switch request {
            case .accounts:
                return .accounts(try await service.accounts())
            case .activeAccount:
                return .activeAccount(try await service.activeAccount())
            case .switchActiveAccount(let accountID):
                return .account(try await service.switchActiveAccount(accountID: accountID))
            case .signIn(let loginRequest):
                return .loginOutcome(try await service.signIn(loginRequest))
            case .sendTwoFactorEmailCode(let serverURL, let identityURL, let apiURL, let email, let password):
                try await service.sendTwoFactorEmailCode(
                    serverURL: serverURL,
                    identityURL: identityURL,
                    apiURL: apiURL,
                    email: email,
                    password: password
                )
                return .void
            case .requestPasswordHint(let serverURL, let identityURL, let apiURL, let email):
                try await service.requestPasswordHint(
                    serverURL: serverURL,
                    identityURL: identityURL,
                    apiURL: apiURL,
                    email: email
                )
                return .void
            case .unlockWithMasterPassword(let accountID, let password):
                return .account(
                    try await service.unlockWithMasterPassword(
                        accountID: accountID,
                        password: password
                    )
                )
            case .unlockWithBiometrics(let accountID, let reason, let externalizedContext, _):
                return .account(
                    try await service.unlockWithBiometrics(
                        accountID: accountID,
                        reason: reason,
                        externalizedContext: externalizedContext
                    )
                )
            case .enableBiometricUnlock(let accountID):
                try await service.enableBiometricUnlock(accountID: accountID)
                return .void
            case .disableBiometricUnlock(let accountID):
                try await service.disableBiometricUnlock(accountID: accountID)
                return .void
            case .lock(let accountID):
                return .lockResult(await service.lock(accountID: accountID))
            case .lockAll:
                return .lockResult(await service.lockAll())
            case .signOut(let accountID):
                try await service.signOut(accountID: accountID)
                return .void
            case .vaultSnapshot(let accountID, let scope):
                return .vaultSnapshot(try await service.vaultSnapshot(accountID: accountID, scope: scope))
            case .searchSummaries(let accountID, let query, let scope, let typeFilter, let folderID):
                return .cipherSummaries(
                    try await service.searchSummaries(
                        accountID: accountID,
                        query: query,
                        scope: scope,
                        typeFilter: typeFilter,
                        folderID: folderID
                    )
                )
            case .cipherDetail(let accountID, let cipherID):
                return .cipherDetail(try await service.cipherDetail(accountID: accountID, cipherID: cipherID))
            case .cipherEditDraft(let accountID, let cipherID, let repromptPassword):
                return .cipherEditDraft(
                    try await service.cipherEditDraft(
                        accountID: accountID,
                        cipherID: cipherID,
                        repromptPassword: repromptPassword
                    )
                )
            case .revealSecret(let accountID, let cipherID, let field, let repromptPassword):
                return .secret(
                    try await service.revealSecret(
                        accountID: accountID,
                        cipherID: cipherID,
                        field: field,
                        repromptPassword: repromptPassword
                    )
                )
            case .totpCode(let accountID, let cipherID, let date):
                return .totpCode(
                    try await service.totpCode(
                        accountID: accountID,
                        cipherID: cipherID,
                        at: date
                    )
                )
            case .activeTOTPCodes(let accountID, let date):
                return .totpCodes(try await service.activeTOTPCodes(accountID: accountID, at: date))
            case .createCipher(let accountID, let draft):
                return .cipherSummary(try await service.createCipher(accountID: accountID, draft: draft))
            case .patchCipher(let accountID, let patch):
                return .cipherSummary(try await service.patchCipher(accountID: accountID, patch: patch))
            case .trashCipher(let accountID, let cipherID):
                try await service.trashCipher(accountID: accountID, cipherID: cipherID)
                return .void
            case .restoreCipher(let accountID, let cipherID):
                try await service.restoreCipher(accountID: accountID, cipherID: cipherID)
                return .void
            case .archiveCipher(let accountID, let cipherID):
                try await service.archiveCipher(accountID: accountID, cipherID: cipherID)
                return .void
            case .unarchiveCipher(let accountID, let cipherID):
                try await service.unarchiveCipher(accountID: accountID, cipherID: cipherID)
                return .void
            case .permanentlyDeleteCipher(let accountID, let cipherID):
                try await service.permanentlyDeleteCipher(accountID: accountID, cipherID: cipherID)
                return .void
            case .emptyTrash(let accountID):
                return .count(try await service.emptyTrash(accountID: accountID))
            case .recordUse(let accountID, let cipherID, let context):
                try await service.recordUse(accountID: accountID, cipherID: cipherID, context: context)
                return .void
            case .createFolder(let accountID, let name):
                return .folderSummary(try await service.createFolder(accountID: accountID, name: name))
            case .renameFolder(let accountID, let folderID, let name):
                return .folderSummary(
                    try await service.renameFolder(
                        accountID: accountID,
                        folderID: folderID,
                        name: name
                    )
                )
            case .deleteFolder(let accountID, let folderID):
                try await service.deleteFolder(accountID: accountID, folderID: folderID)
                return .void
            case .sync(let accountID, let forceFullSync):
                return .syncOutcome(
                    try await service.sync(
                        accountID: accountID,
                        forceFullSync: forceFullSync
                    )
                )
            case .pendingOutbox(let accountID):
                return .outboxRows(try await service.pendingOutbox(accountID: accountID))
            case .resolveOutboxIssue(let accountID, let outboxID, let action):
                try await service.resolveOutboxIssue(
                    accountID: accountID,
                    outboxID: outboxID,
                    action: action
                )
                return .void
            case .drainPasskeyHandoffs(let accountID):
                return .count(try await service.drainPasskeyHandoffs(accountID: accountID))
            case .listSends(let accountID):
                return .sends(try await service.listSends(accountID: accountID))
            case .createSend(let accountID, let draft, let fileURL):
                return .send(
                    try await service.createSend(
                        accountID: accountID,
                        draft: draft,
                        fileURL: fileURL
                    )
                )
            case .updateSend(let accountID, let sendID, let draft):
                return .send(
                    try await service.updateSend(
                        accountID: accountID,
                        sendID: sendID,
                        draft: draft
                    )
                )
            case .removeSendPassword(let accountID, let sendID):
                return .send(
                    try await service.removeSendPassword(
                        accountID: accountID,
                        sendID: sendID
                    )
                )
            case .deleteSend(let accountID, let sendID):
                try await service.deleteSend(accountID: accountID, sendID: sendID)
                return .void
            case .importVault(let accountID, let data, let format, let password, let destinationFolderID):
                return .importSummary(
                    try await service.importVault(
                        accountID: accountID,
                        data: data,
                        format: format,
                        password: password,
                        destinationFolderID: destinationFolderID
                    )
                )
            case .exportVault(let accountID, let masterPassword, let format, let exportPassword):
                return .exportPayload(
                    try await service.exportVault(
                        accountID: accountID,
                        masterPassword: masterPassword,
                        format: format,
                        exportPassword: exportPassword
                    )
                )
            case .healthReport(let accountID):
                return .healthReport(try await service.healthReport(accountID: accountID))
            case .upgradeLegacyCipherKeys(let accountID):
                return .cipherKeyUpgrade(try await service.upgradeLegacyCipherKeys(accountID: accountID))
            case .generatorHistory(let accountID):
                return .generatorHistory(try await service.generatorHistory(accountID: accountID))
            case .recordGeneratedSecret(let accountID, let value):
                try await service.recordGeneratedSecret(accountID: accountID, value: value)
                return .void
            case .clearGeneratorHistory(let accountID):
                try await service.clearGeneratorHistory(accountID: accountID)
                return .void
            case .setAutoFillIndependentBiometric(let enabled, let accountID):
                try await service.setAutoFillIndependentBiometric(enabled, accountID: accountID)
                return .void
            case .corePolicyPreferences:
                return .corePolicy(try await service.corePolicyPreferences())
            case .updateCorePolicyPreferences(let patch):
                return .corePolicy(try await service.updateCorePolicyPreferences(patch))
            case .sshAgentStatus:
                return .sshAgentStatus(await service.sshAgentStatus())
            case .setSSHAgentEnabled(let enabled, let useBitwardenCompatPath):
                return .sshAgentStatus(
                    try await service.setSSHAgentEnabled(
                        enabled,
                        useBitwardenCompatPath: useBitwardenCompatPath
                    )
                )
            case .signSSHBridgeRequest(let request):
                return .sshBridgeSignResponse(
                    try await service.signSSHBridgeRequest(request)
                )
            }
        } catch let coreError as VaultCoreError {
            return .error(coreError)
        } catch {
            return .error(.storage(LogRedaction.redact(error.localizedDescription)))
        }
    }
}
