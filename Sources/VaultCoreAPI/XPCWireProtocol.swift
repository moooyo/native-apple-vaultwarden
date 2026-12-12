import Foundation
import VaultProtocol
import VaultTransfer

// MARK: - Transfer Wire Bridges

package struct TransferImportResultWireDTO: Codable, Sendable, Equatable {
    let folders: [PlaintextFolder]
    let ciphers: [PlaintextCipher]
    let skippedCount: Int
    let warnings: [String]

    init(_ result: TransferImportResult) {
        self.folders = result.folders
        self.ciphers = result.ciphers
        self.skippedCount = result.skippedCount
        self.warnings = result.warnings
    }

    var domainValue: TransferImportResult {
        TransferImportResult(
            folders: folders,
            ciphers: ciphers,
            skippedCount: skippedCount,
            warnings: warnings
        )
    }
}

package struct TransferExportPayloadWireDTO: Codable, Sendable, Equatable {
    let data: Data
    let suggestedFileExtension: String
    let isEncrypted: Bool
    let excludedAttachmentsCount: Int
    let excludedTrashCount: Int

    init(_ payload: TransferExportPayload) {
        self.data = payload.data
        self.suggestedFileExtension = payload.suggestedFileExtension
        self.isEncrypted = payload.isEncrypted
        self.excludedAttachmentsCount = payload.excludedAttachmentsCount
        self.excludedTrashCount = payload.excludedTrashCount
    }

    var domainValue: TransferExportPayload {
        TransferExportPayload(
            data: data,
            suggestedFileExtension: suggestedFileExtension,
            isEncrypted: isEncrypted,
            excludedAttachmentsCount: excludedAttachmentsCount,
            excludedTrashCount: excludedTrashCount
        )
    }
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
    case unlockWithBiometrics(accountID: String, reason: String, externalizedContext: Data?)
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

    // JIT Detail & Cipher Mutations
    case cipherDetail(accountID: String, cipherID: String)
    case revealSecret(accountID: String, cipherID: String, field: SecretFieldKind)
    case totpCode(accountID: String, cipherID: String, at: Date)
    case activeTOTPCodes(accountID: String, at: Date)
    case createCipher(accountID: String, draft: PlaintextCipher)
    case updateCipher(accountID: String, cipher: PlaintextCipher)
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

    // AutoFill, SSH Agent & Lifecycle
    case setAutoFillIndependentBiometric(enabled: Bool, accountID: String?)
    case sshAgentStatus
    case setSSHAgentEnabled(enabled: Bool, useBitwardenCompatPath: Bool)
    case suspendForBackground
    case resumeFromBackground(passphrase: Data)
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
    case cipherDetail(PlaintextCipher)
    case secret(String)
    case totpCode(TOTPCodeSnapshot)
    case totpCodes([TOTPCodeSnapshot])
    case count(Int)
    case folderSummary(FolderSummary)
    case syncOutcome(SyncOutcome)
    case outboxRows([OutboxRow])
    case sends([PlaintextSend])
    case send(PlaintextSend)
    case importResult(TransferImportResult)
    case exportPayload(TransferExportPayload)
    case healthReport(VaultHealthReport)
    case cipherKeyUpgrade(CipherKeyUpgradeSummary)
    case generatorHistory([GeneratorHistoryItem])
    case sshAgentStatus(SSHAgentStatus)
    case event(VaultSessionEvent)
    case error(VaultCoreError)

    private enum CodingKeys: String, CodingKey {
        case kind
        case payload
    }

    private enum Kind: String, Codable {
        case void
        case accounts
        case activeAccount
        case account
        case loginOutcome
        case vaultSnapshot
        case cipherSummaries
        case cipherSummary
        case cipherDetail
        case secret
        case totpCode
        case totpCodes
        case count
        case folderSummary
        case syncOutcome
        case outboxRows
        case sends
        case send
        case importResult
        case exportPayload
        case healthReport
        case cipherKeyUpgrade
        case generatorHistory
        case sshAgentStatus
        case event
        case error
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let kind = try container.decode(Kind.self, forKey: .kind)

        switch kind {
        case .void:
            self = .void
        case .accounts:
            self = .accounts(try container.decode([AccountInfo].self, forKey: .payload))
        case .activeAccount:
            self = .activeAccount(try container.decodeIfPresent(AccountInfo.self, forKey: .payload))
        case .account:
            self = .account(try container.decode(AccountInfo.self, forKey: .payload))
        case .loginOutcome:
            self = .loginOutcome(try container.decode(LoginOutcome.self, forKey: .payload))
        case .vaultSnapshot:
            self = .vaultSnapshot(try container.decode(VaultSnapshot.self, forKey: .payload))
        case .cipherSummaries:
            self = .cipherSummaries(try container.decode([CipherSummary].self, forKey: .payload))
        case .cipherSummary:
            self = .cipherSummary(try container.decode(CipherSummary.self, forKey: .payload))
        case .cipherDetail:
            self = .cipherDetail(try container.decode(PlaintextCipher.self, forKey: .payload))
        case .secret:
            self = .secret(try container.decode(String.self, forKey: .payload))
        case .totpCode:
            self = .totpCode(try container.decode(TOTPCodeSnapshot.self, forKey: .payload))
        case .totpCodes:
            self = .totpCodes(try container.decode([TOTPCodeSnapshot].self, forKey: .payload))
        case .count:
            self = .count(try container.decode(Int.self, forKey: .payload))
        case .folderSummary:
            self = .folderSummary(try container.decode(FolderSummary.self, forKey: .payload))
        case .syncOutcome:
            let dto = try container.decode(SyncOutcomeWireDTO.self, forKey: .payload)
            self = .syncOutcome(dto.domainValue)
        case .outboxRows:
            self = .outboxRows(try container.decode([OutboxRow].self, forKey: .payload))
        case .sends:
            self = .sends(try container.decode([PlaintextSend].self, forKey: .payload))
        case .send:
            self = .send(try container.decode(PlaintextSend.self, forKey: .payload))
        case .importResult:
            let dto = try container.decode(TransferImportResultWireDTO.self, forKey: .payload)
            self = .importResult(dto.domainValue)
        case .exportPayload:
            let dto = try container.decode(TransferExportPayloadWireDTO.self, forKey: .payload)
            self = .exportPayload(dto.domainValue)
        case .healthReport:
            self = .healthReport(try container.decode(VaultHealthReport.self, forKey: .payload))
        case .cipherKeyUpgrade:
            self = .cipherKeyUpgrade(try container.decode(CipherKeyUpgradeSummary.self, forKey: .payload))
        case .generatorHistory:
            self = .generatorHistory(try container.decode([GeneratorHistoryItem].self, forKey: .payload))
        case .sshAgentStatus:
            self = .sshAgentStatus(try container.decode(SSHAgentStatus.self, forKey: .payload))
        case .event:
            self = .event(try container.decode(VaultSessionEvent.self, forKey: .payload))
        case .error:
            self = .error(try container.decode(VaultCoreError.self, forKey: .payload))
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .void:
            try container.encode(Kind.void, forKey: .kind)
        case .accounts(let value):
            try container.encode(Kind.accounts, forKey: .kind)
            try container.encode(value, forKey: .payload)
        case .activeAccount(let value):
            try container.encode(Kind.activeAccount, forKey: .kind)
            try container.encodeIfPresent(value, forKey: .payload)
        case .account(let value):
            try container.encode(Kind.account, forKey: .kind)
            try container.encode(value, forKey: .payload)
        case .loginOutcome(let value):
            try container.encode(Kind.loginOutcome, forKey: .kind)
            try container.encode(value, forKey: .payload)
        case .vaultSnapshot(let value):
            try container.encode(Kind.vaultSnapshot, forKey: .kind)
            try container.encode(value, forKey: .payload)
        case .cipherSummaries(let value):
            try container.encode(Kind.cipherSummaries, forKey: .kind)
            try container.encode(value, forKey: .payload)
        case .cipherSummary(let value):
            try container.encode(Kind.cipherSummary, forKey: .kind)
            try container.encode(value, forKey: .payload)
        case .cipherDetail(let value):
            try container.encode(Kind.cipherDetail, forKey: .kind)
            try container.encode(value, forKey: .payload)
        case .secret(let value):
            try container.encode(Kind.secret, forKey: .kind)
            try container.encode(value, forKey: .payload)
        case .totpCode(let value):
            try container.encode(Kind.totpCode, forKey: .kind)
            try container.encode(value, forKey: .payload)
        case .totpCodes(let value):
            try container.encode(Kind.totpCodes, forKey: .kind)
            try container.encode(value, forKey: .payload)
        case .count(let value):
            try container.encode(Kind.count, forKey: .kind)
            try container.encode(value, forKey: .payload)
        case .folderSummary(let value):
            try container.encode(Kind.folderSummary, forKey: .kind)
            try container.encode(value, forKey: .payload)
        case .syncOutcome(let value):
            try container.encode(Kind.syncOutcome, forKey: .kind)
            try container.encode(SyncOutcomeWireDTO(value), forKey: .payload)
        case .outboxRows(let value):
            try container.encode(Kind.outboxRows, forKey: .kind)
            try container.encode(value, forKey: .payload)
        case .sends(let value):
            try container.encode(Kind.sends, forKey: .kind)
            try container.encode(value, forKey: .payload)
        case .send(let value):
            try container.encode(Kind.send, forKey: .kind)
            try container.encode(value, forKey: .payload)
        case .importResult(let value):
            try container.encode(Kind.importResult, forKey: .kind)
            try container.encode(TransferImportResultWireDTO(value), forKey: .payload)
        case .exportPayload(let value):
            try container.encode(Kind.exportPayload, forKey: .kind)
            try container.encode(TransferExportPayloadWireDTO(value), forKey: .payload)
        case .healthReport(let value):
            try container.encode(Kind.healthReport, forKey: .kind)
            try container.encode(value, forKey: .payload)
        case .cipherKeyUpgrade(let value):
            try container.encode(Kind.cipherKeyUpgrade, forKey: .kind)
            try container.encode(value, forKey: .payload)
        case .generatorHistory(let value):
            try container.encode(Kind.generatorHistory, forKey: .kind)
            try container.encode(value, forKey: .payload)
        case .sshAgentStatus(let value):
            try container.encode(Kind.sshAgentStatus, forKey: .kind)
            try container.encode(value, forKey: .payload)
        case .event(let value):
            try container.encode(Kind.event, forKey: .kind)
            try container.encode(value, forKey: .payload)
        case .error(let value):
            try container.encode(Kind.error, forKey: .kind)
            try container.encode(value, forKey: .payload)
        }
    }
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
            case .unlockWithBiometrics(let accountID, let reason, let externalizedContext):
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
                await service.lock(accountID: accountID)
                return .void
            case .lockAll:
                await service.lockAll()
                return .void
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
            case .revealSecret(let accountID, let cipherID, let field):
                return .secret(
                    try await service.revealSecret(
                        accountID: accountID,
                        cipherID: cipherID,
                        field: field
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
            case .updateCipher(let accountID, let cipher):
                return .cipherSummary(try await service.updateCipher(accountID: accountID, cipher: cipher))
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
                return .importResult(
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
            case .sshAgentStatus:
                return .sshAgentStatus(await service.sshAgentStatus())
            case .setSSHAgentEnabled(let enabled, let useBitwardenCompatPath):
                return .sshAgentStatus(
                    try await service.setSSHAgentEnabled(
                        enabled,
                        useBitwardenCompatPath: useBitwardenCompatPath
                    )
                )
            case .suspendForBackground:
                try await service.suspendForBackground()
                return .void
            case .resumeFromBackground(let passphrase):
                try await service.resumeFromBackground(passphrase: passphrase)
                return .void
            }
        } catch let coreError as VaultCoreError {
            return .error(coreError)
        } catch {
            return .error(.storage(LogRedaction.redact(error.localizedDescription)))
        }
    }
}
