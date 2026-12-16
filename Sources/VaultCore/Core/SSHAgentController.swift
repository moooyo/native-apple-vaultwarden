import Foundation
import VaultAutoFillEngine
import VaultPrimitives

/// Dedicated actor owning the in-process macOS SSH agent server lifecycle,
/// approval cache cleanup, and public identity indexing (`local-state.json`).
actor SSHAgentController {
    private let fileStore: VaultFileStore
    private let keyring: VaultKeyring
    private let prompter: any SSHApprovalPrompter
    private let socketPath: String

    private var server: SSHAgentServer?
    private var desiredGeneration: UInt64 = 0
    private(set) var isEnabled: Bool = false
    private var lastError: String?

    init(
        fileStore: VaultFileStore,
        keyring: VaultKeyring,
        prompter: any SSHApprovalPrompter,
        socketPath: String
    ) {
        self.fileStore = fileStore
        self.keyring = keyring
        self.prompter = prompter
        self.socketPath = socketPath
    }

    func status(approvalPolicy: SSHApprovalPolicyPreference) async -> SSHAgentStatus {
        let running: Bool
        let cachedCount: Int
        let activeConns: Int
        if let server {
            running = await server.isRunning
            cachedCount = await server.approvalCache.activeCount()
            activeConns = await server.activeConnectionCount
        } else {
            running = false
            cachedCount = 0
            activeConns = 0
        }
        let indexedCount: Int
        if let activeID = try? await fileStore.activeAccountID(),
           let state = try? await fileStore.loadLocalState(accountID: activeID) {
            indexedCount = state.sshPublicIdentities.count
        } else {
            indexedCount = 0
        }
        return SSHAgentStatus(
            enabled: isEnabled,
            running: running,
            socketPath: socketPath,
            approvalPolicy: approvalPolicy,
            indexedKeyCount: indexedCount,
            cachedApprovalCount: cachedCount,
            activeConnectionCount: activeConns,
            lastError: lastError
        )
    }

    func applyEnabled(
        _ enabled: Bool,
        approvalPolicy: SSHApprovalPolicyPreference,
        onEphemeralRelock: @escaping @Sendable (_ accountID: String) async -> Void
    ) async throws -> SSHAgentStatus {
        desiredGeneration &+= 1
        let targetGen = desiredGeneration

        if !enabled {
            if let existing = server {
                await existing.stop()
                server = nil
            }
            isEnabled = false
            lastError = nil
            return await status(approvalPolicy: approvalPolicy)
        }

        if let existing = server, await existing.isRunning {
            isEnabled = true
            lastError = nil
            return await status(approvalPolicy: approvalPolicy)
        }

        let agentConfig = SSHAgentConfiguration(socketPath: socketPath)
        let newServer = SSHAgentServer(
            configuration: agentConfig,
            fileStore: fileStore,
            keyring: keyring,
            prompter: prompter,
            ephemeralRelockHandler: onEphemeralRelock
        )

        do {
            try await newServer.start()
        } catch {
            lastError = error.localizedDescription
            throw VaultCoreError.map(error)
        }

        guard targetGen == desiredGeneration else {
            await newServer.stop()
            return await status(approvalPolicy: approvalPolicy)
        }

        server = newServer
        isEnabled = true
        lastError = nil
        return await status(approvalPolicy: approvalPolicy)
    }

    func clearApprovals() async {
        if let server {
            await server.approvalCache.clearAll()
        }
    }

    func stopForTeardown() async {
        desiredGeneration &+= 1
        isEnabled = false
        if let existing = server {
            await existing.stop()
            server = nil
        }
    }

    /// Rebuilds the cached SSH public identities in `local-state.json` for `accountID`
    /// while unlocked (decrypting ONLY item names and public keys, never private keys).
    func refreshPublicIdentities(accountID: String) async {
        guard await keyring.isUnlocked(accountID: accountID),
              let cache = try? await fileStore.loadVaultCache(accountID: accountID) else {
            return
        }
        var records: [SSHPublicIdentityRecord] = []
        for cipher in cache.ciphers.values where
            cipher.type == .sshKey
            && cipher.organizationId == nil
            && cipher.deletedDate == nil
            && cipher.archivedDate == nil
            && cipher.reprompt == 0
        {
            guard let encPublicKey = cipher.sshKey?.publicKey else { continue }
            let itemKey: SymmetricCryptoKey?
            if let encKey = cipher.key {
                itemKey = try? await keyring.unwrapCipherKey(encKey, accountID: accountID)
            } else {
                itemKey = nil
            }
            defer { itemKey?.erase() }

            guard let name = try? await keyring.decryptString(cipher.name, accountID: accountID, cipherKey: itemKey),
                  let pubLine = try? await keyring.decryptString(encPublicKey, accountID: accountID, cipherKey: itemKey),
                  let parsed = try? SSHKeyEncoding.parseAuthorizedPublicKey(pubLine) else {
                continue
            }
            records.append(
                SSHPublicIdentityRecord(
                    cipherID: cipher.id,
                    itemName: name,
                    publicKeyBlobBase64: parsed.blob.base64EncodedString(),
                    revisionDate: BitwardenJSON.formatISO8601Date(cipher.revisionDate)
                )
            )
        }
        _ = try? await fileStore.mutateLocalState(accountID: accountID) { state in
            state.sshPublicIdentities = records
        }
    }
}
