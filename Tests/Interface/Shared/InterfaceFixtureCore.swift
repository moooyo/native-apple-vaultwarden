import Foundation
import VaultCoreAPI
import VaultPrimitives
import VaultCore

/// Deterministic, offline `VaultCoreServicing` fixture shared by the iOS/iPadOS XCUITest
/// host (`OpenVault-iOS-Fixture`) and the macOS offscreen review harness (`OpenVault-MacReview`).
public actor InterfaceFixtureCore: VaultCoreServicing {
    public enum InitialMode: String, Sendable {
        case signedOut
        case locked
        case unlocked
    }

    public static let primaryAccountID = "fixture-account-1"
    public static let secondaryAccountID = "fixture-account-2"
    public static let demoPassword = "correct-horse-battery-staple"
    public static let serverURL = "https://vault.example.test"

    private static let fixedReferenceDate = Date(timeIntervalSince1970: 1_765_200_000)

    private struct StoredCipher: Sendable {
        var accountID: String
        var cipher: PlaintextCipher
    }

    private var continuations: [UUID: AsyncStream<VaultSessionEvent>.Continuation] = [:]
    private var accountList: [AccountInfo]
    private var currentActiveAccountID: String?
    private var ciphers: [String: StoredCipher]
    private var folders: [FolderSummary]
    private var sends: [PlaintextSend]
    private var history: [GeneratorHistoryItem]
    private var sshStatus: SSHAgentStatus
    private let cancelBiometricUnlock: Bool

    public init(mode: InitialMode = .unlocked, cancelBiometricUnlock: Bool = false) {
        self.cancelBiometricUnlock = cancelBiometricUnlock
        let baseDate = Self.fixedReferenceDate
        let primary = AccountInfo(
            id: Self.primaryAccountID,
            email: "alex@example.test",
            serverURL: Self.serverURL,
            kdfType: .argon2id,
            kdfIterations: 3,
            kdfMemory: 64,
            kdfParallelism: 4,
            isActive: true,
            isUnlocked: mode == .unlocked,
            biometricEnabled: true,
            isKdfBelowRecommendation: false,
            lastSyncedAt: baseDate.addingTimeInterval(-120)
        )
        let secondary = AccountInfo(
            id: Self.secondaryAccountID,
            email: "ops@example.test",
            serverURL: "https://work.example.test",
            kdfType: .pbkdf2,
            kdfIterations: 300_000,
            kdfMemory: nil,
            kdfParallelism: nil,
            isActive: false,
            isUnlocked: false,
            biometricEnabled: false,
            isKdfBelowRecommendation: true,
            lastSyncedAt: baseDate.addingTimeInterval(-3600)
        )

        if mode == .signedOut {
            self.accountList = []
            self.currentActiveAccountID = nil
        } else {
            self.accountList = [primary, secondary]
            self.currentActiveAccountID = primary.id
        }

        self.folders = [
            FolderSummary(id: "folder-work", accountID: Self.primaryAccountID, name: "Work", itemCount: 3, revisionDate: baseDate),
            FolderSummary(id: "folder-personal", accountID: Self.primaryAccountID, name: "Personal", itemCount: 2, revisionDate: baseDate),
            FolderSummary(id: "folder-finance", accountID: Self.primaryAccountID, name: "Finance", itemCount: 1, revisionDate: baseDate),
        ]

        let initialCiphers: [PlaintextCipher] = [
            PlaintextCipher(
                id: "cipher-github",
                type: .login,
                name: "GitHub",
                notes: "Primary engineering account with hardware passkey and TOTP backup.",
                folderID: "folder-work",
                favorite: true,
                usesPerItemKey: true,
                login: PlaintextLogin(
                    username: "alex@example.test",
                    password: "G7!kP9#mQ2$vR5^wX8",
                    totp: "JBSWY3DPEHPK3PXP",
                    uris: [PlaintextUri(uri: "https://github.com", match: .domain)],
                    passkeys: [
                        PlaintextPasskey(
                            credentialID: "b64.Zml4dHVyZS1naXRodWItcGFzc2tleQ",
                            keyType: "public-key",
                            keyAlgorithm: "ECDSA",
                            keyCurve: "P-256",
                            keyValue: "fixture-pkcs8",
                            rpID: "github.com",
                            rpName: "GitHub",
                            userHandle: "YWxleA",
                            userName: "alex@example.test",
                            userDisplayName: "Alex Rivera",
                            counter: "0",
                            discoverable: "true",
                            creationDate: baseDate.addingTimeInterval(-86_400 * 10)
                        )
                    ]
                ),
                revisionDate: baseDate.addingTimeInterval(-600),
                creationDate: baseDate.addingTimeInterval(-86_400 * 30)
            ),
            PlaintextCipher(
                id: "cipher-cloud",
                type: .login,
                name: "Cloud Console",
                notes: "Production infrastructure portal.",
                folderID: "folder-work",
                favorite: true,
                usesPerItemKey: false,
                login: PlaintextLogin(
                    username: "admin@cloud.example.test",
                    password: "weakpassword123",
                    totp: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                    uris: [PlaintextUri(uri: "https://console.cloud.example.test", match: .host)]
                ),
                revisionDate: baseDate.addingTimeInterval(-1800),
                creationDate: baseDate.addingTimeInterval(-86_400 * 20)
            ),
            PlaintextCipher(
                id: "cipher-card",
                type: .card,
                name: "Corporate Platinum",
                notes: "Travel and cloud billing card.",
                folderID: "folder-finance",
                favorite: false,
                usesPerItemKey: true,
                card: PlaintextCard(
                    cardholderName: "Alex Rivera",
                    brand: "Visa",
                    number: "4242424242424242",
                    expMonth: "09",
                    expYear: "2029",
                    code: "842"
                ),
                revisionDate: baseDate.addingTimeInterval(-3600),
                creationDate: baseDate.addingTimeInterval(-86_400 * 60)
            ),
            PlaintextCipher(
                id: "cipher-identity",
                type: .identity,
                name: "Alex Rivera",
                folderID: "folder-personal",
                usesPerItemKey: true,
                identity: PlaintextIdentity(
                    firstName: "Alex",
                    lastName: "Rivera",
                    address1: "100 Market Street",
                    city: "San Francisco",
                    state: "CA",
                    postalCode: "94105",
                    country: "US",
                    company: "OpenVault Labs",
                    email: "alex@example.test",
                    phone: "+1-415-555-0199"
                ),
                revisionDate: baseDate.addingTimeInterval(-7200),
                creationDate: baseDate.addingTimeInterval(-86_400 * 90)
            ),
            PlaintextCipher(
                id: "cipher-note",
                type: .secureNote,
                name: "Server Recovery Codes",
                notes: "ALPHA-7291\nBRAVO-8842\nCHARLIE-1904",
                folderID: "folder-personal",
                usesPerItemKey: true,
                secureNote: PlaintextSecureNote(type: .generic),
                revisionDate: baseDate.addingTimeInterval(-10_800),
                creationDate: baseDate.addingTimeInterval(-86_400 * 15)
            ),
            PlaintextCipher(
                id: "cipher-ssh",
                type: .sshKey,
                name: "Production Bastion Ed25519",
                folderID: "folder-work",
                favorite: true,
                usesPerItemKey: true,
                sshKey: PlaintextSshKey(
                    privateKey: "-----BEGIN OPENSSH PRIVATE KEY-----\nfixture-private-key\n-----END OPENSSH PRIVATE KEY-----",
                    publicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixturePublicKeyMaterial alex@example.test",
                    keyFingerprint: "SHA256:4f8a9c12e7b3d5f0a1c2e3f4a5b6c7d8e9f0a1b2c3d"
                ),
                revisionDate: baseDate.addingTimeInterval(-14_400),
                creationDate: baseDate.addingTimeInterval(-86_400 * 7)
            ),
            PlaintextCipher(
                id: "cipher-archived",
                type: .login,
                name: "Legacy Staging Portal",
                usesPerItemKey: true,
                login: PlaintextLogin(
                    username: "legacy@example.test",
                    password: "OldPassword!99",
                    uris: [PlaintextUri(uri: "https://staging.example.test", match: .domain)]
                ),
                revisionDate: baseDate.addingTimeInterval(-86_400 * 5),
                creationDate: baseDate.addingTimeInterval(-86_400 * 120),
                archivedDate: baseDate.addingTimeInterval(-86_400 * 2)
            ),
            PlaintextCipher(
                id: "cipher-trashed",
                type: .secureNote,
                name: "Old Wi-Fi Passphrase",
                notes: "Deprecated office guest network.",
                usesPerItemKey: true,
                secureNote: PlaintextSecureNote(type: .generic),
                revisionDate: baseDate.addingTimeInterval(-86_400 * 3),
                creationDate: baseDate.addingTimeInterval(-86_400 * 200),
                deletedDate: baseDate.addingTimeInterval(-86_400)
            ),
        ]
        self.ciphers = Dictionary(
            uniqueKeysWithValues: initialCiphers.compactMap { cipher in
                guard let id = cipher.id else { return nil }
                return (id, StoredCipher(accountID: Self.primaryAccountID, cipher: cipher))
            }
        )

        self.sends = [
            PlaintextSend(
                id: "send-text-1",
                accessID: "aBcDeFgHiJkLmN",
                type: .text,
                name: "Q4 Release Notes Token",
                notes: "Share with release engineering",
                text: "deploy-token-9941-fixture",
                textHidden: true,
                hasPassword: true,
                maxAccessCount: 3,
                accessCount: 1,
                disabled: false,
                hideEmail: true,
                revisionDate: baseDate,
                expirationDate: baseDate.addingTimeInterval(86_400 * 2),
                deletionDate: baseDate.addingTimeInterval(86_400 * 7),
                shareURL: "\(Self.serverURL)/#/send/aBcDeFgHiJkLmN/MDEyMzQ1Njc4OWFiY2RlZg"
            ),
            PlaintextSend(
                id: "send-file-1",
                accessID: "zYxWvUtSrQpOnM",
                type: .file,
                name: "VPN Profile Bundle",
                fileName: "corp-vpn.ovpn",
                fileSizeName: "18 KB",
                hasPassword: false,
                maxAccessCount: 1,
                accessCount: 0,
                disabled: false,
                hideEmail: false,
                revisionDate: baseDate,
                expirationDate: baseDate.addingTimeInterval(86_400),
                deletionDate: baseDate.addingTimeInterval(86_400 * 3),
                shareURL: "\(Self.serverURL)/#/send/zYxWvUtSrQpOnM/ZmVkY2JhOTg3NjU0MzIxMA"
            ),
        ]

        self.history = [
            GeneratorHistoryItem(
                id: UUID(uuidString: "11111111-1111-1111-1111-111111111111")!,
                value: "canyon-velvet-lantern-49",
                createdAt: baseDate.addingTimeInterval(-300)
            ),
            GeneratorHistoryItem(
                id: UUID(uuidString: "22222222-2222-2222-2222-222222222222")!,
                value: "R9@mK2!qZ7#pL4$v",
                createdAt: baseDate.addingTimeInterval(-900)
            ),
        ]

        self.sshStatus = SSHAgentStatus(
            isEnabled: true,
            isRunning: true,
            socketPath: "/Users/alex/.openvault/ssh",
            useBitwardenCompatPath: false,
            indexedKeyCount: 1
        )
    }

    // MARK: - Events & Accounts

    public func events() async -> AsyncStream<VaultSessionEvent> {
        let id = UUID()
        return AsyncStream { continuation in
            self.continuations[id] = continuation
            continuation.onTermination = { [weak self] _ in
                Task { await self?.removeContinuation(id) }
            }
        }
    }

    private func removeContinuation(_ id: UUID) {
        continuations.removeValue(forKey: id)
    }

    private func emit(_ event: VaultSessionEvent) {
        for c in continuations.values {
            c.yield(event)
        }
    }

    public func accounts() async throws -> [AccountInfo] {
        accountList
    }

    public func activeAccount() async throws -> AccountInfo? {
        guard let id = currentActiveAccountID else { return nil }
        return accountList.first { $0.id == id }
    }

    public func switchActiveAccount(accountID: String) async throws -> AccountInfo {
        guard let idx = accountList.firstIndex(where: { $0.id == accountID }) else {
            throw VaultCoreError.accountNotFound
        }
        currentActiveAccountID = accountID
        for i in accountList.indices {
            let a = accountList[i]
            accountList[i] = AccountInfo(
                id: a.id,
                email: a.email,
                serverURL: a.serverURL,
                kdfType: a.kdfType,
                kdfIterations: a.kdfIterations,
                kdfMemory: a.kdfMemory,
                kdfParallelism: a.kdfParallelism,
                isActive: a.id == accountID,
                isUnlocked: a.isUnlocked,
                biometricEnabled: a.biometricEnabled,
                isKdfBelowRecommendation: a.isKdfBelowRecommendation,
                lastSyncedAt: a.lastSyncedAt
            )
        }
        emit(.activeAccountChanged(accountID: accountID))
        return accountList[idx]
    }

    // MARK: - Auth & Unlock

    public func signIn(_ request: LoginRequest) async throws -> LoginOutcome {
        guard !request.email.isEmpty, !request.password.isEmpty else {
            throw VaultCoreError.invalidCredentials
        }
        if request.password == "wrong" {
            throw VaultCoreError.invalidCredentials
        }
        let account = AccountInfo(
            id: Self.primaryAccountID,
            email: request.email,
            serverURL: request.serverURL.isEmpty ? Self.serverURL : request.serverURL,
            kdfType: .argon2id,
            kdfIterations: 3,
            kdfMemory: 64,
            kdfParallelism: 4,
            isActive: true,
            isUnlocked: true,
            biometricEnabled: true,
            isKdfBelowRecommendation: false,
            lastSyncedAt: Date()
        )
        accountList = [account]
        currentActiveAccountID = account.id
        emit(.signedIn(account))
        emit(.unlocked(accountID: account.id))
        return .authenticated(account)
    }

    public func requestDeviceLogin(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String,
        homelabConfig: HomelabNetworkConfigPatch? = nil
    ) async throws -> PendingDeviceLoginRequest {
        PendingDeviceLoginRequest(
            requestID: "fixture-req-1",
            email: email,
            fingerprintPhrase: "amber-cedar-delta-ember-frost"
        )
    }

    public func pollDeviceLogin(
        requestID: String,
        twoFactorProvider: TwoFactorProvider?,
        twoFactorToken: String?,
        rememberTwoFactor: Bool
    ) async throws -> DeviceLoginPollOutcome {
        .pending
    }

    public func cancelDeviceLogin(requestID: String) async {}

    public func pendingDeviceApprovals(accountID: String) async throws -> [PendingDeviceApproval] {
        []
    }

    public func respondToDeviceApproval(
        accountID: String,
        requestID: String,
        approve: Bool,
        expectedFingerprintPhrase: String?
    ) async throws {}

    public func sendTwoFactorEmailCode(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String,
        password: String,
        homelabConfig: HomelabNetworkConfigPatch? = nil
    ) async throws {}

    public func requestPasswordHint(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String,
        homelabConfig: HomelabNetworkConfigPatch? = nil
    ) async throws {}

    public func unlockWithMasterPassword(accountID: String, password: String) async throws -> AccountInfo {
        guard password != "wrong" else {
            throw VaultCoreError.invalidCredentials
        }
        return try unlockAccount(accountID: accountID)
    }

    public func unlockWithBiometrics(accountID: String, reason: String) async throws -> AccountInfo {
        if cancelBiometricUnlock {
            throw VaultCoreError.biometricCanceled
        }
        return try unlockAccount(accountID: accountID)
    }

    private func unlockAccount(accountID: String) throws -> AccountInfo {
        guard let idx = accountList.firstIndex(where: { $0.id == accountID }) else {
            throw VaultCoreError.accountNotFound
        }
        let a = accountList[idx]
        let updated = AccountInfo(
            id: a.id,
            email: a.email,
            serverURL: a.serverURL,
            kdfType: a.kdfType,
            kdfIterations: a.kdfIterations,
            kdfMemory: a.kdfMemory,
            kdfParallelism: a.kdfParallelism,
            isActive: a.isActive,
            isUnlocked: true,
            biometricEnabled: a.biometricEnabled,
            isKdfBelowRecommendation: a.isKdfBelowRecommendation,
            lastSyncedAt: a.lastSyncedAt
        )
        accountList[idx] = updated
        emit(.unlocked(accountID: accountID))
        return updated
    }

    public func enableBiometricUnlock(accountID: String) async throws {
        setBiometric(accountID: accountID, enabled: true)
    }

    public func disableBiometricUnlock(accountID: String) async throws {
        setBiometric(accountID: accountID, enabled: false)
    }

    private func setBiometric(accountID: String, enabled: Bool) {
        guard let idx = accountList.firstIndex(where: { $0.id == accountID }) else { return }
        let a = accountList[idx]
        accountList[idx] = AccountInfo(
            id: a.id,
            email: a.email,
            serverURL: a.serverURL,
            kdfType: a.kdfType,
            kdfIterations: a.kdfIterations,
            kdfMemory: a.kdfMemory,
            kdfParallelism: a.kdfParallelism,
            isActive: a.isActive,
            isUnlocked: a.isUnlocked,
            biometricEnabled: enabled,
            isKdfBelowRecommendation: a.isKdfBelowRecommendation,
            lastSyncedAt: a.lastSyncedAt
        )
    }

    @discardableResult
    public func lock(accountID: String) async -> LockResult {
        if let idx = accountList.firstIndex(where: { $0.id == accountID }) {
            let a = accountList[idx]
            accountList[idx] = AccountInfo(
                id: a.id,
                email: a.email,
                serverURL: a.serverURL,
                kdfType: a.kdfType,
                kdfIterations: a.kdfIterations,
                kdfMemory: a.kdfMemory,
                kdfParallelism: a.kdfParallelism,
                isActive: a.isActive,
                isUnlocked: false,
                biometricEnabled: a.biometricEnabled,
                isKdfBelowRecommendation: a.isKdfBelowRecommendation,
                lastSyncedAt: a.lastSyncedAt
            )
        }
        emit(.locked(accountID: accountID))
        return LockResult(
            accounts: accountList,
            activeAccountID: currentActiveAccountID,
            anyAccountRemainsUnlocked: accountList.contains(where: \.isUnlocked),
            sshAgentShouldStayListening: corePolicy.sshAgentEnabled
        )
    }

    @discardableResult
    public func lockAll() async -> LockResult {
        for a in accountList {
            _ = await lock(accountID: a.id)
        }
        return LockResult(
            accounts: accountList,
            activeAccountID: currentActiveAccountID,
            anyAccountRemainsUnlocked: false,
            sshAgentShouldStayListening: corePolicy.sshAgentEnabled
        )
    }

    public func signOut(accountID: String) async throws {
        accountList.removeAll { $0.id == accountID }
        if currentActiveAccountID == accountID {
            currentActiveAccountID = accountList.first?.id
        }
        emit(.signedOut(accountID: accountID))
    }

    // MARK: - Vault Overview & Paginated Queries

    public func vaultOverview(accountID: String) async throws -> VaultOverview {
        let all = ciphers.values
            .filter { $0.accountID == accountID }
            .map(summary(from:))
        let active = all.filter(\.isActive)
        var typeCounts: [CipherType: Int] = [:]
        var pinned: [CipherSummary] = []
        var codes = 0
        var unfiled = 0
        for item in active {
            typeCounts[item.type, default: 0] += 1
            if item.favorite { pinned.append(item) }
            if item.hasTOTP { codes += 1 }
            if item.folderID == nil || item.folderID?.isEmpty == true { unfiled += 1 }
        }
        pinned.sort { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
        let recent = active.sorted { $0.revisionDate > $1.revisionDate }
        return VaultOverview(
            accountID: accountID,
            totalActiveCount: active.count,
            pinnedCount: pinned.count,
            codesCount: codes,
            unfiledCount: unfiled,
            archivedCount: all.filter(\.isArchived).count,
            trashedCount: all.filter(\.isTrashed).count,
            typeCounts: typeCounts,
            folders: folders,
            organizations: [],
            collections: [],
            pinnedSummaries: Array(pinned.prefix(20)),
            recentActiveSummaries: Array(recent.prefix(20))
        )
    }

    public func querySummaries(
        accountID: String,
        request: SummaryQueryRequest
    ) async throws -> SummaryPageResponse {
        let needle = request.searchQuery?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
        var filtered = ciphers.values
            .filter { $0.accountID == accountID && matchesScope($0.cipher, scope: request.scope) }
            .map(summary(from:))
            .filter { item in
                if let typeFilter = request.typeFilter, item.type != typeFilter { return false }
                if let folderID = request.folderID {
                    if item.folderID != folderID { return false }
                } else if request.unfiledOnly {
                    if let fid = item.folderID, !fid.isEmpty { return false }
                }
                if request.favoritesOnly && !item.favorite { return false }
                if request.codesOnly && !item.hasTOTP { return false }
                if needle.isEmpty { return true }
                return item.name.lowercased().contains(needle)
                    || (item.subtitle?.lowercased().contains(needle) ?? false)
                    || item.domains.contains { $0.lowercased().contains(needle) }
            }
        filtered.sort { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
        let total = filtered.count
        let items = Array(filtered.prefix(request.limit))
        return SummaryPageResponse(
            items: items,
            nextCursor: nil,
            totalMatchedCount: total,
            isSearchResult: !needle.isEmpty
        )
    }

    // MARK: - Redacted JIT Detail & Mutations

    public func cipherDetail(accountID: String, cipherID: String) async throws -> CipherDetailView {
        guard let entry = ciphers[cipherID], entry.accountID == accountID else {
            throw VaultCoreError.storage("Item not found.")
        }
        return CipherDetailView(redacting: entry.cipher, id: cipherID)
    }

    public func cipherEditDraft(
        accountID: String,
        cipherID: String,
        repromptPassword: String?
    ) async throws -> CipherEditDraft {
        _ = repromptPassword
        guard let entry = ciphers[cipherID], entry.accountID == accountID else {
            throw VaultCoreError.storage("Item not found.")
        }
        return CipherEditDraft(redacting: entry.cipher, id: cipherID)
    }

    public func revealSecret(
        accountID: String,
        cipherID: String,
        field: SecretFieldKind,
        repromptPassword: String?
    ) async throws -> String {
        _ = repromptPassword
        guard let entry = ciphers[cipherID], entry.accountID == accountID else {
            throw VaultCoreError.storage("Item not found.")
        }
        let cipher = entry.cipher
        switch field {
        case .password:
            return cipher.login?.password ?? ""
        case .totp:
            return cipher.login?.totp ?? ""
        case .notes:
            return cipher.notes ?? ""
        case .cardNumber:
            return cipher.card?.number ?? ""
        case .cardCode:
            return cipher.card?.code ?? ""
        case .identitySSN:
            return cipher.identity?.ssn ?? ""
        case .identityPassportNumber:
            return cipher.identity?.passportNumber ?? ""
        case .identityLicenseNumber:
            return cipher.identity?.licenseNumber ?? ""
        case .sshPrivateKey:
            return cipher.sshKey?.privateKey ?? ""
        case .customField(let index):
            return cipher.fields.indices.contains(index) ? (cipher.fields[index].value ?? "") : ""
        case .passwordHistory(let index):
            return cipher.passwordHistory.indices.contains(index) ? cipher.passwordHistory[index].password : ""
        }
    }

    public func totpCode(accountID: String, cipherID: String, at date: Date) async throws -> TOTPCodeSnapshot {
        guard let entry = ciphers[cipherID], entry.accountID == accountID else {
            throw VaultCoreError.storage("Item not found.")
        }
        guard let seed = entry.cipher.login?.totp, let config = try? TOTP.parse(seed) else {
            throw VaultCoreError.invalidInput("No TOTP configured.")
        }
        return TOTPCodeSnapshot(
            cipherID: cipherID,
            code: TOTP.code(for: config, at: date),
            secondsRemaining: TOTP.secondsRemaining(for: config, at: date),
            period: config.period
        )
    }

    public func activeTOTPCodes(accountID: String, at date: Date) async throws -> [TOTPCodeSnapshot] {
        var results: [TOTPCodeSnapshot] = []
        for (cipherID, entry) in ciphers where entry.accountID == accountID && matchesScope(entry.cipher, scope: .active) {
            if let seed = entry.cipher.login?.totp, let config = try? TOTP.parse(seed) {
                results.append(TOTPCodeSnapshot(
                    cipherID: cipherID,
                    code: TOTP.code(for: config, at: date),
                    secondsRemaining: TOTP.secondsRemaining(for: config, at: date),
                    period: config.period
                ))
            }
        }
        return results
    }

    public func createCipher(accountID: String, draft: CipherCreateInput) async throws -> CipherSummary {
        let id = "cipher-\(UUID().uuidString.prefix(8))"
        var stored = draft.toPlaintextCipher()
        stored.id = id
        stored.revisionDate = Date()
        let entry = StoredCipher(accountID: accountID, cipher: stored)
        ciphers[id] = entry
        emit(.vaultChanged(accountID: accountID))
        return summary(from: entry)
    }

    public func patchCipher(accountID: String, patch: CipherPatch) async throws -> CipherSummary {
        guard let existing = ciphers[patch.cipherID], existing.accountID == accountID else {
            throw VaultCoreError.storage("Item not found.")
        }
        var updated = try existing.cipher.applying(patch)
        updated.revisionDate = Date()
        let entry = StoredCipher(accountID: accountID, cipher: updated)
        ciphers[patch.cipherID] = entry
        emit(.vaultChanged(accountID: accountID))
        return summary(from: entry)
    }

    public func updateCipherCollections(
        accountID: String,
        cipherID: String,
        collectionIDs: [String],
        repromptPassword: String?
    ) async throws -> CipherSummary {
        _ = repromptPassword
        guard var existing = ciphers[cipherID], existing.accountID == accountID else {
            throw VaultCoreError.storage("Item not found.")
        }
        existing.cipher.collectionIDs = collectionIDs
        existing.cipher.revisionDate = Date()
        ciphers[cipherID] = existing
        emit(.vaultChanged(accountID: accountID))
        return summary(from: existing)
    }

    public func cloneCipher(
        accountID: String,
        cipherID: String,
        repromptPassword: String?
    ) async throws -> CipherSummary {
        _ = repromptPassword
        guard let existing = ciphers[cipherID], existing.accountID == accountID else {
            throw VaultCoreError.storage("Item not found.")
        }
        let clonedID = "cipher-\(UUID().uuidString.prefix(8))"
        var cloned = existing.cipher
        cloned.id = clonedID
        cloned.name = "\(existing.cipher.name) - Clone"
        cloned.revisionDate = Date()
        let entry = StoredCipher(accountID: accountID, cipher: cloned)
        ciphers[clonedID] = entry
        emit(.vaultChanged(accountID: accountID))
        return summary(from: entry)
    }

    public func deletePasskey(
        accountID: String,
        cipherID: String,
        credentialID: String,
        repromptPassword: String?
    ) async throws -> CipherDetailView {
        _ = repromptPassword
        guard var existing = ciphers[cipherID], existing.accountID == accountID else {
            throw VaultCoreError.storage("Item not found.")
        }
        existing.cipher.login?.passkeys.removeAll { $0.credentialID == credentialID }
        existing.cipher.revisionDate = Date()
        ciphers[cipherID] = existing
        emit(.vaultChanged(accountID: accountID))
        return CipherDetailView(redacting: existing.cipher, id: cipherID)
    }

    public func trashCipher(accountID: String, cipherID: String) async throws {
        guard var entry = ciphers[cipherID] else { return }
        entry.cipher.deletedDate = Date()
        ciphers[cipherID] = entry
        emit(.vaultChanged(accountID: accountID))
    }

    public func restoreCipher(accountID: String, cipherID: String) async throws {
        guard var entry = ciphers[cipherID] else { return }
        entry.cipher.deletedDate = nil
        ciphers[cipherID] = entry
        emit(.vaultChanged(accountID: accountID))
    }

    public func archiveCipher(accountID: String, cipherID: String) async throws {
        guard var entry = ciphers[cipherID] else { return }
        entry.cipher.archivedDate = Date()
        ciphers[cipherID] = entry
        emit(.vaultChanged(accountID: accountID))
    }

    public func unarchiveCipher(accountID: String, cipherID: String) async throws {
        guard var entry = ciphers[cipherID] else { return }
        entry.cipher.archivedDate = nil
        ciphers[cipherID] = entry
        emit(.vaultChanged(accountID: accountID))
    }

    public func permanentlyDeleteCipher(accountID: String, cipherID: String) async throws {
        ciphers.removeValue(forKey: cipherID)
        emit(.vaultChanged(accountID: accountID))
    }

    public func emptyTrash(accountID: String) async throws -> Int {
        let trashedIDs = ciphers.compactMap { id, entry -> String? in
            (entry.accountID == accountID && entry.cipher.deletedDate != nil) ? id : nil
        }
        for id in trashedIDs {
            ciphers.removeValue(forKey: id)
        }
        emit(.vaultChanged(accountID: accountID))
        return trashedIDs.count
    }

    public func recordUse(accountID: String, cipherID: String, context: String) async throws {}

    public func uploadAttachment(
        accountID: String,
        cipherID: String,
        fileURL: URL,
        fileName: String?,
        repromptPassword: String?
    ) async throws -> CipherDetailView {
        guard var stored = ciphers[cipherID], stored.accountID == accountID else {
            throw VaultCoreError.invalidInput("Cipher not found")
        }
        let resolvedName = (fileName?.isEmpty == false) ? fileName! : fileURL.lastPathComponent
        let data = (try? Data(contentsOf: fileURL)) ?? Data()
        let attachment = PlaintextAttachment(
            id: "att-\(UUID().uuidString.prefix(8))",
            fileName: resolvedName,
            size: String(data.count),
            sizeName: ByteCountFormatter.string(fromByteCount: Int64(data.count), countStyle: .file),
            url: nil,
            hasEncryptionKey: true
        )
        stored.cipher.attachments.append(attachment)
        ciphers[cipherID] = stored
        emit(.vaultChanged(accountID: accountID))
        return CipherDetailView(redacting: stored.cipher, id: cipherID)
    }

    public func downloadAttachment(
        accountID: String,
        cipherID: String,
        attachmentID: String,
        repromptPassword: String?
    ) async throws -> DownloadedAttachment {
        guard let stored = ciphers[cipherID],
              stored.accountID == accountID,
              let attachment = stored.cipher.attachments.first(where: { $0.id == attachmentID }) else {
            throw VaultCoreError.invalidInput("Attachment not found")
        }
        return DownloadedAttachment(
            id: attachment.id,
            fileName: attachment.fileName,
            data: Data("fixture-attachment-\(attachment.id)".utf8)
        )
    }

    public func deleteAttachment(
        accountID: String,
        cipherID: String,
        attachmentID: String,
        repromptPassword: String?
    ) async throws -> CipherDetailView {
        guard var stored = ciphers[cipherID], stored.accountID == accountID else {
            throw VaultCoreError.invalidInput("Cipher not found")
        }
        stored.cipher.attachments.removeAll { $0.id == attachmentID }
        ciphers[cipherID] = stored
        emit(.vaultChanged(accountID: accountID))
        return CipherDetailView(redacting: stored.cipher, id: cipherID)
    }

    // MARK: - Folders

    public func createFolder(accountID: String, name: String) async throws -> FolderSummary {
        let folder = FolderSummary(
            id: "folder-\(UUID().uuidString.prefix(8))",
            accountID: accountID,
            name: name,
            revisionDate: Date()
        )
        folders.append(folder)
        emit(.vaultChanged(accountID: accountID))
        return folder
    }

    public func renameFolder(accountID: String, folderID: String, name: String) async throws -> FolderSummary {
        let existingCount = folders.first(where: { $0.id == folderID })?.itemCount ?? 0
        let updated = FolderSummary(
            id: folderID,
            accountID: accountID,
            name: name,
            itemCount: existingCount,
            revisionDate: Date()
        )
        if let idx = folders.firstIndex(where: { $0.id == folderID }) {
            folders[idx] = updated
        }
        emit(.vaultChanged(accountID: accountID))
        return updated
    }

    public func deleteFolder(accountID: String, folderID: String) async throws {
        folders.removeAll { $0.id == folderID }
        for (id, var entry) in ciphers where entry.cipher.folderID == folderID {
            entry.cipher.folderID = nil
            ciphers[id] = entry
        }
        emit(.vaultChanged(accountID: accountID))
    }

    // MARK: - Sync

    public func sync(accountID: String, forceFullSync: Bool) async throws -> SyncOutcome {
        let outcome = SyncOutcome(
            skippedUnchanged: !forceFullSync,
            syncedCiphers: ciphers.count,
            syncedFolders: folders.count
        )
        emit(.syncCompleted(accountID: accountID, outcome: outcome))
        return outcome
    }

    public func drainPasskeyHandoffs(accountID: String) async throws -> Int { 0 }

    // MARK: - Sends

    public func listSendSummaries(accountID: String) async throws -> [SendSummary] {
        sends.map(SendSummary.init(redacting:))
    }

    public func sendDetail(accountID: String, sendID: String) async throws -> SendDetailView {
        guard let existing = sends.first(where: { $0.id == sendID }) else {
            throw VaultCoreError.storage("Send not found.")
        }
        return SendDetailView(redacting: existing)
    }

    public func revealSendSecret(
        accountID: String,
        sendID: String,
        field: SendSecretFieldKind
    ) async throws -> String {
        guard let existing = sends.first(where: { $0.id == sendID }) else {
            throw VaultCoreError.storage("Send not found.")
        }
        switch field {
        case .shareURL:
            guard let url = existing.shareURL, !url.isEmpty else {
                throw VaultCoreError.invalidInput("Share link is unavailable for this Send.")
            }
            return url
        case .text:
            guard let text = existing.text, !text.isEmpty else {
                throw VaultCoreError.invalidInput("This Send has no text content.")
            }
            return text
        case .notes:
            guard let notes = existing.notes, !notes.isEmpty else {
                throw VaultCoreError.invalidInput("This Send has no private notes.")
            }
            return notes
        }
    }

    public func sendEditDraft(accountID: String, sendID: String) async throws -> SendEditDraft {
        guard let existing = sends.first(where: { $0.id == sendID }) else {
            throw VaultCoreError.storage("Send not found.")
        }
        return SendEditDraft(from: existing)
    }

    public func createSend(accountID: String, draft: SendDraftInput, fileURL: URL?) async throws -> SendSummary {
        let accessID = "newAccessId12345"
        let send = PlaintextSend(
            id: "send-\(UUID().uuidString.prefix(8))",
            accessID: accessID,
            type: draft.type,
            name: draft.name,
            notes: draft.notes,
            text: draft.text,
            textHidden: draft.textHidden,
            fileName: draft.fileName ?? fileURL?.lastPathComponent,
            fileSizeName: fileURL != nil ? "4 KB" : nil,
            hasPassword: !(draft.password ?? "").isEmpty,
            maxAccessCount: draft.maxAccessCount,
            accessCount: 0,
            disabled: draft.disabled,
            hideEmail: draft.hideEmail,
            revisionDate: Date(),
            expirationDate: draft.expirationDate,
            deletionDate: draft.deletionDate,
            shareURL: "\(Self.serverURL)/#/send/\(accessID)/MDEyMzQ1Njc4OWFiY2RlZg"
        )
        sends.insert(send, at: 0)
        return SendSummary(redacting: send)
    }

    public func updateSend(accountID: String, sendID: String, draft: SendDraftInput) async throws -> SendSummary {
        guard let idx = sends.firstIndex(where: { $0.id == sendID }) else {
            throw VaultCoreError.storage("Send not found.")
        }
        let existing = sends[idx]
        let updated = PlaintextSend(
            id: existing.id,
            accessID: existing.accessID,
            type: existing.type,
            name: draft.name,
            notes: draft.notes,
            text: draft.text,
            textHidden: draft.textHidden,
            fileName: existing.fileName,
            fileSizeName: existing.fileSizeName,
            hasPassword: existing.hasPassword || !(draft.password ?? "").isEmpty,
            maxAccessCount: draft.maxAccessCount,
            accessCount: existing.accessCount,
            disabled: draft.disabled,
            hideEmail: draft.hideEmail,
            revisionDate: Date(),
            expirationDate: draft.expirationDate,
            deletionDate: draft.deletionDate,
            shareURL: existing.shareURL
        )
        sends[idx] = updated
        return SendSummary(redacting: updated)
    }

    public func removeSendPassword(accountID: String, sendID: String) async throws -> SendSummary {
        guard let idx = sends.firstIndex(where: { $0.id == sendID }) else {
            throw VaultCoreError.storage("Send not found.")
        }
        let existing = sends[idx]
        let updated = PlaintextSend(
            id: existing.id,
            accessID: existing.accessID,
            type: existing.type,
            name: existing.name,
            notes: existing.notes,
            text: existing.text,
            textHidden: existing.textHidden,
            fileName: existing.fileName,
            fileSizeName: existing.fileSizeName,
            hasPassword: false,
            maxAccessCount: existing.maxAccessCount,
            accessCount: existing.accessCount,
            disabled: existing.disabled,
            hideEmail: existing.hideEmail,
            revisionDate: Date(),
            expirationDate: existing.expirationDate,
            deletionDate: existing.deletionDate,
            shareURL: existing.shareURL
        )
        sends[idx] = updated
        return SendSummary(redacting: updated)
    }

    public func deleteSend(accountID: String, sendID: String) async throws {
        sends.removeAll { $0.id == sendID }
    }

    // MARK: - Generator, Policy, Custom Headers, Account Security, SSH

    public func generatorHistory(accountID: String) async throws -> [GeneratorHistoryItem] { history }

    public func recordGeneratedSecret(accountID: String, value: String) async throws {
        history.insert(GeneratorHistoryItem(id: UUID(), value: value, createdAt: Date()), at: 0)
    }

    public func clearGeneratorHistory(accountID: String) async throws {
        history.removeAll()
    }

    private var corePolicy = CorePolicySnapshot()
    private var homelabConfigs: [String: HomelabNetworkConfig] = [:]

    public func setAutoFillIndependentBiometric(_ enabled: Bool, accountID: String?) async throws {
        _ = accountID
        corePolicy.autoFillIndependentBiometric = enabled
    }

    public func corePolicyPreferences() async throws -> CorePolicySnapshot {
        corePolicy
    }

    public func updateCorePolicyPreferences(_ patch: CorePolicyPatch) async throws -> CorePolicySnapshot {
        if let v = patch.autoFillIndependentBiometric { corePolicy.autoFillIndependentBiometric = v }
        if let v = patch.conditionalPasskeyUpgradeEnabled { corePolicy.conditionalPasskeyUpgradeEnabled = v }
        if let v = patch.copyCodeAfterFill { corePolicy.copyCodeAfterFill = v }
        if let v = patch.sshAgentEnabled { corePolicy.sshAgentEnabled = v }
        if let v = patch.sshAgentUseCompatPath { corePolicy.sshAgentUseCompatPath = v }
        if let v = patch.sshApprovalPolicy { corePolicy.sshApprovalPolicy = v }
        if let v = patch.autoLockPolicyJSON { corePolicy.autoLockPolicyJSON = v }
        return corePolicy
    }

    public func homelabNetworkConfig(accountID: String) async throws -> HomelabNetworkConfig {
        homelabConfigs[accountID] ?? HomelabNetworkConfig()
    }

    public func updateHomelabNetworkConfig(
        accountID: String,
        patch: HomelabNetworkConfigPatch
    ) async throws -> HomelabNetworkConfig {
        var config = homelabConfigs[accountID] ?? HomelabNetworkConfig()
        if let headers = patch.customHeaders {
            config = HomelabNetworkConfig(customHeaderNames: headers.keys.sorted())
        }
        homelabConfigs[accountID] = config
        return config
    }

    public func twoFactorProviderStatuses(accountID: String) async throws -> [TwoFactorProviderStatus] {
        []
    }

    public func beginAuthenticatorTwoFactorSetup(
        accountID: String,
        masterPassword: String
    ) async throws -> AuthenticatorTwoFactorSetup {
        throw VaultCoreError.invalidInput("Unavailable in fixture.")
    }

    public func enableAuthenticatorTwoFactor(
        accountID: String,
        masterPassword: String,
        secretKey: String,
        verificationCode: String
    ) async throws {}

    public func disableTwoFactorProvider(
        accountID: String,
        provider: TwoFactorProvider,
        masterPassword: String
    ) async throws {}

    public func twoFactorRecoveryCode(
        accountID: String,
        masterPassword: String
    ) async throws -> TwoFactorRecoveryCode {
        throw VaultCoreError.invalidInput("Unavailable in fixture.")
    }

    public func changeMasterPassword(
        accountID: String,
        currentPassword: String,
        newPassword: String,
        hint: String?
    ) async throws -> AccountCredentialChangeResult {
        throw VaultCoreError.invalidInput("Unavailable in fixture.")
    }

    public func changeKDF(
        accountID: String,
        masterPassword: String,
        newParameters: KdfParameters
    ) async throws -> AccountCredentialChangeResult {
        throw VaultCoreError.invalidInput("Unavailable in fixture.")
    }

    public func sshAgentStatus() async -> SSHAgentStatus { sshStatus }

    public func setSSHAgentEnabled(_ enabled: Bool, useBitwardenCompatPath: Bool) async throws -> SSHAgentStatus {
        sshStatus = SSHAgentStatus(
            isEnabled: enabled,
            isRunning: enabled,
            socketPath: useBitwardenCompatPath ? "/Users/alex/.bitwarden-ssh-agent.sock" : "/Users/alex/.openvault/ssh",
            useBitwardenCompatPath: useBitwardenCompatPath,
            indexedKeyCount: 1
        )
        return sshStatus
    }

    // MARK: - Helpers

    private func matchesScope(_ cipher: PlaintextCipher, scope: VaultScope) -> Bool {
        switch scope {
        case .active:
            return cipher.deletedDate == nil && cipher.archivedDate == nil
        case .archived:
            return cipher.deletedDate == nil && cipher.archivedDate != nil
        case .trashed:
            return cipher.deletedDate != nil
        case .all:
            return true
        }
    }

    private func summary(from entry: StoredCipher) -> CipherSummary {
        let cipher = entry.cipher
        let cipherID = cipher.id ?? ""
        let subtitle: String?
        let domains: [String]
        switch cipher.type {
        case .login:
            subtitle = cipher.login?.username
            domains = (cipher.login?.uris ?? []).compactMap { URL(string: $0.uri)?.host }
        case .card:
            let last4 = cipher.card?.number.map { String($0.suffix(4)) }
            subtitle = [cipher.card?.brand, last4.map { "•••• \($0)" }].compactMap { $0 }.joined(separator: " ")
            domains = []
        case .identity:
            subtitle = cipher.identity?.email ?? [cipher.identity?.firstName, cipher.identity?.lastName].compactMap { $0 }.joined(separator: " ")
            domains = []
        case .secureNote:
            subtitle = "Secure Note"
            domains = []
        case .sshKey:
            subtitle = cipher.sshKey?.keyFingerprint
            domains = []
        }

        return CipherSummary(
            id: cipherID,
            accountID: entry.accountID,
            type: cipher.type,
            name: cipher.name,
            subtitle: subtitle,
            folderID: cipher.folderID,
            organizationID: cipher.organizationID,
            collectionIDs: cipher.collectionIDs,
            favorite: cipher.favorite,
            reprompt: cipher.reprompt,
            hasTOTP: !(cipher.login?.totp ?? "").isEmpty,
            hasPasskey: !(cipher.login?.passkeys ?? []).isEmpty,
            hasAttachments: !cipher.attachments.isEmpty,
            domains: domains,
            revisionDate: cipher.revisionDate ?? Self.fixedReferenceDate,
            creationDate: cipher.creationDate,
            deletedDate: cipher.deletedDate,
            archivedDate: cipher.archivedDate
        )
    }
}
