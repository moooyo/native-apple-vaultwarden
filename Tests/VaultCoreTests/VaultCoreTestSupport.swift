import CryptoKit
import Foundation
import os
@testable import VaultCore
import VaultPrimitives
import VaultAutoFillEngine

// MARK: - In-Memory Keychain & Biometric Test Doubles

final class InMemoryKeychainItemStore: KeychainItemStore, Sendable {
    private struct Key: Hashable {
        let account: String
        let accessGroup: String
    }

    private let storage = OSAllocatedUnfairLock<[Key: Data]>(initialState: [:])
    let failingWriteAccount = OSAllocatedUnfairLock<String?>(initialState: nil)
    private let simulatedConcurrentInsert = OSAllocatedUnfairLock<Data?>(initialState: nil)

    func simulateConcurrentInsertOnNextAdd(winnerValue: Data) {
        simulatedConcurrentInsert.withLock { $0 = winnerValue }
    }

    func itemCount() -> Int {
        storage.withLock { $0.count }
    }

    func rawValue(account: String, accessGroup: String) -> Data? {
        storage.withLock { $0[Key(account: account, accessGroup: accessGroup)] }
    }

    func set(_ data: Data, account: String, accessGroup: String, biometryGated: Bool) throws {
        guard !failingWriteAccount.withLock({ $0 == account }) else { throw SecurityBridgeError.storageUnavailable }
        _ = biometryGated
        storage.withLock { $0[Key(account: account, accessGroup: accessGroup)] = data }
    }

    func add(_ data: Data, account: String, accessGroup: String, biometryGated: Bool) throws {
        _ = biometryGated
        let winner = simulatedConcurrentInsert.withLock { value -> Data? in
            let current = value
            value = nil
            return current
        }
        try storage.withLock { state in
            let key = Key(account: account, accessGroup: accessGroup)
            if let winner {
                state[key] = winner
                throw SecurityBridgeError.duplicate
            }
            if state[key] != nil {
                throw SecurityBridgeError.duplicate
            }
            state[key] = data
        }
    }

    func get(account: String, accessGroup: String) async throws -> Data? {
        storage.withLock { $0[Key(account: account, accessGroup: accessGroup)] }
    }

    func remove(account: String, accessGroup: String) throws {
        _ = storage.withLock { $0.removeValue(forKey: Key(account: account, accessGroup: accessGroup)) }
    }

    func listAccounts(prefix: String, accessGroup: String) throws -> [String] {
        storage.withLock { state in
            state.keys
                .filter { $0.accessGroup == accessGroup && $0.account.hasPrefix(prefix) }
                .map(\.account)
                .sorted()
        }
    }
}

final class InMemorySecureEnclaveKeyStore: SecureEnclaveKeyStore, Sendable {
    private struct KeyID: Hashable {
        let tag: String
        let accessGroup: String
    }

    private let keys = OSAllocatedUnfairLock<[KeyID: SymmetricKey]>(initialState: [:])

    func createBiometricKey(tag: String, accessGroup: String) throws {
        keys.withLock { state in
            let id = KeyID(tag: tag, accessGroup: accessGroup)
            if state[id] == nil {
                state[id] = SymmetricKey(size: .bits256)
            }
        }
    }

    func hasKey(tag: String, accessGroup: String) -> Bool {
        keys.withLock { $0[KeyID(tag: tag, accessGroup: accessGroup)] != nil }
    }

    func deleteKey(tag: String, accessGroup: String) {
        _ = keys.withLock { $0.removeValue(forKey: KeyID(tag: tag, accessGroup: accessGroup)) }
    }

    func wrap(_ plaintext: Data, tag: String, accessGroup: String) throws -> Data {
        guard let key = keys.withLock({ $0[KeyID(tag: tag, accessGroup: accessGroup)] }) else {
            throw SecurityBridgeError.notFound
        }
        let sealed = try AES.GCM.seal(plaintext, using: key)
        return sealed.combined!
    }

    func unwrap(_ ciphertext: Data, tag: String, accessGroup: String, reason: String) async throws -> Data {
        _ = reason
        guard let key = keys.withLock({ $0[KeyID(tag: tag, accessGroup: accessGroup)] }) else {
            throw SecurityBridgeError.notFound
        }
        let box = try AES.GCM.SealedBox(combined: ciphertext)
        return try AES.GCM.open(box, using: key)
    }
}

// MARK: - Host-Scoped Stub URLProtocol & Mock Bitwarden Server

final class VaultCoreStubURLProtocol: URLProtocol, @unchecked Sendable {
    private static let handlers = OSAllocatedUnfairLock<[String: @Sendable (URLRequest, Data?) -> Result<(Int, Data), Error>]>(
        initialState: [:]
    )

    static func register(
        host: String,
        handler: @escaping @Sendable (URLRequest, Data?) -> Result<(Int, Data), Error>
    ) {
        handlers.withLock { $0[host.lowercased()] = handler }
    }

    static func unregister(host: String) {
        _ = handlers.withLock { $0.removeValue(forKey: host.lowercased()) }
    }

    /// Synchronous fixture forwarding avoids re-entering URLProtocol's loading queue.
    static func forwardToStub(_ request: URLRequest, body: Data?) -> Result<(Int, Data), Error> {
        guard let host = request.url?.host?.lowercased(), let handler = handlers.withLock({ $0[host] }) else {
            return .failure(URLError(.cannotFindHost))
        }
        return handler(request, body)
    }

    override class func canInit(with request: URLRequest) -> Bool {
        guard let host = request.url?.host?.lowercased() else { return false }
        return handlers.withLock { $0[host] != nil }
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        guard let url = request.url,
              let host = url.host?.lowercased(),
              let handler = Self.handlers.withLock({ $0[host] }) else {
            client?.urlProtocol(self, didFailWithError: URLError(.cannotFindHost))
            return
        }

        let bodyData = Self.extractBody(from: request)
        switch handler(request, bodyData) {
        case .success(let (statusCode, data)):
            let response = HTTPURLResponse(
                url: url,
                statusCode: statusCode,
                httpVersion: "HTTP/1.1",
                headerFields: ["Content-Type": "application/json"]
            )!
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        case .failure(let error):
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}

    private static func extractBody(from request: URLRequest) -> Data? {
        if let body = request.httpBody {
            return body
        }
        guard let stream = request.httpBodyStream else { return nil }
        stream.open()
        defer { stream.close() }
        var result = Data()
        var buffer = [UInt8](repeating: 0, count: 16 * 1024)
        while stream.hasBytesAvailable {
            let count = stream.read(&buffer, maxLength: buffer.count)
            if count > 0 {
                result.append(buffer, count: count)
            } else {
                break
            }
        }
        return result
    }
}

/// Thread-safe, host-isolated mock Bitwarden/Vaultwarden server supporting PBKDF2 & Argon2id accounts,
/// 2FA challenges, token refresh, sync, cipher/folder CRUD, Sends, offline simulation, and 409 conflicts.
final class MockBitwardenServer: Sendable {
    struct AccountFixture: Sendable {
        let accountID: String
        let email: String
        let password: String
        let kdfParameters: KdfParameters
        let expectedServerHash: String
        let protectedUserKey: EncString
        let userKey: SymmetricCryptoKey
        var requireTwoFactorCode: String?
        var accessToken: String
        var refreshToken: String
        var revisionDate: Date
        var ciphers: [CipherResponse]
        var folders: [FolderResponse]
        var sends: [SendResponse]
    }

    private struct StoredAuthRequest: Sendable {
        let id: String
        let email: String
        let deviceIdentifier: String
        let publicKey: String
        let accessCode: String
        var key: String?
        var requestApproved: Bool?
        let creationDate: Date
    }

    private struct State: Sendable {
        var isOffline: Bool = false
        var textSendCreationRevision: Date?
        var requestCount = 0
        var sawSourceHeader = false
        var accountsByEmail: [String: AccountFixture] = [:]
        var accountEmailByToken: [String: String] = [:]
        var accountEmailByRefreshToken: [String: String] = [:]
        var conflictCipherIDs: Set<String> = []
        var uploadedSendFiles: [String: Data] = [:]
        var uploadedAttachments: [String: Data] = [:]
        var failNextAttachmentUpload: Bool = false
        var uploadFault: FileFault?
        var reservationPosts = 0
        var binaryPosts = 0
        var deletedAttachmentIDs: [String] = []
        var authRequestsByID: [String: StoredAuthRequest] = [:]
        var enabledTwoFactorByEmail: [String: Set<TwoFactorProvider>] = [:]
        var pendingAuthenticatorKeyByEmail: [String: String] = [:]
        var recoveryCodeByEmail: [String: String] = [:]
        var refreshCount: Int = 0
        var sentTwoFactorEmails: [String] = []
    }

    let host: String
    var baseURLString: String { "https://\(host)" }
    private let state = OSAllocatedUnfairLock<State>(initialState: State())

    init(host: String = "vault-\(UUID().uuidString.lowercased()).test") {
        self.host = host
        VaultCoreStubURLProtocol.register(host: host) { [weak self] request, body in
            guard let self else {
                return .failure(URLError(.cannotConnectToHost))
            }
            return self.handle(request: request, body: body)
        }
    }

    deinit {
        VaultCoreStubURLProtocol.unregister(host: host)
    }

    var requestCount: Int { state.withLock { $0.requestCount } }
    var sawSourceHeader: Bool { state.withLock { $0.sawSourceHeader } }

    /// Model a restored server with the same encrypted vault and fresh server grants.
    func restoreFixture(from source: MockBitwardenServer, email: String, includeItems: Bool = true,
                        twoFactorCode: String? = nil) throws {
        guard var restored = source.state.withLock({ $0.accountsByEmail[email] }) else { throw VaultStorageError.notFound }
        restored.accessToken = UUID().uuidString
        restored.refreshToken = UUID().uuidString
        restored.requireTwoFactorCode = twoFactorCode
        if !includeItems { restored.ciphers.removeAll() }
        state.withLock { [restored] state in
            state.accountsByEmail[email] = restored
            state.accountEmailByToken[restored.accessToken] = email
            state.accountEmailByRefreshToken[restored.refreshToken] = email
        }
    }

    func setTextSendCreationRevision(_ date: Date) {
        state.withLock { $0.textSendCreationRevision = date }
    }

    func setOffline(_ offline: Bool) {
        state.withLock { $0.isOffline = offline }
    }

    func setConflict(cipherID: String, enabled: Bool) {
        state.withLock {
            if enabled {
                $0.conflictCipherIDs.insert(cipherID)
            } else {
                $0.conflictCipherIDs.remove(cipherID)
            }
        }
    }

    func uploadedFileBytes(forSendID sendID: String) -> Data? {
        state.withLock { $0.uploadedSendFiles[sendID] }
    }

    func uploadedAttachmentBytes(cipherID: String, attachmentID: String) -> Data? {
        state.withLock { $0.uploadedAttachments["\(cipherID)/\(attachmentID)"] }
    }

    func setUploadedAttachmentBytes(_ bytes: Data, cipherID: String, attachmentID: String) {
        state.withLock { $0.uploadedAttachments["\(cipherID)/\(attachmentID)"] = bytes }
    }

    enum FileFault: Sendable { case loseReservationReply, beforeBinary, loseBinaryReply }

    func injectFileFault(_ fault: FileFault) { state.withLock { $0.uploadFault = fault } }
    var reservationPosts: Int { state.withLock { $0.reservationPosts } }
    var binaryPosts: Int { state.withLock { $0.binaryPosts } }

    private func fileReservation(_ result: Result<(Int, Data), Error>) -> Result<(Int, Data), Error> {
        state.withLock { s in
            s.reservationPosts += 1
            guard s.uploadFault == .loseReservationReply else { return result }
            s.uploadFault = nil
            return .failure(URLError(.timedOut))
        }
    }

    private func fileBinary(_ perform: () -> Result<(Int, Data), Error>) -> Result<(Int, Data), Error> {
        let fault = state.withLock { s in
            defer { s.uploadFault = nil }
            if s.uploadFault != .beforeBinary { s.binaryPosts += 1 }
            return s.uploadFault
        }
        if fault == .beforeBinary { return .failure(URLError(.notConnectedToInternet)) }
        let result = perform()
        return fault == .loseBinaryReply ? .failure(URLError(.timedOut)) : result
    }

    func setFailNextAttachmentUpload(_ fail: Bool) {
        state.withLock { $0.failNextAttachmentUpload = fail }
    }

    var deletedAttachmentIDs: [String] {
        state.withLock { $0.deletedAttachmentIDs }
    }

    var refreshCount: Int {
        state.withLock { $0.refreshCount }
    }

    @discardableResult
    func addAccount(
        id: String = UUID().uuidString.lowercased(),
        email: String,
        password: String,
        kdfParameters: KdfParameters = .pbkdf2(iterations: 5_000),
        requireTwoFactorCode: String? = nil
    ) throws -> AccountFixture {
        let normalizedEmail = email.lowercased()
        let masterKey = try KDF.deriveMasterKey(
            password: password,
            email: normalizedEmail,
            parameters: kdfParameters
        )
        let serverHash = try KDF.masterPasswordHash(
            masterKey: masterKey,
            password: password,
            purpose: .serverAuthorization
        )
        let stretched = KeyStretch.stretchMasterKey(masterKey)
        defer { stretched.erase() }

        let userKey = try SymmetricCryptoKey.random()
        let rawUserKey = try userKey.withLiveCombinedBytes { Data($0) }
        let protectedUserKey = try SymmetricCrypto.encrypt(rawUserKey, using: stretched)

        let accessToken = "access-\(id)-\(UUID().uuidString.prefix(8))"
        let refreshToken = "refresh-\(id)-\(UUID().uuidString.prefix(8))"

        let fixture = AccountFixture(
            accountID: id,
            email: normalizedEmail,
            password: password,
            kdfParameters: kdfParameters,
            expectedServerHash: serverHash,
            protectedUserKey: protectedUserKey,
            userKey: userKey,
            requireTwoFactorCode: requireTwoFactorCode,
            accessToken: accessToken,
            refreshToken: refreshToken,
            revisionDate: Date(),
            ciphers: [],
            folders: [],
            sends: []
        )

        state.withLock {
            $0.accountsByEmail[normalizedEmail] = fixture
            $0.accountEmailByToken[accessToken] = normalizedEmail
            $0.accountEmailByRefreshToken[refreshToken] = normalizedEmail
        }
        return fixture
    }

    func addCipher(
        email: String,
        cipher: CipherResponse
    ) {
        let key = email.lowercased()
        state.withLock {
            guard var account = $0.accountsByEmail[key] else { return }
            account.ciphers.removeAll { $0.id == cipher.id }
            account.ciphers.append(cipher)
            account.revisionDate = Date()
            $0.accountsByEmail[key] = account
        }
    }

    func ciphers(forEmail email: String) -> [CipherResponse] {
        state.withLock { $0.accountsByEmail[email.lowercased()]?.ciphers ?? [] }
    }

    func updateServerCipherName(
        email: String,
        cipherID: String,
        newName: String
    ) throws {
        let key = email.lowercased()
        try state.withLock {
            guard var account = $0.accountsByEmail[key],
                  let idx = account.ciphers.firstIndex(where: { $0.id == cipherID }) else {
                return
            }
            let existing = account.ciphers[idx]
            let effectiveKey: SymmetricCryptoKey
            if let existingEncKey = existing.key {
                let rawKey = try SymmetricCrypto.decrypt(existingEncKey, using: account.userKey)
                effectiveKey = try SymmetricCryptoKey(combined: rawKey)
            } else {
                effectiveKey = account.userKey
            }
            let encName = try SymmetricCrypto.encrypt(newName, using: effectiveKey)
            let updated = CipherResponse(
                id: existing.id,
                organizationId: existing.organizationId,
                folderId: existing.folderId,
                type: existing.type,
                name: encName,
                notes: existing.notes,
                favorite: existing.favorite,
                reprompt: existing.reprompt,
                edit: existing.edit,
                viewPassword: existing.viewPassword,
                login: existing.login,
                card: existing.card,
                identity: existing.identity,
                secureNote: existing.secureNote,
                sshKey: existing.sshKey,
                fields: existing.fields,
                attachments: existing.attachments,
                collectionIds: existing.collectionIds,
                passwordHistory: existing.passwordHistory,
                key: existing.key,
                revisionDate: Date().addingTimeInterval(60),
                creationDate: existing.creationDate,
                deletedDate: existing.deletedDate,
                archivedDate: existing.archivedDate
            )
            account.ciphers[idx] = updated
            account.revisionDate = Date().addingTimeInterval(60)
            $0.accountsByEmail[key] = account
        }
    }

    func updateServerCipherNotes(
        email: String,
        cipherID: String,
        newNotes: String
    ) throws {
        let key = email.lowercased()
        try state.withLock {
            guard var account = $0.accountsByEmail[key],
                  let idx = account.ciphers.firstIndex(where: { $0.id == cipherID }) else {
                return
            }
            let existing = account.ciphers[idx]
            let effectiveKey: SymmetricCryptoKey
            if let existingEncKey = existing.key {
                let rawKey = try SymmetricCrypto.decrypt(existingEncKey, using: account.userKey)
                effectiveKey = try SymmetricCryptoKey(combined: rawKey)
            } else {
                effectiveKey = account.userKey
            }
            defer {
                if existing.key != nil {
                    effectiveKey.erase()
                }
            }
            let encNotes = try SymmetricCrypto.encrypt(newNotes, using: effectiveKey)
            let nextRevision = max(existing.revisionDate, Date()).addingTimeInterval(60)
            let updated = CipherResponse(
                id: existing.id,
                organizationId: existing.organizationId,
                folderId: existing.folderId,
                type: existing.type,
                name: existing.name,
                notes: encNotes,
                favorite: existing.favorite,
                reprompt: existing.reprompt,
                edit: existing.edit,
                viewPassword: existing.viewPassword,
                login: existing.login,
                card: existing.card,
                identity: existing.identity,
                secureNote: existing.secureNote,
                sshKey: existing.sshKey,
                fields: existing.fields,
                attachments: existing.attachments,
                collectionIds: existing.collectionIds,
                passwordHistory: existing.passwordHistory,
                key: existing.key,
                revisionDate: nextRevision,
                creationDate: existing.creationDate,
                deletedDate: existing.deletedDate,
                archivedDate: existing.archivedDate
            )
            account.ciphers[idx] = updated
            account.revisionDate = nextRevision
            $0.accountsByEmail[key] = account
        }
    }

    func makeCipherResponse(
        email: String,
        id: String = UUID().uuidString.lowercased(),
        name: String,
        username: String? = nil,
        password: String? = nil,
        totp: String? = nil,
        notes: String? = nil,
        uris: [String] = [],
        usePerItemKey: Bool = true,
        favorite: Bool = false,
        deletedDate: Date? = nil
    ) throws -> CipherResponse {
        let userKey = state.withLock { $0.accountsByEmail[email.lowercased()]!.userKey }
        let encKey: EncString?
        let effectiveKey: SymmetricCryptoKey
        if usePerItemKey {
            let itemKey = try SymmetricCryptoKey.random()
            let rawItem = try itemKey.withLiveCombinedBytes { Data($0) }
            encKey = try SymmetricCrypto.encrypt(rawItem, using: userKey)
            effectiveKey = itemKey
        } else {
            encKey = nil
            effectiveKey = userKey
        }

        let encName = try SymmetricCrypto.encrypt(name, using: effectiveKey)
        let encNotes = try notes.map { try SymmetricCrypto.encrypt($0, using: effectiveKey) }
        let encUris: [LoginUriModel]? = try uris.isEmpty ? nil : uris.map { uri in
            LoginUriModel(
                uri: try SymmetricCrypto.encrypt(uri, using: effectiveKey),
                match: .domain,
                uriChecksum: nil
            )
        }
        let login = LoginModel(
            username: try username.map { try SymmetricCrypto.encrypt($0, using: effectiveKey) },
            password: try password.map { try SymmetricCrypto.encrypt($0, using: effectiveKey) },
            totp: try totp.map { try SymmetricCrypto.encrypt($0, using: effectiveKey) },
            uris: encUris
        )

        return CipherResponse(
            id: id,
            type: .login,
            name: encName,
            notes: encNotes,
            favorite: favorite,
            reprompt: 0,
            edit: true,
            viewPassword: true,
            login: login,
            key: encKey,
            revisionDate: Date(),
            creationDate: Date(),
            deletedDate: deletedDate
        )
    }

    // MARK: - HTTP Routing

    private func handle(request: URLRequest, body: Data?) -> Result<(Int, Data), Error> {
        let isOffline = state.withLock { s in
            s.requestCount += 1
            if request.value(forHTTPHeaderField: "X-Source-Only") != nil { s.sawSourceHeader = true }
            return s.isOffline
        }
        if isOffline {
            return .failure(URLError(.notConnectedToInternet))
        }

        guard let url = request.url else {
            return .success((400, Data()))
        }
        let path = url.path
        let method = request.httpMethod ?? "GET"

        do {
            // Unauthenticated endpoints
            if path == "/identity/accounts/prelogin", method == "POST" {
                return try handlePrelogin(body: body)
            }
            if path == "/identity/connect/token", method == "POST" {
                return try handleToken(body: body)
            }
            if path == "/api/two-factor/send-email-login", method == "POST" {
                return try handleSendTwoFactorEmail(body: body)
            }
            if path == "/api/accounts/password-hint", method == "POST" {
                let payload = (try? JSONSerialization.jsonObject(with: body ?? Data())) as? [String: Any]
                guard let email = payload?["email"] as? String, !email.isEmpty else {
                    return .success((400, jsonData(["message": "Email is required"])))
                }
                return .success((200, Data()))
            }
            if path == "/api/auth-requests", method == "POST" {
                return try handleCreateAuthRequest(body: body)
            }
            if path.hasPrefix("/api/auth-requests/"), path.hasSuffix("/response"), method == "GET" {
                let parts = path.split(separator: "/").map(String.init)
                if parts.count == 4 {
                    let queryItems = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
                    let code = queryItems.first(where: { $0.name == "code" })?.value ?? ""
                    return try handleGetAuthRequestResponse(id: parts[2], accessCode: code)
                }
            }
            if path.hasPrefix("/attachments/"), method == "GET" {
                let parts = path.split(separator: "/").map(String.init)
                if parts.count == 3 {
                    let key = "\(parts[1])/\(parts[2])"
                    if let blob = state.withLock({ $0.uploadedAttachments[key] }) {
                        return .success((200, blob))
                    }
                    return .success((404, jsonData(["message": "Attachment blob not found"])))
                }
            }

            // Authenticated endpoints
            guard let authHeader = request.value(forHTTPHeaderField: "Authorization"),
                  authHeader.hasPrefix("Bearer ") else {
                return .success((401, jsonData(["message": "Unauthorized"])))
            }
            let bearer = String(authHeader.dropFirst("Bearer ".count))
            guard let email = state.withLock({ $0.accountEmailByToken[bearer] }) else {
                return .success((401, jsonData(["message": "Invalid bearer token"])))
            }

            if path == "/api/accounts/profile", method == "GET" {
                return try handleProfile(email: email)
            }
            if path == "/api/accounts/revision-date", method == "GET" {
                return try handleRevisionDate(email: email)
            }
            if path == "/api/sync", method == "GET" {
                return try handleSync(email: email)
            }
            if path == "/api/ciphers", method == "POST" {
                return try handleCreateCipher(email: email, body: body)
            }
            if path.hasPrefix("/api/ciphers/"), method == "GET" {
                let suffix = String(path.dropFirst("/api/ciphers/".count))
                let parts = suffix.split(separator: "/").map(String.init)
                if parts.count == 1 {
                    return try handleGetCipher(email: email, id: parts[0])
                }
                if parts.count == 3, parts[1] == "attachment" {
                    return try handleAttachmentDownloadInfo(email: email, cipherID: parts[0], attachmentID: parts[2])
                }
            }
            if path.hasPrefix("/api/ciphers/"), method == "POST" {
                let suffix = String(path.dropFirst("/api/ciphers/".count))
                let parts = suffix.split(separator: "/").map(String.init)
                if parts.count == 3, parts[1] == "attachment", parts[2] == "v2" {
                    return try fileReservation(handleCreateAttachment(email: email, cipherID: parts[0], body: body))
                }
                if parts.count == 3, parts[1] == "attachment" {
                    return fileBinary {
                        handleUploadAttachment(email: email, cipherID: parts[0], attachmentID: parts[2],
                                               request: request, body: body)
                    }
                }
            }
            if path.hasPrefix("/api/ciphers/"), method == "PUT" {
                let suffix = String(path.dropFirst("/api/ciphers/".count))
                if suffix.hasSuffix("/delete") {
                    let id = String(suffix.dropLast("/delete".count))
                    return handleSoftDeleteCipher(email: email, id: id)
                }
                if suffix.hasSuffix("/restore") {
                    let id = String(suffix.dropLast("/restore".count))
                    return try handleRestoreCipher(email: email, id: id)
                }
                if suffix.hasSuffix("/archive") {
                    let id = String(suffix.dropLast("/archive".count))
                    return try handleArchiveCipher(email: email, id: id, archive: true)
                }
                if suffix.hasSuffix("/unarchive") {
                    let id = String(suffix.dropLast("/unarchive".count))
                    return try handleArchiveCipher(email: email, id: id, archive: false)
                }
                return try handleUpdateCipher(email: email, id: suffix, body: body)
            }
            if path.hasPrefix("/api/ciphers/"), method == "DELETE" {
                let suffix = String(path.dropFirst("/api/ciphers/".count))
                let parts = suffix.split(separator: "/").map(String.init)
                if parts.count == 3, parts[1] == "attachment" {
                    return handleDeleteAttachment(email: email, cipherID: parts[0], attachmentID: parts[2])
                }
                return handleDeleteCipher(email: email, id: suffix)
            }
            if path == "/api/folders", method == "POST" {
                return try handleCreateFolder(email: email, body: body)
            }
            if path.hasPrefix("/api/folders/"), method == "PUT" {
                let id = String(path.dropFirst("/api/folders/".count))
                return try handleUpdateFolder(email: email, id: id, body: body)
            }
            if path.hasPrefix("/api/folders/"), method == "DELETE" {
                let id = String(path.dropFirst("/api/folders/".count))
                return handleDeleteFolder(email: email, id: id)
            }
            if path == "/api/auth-requests/pending", method == "GET" {
                return try handlePendingAuthRequests(email: email)
            }
            if path.hasPrefix("/api/auth-requests/"), method == "PUT" {
                let id = String(path.dropFirst("/api/auth-requests/".count))
                return try handleRespondAuthRequest(email: email, id: id, body: body)
            }
            if path == "/api/two-factor", method == "GET" {
                return try handleListTwoFactor(email: email)
            }
            if path == "/api/two-factor/get-authenticator", method == "POST" {
                return try handleGetAuthenticator(email: email, body: body)
            }
            if path == "/api/two-factor/authenticator", method == "PUT" {
                return try handleEnableAuthenticator(email: email, body: body)
            }
            if path.hasPrefix("/api/two-factor/"), method == "DELETE" {
                return try handleDisableTwoFactor(email: email, body: body)
            }
            if path == "/api/two-factor/get-recover", method == "POST" {
                return try handleGetTwoFactorRecoveryCode(email: email, body: body)
            }
            if path == "/api/sends", method == "GET" {
                return try handleListSends(email: email)
            }
            if path == "/api/sends", method == "POST" {
                return try handleCreateTextSend(email: email, body: body)
            }
            if path == "/api/sends/file/v2", method == "POST" {
                return try fileReservation(handleCreateFileSend(email: email, body: body))
            }
            if path.hasPrefix("/api/sends/"), path.contains("/file/"), method == "POST" {
                let parts = path.split(separator: "/").map(String.init)
                if parts.count >= 5 {
                    let sendID = parts[2]
                    return fileBinary {
                        state.withLock { $0.uploadedSendFiles[sendID] = body ?? Data() }
                        return .success((200, Data()))
                    }
                }
            }
            if path.hasPrefix("/api/sends/"), method == "PUT" {
                let suffix = String(path.dropFirst("/api/sends/".count))
                if suffix.hasSuffix("/remove-password") {
                    let id = String(suffix.dropLast("/remove-password".count))
                    return try handleRemoveSendPassword(email: email, id: id)
                }
                return try handleUpdateSend(email: email, id: suffix, body: body)
            }
            if path.hasPrefix("/api/sends/"), method == "DELETE" {
                let id = String(path.dropFirst("/api/sends/".count))
                return handleDeleteSend(email: email, id: id)
            }

            return .success((404, jsonData(["message": "Not found: \(method) \(path)"])))
        } catch {
            return .success((500, jsonData(["message": "\(error)"])))
        }
    }

    private func handlePrelogin(body: Data?) throws -> Result<(Int, Data), Error> {
        let req = try BitwardenJSON.decoder().decode(PreloginRequest.self, from: body ?? Data())
        let email = req.email.lowercased()
        let response: PreloginResponse = state.withLock { s in
            guard let account = s.accountsByEmail[email] else {
                return PreloginResponse(kdf: 0, kdfIterations: 600_000)
            }
            switch account.kdfParameters {
            case .pbkdf2(let iterations):
                return PreloginResponse(kdf: 0, kdfIterations: iterations)
            case .argon2id(let iterations, let memory, let parallelism):
                return PreloginResponse(
                    kdf: 1,
                    kdfIterations: iterations,
                    kdfMemory: memory,
                    kdfParallelism: parallelism
                )
            }
        }
        return .success((200, try BitwardenJSON.encoder().encode(response)))
    }

    private func handleToken(body: Data?) throws -> Result<(Int, Data), Error> {
        let form = parseForm(body ?? Data())
        let grantType = form["grant_type"] ?? ""

        if grantType == "refresh_token" {
            guard let refresh = form["refresh_token"] else {
                return .success((400, jsonData(["error": "invalid_grant"])))
            }
            return try state.withLock { s in
                guard let email = s.accountEmailByRefreshToken[refresh],
                      var account = s.accountsByEmail[email] else {
                    return .success((400, jsonData(["error": "invalid_grant"])))
                }
                s.refreshCount += 1
                let newAccess = "access-\(account.accountID)-r\(s.refreshCount)"
                account.accessToken = newAccess
                s.accountsByEmail[email] = account
                s.accountEmailByToken[newAccess] = email
                let resp = TokenResponse(
                    accessToken: newAccess,
                    expiresIn: 3600,
                    refreshToken: account.refreshToken,
                    tokenType: "Bearer"
                )
                return .success((200, try BitwardenJSON.encoder().encode(resp)))
            }
        }

        let email = (form["username"] ?? "").lowercased()
        let passwordHash = form["password"] ?? ""
        let authRequestID = form["authRequest"]
        let twoFactorToken = form["twoFactorToken"]

        return try state.withLock { s in
            guard let account = s.accountsByEmail[email] else {
                return .success((400, jsonData(["error": "invalid_grant", "error_description": "invalid username or password"])))
            }
            if let authRequestID {
                guard let req = s.authRequestsByID[authRequestID],
                      req.email == email,
                      req.accessCode == passwordHash,
                      req.requestApproved == true else {
                    return .success((400, jsonData(["error": "invalid_grant", "error_description": "invalid auth request"])))
                }
            } else if account.expectedServerHash != passwordHash {
                return .success((400, jsonData(["error": "invalid_grant", "error_description": "invalid username or password"])))
            }

            if let requiredCode = account.requireTwoFactorCode,
               twoFactorToken != requiredCode {
                let challenge: [String: Any] = [
                    "TwoFactorProviders": [0, 1],
                    "TwoFactorProviders2": ["1": ["Email": account.email]],
                ]
                let data = try JSONSerialization.data(withJSONObject: challenge)
                return .success((400, data))
            }

            let kdfType: Int
            let iterations: Int
            let memory: Int?
            let parallelism: Int?
            switch account.kdfParameters {
            case .pbkdf2(let it):
                kdfType = 0
                iterations = it
                memory = nil
                parallelism = nil
            case .argon2id(let it, let mem, let par):
                kdfType = 1
                iterations = it
                memory = mem
                parallelism = par
            }

            let resp = TokenResponse(
                accessToken: account.accessToken,
                expiresIn: 3600,
                refreshToken: account.refreshToken,
                twoFactorToken: form["twoFactorRemember"] == "1" ? "remembered-device-token" : nil,
                tokenType: "Bearer",
                key: account.protectedUserKey,
                privateKey: nil,
                kdf: kdfType,
                kdfIterations: iterations,
                kdfMemory: memory,
                kdfParallelism: parallelism
            )
            return .success((200, try BitwardenJSON.encoder().encode(resp)))
        }
    }

    private func handleSendTwoFactorEmail(body: Data?) throws -> Result<(Int, Data), Error> {
        let req = try BitwardenJSON.decoder().decode(TwoFactorEmailLoginRequest.self, from: body ?? Data())
        state.withLock { $0.sentTwoFactorEmails.append(req.email.lowercased()) }
        return .success((200, Data()))
    }

    private func handleProfile(email: String) throws -> Result<(Int, Data), Error> {
        let profile = state.withLock { s -> ProfileResponse in
            let account = s.accountsByEmail[email]!
            return ProfileResponse(
                id: account.accountID,
                email: account.email,
                name: account.email,
                key: account.protectedUserKey,
                privateKey: nil,
                organizations: [],
                securityStamp: "stamp-\(account.accountID)"
            )
        }
        return .success((200, try BitwardenJSON.encoder().encode(profile)))
    }

    private func handleRevisionDate(email: String) throws -> Result<(Int, Data), Error> {
        let rev = state.withLock { $0.accountsByEmail[email]!.revisionDate }
        let ms = Int64((rev.timeIntervalSince1970 * 1000.0).rounded())
        return .success((200, Data("\(ms)".utf8)))
    }

    private func handleSync(email: String) throws -> Result<(Int, Data), Error> {
        let data: Data = try state.withLock { s in
            let account = s.accountsByEmail[email]!
            let profile = ProfileResponse(
                id: account.accountID,
                email: account.email,
                name: account.email,
                key: account.protectedUserKey,
                privateKey: nil,
                organizations: [],
                securityStamp: "stamp-\(account.accountID)"
            )
            struct SyncEnvelope: Encodable {
                let profile: ProfileResponse
                let ciphers: [CipherResponse]
                let folders: [FolderResponse]
                let collections: [CollectionResponse]
                let sends: [SendResponse]
            }
            let envelope = SyncEnvelope(
                profile: profile,
                ciphers: account.ciphers,
                folders: account.folders,
                collections: [],
                sends: account.sends
            )
            return try BitwardenJSON.encoder().encode(envelope)
        }
        return .success((200, data))
    }

    private func handleCreateCipher(email: String, body: Data?) throws -> Result<(Int, Data), Error> {
        let req = try BitwardenJSON.decoder().decode(CipherRequest.self, from: body ?? Data())
        let created = CipherResponse(
            id: "srv-\(UUID().uuidString.lowercased())",
            organizationId: req.organizationId,
            folderId: req.folderId,
            type: req.type,
            name: req.name,
            notes: req.notes,
            favorite: req.favorite,
            reprompt: req.reprompt,
            edit: true,
            viewPassword: true,
            login: req.login,
            card: req.card,
            identity: req.identity,
            secureNote: req.secureNote,
            sshKey: req.sshKey,
            fields: req.fields,
            attachments: nil,
            collectionIds: nil,
            passwordHistory: req.passwordHistory,
            key: req.key,
            revisionDate: Date(),
            creationDate: Date()
        )
        state.withLock {
            $0.accountsByEmail[email]?.ciphers.append(created)
            $0.accountsByEmail[email]?.revisionDate = Date()
        }
        return .success((200, try BitwardenJSON.encoder().encode(created)))
    }

    private func handleUpdateCipher(email: String, id: String, body: Data?) throws -> Result<(Int, Data), Error> {
        let isConflict = state.withLock { $0.conflictCipherIDs.contains(id) }
        if isConflict {
            return .success((409, jsonData(["message": "Revision date conflict"])))
        }
        let req = try BitwardenJSON.decoder().decode(CipherRequest.self, from: body ?? Data())
        let updated: CipherResponse? = state.withLock { s in
            guard var account = s.accountsByEmail[email],
                  let idx = account.ciphers.firstIndex(where: { $0.id == id }) else {
                return nil
            }
            let existing = account.ciphers[idx]
            let next = CipherResponse(
                id: id,
                organizationId: req.organizationId,
                folderId: req.folderId,
                type: req.type,
                name: req.name,
                notes: req.notes,
                favorite: req.favorite,
                reprompt: req.reprompt,
                edit: existing.edit ?? true,
                viewPassword: existing.viewPassword ?? true,
                login: req.login,
                card: req.card,
                identity: req.identity,
                secureNote: req.secureNote,
                sshKey: req.sshKey,
                fields: req.fields,
                attachments: existing.attachments,
                collectionIds: existing.collectionIds,
                passwordHistory: req.passwordHistory,
                key: req.key,
                revisionDate: Date(),
                creationDate: existing.creationDate,
                deletedDate: existing.deletedDate,
                archivedDate: existing.archivedDate
            )
            account.ciphers[idx] = next
            account.revisionDate = Date()
            s.accountsByEmail[email] = account
            return next
        }
        guard let updated else {
            return .success((404, jsonData(["message": "Cipher not found"])))
        }
        return .success((200, try BitwardenJSON.encoder().encode(updated)))
    }

    private func handleGetCipher(email: String, id: String) throws -> Result<(Int, Data), Error> {
        let found: CipherResponse? = state.withLock { s in
            s.accountsByEmail[email]?.ciphers.first { $0.id == id }
        }
        guard let found else {
            return .success((404, jsonData(["message": "Cipher not found"])))
        }
        return .success((200, try BitwardenJSON.encoder().encode(found)))
    }

    private func handleCreateAttachment(
        email: String,
        cipherID: String,
        body: Data?
    ) throws -> Result<(Int, Data), Error> {
        let req = try BitwardenJSON.decoder().decode(AttachmentUploadRequest.self, from: body ?? Data())
        let attachmentID = "att-\(UUID().uuidString.prefix(8).lowercased())"
        let sizeName = ByteCountFormatter.string(fromByteCount: Int64(req.fileSize), countStyle: .file)
        let model = AttachmentModel(
            id: attachmentID,
            url: nil,
            fileName: req.fileName,
            key: req.key,
            size: String(req.fileSize),
            sizeName: sizeName
        )

        let updated: Bool = state.withLock { s in
            guard var account = s.accountsByEmail[email],
                  let idx = account.ciphers.firstIndex(where: { $0.id == cipherID }) else {
                return false
            }
            let c = account.ciphers[idx]
            var attachments = c.attachments ?? []
            attachments.append(model)
            account.ciphers[idx] = CipherResponse(
                id: c.id, organizationId: c.organizationId, folderId: c.folderId, type: c.type,
                name: c.name, notes: c.notes, favorite: c.favorite, reprompt: c.reprompt,
                edit: c.edit, viewPassword: c.viewPassword, login: c.login, card: c.card,
                identity: c.identity, secureNote: c.secureNote, sshKey: c.sshKey,
                fields: c.fields, attachments: attachments, collectionIds: c.collectionIds,
                passwordHistory: c.passwordHistory, key: c.key,
                revisionDate: Date(), creationDate: c.creationDate,
                deletedDate: c.deletedDate, archivedDate: c.archivedDate
            )
            account.revisionDate = Date()
            s.accountsByEmail[email] = account
            return true
        }
        guard updated else {
            return .success((404, jsonData(["message": "Cipher not found"])))
        }
        let uploadURL = URL(string: "https://\(host)/api/ciphers/\(cipherID)/attachment/\(attachmentID)")!
        let response = AttachmentUploadResponse(
            attachmentId: attachmentID,
            url: uploadURL,
            fileUploadType: FileUploadType.direct.rawValue
        )
        return .success((200, try BitwardenJSON.encoder().encode(response)))
    }

    private func handleUploadAttachment(
        email: String,
        cipherID: String,
        attachmentID: String,
        request: URLRequest,
        body: Data?
    ) -> Result<(Int, Data), Error> {
        let shouldFail: Bool = state.withLock { s in
            if s.failNextAttachmentUpload {
                s.failNextAttachmentUpload = false
                return true
            }
            return false
        }
        if shouldFail {
            return .success((500, jsonData(["message": "Simulated attachment upload failure"])))
        }
        let payload = Self.extractMultipartFileBytes(
            body: body ?? Data(),
            contentType: request.value(forHTTPHeaderField: "Content-Type")
        )
        let ok: Bool = state.withLock { s in
            guard let account = s.accountsByEmail[email],
                  account.ciphers.contains(where: { $0.id == cipherID }) else {
                return false
            }
            s.uploadedAttachments["\(cipherID)/\(attachmentID)"] = payload
            return true
        }
        return .success((ok ? 200 : 404, Data()))
    }

    private func handleAttachmentDownloadInfo(
        email: String,
        cipherID: String,
        attachmentID: String
    ) throws -> Result<(Int, Data), Error> {
        let found: AttachmentModel? = state.withLock { s in
            guard let account = s.accountsByEmail[email],
                  let cipher = account.ciphers.first(where: { $0.id == cipherID }) else {
                return nil
            }
            return cipher.attachments?.first { $0.id == attachmentID }
        }
        guard let found else {
            return .success((404, jsonData(["message": "Attachment not found"])))
        }
        // Intentionally return a relative URL (just like Vaultwarden) to exercise relative URL resolution.
        let downloadURL = URL(string: "/attachments/\(cipherID)/\(attachmentID)?t=mock-token")!
        let info = AttachmentDownloadInfo(
            id: attachmentID,
            url: downloadURL,
            fileName: found.fileName,
            key: found.key,
            size: found.size,
            sizeName: found.sizeName
        )
        return .success((200, try BitwardenJSON.encoder().encode(info)))
    }

    private func handleDeleteAttachment(
        email: String,
        cipherID: String,
        attachmentID: String
    ) -> Result<(Int, Data), Error> {
        let found: Bool = state.withLock { s in
            guard var account = s.accountsByEmail[email],
                  let idx = account.ciphers.firstIndex(where: { $0.id == cipherID }) else {
                return false
            }
            let c = account.ciphers[idx]
            var attachments = c.attachments ?? []
            let before = attachments.count
            attachments.removeAll { $0.id == attachmentID }
            s.uploadedAttachments.removeValue(forKey: "\(cipherID)/\(attachmentID)")
            s.deletedAttachmentIDs.append(attachmentID)
            account.ciphers[idx] = CipherResponse(
                id: c.id, organizationId: c.organizationId, folderId: c.folderId, type: c.type,
                name: c.name, notes: c.notes, favorite: c.favorite, reprompt: c.reprompt,
                edit: c.edit, viewPassword: c.viewPassword, login: c.login, card: c.card,
                identity: c.identity, secureNote: c.secureNote, sshKey: c.sshKey,
                fields: c.fields, attachments: attachments.isEmpty ? nil : attachments,
                collectionIds: c.collectionIds, passwordHistory: c.passwordHistory, key: c.key,
                revisionDate: Date(), creationDate: c.creationDate,
                deletedDate: c.deletedDate, archivedDate: c.archivedDate
            )
            account.revisionDate = Date()
            s.accountsByEmail[email] = account
            return attachments.count < before
        }
        return .success((found ? 200 : 404, Data()))
    }

    private static func extractMultipartFileBytes(body: Data, contentType: String?) -> Data {
        guard let contentType,
              let range = contentType.range(of: "boundary=") else {
            return body
        }
        let boundary = String(contentType[range.upperBound...]).trimmingCharacters(in: .whitespacesAndNewlines)
        let headerSep = Data("\r\n\r\n".utf8)
        let closingMarker = Data("\r\n--\(boundary)--".utf8)
        guard let headerRange = body.range(of: headerSep) else {
            return body
        }
        let payloadStart = headerRange.upperBound
        if let endRange = body.range(of: closingMarker, options: .backwards, in: payloadStart..<body.endIndex) {
            return body[payloadStart..<endRange.lowerBound]
        }
        return body[payloadStart..<body.endIndex]
    }

    private func handleCreateAuthRequest(body: Data?) throws -> Result<(Int, Data), Error> {
        let req = try BitwardenJSON.decoder().decode(DeviceApprovalCreateRequest.self, from: body ?? Data())
        let id = "authreq-\(UUID().uuidString.prefix(8).lowercased())"
        let now = Date()
        let stored = StoredAuthRequest(
            id: id,
            email: req.email.lowercased(),
            deviceIdentifier: req.deviceIdentifier,
            publicKey: req.publicKey,
            accessCode: req.accessCode,
            key: nil,
            requestApproved: nil,
            creationDate: now
        )
        state.withLock { $0.authRequestsByID[id] = stored }
        let resp = DeviceApprovalResponse(
            id: id,
            publicKey: req.publicKey,
            requestDeviceType: "macOS Desktop",
            requestDeviceIdentifier: req.deviceIdentifier,
            requestIpAddress: "127.0.0.1",
            creationDate: now,
            origin: "https://\(host)"
        )
        return .success((200, try BitwardenJSON.encoder().encode(resp)))
    }

    private func handleGetAuthRequestResponse(id: String, accessCode: String) throws -> Result<(Int, Data), Error> {
        let found: StoredAuthRequest? = state.withLock { s in
            guard let req = s.authRequestsByID[id], req.accessCode == accessCode else { return nil }
            return req
        }
        guard let found else {
            return .success((404, jsonData(["message": "Auth request not found"])))
        }
        let resp = DeviceApprovalResponse(
            id: found.id,
            publicKey: found.publicKey,
            requestDeviceType: "macOS Desktop",
            requestDeviceIdentifier: found.deviceIdentifier,
            requestIpAddress: "127.0.0.1",
            key: found.key,
            creationDate: found.creationDate,
            responseDate: found.requestApproved != nil ? Date() : nil,
            requestApproved: found.requestApproved,
            origin: "https://\(host)"
        )
        return .success((200, try BitwardenJSON.encoder().encode(resp)))
    }

    private func handlePendingAuthRequests(email: String) throws -> Result<(Int, Data), Error> {
        let list: [DeviceApprovalResponse] = state.withLock { s in
            s.authRequestsByID.values
                .filter { $0.email == email && $0.requestApproved == nil }
                .map {
                    DeviceApprovalResponse(
                        id: $0.id,
                        publicKey: $0.publicKey,
                        requestDeviceType: "macOS Desktop",
                        requestDeviceIdentifier: $0.deviceIdentifier,
                        requestIpAddress: "127.0.0.1",
                        creationDate: $0.creationDate,
                        origin: "https://\(host)"
                    )
                }
        }
        struct AuthRequestListEnvelope: Encodable {
            let data: [DeviceApprovalResponse]
        }
        return .success((200, try BitwardenJSON.encoder().encode(AuthRequestListEnvelope(data: list))))
    }

    private func handleListTwoFactor(email: String) throws -> Result<(Int, Data), Error> {
        let enabled = state.withLock { $0.enabledTwoFactorByEmail[email] ?? [] }
        let providers: [TwoFactorProviderResponse] = [
            .authenticator, .email, .webAuthn, .yubikey, .duo,
        ].map { provider in
            TwoFactorProviderResponse(enabled: enabled.contains(provider), type: provider)
        }
        struct TwoFactorListEnvelope: Encodable {
            let data: [TwoFactorProviderResponse]
        }
        return .success((200, try BitwardenJSON.encoder().encode(TwoFactorListEnvelope(data: providers))))
    }

    private func handleGetAuthenticator(email: String, body: Data?) throws -> Result<(Int, Data), Error> {
        guard let body else {
            return .success((400, jsonData(["message": "Missing body"])))
        }
        let req = try BitwardenJSON.decoder().decode(TwoFactorVerifyRequest.self, from: body)
        let response: TwoFactorProviderSetupResponse? = state.withLock { s in
            guard let account = s.accountsByEmail[email],
                  req.masterPasswordHash == account.expectedServerHash else {
                return nil
            }
            let key = s.pendingAuthenticatorKeyByEmail[email] ?? "JBSWY3DPEHPK3PXP"
            s.pendingAuthenticatorKeyByEmail[email] = key
            let isEnabled = s.enabledTwoFactorByEmail[email]?.contains(.authenticator) ?? false
            return TwoFactorProviderSetupResponse(enabled: isEnabled, key: key)
        }
        guard let response else {
            return .success((400, jsonData(["message": "Invalid master password"])))
        }
        return .success((200, try BitwardenJSON.encoder().encode(response)))
    }

    private func handleEnableAuthenticator(email: String, body: Data?) throws -> Result<(Int, Data), Error> {
        guard let body else {
            return .success((400, jsonData(["message": "Missing body"])))
        }
        let req = try BitwardenJSON.decoder().decode(TwoFactorAuthenticatorRequest.self, from: body)
        let config = try TOTP.parse(req.key)
        let expectedCode = TOTP.code(for: config, at: Date())
        let outcome: (TwoFactorProviderSetupResponse?, String?) = state.withLock { s in
            guard let account = s.accountsByEmail[email],
                  req.masterPasswordHash == account.expectedServerHash else {
                return (nil, "Invalid master password")
            }
            guard req.token == expectedCode else {
                return (nil, "Invalid TOTP code")
            }
            s.enabledTwoFactorByEmail[email, default: []].insert(.authenticator)
            s.pendingAuthenticatorKeyByEmail[email] = req.key
            if s.recoveryCodeByEmail[email] == nil {
                s.recoveryCodeByEmail[email] = "RECOVER-2FA-CODE-9988"
            }
            return (TwoFactorProviderSetupResponse(enabled: true, key: req.key), nil)
        }
        if let response = outcome.0 {
            return .success((200, try BitwardenJSON.encoder().encode(response)))
        }
        return .success((400, jsonData(["message": outcome.1 ?? "Invalid request"])))
    }

    private func handleDisableTwoFactor(email: String, body: Data?) throws -> Result<(Int, Data), Error> {
        guard let body else {
            return .success((400, jsonData(["message": "Missing body"])))
        }
        let req = try BitwardenJSON.decoder().decode(TwoFactorDisableRequest.self, from: body)
        let response: TwoFactorProviderResponse? = state.withLock { s in
            guard let account = s.accountsByEmail[email],
                  req.masterPasswordHash == account.expectedServerHash else {
                return nil
            }
            s.enabledTwoFactorByEmail[email]?.remove(req.type)
            return TwoFactorProviderResponse(enabled: false, type: req.type)
        }
        guard let response else {
            return .success((400, jsonData(["message": "Invalid master password"])))
        }
        return .success((200, try BitwardenJSON.encoder().encode(response)))
    }

    private func handleGetTwoFactorRecoveryCode(email: String, body: Data?) throws -> Result<(Int, Data), Error> {
        guard let body else {
            return .success((400, jsonData(["message": "Missing body"])))
        }
        let req = try BitwardenJSON.decoder().decode(TwoFactorVerifyRequest.self, from: body)
        let response: TwoFactorRecoveryCodeResponse? = state.withLock { s in
            guard let account = s.accountsByEmail[email],
                  req.masterPasswordHash == account.expectedServerHash else {
                return nil
            }
            return TwoFactorRecoveryCodeResponse(code: s.recoveryCodeByEmail[email])
        }
        guard let response else {
            return .success((400, jsonData(["message": "Invalid master password"])))
        }
        return .success((200, try BitwardenJSON.encoder().encode(response)))
    }

    private func handleRespondAuthRequest(
        email: String,
        id: String,
        body: Data?
    ) throws -> Result<(Int, Data), Error> {
        let req = try BitwardenJSON.decoder().decode(DeviceApprovalResponseRequest.self, from: body ?? Data())
        let updated: StoredAuthRequest? = state.withLock { s in
            guard var stored = s.authRequestsByID[id], stored.email == email else { return nil }
            stored.requestApproved = req.requestApproved
            stored.key = req.requestApproved ? req.key : nil
            s.authRequestsByID[id] = stored
            return stored
        }
        guard let updated else {
            return .success((404, jsonData(["message": "Auth request not found"])))
        }
        let resp = DeviceApprovalResponse(
            id: updated.id,
            publicKey: updated.publicKey,
            requestDeviceType: "macOS Desktop",
            requestDeviceIdentifier: updated.deviceIdentifier,
            requestIpAddress: "127.0.0.1",
            key: updated.key,
            creationDate: updated.creationDate,
            responseDate: Date(),
            requestApproved: updated.requestApproved,
            origin: "https://\(host)"
        )
        return .success((200, try BitwardenJSON.encoder().encode(resp)))
    }

    private func handleSoftDeleteCipher(email: String, id: String) -> Result<(Int, Data), Error> {
        let found: Bool = state.withLock { s in
            guard var account = s.accountsByEmail[email],
                  let idx = account.ciphers.firstIndex(where: { $0.id == id }) else {
                return false
            }
            let c = account.ciphers[idx]
            account.ciphers[idx] = CipherResponse(
                id: c.id, organizationId: c.organizationId, folderId: c.folderId, type: c.type,
                name: c.name, notes: c.notes, favorite: c.favorite, reprompt: c.reprompt,
                edit: c.edit, viewPassword: c.viewPassword, login: c.login, card: c.card,
                identity: c.identity, secureNote: c.secureNote, sshKey: c.sshKey,
                fields: c.fields, attachments: c.attachments, collectionIds: c.collectionIds,
                passwordHistory: c.passwordHistory, key: c.key,
                revisionDate: Date(), creationDate: c.creationDate,
                deletedDate: Date(), archivedDate: c.archivedDate
            )
            account.revisionDate = Date()
            s.accountsByEmail[email] = account
            return true
        }
        return .success((found ? 200 : 404, Data()))
    }

    private func handleRestoreCipher(email: String, id: String) throws -> Result<(Int, Data), Error> {
        let updated: CipherResponse? = state.withLock { s in
            guard var account = s.accountsByEmail[email],
                  let idx = account.ciphers.firstIndex(where: { $0.id == id }) else {
                return nil
            }
            let c = account.ciphers[idx]
            let next = CipherResponse(
                id: c.id, organizationId: c.organizationId, folderId: c.folderId, type: c.type,
                name: c.name, notes: c.notes, favorite: c.favorite, reprompt: c.reprompt,
                edit: c.edit, viewPassword: c.viewPassword, login: c.login, card: c.card,
                identity: c.identity, secureNote: c.secureNote, sshKey: c.sshKey,
                fields: c.fields, attachments: c.attachments, collectionIds: c.collectionIds,
                passwordHistory: c.passwordHistory, key: c.key,
                revisionDate: Date(), creationDate: c.creationDate,
                deletedDate: nil, archivedDate: c.archivedDate
            )
            account.ciphers[idx] = next
            account.revisionDate = Date()
            s.accountsByEmail[email] = account
            return next
        }
        guard let updated else { return .success((404, Data())) }
        return .success((200, try BitwardenJSON.encoder().encode(updated)))
    }

    private func handleArchiveCipher(email: String, id: String, archive: Bool) throws -> Result<(Int, Data), Error> {
        let updated: CipherResponse? = state.withLock { s in
            guard var account = s.accountsByEmail[email],
                  let idx = account.ciphers.firstIndex(where: { $0.id == id }) else {
                return nil
            }
            let c = account.ciphers[idx]
            let next = CipherResponse(
                id: c.id, organizationId: c.organizationId, folderId: c.folderId, type: c.type,
                name: c.name, notes: c.notes, favorite: c.favorite, reprompt: c.reprompt,
                edit: c.edit, viewPassword: c.viewPassword, login: c.login, card: c.card,
                identity: c.identity, secureNote: c.secureNote, sshKey: c.sshKey,
                fields: c.fields, attachments: c.attachments, collectionIds: c.collectionIds,
                passwordHistory: c.passwordHistory, key: c.key,
                revisionDate: Date(), creationDate: c.creationDate,
                deletedDate: c.deletedDate, archivedDate: archive ? Date() : nil
            )
            account.ciphers[idx] = next
            account.revisionDate = Date()
            s.accountsByEmail[email] = account
            return next
        }
        guard let updated else { return .success((404, Data())) }
        return .success((200, try BitwardenJSON.encoder().encode(updated)))
    }

    private func handleDeleteCipher(email: String, id: String) -> Result<(Int, Data), Error> {
        state.withLock {
            $0.accountsByEmail[email]?.ciphers.removeAll { $0.id == id }
            $0.accountsByEmail[email]?.revisionDate = Date()
        }
        return .success((200, Data()))
    }

    private func handleCreateFolder(email: String, body: Data?) throws -> Result<(Int, Data), Error> {
        let req = try BitwardenJSON.decoder().decode(FolderRequest.self, from: body ?? Data())
        let folder = FolderResponse(
            id: "fld-\(UUID().uuidString.lowercased())",
            name: req.name,
            revisionDate: Date()
        )
        state.withLock {
            $0.accountsByEmail[email]?.folders.append(folder)
            $0.accountsByEmail[email]?.revisionDate = Date()
        }
        return .success((200, try BitwardenJSON.encoder().encode(folder)))
    }

    private func handleUpdateFolder(email: String, id: String, body: Data?) throws -> Result<(Int, Data), Error> {
        let req = try BitwardenJSON.decoder().decode(FolderRequest.self, from: body ?? Data())
        let updated = FolderResponse(id: id, name: req.name, revisionDate: Date())
        state.withLock { s in
            guard var account = s.accountsByEmail[email] else { return }
            account.folders.removeAll { $0.id == id }
            account.folders.append(updated)
            account.revisionDate = Date()
            s.accountsByEmail[email] = account
        }
        return .success((200, try BitwardenJSON.encoder().encode(updated)))
    }

    private func handleDeleteFolder(email: String, id: String) -> Result<(Int, Data), Error> {
        state.withLock {
            $0.accountsByEmail[email]?.folders.removeAll { $0.id == id }
            $0.accountsByEmail[email]?.revisionDate = Date()
        }
        return .success((200, Data()))
    }

    private func handleListSends(email: String) throws -> Result<(Int, Data), Error> {
        struct SendListEnvelope: Encodable {
            let data: [SendResponse]
        }
        let sends = state.withLock { $0.accountsByEmail[email]?.sends ?? [] }
        return .success((200, try BitwardenJSON.encoder().encode(SendListEnvelope(data: sends))))
    }

    private func handleCreateTextSend(email: String, body: Data?) throws -> Result<(Int, Data), Error> {
        let req = try BitwardenJSON.decoder().decode(SendRequest.self, from: body ?? Data())
        let send = SendResponse(
            id: "snd-\(UUID().uuidString.lowercased())",
            accessId: "acc-\(UUID().uuidString.prefix(8))",
            type: req.type,
            key: req.key,
            name: req.name,
            notes: req.notes,
            text: req.text,
            file: nil,
            password: req.password,
            maxAccessCount: req.maxAccessCount,
            accessCount: 0,
            disabled: req.disabled,
            hideEmail: req.hideEmail,
            revisionDate: state.withLock { $0.textSendCreationRevision } ?? Date(),
            expirationDate: req.expirationDate,
            deletionDate: req.deletionDate
        )
        state.withLock { $0.accountsByEmail[email]?.sends.append(send) }
        return .success((200, try BitwardenJSON.encoder().encode(send)))
    }

    private func handleCreateFileSend(email: String, body: Data?) throws -> Result<(Int, Data), Error> {
        let req = try BitwardenJSON.decoder().decode(SendRequest.self, from: body ?? Data())
        let fileID = "file-\(UUID().uuidString.prefix(8))"
        let send = SendResponse(
            id: "snd-\(UUID().uuidString.lowercased())",
            accessId: "acc-\(UUID().uuidString.prefix(8))",
            type: .file,
            key: req.key,
            name: req.name,
            notes: req.notes,
            text: nil,
            file: req.file.map { SendFileModel(id: fileID, fileName: $0.fileName, size: req.fileLength.map(String.init)) },
            password: req.password,
            maxAccessCount: req.maxAccessCount,
            accessCount: 0,
            disabled: req.disabled,
            hideEmail: req.hideEmail,
            revisionDate: Date(),
            expirationDate: req.expirationDate,
            deletionDate: req.deletionDate
        )
        state.withLock { $0.accountsByEmail[email]?.sends.append(send) }
        struct UploadEnvelope: Encodable {
            let fileUploadType: Int
            let url: URL?
            let sendResponse: SendResponse
        }
        let resp = UploadEnvelope(fileUploadType: FileUploadType.direct.rawValue, url: nil, sendResponse: send)
        return .success((200, try BitwardenJSON.encoder().encode(resp)))
    }

    private func handleUpdateSend(email: String, id: String, body: Data?) throws -> Result<(Int, Data), Error> {
        let req = try BitwardenJSON.decoder().decode(SendRequest.self, from: body ?? Data())
        let updated: SendResponse? = state.withLock { s in
            guard var account = s.accountsByEmail[email],
                  let idx = account.sends.firstIndex(where: { $0.id == id }) else {
                return nil
            }
            let old = account.sends[idx]
            let next = SendResponse(
                id: old.id,
                accessId: old.accessId,
                type: old.type,
                key: req.key,
                name: req.name,
                notes: req.notes,
                text: req.text,
                file: old.file,
                password: req.password ?? old.password,
                maxAccessCount: req.maxAccessCount,
                accessCount: old.accessCount,
                disabled: req.disabled,
                hideEmail: req.hideEmail,
                revisionDate: Date(),
                expirationDate: req.expirationDate,
                deletionDate: req.deletionDate
            )
            account.sends[idx] = next
            s.accountsByEmail[email] = account
            return next
        }
        guard let updated else { return .success((404, Data())) }
        return .success((200, try BitwardenJSON.encoder().encode(updated)))
    }

    private func handleRemoveSendPassword(email: String, id: String) throws -> Result<(Int, Data), Error> {
        let updated: SendResponse? = state.withLock { s in
            guard var account = s.accountsByEmail[email],
                  let idx = account.sends.firstIndex(where: { $0.id == id }) else {
                return nil
            }
            let old = account.sends[idx]
            let next = SendResponse(
                id: old.id,
                accessId: old.accessId,
                type: old.type,
                key: old.key,
                name: old.name,
                notes: old.notes,
                text: old.text,
                file: old.file,
                password: nil,
                maxAccessCount: old.maxAccessCount,
                accessCount: old.accessCount,
                disabled: old.disabled,
                hideEmail: old.hideEmail,
                revisionDate: Date(),
                expirationDate: old.expirationDate,
                deletionDate: old.deletionDate
            )
            account.sends[idx] = next
            s.accountsByEmail[email] = account
            return next
        }
        guard let updated else { return .success((404, Data())) }
        return .success((200, try BitwardenJSON.encoder().encode(updated)))
    }

    private func handleDeleteSend(email: String, id: String) -> Result<(Int, Data), Error> {
        state.withLock { $0.accountsByEmail[email]?.sends.removeAll { $0.id == id } }
        return .success((200, Data()))
    }

    private func parseForm(_ data: Data) -> [String: String] {
        guard let string = String(data: data, encoding: .utf8) else { return [:] }
        var map: [String: String] = [:]
        for pair in string.split(separator: "&") {
            let parts = pair.split(separator: "=", maxSplits: 1)
            guard parts.count == 2 else { continue }
            let key = String(parts[0]).removingPercentEncoding ?? String(parts[0])
            let val = String(parts[1]).removingPercentEncoding ?? String(parts[1])
            map[key] = val
        }
        return map
    }

    private func jsonData(_ dict: [String: String]) -> Data {
        (try? JSONSerialization.data(withJSONObject: dict)) ?? Data()
    }
}

// MARK: - Test Harness Builder

/// Advance only at an explicit test boundary. Reconnecting or manually
/// refreshing the server never grants early delivery in the application.
final class DeliveryTestClock: Sendable {
    private let offset = OSAllocatedUnfairLock<TimeInterval>(initialState: 0)
    func now() -> Date { Date().addingTimeInterval(offset.withLock { $0 }) }
    func advance(to deadline: Date) {
        offset.withLock { $0 = max($0, deadline.timeIntervalSinceNow + 0.001) }
    }
}

struct VaultCoreTestHarness {
    let clock = DeliveryTestClock()

    func advancePastRetries() async throws {
        for account in try await database.allAccounts() {
            if await container.isAccountUnlocked(accountID: account.id) {
                let engine = try await container.syncEngine(for: account.id)
                try await engine.runExclusiveWithSync(accountID: account.id) {}
            }
        }
    }
    let tempDirectory: URL
    let sshSocketDirectory: URL
    let databaseURL: URL
    let databasePassphrase: Data
    let database: VaultDatabase
    let keyring: VaultKeyring
    let itemStore = InMemoryKeychainItemStore()
    let keychain: KeychainBridge
    let autoFillLease: LockFreeAutoFillLease
    let snapshotStore: AutoFillSnapshotStore
    let eventInbox: AutoFillEventInbox
    let writeOnlyBox: AutoFillWriteOnlyBox
    let server: MockBitwardenServer
    let container: VaultContainer

    init(
        server: MockBitwardenServer = MockBitwardenServer(),
        identityPublisher: any CredentialIdentityPublishing = NoopCredentialIdentityPublisher()
    ) throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-core-test-\(UUID().uuidString.lowercased())")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)

        let dbURL = tempDir.appendingPathComponent("vault.sqlite")
        let passphrase = Data("test-sqlcipher-passphrase-32bytes!".utf8)
        let db = try VaultDatabase(databaseURL: dbURL, passphrase: passphrase, mode: .readWrite)

        let seStore = InMemorySecureEnclaveKeyStore()
        let keychainBridge = KeychainBridge(
            configuration: .dataProtection(
                accessGroup: "test.group",
                service: "test.openvault"
            ),
            itemStore: itemStore,
            secureEnclave: seStore
        )
        let privateKeychainBridge = KeychainBridge(
            configuration: .dataProtection(
                accessGroup: "test.private",
                service: "test.openvault.core-session"
            ),
            itemStore: itemStore,
            secureEnclave: seStore
        )
        let sessionTokenStore = KeychainSessionTokenStore(keychain: privateKeychainBridge)

        let lease = LockFreeAutoFillLease(
            keychain: keychainBridge,
            bootSessionID: { "test-boot-session-1" }
        )

        let snapshotsDir = tempDir.appendingPathComponent("snapshots")
        let snapshotStore = AutoFillSnapshotStore(directoryURL: snapshotsDir)
        let inboxDir = tempDir.appendingPathComponent("inbox")
        let writeOnlyBox = AutoFillWriteOnlyBox(keychain: keychainBridge)
        let eventInbox = AutoFillEventInbox(
            directoryURL: inboxDir,
            keychain: keychainBridge,
            writeOnlyBox: writeOnlyBox
        )

        let keyring = VaultKeyring()
        // Keep Unix domain socket path well below macOS 104-byte sockaddr_un.sun_path limit.
        let shortID = UUID().uuidString.lowercased().prefix(8)
        let sshDir = URL(fileURLWithPath: "/tmp/ov-ssh-\(shortID)")
        try FileManager.default.createDirectory(
            at: sshDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: NSNumber(value: Int(0o700))]
        )
        let socketPath = sshDir.appendingPathComponent("a.sock").path

        let config = VaultContainerConfiguration(
            sshAgentSocketPath: socketPath
        )

        let apiFactory: VaultAPIClientFactory = { env, auth in
            let sessionConfig = URLSessionConfiguration.ephemeral
            sessionConfig.protocolClasses = [VaultCoreStubURLProtocol.self]
            let transport = HTTPTransport(
                pinnedSPKISHA256: env.pinnedSPKISHA256,
                baseConfiguration: sessionConfig
            )
            return BitwardenAPIClient(
                environment: env,
                transport: transport,
                authMiddleware: auth
            )
        }

        let container = VaultContainer(
            database: db,
            keyring: keyring,
            keychain: keychainBridge,
            sessionTokenStore: sessionTokenStore,
            autoFillLease: lease,
            snapshotStore: snapshotStore,
            eventInbox: eventInbox,
            writeOnlyBox: writeOnlyBox,
            identityPublisher: identityPublisher,
            configuration: config,
            apiClientFactory: apiFactory,
            now: clock.now
        )

        self.tempDirectory = tempDir
        self.sshSocketDirectory = sshDir
        self.databaseURL = dbURL
        self.databasePassphrase = passphrase
        self.database = db
        self.keyring = keyring
        self.keychain = keychainBridge
        self.autoFillLease = lease
        self.snapshotStore = snapshotStore
        self.eventInbox = eventInbox
        self.writeOnlyBox = writeOnlyBox
        self.server = server
        self.container = container
    }

    func cleanup() {
        try? FileManager.default.removeItem(at: tempDirectory)
        try? FileManager.default.removeItem(at: sshSocketDirectory)
    }
}

/// Parses a hyphen-joined EFF large wordlist fingerprint phrase back into its constituent
/// wordlist entries, accurately handling the 4 official hyphenated EFF words
/// (`drop-down`, `felt-tip`, `t-shirt`, `yo-yo`). Returns `nil` if the phrase cannot be
/// partitioned exclusively into valid EFF wordlist entries.
func parseEFFFingerprintWords(_ phrase: String) throws -> [String]? {
    let wordlist = Set(try PassphraseGenerator.wordlist())
    let parts = phrase.split(separator: "-", omittingEmptySubsequences: false).map(String.init)
    guard !parts.isEmpty else { return nil }

    // Dynamic programming over `parts[0..<n]` to reconstruct valid 1- or 2-segment EFF words.
    var dp = Array<[String]?>(repeating: nil, count: parts.count + 1)
    dp[0] = []
    for i in 0..<parts.count {
        guard let prefix = dp[i] else { continue }
        let single = parts[i]
        if wordlist.contains(single), dp[i + 1] == nil {
            dp[i + 1] = prefix + [single]
        }
        if i + 1 < parts.count {
            let compound = "\(parts[i])-\(parts[i + 1])"
            if wordlist.contains(compound) {
                dp[i + 2] = prefix + [compound]
            }
        }
    }
    return dp[parts.count]
}
