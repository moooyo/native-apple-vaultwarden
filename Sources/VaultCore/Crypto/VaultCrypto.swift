import CryptoKit
import Foundation
import Synchronization
import VaultBase

/// Offloads blocking KDF, bulk indexing, or streaming attachment file crypto off Swift's cooperative thread pool.
public func offloadBlocking<T: Sendable>(
    _ work: @escaping @Sendable () throws -> T
) async throws -> T {
    try Task.checkCancellation()
    return try await withCheckedThrowingContinuation { continuation in
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                continuation.resume(returning: try work())
            } catch {
                continuation.resume(throwing: error)
            }
        }
    }
}

// MARK: - Prepared Attachment Crypto Contexts

public struct PreparedAttachmentUpload: Sendable {
    public let contentKey: SymmetricCryptoKey
    public let wrappedKey: EncString
    public let encryptedFileName: EncString
}

public struct ResolvedAttachmentDecryption: Sendable {
    public let contentKey: SymmetricCryptoKey
    public let fileName: String
}

// MARK: - Pure Non-Isolated Bitwarden E2EE Operations

/// Pure, stateless Bitwarden E2EE cryptographic operations operating directly on typed `EncString`s.
public enum VaultCrypto {
    public enum MissingKeyStrategy: Sendable, Equatable {
        case placeholder(name: String = "[Unreadable Item]")
        case skip
        case fail
    }

    // MARK: - Master Password Unlock & Verification

    public static func unwrapUserKey(
        password: String,
        kdfSalt: String,
        kdfConfig: KdfParameters,
        protectedUserKey: String,
        maximumMemoryKiB: Int = KDF.defaultMaximumMemoryKiB,
        computeAuthHash: Bool = true
    ) async throws -> (userKey: SymmetricCryptoKey, masterPasswordHash: String) {
        let encUserKey = try EncString(parsing: protectedUserKey)

        return try await offloadBlocking {
            let masterKey = try KDF.deriveMasterKey(
                password: password,
                email: kdfSalt,
                parameters: kdfConfig,
                maximumMemoryKiB: maximumMemoryKiB
            )
            defer { masterKey.erase() }

            let stretched = try KeyStretch.stretchMasterKey(masterKey)
            defer { stretched.erase() }

            let userKeyBox = try SymmetricCrypto.decryptToSecretBox(encUserKey, using: stretched)
            let userKey = try SymmetricCryptoKey(combined: userKeyBox)
            let authHash = computeAuthHash
                ? try KDF.masterPasswordHash(masterKey: masterKey, password: password)
                : ""
            return (userKey, authHash)
        }
    }

    public static func verifyMasterPassword(
        password: String,
        kdfSalt: String,
        kdfConfig: KdfParameters,
        protectedUserKey: String,
        expectedUserKey: SymmetricCryptoKey,
        maximumMemoryKiB: Int = KDF.defaultMaximumMemoryKiB
    ) async throws -> Bool {
        do {
            let (derived, _) = try await unwrapUserKey(
                password: password,
                kdfSalt: kdfSalt,
                kdfConfig: kdfConfig,
                protectedUserKey: protectedUserKey,
                maximumMemoryKiB: maximumMemoryKiB,
                computeAuthHash: false
            )
            defer { derived.erase() }
            return derived == expectedUserKey
        } catch CryptoError.macMismatch, CryptoError.decryptionFailed, CryptoError.invalidKeyLength {
            return false
        }
    }

    // MARK: - Cipher Key Resolution

    public static func resolveCipherKey(
        encCipherKey: EncString?,
        userKey: SymmetricCryptoKey
    ) throws -> (key: SymmetricCryptoKey, ownsKey: Bool) {
        guard let enc = encCipherKey else {
            return (userKey, false)
        }
        let unwrapped = try SymmetricCrypto.decryptToSecretBox(enc, using: userKey)
        return (try SymmetricCryptoKey(combined: unwrapped), true)
    }

    // MARK: - Single-Pass Zero-Secret VaultItemIndex Builder

    public static func buildItemIndex(
        from cipher: CipherResponse,
        using userKey: SymmetricCryptoKey,
        missingKeyStrategy: MissingKeyStrategy = .placeholder()
    ) throws -> VaultItemIndex? {
        guard cipher.organizationId == nil else { return nil }

        let resolved: (key: SymmetricCryptoKey, ownsKey: Bool)
        do {
            resolved = try resolveCipherKey(encCipherKey: cipher.key, userKey: userKey)
        } catch {
            switch missingKeyStrategy {
            case .skip: return nil
            case .fail: throw error
            case .placeholder(let name):
                return VaultItemIndex(
                    id: cipher.id,
                    type: cipher.type,
                    name: name,
                    folderID: cipher.folderId,
                    favorite: cipher.favorite,
                    reprompt: cipher.reprompt,
                    hasAttachments: !(cipher.attachments ?? []).isEmpty,
                    revisionDate: cipher.revisionDate,
                    creationDate: cipher.creationDate,
                    deletedDate: cipher.deletedDate,
                    archivedDate: cipher.archivedDate
                )
            }
        }
        let key = resolved.key
        defer { if resolved.ownsKey { key.erase() } }

        var searchTerms: [String] = []
        var seenTerms = Set<String>()
        func addTerm(_ raw: String?) {
            guard let t = nonEmpty(raw) else { return }
            let low = t.lowercased()
            if seenTerms.insert(low).inserted { searchTerms.append(low) }
        }

        let name = nonEmpty(try? SymmetricCrypto.decryptString(cipher.name, using: key)) ?? "Untitled"
        addTerm(name)

        var subtitle: String?
        var username: String?
        var indexedURIs: [IndexedURI] = []
        var domains: [String] = []
        var seenDomains = Set<String>()
        var hasPassword = false
        var hasTOTP = false
        var hasValidTOTP = false
        var indexedPasskeys: [IndexedPasskey] = []

        switch cipher.type {
        case .login:
            if let login = cipher.login {
                username = nonEmpty(try? decryptOptional(login.username, using: key))
                addTerm(username)

                if let encPass = login.password {
                    hasPassword = (try? hasNonEmptySecretBytes(encPass, using: key)) ?? false
                }
                if let encTOTP = login.totp {
                    let check = (try? validateTOTPSecretBytes(encTOTP, using: key)) ?? (nonEmpty: false, valid: false)
                    hasTOTP = check.nonEmpty
                    hasValidTOTP = check.valid
                }

                for uriModel in login.uris ?? [] {
                    guard let rawURI = nonEmpty(try? decryptOptional(uriModel.uri, using: key)),
                          isValidURIChecksum(uriModel, decryptedURI: rawURI, usesPerItemKey: resolved.ownsKey, using: key) else {
                        continue
                    }
                    let norm = DomainNormalizer.normalizeURI(rawURI)
                    indexedURIs.append(
                        IndexedURI(
                            rawURI: rawURI,
                            host: norm?.host,
                            registrableDomain: norm?.registrableDomain,
                            matchType: uriModel.match
                        )
                    )
                    addTerm(rawURI)
                    if let host = norm?.host {
                        addTerm(host)
                        if seenDomains.insert(host).inserted { domains.append(host) }
                    }
                }

                for pk in login.fido2Credentials ?? [] {
                    guard let rawRP = try? decryptOptional(pk.rpID, using: key),
                          let normalizedRP = DomainNormalizer.normalizeRPID(rawRP),
                          let rawCredID = try? decryptOptional(pk.credentialID, using: key),
                          let credBytes = CredentialIDCodec.decode(rawCredID),
                          !credBytes.isEmpty else {
                        continue
                    }
                    let rpName = nonEmpty(try? decryptOptional(pk.rpName, using: key))
                    let userHandle = nonEmpty(try? decryptOptional(pk.userHandle, using: key))
                    let userName = nonEmpty(try? decryptOptional(pk.userName, using: key))
                    let userDisplayName = nonEmpty(try? decryptOptional(pk.userDisplayName, using: key))
                    let disc = (try? decryptOptional(pk.discoverable, using: key))?.lowercased() ?? "true"
                    // Avoid expensive ASN.1/CryptoKit DER key parsing during bulk indexing;
                    // verify non-empty Base64/Base64URL key material here and parse DER on assertion.
                    let validKey = pk.keyValue.flatMap { try? hasNonEmptyKeyMaterial($0, using: key) } ?? false

                    indexedPasskeys.append(
                        IndexedPasskey(
                            credentialID: credBytes,
                            rawCredentialID: rawCredID,
                            rpID: normalizedRP,
                            rpName: rpName,
                            userHandle: userHandle,
                            userName: userName,
                            userDisplayName: userDisplayName,
                            isDiscoverable: disc != "false",
                            hasValidPrivateKey: validKey
                        )
                    )
                    addTerm(normalizedRP)
                    addTerm(rpName)
                    addTerm(userName)
                    addTerm(userDisplayName)
                    if seenDomains.insert(normalizedRP).inserted { domains.append(normalizedRP) }
                }

                subtitle = username ?? domains.first
            }

        case .card:
            if let card = cipher.card {
                let brand = nonEmpty(try? decryptOptional(card.brand, using: key))
                let holder = nonEmpty(try? decryptOptional(card.cardholderName, using: key))
                let last4: String? = card.number.flatMap { try? decryptCardLastFourDigits($0, using: key) }
                let primaryParts = [brand, last4.map { "•••• \($0)" }].compactMap { $0 }
                subtitle = primaryParts.isEmpty ? holder : primaryParts.joined(separator: " ")
                addTerm(brand)
                addTerm(holder)
                addTerm(last4)
            }

        case .identity:
            if let id = cipher.identity {
                let first = nonEmpty(try? decryptOptional(id.firstName, using: key))
                let mid = nonEmpty(try? decryptOptional(id.middleName, using: key))
                let last = nonEmpty(try? decryptOptional(id.lastName, using: key))
                let email = nonEmpty(try? decryptOptional(id.email, using: key))
                let company = nonEmpty(try? decryptOptional(id.company, using: key))
                let idUser = nonEmpty(try? decryptOptional(id.username, using: key))
                let city = nonEmpty(try? decryptOptional(id.city, using: key))
                let fullName = [first, mid, last].compactMap { $0 }.joined(separator: " ")
                subtitle = nonEmpty(fullName) ?? email ?? company
                addTerm(fullName)
                addTerm(email)
                addTerm(idUser)
                addTerm(company)
                addTerm(city)
            }

        case .secureNote:
            subtitle = nil

        case .sshKey:
            if let ssh = cipher.sshKey {
                let fp = nonEmpty(try? decryptOptional(ssh.keyFingerprint, using: key))
                addTerm(fp)
                var parsedAlgorithm: String?
                if let pub = nonEmpty(try? decryptOptional(ssh.publicKey, using: key)) {
                    let parts = pub.split(whereSeparator: \.isWhitespace)
                    if let keyTypeToken = parts.first {
                        let lower = keyTypeToken.lowercased()
                        if lower.contains("ed25519") { parsedAlgorithm = "ed25519" }
                        else if lower.contains("rsa") { parsedAlgorithm = "rsa" }
                        else if lower.contains("ecdsa") { parsedAlgorithm = "ecdsa" }
                        else { parsedAlgorithm = String(keyTypeToken) }
                        addTerm(parsedAlgorithm)
                    }
                    if parts.count >= 3 {
                        addTerm(parts.dropFirst(2).joined(separator: " "))
                    }
                }
                subtitle = parsedAlgorithm ?? fp
            }
        }

        for field in cipher.fields ?? [] {
            addTerm(try? decryptOptional(field.name, using: key))
            if field.type != .hidden {
                addTerm(try? decryptOptional(field.value, using: key))
            }
        }

        return VaultItemIndex(
            id: cipher.id,
            type: cipher.type,
            name: name,
            subtitle: subtitle,
            folderID: cipher.folderId,
            favorite: cipher.favorite,
            reprompt: cipher.reprompt,
            username: username,
            uris: indexedURIs,
            domains: domains,
            hasPassword: hasPassword,
            hasTOTP: hasTOTP,
            hasValidTOTP: hasValidTOTP,
            passkeys: indexedPasskeys,
            hasAttachments: !(cipher.attachments ?? []).isEmpty,
            searchTerms: searchTerms,
            revisionDate: cipher.revisionDate,
            creationDate: cipher.creationDate,
            deletedDate: cipher.deletedDate,
            archivedDate: cipher.archivedDate
        )
    }

    public static func buildItemIndices(
        from ciphers: [CipherResponse],
        using userKey: SymmetricCryptoKey
    ) throws -> [VaultItemIndex] {
        var result: [VaultItemIndex] = []
        result.reserveCapacity(ciphers.count)
        for cipher in ciphers where cipher.organizationId == nil {
            if let item = try buildItemIndex(from: cipher, using: userKey) {
                result.append(item)
            }
        }
        return result
    }

    /// Runs bulk item indexing off Swift's cooperative thread pool using per-worker isolated key
    /// copies across available CPU cores for larger vaults (zero shared `SecretBox` lock contention).
    public static func buildItemIndicesOffloaded(
        from ciphers: [CipherResponse],
        using userKey: SymmetricCryptoKey
    ) async throws -> [VaultItemIndex] {
        guard !ciphers.isEmpty else { return [] }
        let keyCopy = userKey.isolatedCopy()
        return try await offloadBlocking {
            defer { keyCopy.erase() }
            let coreCount = max(1, ProcessInfo.processInfo.activeProcessorCount)
            if ciphers.count < 64 || coreCount == 1 {
                return try buildItemIndices(from: ciphers, using: keyCopy)
            }
            let workerCount = min(coreCount, (ciphers.count + 31) / 32)
            let chunkSize = (ciphers.count + workerCount - 1) / workerCount
            let chunks = Mutex<[Result<[VaultItemIndex], Error>?]>(
                Array(repeating: nil, count: workerCount)
            )
            DispatchQueue.concurrentPerform(iterations: workerCount) { workerIndex in
                let start = workerIndex * chunkSize
                let end = min(ciphers.count, start + chunkSize)
                guard start < end else { return }
                let workerKey = keyCopy.isolatedCopy()
                defer { workerKey.erase() }
                let outcome: Result<[VaultItemIndex], Error>
                do {
                    var local: [VaultItemIndex] = []
                    local.reserveCapacity(end - start)
                    for i in start..<end {
                        let cipher = ciphers[i]
                        guard cipher.organizationId == nil else { continue }
                        if let item = try buildItemIndex(from: cipher, using: workerKey) {
                            local.append(item)
                        }
                    }
                    outcome = .success(local)
                } catch {
                    outcome = .failure(error)
                }
                chunks.withLock { $0[workerIndex] = outcome }
            }

            let finished = chunks.withLock { $0 }
            var combined: [VaultItemIndex] = []
            combined.reserveCapacity(ciphers.count)
            for slot in finished {
                guard let slot else { continue }
                switch slot {
                case .success(let partial): combined.append(contentsOf: partial)
                case .failure(let error): throw error
                }
            }
            return combined
        }
    }

    // MARK: - Full Cipher Decrypt & Encrypt

    public static func decryptCipher(
        _ cipher: CipherResponse,
        using userKey: SymmetricCryptoKey
    ) throws -> PlaintextCipher {
        let resolved = try resolveCipherKey(encCipherKey: cipher.key, userKey: userKey)
        let key = resolved.key
        defer { if resolved.ownsKey { key.erase() } }

        let dec: (EncString?) throws -> String? = { try decryptOptional($0, using: key) }

        let name = try SymmetricCrypto.decryptString(cipher.name, using: key)
        let notes = try dec(cipher.notes)

        let body: CipherBody
        switch cipher.type {
        case .login:
            let l = cipher.login
            let uris: [PlaintextUri] = try (l?.uris ?? []).compactMap { u in
                guard let uri = try dec(u.uri),
                      isValidURIChecksum(u, decryptedURI: uri, usesPerItemKey: resolved.ownsKey, using: key) else {
                    return nil
                }
                return PlaintextUri(uri: uri, match: u.match)
            }
            let passkeys: [PlaintextPasskey] = try (l?.fido2Credentials ?? []).map { try $0.mapFields(dec) }
            body = .login(PlaintextLogin(
                username: try dec(l?.username),
                password: try dec(l?.password),
                totp: try dec(l?.totp),
                uris: uris,
                passkeys: passkeys,
                passwordRevisionDate: l?.passwordRevisionDate
            ))

        case .secureNote:
            body = .secureNote(PlaintextSecureNote(type: cipher.secureNote?.type ?? .generic))

        case .card:
            body = .card(try (cipher.card ?? CardModel()).mapFields(dec))

        case .identity:
            body = .identity(try (cipher.identity ?? IdentityModel()).mapFields(dec))

        case .sshKey:
            body = .sshKey(try (cipher.sshKey ?? SshKeyModel()).mapFields(dec))
        }

        let fields: [PlaintextField] = try (cipher.fields ?? []).map { try $0.mapFields(dec) }
        let attachments: [PlaintextAttachment] = try (cipher.attachments ?? []).compactMap { a in
            guard let attID = a.id else { return nil }
            return PlaintextAttachment(
                id: attID,
                fileName: try dec(a.fileName) ?? "attachment",
                size: a.size,
                sizeName: a.sizeName,
                url: a.url
            )
        }
        let history: [PlaintextPasswordHistory] = try (cipher.passwordHistory ?? []).map {
            try $0.mapField { try SymmetricCrypto.decryptString($0, using: key) }
        }

        return PlaintextCipher(
            id: cipher.id,
            body: body,
            name: name,
            notes: notes,
            folderID: cipher.folderId,
            favorite: cipher.favorite,
            reprompt: cipher.reprompt,
            usesPerItemKey: resolved.ownsKey,
            fields: fields,
            attachments: attachments,
            passwordHistory: history,
            revision: cipher.revision,
            creationDate: cipher.creationDate,
            deletedDate: cipher.deletedDate,
            archivedDate: cipher.archivedDate
        )
    }

    private static func isValidURIChecksum(
        _ uriModel: LoginUriModel,
        decryptedURI: String,
        usesPerItemKey: Bool,
        using key: SymmetricCryptoKey
    ) -> Bool {
        guard let encChecksum = uriModel.uriChecksum else {
            // Modern items using a per-item key must carry a valid URI checksum so a malicious server
            // cannot strip checksums or swap an encrypted password into a plaintext URI field.
            return !usesPerItemKey
        }
        guard let decryptedChecksum = try? SymmetricCrypto.decryptString(encChecksum, using: key) else {
            return false
        }
        let expected = LoginURIChecksum.encoded(decryptedURI)
        let actualBytes = Data(decryptedChecksum.utf8)
        let expectedBytes = Data(expected.utf8)
        return actualBytes.withUnsafeBytes { lhs in
            expectedBytes.withUnsafeBytes { rhs in
                SecureBytes.constantTimeEqual(lhs, rhs)
            }
        }
    }

    public static func decryptLoginTOTP(
        _ cipher: CipherResponse,
        using userKey: SymmetricCryptoKey
    ) throws -> String? {
        guard cipher.type == .login, let encTOTP = cipher.login?.totp else { return nil }
        let resolved = try resolveCipherKey(encCipherKey: cipher.key, userKey: userKey)
        defer { if resolved.ownsKey { resolved.key.erase() } }
        return nonEmpty(try SymmetricCrypto.decryptString(encTOTP, using: resolved.key))
    }

    public static func encryptCipher(
        _ plaintext: PlaintextCipher,
        existingCipherKey: EncString? = nil,
        lastKnownRevision: RevisionTimestamp? = nil,
        using userKey: SymmetricCryptoKey
    ) throws -> CipherRequest {
        let key: SymmetricCryptoKey
        let ownsKey: Bool
        let wrappedKey: EncString?

        if let existingKey = existingCipherKey {
            let resolved = try resolveCipherKey(encCipherKey: existingKey, userKey: userKey)
            key = resolved.key
            ownsKey = resolved.ownsKey
            wrappedKey = existingKey
        } else if plaintext.id == nil && plaintext.attachments.isEmpty && plaintext.usesPerItemKey {
            let fresh = try SymmetricCryptoKey.random()
            let wrapped = try fresh.withLiveCombinedBytes { bytes in
                try SymmetricCrypto.encrypt(bytes, using: userKey)
            }
            key = fresh
            ownsKey = true
            wrappedKey = wrapped
        } else {
            key = userKey
            ownsKey = false
            wrappedKey = nil
        }
        defer { if ownsKey { key.erase() } }

        let enc: (String?) throws -> EncString? = { try encryptOptional($0, using: key) }

        let encName = try SymmetricCrypto.encrypt(plaintext.name, using: key)
        let encNotes = try enc(plaintext.notes)

        var encLogin: LoginModel?
        var encSecureNote: SecureNoteModel?
        var encCard: CardModel?
        var encIdentity: IdentityModel?
        var encSshKey: SshKeyModel?

        switch plaintext.body {
        case .login(let l):
            let uris: [LoginUriModel]? = try l.uris.isEmpty ? nil : l.uris.map { u in
                let encURI = try SymmetricCrypto.encrypt(u.uri, using: key)
                let encChecksum = try SymmetricCrypto.encrypt(LoginURIChecksum.encoded(u.uri), using: key)
                return LoginUriModel(uri: encURI, match: u.match, uriChecksum: encChecksum)
            }
            let fido2: [Fido2CredentialModel]? = try l.passkeys.isEmpty ? nil : l.passkeys.map { try $0.mapFields(enc) }
            encLogin = LoginModel(
                username: try enc(l.username),
                password: try enc(l.password),
                totp: try enc(l.totp),
                uris: uris,
                fido2Credentials: fido2,
                passwordRevisionDate: l.passwordRevisionDate
            )

        case .secureNote(let n):
            encSecureNote = SecureNoteModel(type: n.type)

        case .card(let c):
            encCard = try c.mapFields(enc)

        case .identity(let id):
            encIdentity = try id.mapFields(enc)

        case .sshKey(let s):
            encSshKey = try s.mapFields(enc)
        }

        let encFields: [FieldModel]? = try plaintext.fields.isEmpty ? nil : plaintext.fields.map { try $0.mapFields(enc) }
        let encHistory: [PasswordHistoryModel]? = try plaintext.passwordHistory.isEmpty ? nil : plaintext.passwordHistory.map {
            try $0.mapField { try SymmetricCrypto.encrypt($0, using: key) }
        }

        return CipherRequest(
            type: plaintext.type,
            name: encName,
            notes: encNotes,
            folderId: plaintext.folderID,
            favorite: plaintext.favorite,
            reprompt: plaintext.reprompt,
            key: wrappedKey,
            login: encLogin,
            card: encCard,
            identity: encIdentity,
            secureNote: encSecureNote,
            sshKey: encSshKey,
            fields: encFields,
            passwordHistory: encHistory,
            lastKnownRevision: lastKnownRevision ?? plaintext.revision
        )
    }

    // MARK: - SSH Keys, Folders & Attachments

    /// Decrypts ONLY the item name and SSH public key without touching `sshKey.privateKey`.
    public static func decryptSSHPublicKeyAndName(
        _ cipher: CipherResponse,
        using userKey: SymmetricCryptoKey
    ) throws -> (name: String, publicKey: String)? {
        guard cipher.type == .sshKey, let pubEnc = cipher.sshKey?.publicKey else { return nil }
        let resolved = try resolveCipherKey(encCipherKey: cipher.key, userKey: userKey)
        defer { if resolved.ownsKey { resolved.key.erase() } }
        guard let pubKey = try decryptOptional(pubEnc, using: resolved.key), !pubKey.isEmpty else {
            return nil
        }
        let name = (try? SymmetricCrypto.decryptString(cipher.name, using: resolved.key))?.trimmingCharacters(in: .whitespacesAndNewlines)
        return (name?.isEmpty == false ? name! : "SSH Key", pubKey)
    }

    /// Decrypts ONLY `sshKey.privateKey` directly into an erasable `SecretBox` (never materializing an ARC `String`).
    public static func decryptSSHPrivateKey(
        _ cipher: CipherResponse,
        using userKey: SymmetricCryptoKey
    ) throws -> SecretBox? {
        guard cipher.type == .sshKey, let privEnc = cipher.sshKey?.privateKey else { return nil }
        let resolved = try resolveCipherKey(encCipherKey: cipher.key, userKey: userKey)
        defer { if resolved.ownsKey { resolved.key.erase() } }
        let box = try SymmetricCrypto.decryptToSecretBox(privEnc, using: resolved.key)
        guard !box.isEmpty else {
            box.erase()
            return nil
        }
        return box
    }

    public static func decryptFolder(
        _ folder: FolderResponse,
        itemCount: Int = 0,
        using userKey: SymmetricCryptoKey
    ) -> FolderSummary {
        let name = (try? SymmetricCrypto.decryptString(folder.name, using: userKey)) ?? "[Unreadable Folder]"
        return FolderSummary(
            id: folder.id,
            name: name,
            itemCount: itemCount,
            revisionDate: folder.revisionDate
        )
    }

    public static func encryptFolderName(_ name: String, using userKey: SymmetricCryptoKey) throws -> FolderRequest {
        FolderRequest(name: try SymmetricCrypto.encrypt(name, using: userKey))
    }

    public static func prepareAttachmentUpload(
        fileName: String,
        encCipherKey: EncString?,
        using userKey: SymmetricCryptoKey
    ) throws -> PreparedAttachmentUpload {
        let resolved = try resolveCipherKey(encCipherKey: encCipherKey, userKey: userKey)
        defer { if resolved.ownsKey { resolved.key.erase() } }

        let contentKey = try SymmetricCryptoKey.random()
        let wrapped = try contentKey.withLiveCombinedBytes { bytes in
            try SymmetricCrypto.encrypt(bytes, using: resolved.key)
        }
        let encFileName = try SymmetricCrypto.encrypt(fileName, using: resolved.key)
        return PreparedAttachmentUpload(
            contentKey: contentKey,
            wrappedKey: wrapped,
            encryptedFileName: encFileName
        )
    }

    public static func resolveAttachmentDecryption(
        encAttachmentKey: EncString?,
        encFileName: EncString?,
        encCipherKey: EncString?,
        using userKey: SymmetricCryptoKey
    ) throws -> ResolvedAttachmentDecryption {
        let resolved = try resolveCipherKey(encCipherKey: encCipherKey, userKey: userKey)
        defer { if resolved.ownsKey { resolved.key.erase() } }

        let fileName = (try? decryptOptional(encFileName, using: resolved.key)) ?? "attachment"
        let contentKey: SymmetricCryptoKey
        if let enc = encAttachmentKey {
            let box = try SymmetricCrypto.decryptToSecretBox(enc, using: resolved.key)
            contentKey = try SymmetricCryptoKey(combined: box)
        } else {
            contentKey = resolved.key.isolatedCopy()
        }
        return ResolvedAttachmentDecryption(contentKey: contentKey, fileName: fileName)
    }

    // MARK: - Low-Level Helpers

    public static func decryptOptional(_ enc: EncString?, using key: SymmetricCryptoKey) throws -> String? {
        guard let enc else { return nil }
        return try SymmetricCrypto.decryptString(enc, using: key)
    }

    public static func encryptOptional(_ raw: String?, using key: SymmetricCryptoKey) throws -> EncString? {
        guard let raw, !raw.isEmpty else { return nil }
        return try SymmetricCrypto.encrypt(raw, using: key)
    }

    private static func hasNonEmptySecretBytes(_ enc: EncString, using key: SymmetricCryptoKey) throws -> Bool {
        var bytes = try SymmetricCrypto.decrypt(enc, using: key)
        defer { bytes.withUnsafeMutableBytes(SecureBytes.erase) }
        return bytes.contains { !isASCIIWhitespace($0) }
    }

    private static func validateTOTPSecretBytes(_ enc: EncString, using key: SymmetricCryptoKey) throws -> (nonEmpty: Bool, valid: Bool) {
        var bytes = try SymmetricCrypto.decrypt(enc, using: key)
        defer { bytes.withUnsafeMutableBytes(SecureBytes.erase) }
        let nonEmpty = bytes.contains { !isASCIIWhitespace($0) }
        guard nonEmpty else { return (false, false) }
        let valid = bytes.withUnsafeBytes { TOTP.isValidConfiguration(utf8Bytes: $0) }
        return (true, valid)
    }

    private static func decryptCardLastFourDigits(_ enc: EncString, using key: SymmetricCryptoKey) throws -> String? {
        var bytes = try SymmetricCrypto.decrypt(enc, using: key)
        defer { bytes.withUnsafeMutableBytes(SecureBytes.erase) }
        var lastFour: [UInt8] = []
        for byte in bytes.reversed() where byte >= UInt8(ascii: "0") && byte <= UInt8(ascii: "9") {
            lastFour.append(byte)
            if lastFour.count == 4 { break }
        }
        guard lastFour.count == 4 else { return nil }
        lastFour.reverse()
        return String(decoding: lastFour, as: UTF8.self)
    }

    /// Lightweight check that passkey `keyValue` decrypts to non-empty Base64/Base64URL bytes
    /// without paying full PKCS#8 ASN.1 + CryptoKit key instantiation during bulk indexing.
    private static func hasNonEmptyKeyMaterial(_ enc: EncString, using key: SymmetricCryptoKey) throws -> Bool {
        var bytes = try SymmetricCrypto.decrypt(enc, using: key)
        defer { bytes.withUnsafeMutableBytes(SecureBytes.erase) }
        var start = bytes.startIndex
        var end = bytes.endIndex
        while start < end && isASCIIWhitespace(bytes[start]) { start += 1 }
        while end > start && isASCIIWhitespace(bytes[end - 1]) { end -= 1 }
        guard end - start >= 16 else { return false }
        for b in bytes[start..<end] {
            let valid = (b >= 0x41 && b <= 0x5A) // A-Z
                || (b >= 0x61 && b <= 0x7A) // a-z
                || (b >= 0x30 && b <= 0x39) // 0-9
                || b == 0x2B || b == 0x2F || b == 0x3D // + / =
                || b == 0x2D || b == 0x5F // - _
            if !valid { return false }
        }
        return true
    }

    private static func isASCIIWhitespace(_ byte: UInt8) -> Bool {
        byte == 0x20 || byte == 0x09 || byte == 0x0A || byte == 0x0D
    }

    private static func nonEmpty(_ value: String?) -> String? {
        guard let t = value?.trimmingCharacters(in: .whitespacesAndNewlines), !t.isEmpty else { return nil }
        return t
    }
}
