import CryptoKit
import Foundation
import Synchronization
import VaultBase

// MARK: - Bounded Compute Offload Pool

/// Lightweight bounded worker pool keeping CPU-intensive KDF (Argon2id/PBKDF2), large JSON
/// decoding, and streaming attachment file crypto off Swift's cooperative thread pool.
public final class ComputePool: Sendable {
    public static let shared = ComputePool()

    public final class CancellationContext: Sendable {
        private let flag = Mutex<Bool>(false)
        init() {}
        public var isCancelled: Bool { flag.withLock { $0 } }
        func cancel() { flag.withLock { $0 = true } }
        public func checkCancellation() throws {
            if isCancelled { throw CancellationError() }
        }
    }

    private let queue: DispatchQueue
    private let semaphore: DispatchSemaphore

    public init(maxConcurrentTasks: Int = max(2, min(4, ProcessInfo.processInfo.activeProcessorCount))) {
        self.queue = DispatchQueue(
            label: "dev.moooyo.openvault.compute",
            qos: .userInitiated,
            attributes: .concurrent
        )
        self.semaphore = DispatchSemaphore(value: max(1, maxConcurrentTasks))
    }

    public func run<T: Sendable>(
        _ work: @escaping @Sendable (CancellationContext) throws -> T
    ) async throws -> T {
        try Task.checkCancellation()
        let context = CancellationContext()
        let sem = self.semaphore
        let q = self.queue

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                q.async {
                    sem.wait()
                    defer { sem.signal() }
                    do {
                        try context.checkCancellation()
                        let value = try work(context)
                        continuation.resume(returning: value)
                    } catch {
                        continuation.resume(throwing: error)
                    }
                }
            }
        } onCancel: {
            context.cancel()
        }
    }

    public func run<T: Sendable>(
        _ work: @escaping @Sendable () throws -> T
    ) async throws -> T {
        try await run { _ in try work() }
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
        maximumMemoryKiB: Int = KDF.defaultMaximumMemoryKiB
    ) async throws -> (userKey: SymmetricCryptoKey, masterPasswordHash: String) {
        let encUserKey = try EncString(parsing: protectedUserKey)
        guard encUserKey.type == .aesCbc256_HmacSha256_B64 else {
            throw CryptoError.unsupportedEncStringType(encUserKey.type.rawValue)
        }

        return try await ComputePool.shared.run { ctx in
            try ctx.checkCancellation()
            let masterKey = try KDF.deriveMasterKey(
                password: password,
                email: kdfSalt,
                parameters: kdfConfig,
                maximumMemoryKiB: maximumMemoryKiB
            )
            defer { masterKey.erase() }

            try ctx.checkCancellation()
            let stretched = try KeyStretch.stretchMasterKey(masterKey)
            defer { stretched.erase() }

            let userKeyBox = try SymmetricCrypto.decryptToSecretBox(encUserKey, using: stretched)
            let userKey = try SymmetricCryptoKey(combined: userKeyBox)
            let authHash = try KDF.masterPasswordHash(masterKey: masterKey, password: password)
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
                maximumMemoryKiB: maximumMemoryKiB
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
        guard enc.type == .aesCbc256_HmacSha256_B64 else {
            throw CryptoError.unsupportedEncStringType(enc.type.rawValue)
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

        let name = nonEmpty(try? decryptString(cipher.name, using: key)) ?? "Untitled"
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
                    guard let rawURI = nonEmpty(try? decryptOptional(uriModel.uri, using: key)) else { continue }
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
                    guard let rawRP = try? decryptOptional(pk.rpId, using: key),
                          let normalizedRP = DomainNormalizer.normalizeRPID(rawRP),
                          let rawCredID = try? decryptOptional(pk.credentialId, using: key),
                          let credBytes = CredentialIDCodec.decode(rawCredID),
                          !credBytes.isEmpty else {
                        continue
                    }
                    let rpName = nonEmpty(try? decryptOptional(pk.rpName, using: key))
                    let userHandle = nonEmpty(try? decryptOptional(pk.userHandle, using: key))
                    let userName = nonEmpty(try? decryptOptional(pk.userName, using: key))
                    let userDisplayName = nonEmpty(try? decryptOptional(pk.userDisplayName, using: key))
                    let disc = (try? decryptOptional(pk.discoverable, using: key))?.lowercased() ?? "true"
                    let validKey = pk.keyValue.flatMap { try? isValidPKCS8KeyBytes($0, using: key) } ?? false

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
                let parts = [brand, last4.map { "•••• \($0)" }, holder].compactMap { $0 }
                subtitle = parts.isEmpty ? nil : parts.joined(separator: " · ")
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
                subtitle = fp
                addTerm(fp)
                if let pub = nonEmpty(try? decryptOptional(ssh.publicKey, using: key)) {
                    let parts = pub.split(whereSeparator: \.isWhitespace)
                    if parts.count >= 3 {
                        addTerm(parts.dropFirst(2).joined(separator: " "))
                    }
                }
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

    // MARK: - Full Cipher Decrypt & Encrypt

    public static func decryptCipher(
        _ cipher: CipherResponse,
        using userKey: SymmetricCryptoKey
    ) throws -> PlaintextCipher {
        let resolved = try resolveCipherKey(encCipherKey: cipher.key, userKey: userKey)
        let key = resolved.key
        defer { if resolved.ownsKey { key.erase() } }

        let name = try decryptString(cipher.name, using: key)
        let notes = try decryptOptional(cipher.notes, using: key)

        let body: CipherBody
        switch cipher.type {
        case .login:
            let l = cipher.login
            let uris: [PlaintextUri] = try (l?.uris ?? []).compactMap { u in
                guard let dec = try decryptOptional(u.uri, using: key) else { return nil }
                return PlaintextUri(uri: dec, match: u.match)
            }
            let passkeys: [PlaintextPasskey] = try (l?.fido2Credentials ?? []).map { pk in
                PlaintextPasskey(
                    credentialID: try decryptOptional(pk.credentialId, using: key),
                    keyType: try decryptOptional(pk.keyType, using: key),
                    keyAlgorithm: try decryptOptional(pk.keyAlgorithm, using: key),
                    keyCurve: try decryptOptional(pk.keyCurve, using: key),
                    keyValue: try decryptOptional(pk.keyValue, using: key),
                    rpID: try decryptOptional(pk.rpId, using: key),
                    rpName: try decryptOptional(pk.rpName, using: key),
                    userHandle: try decryptOptional(pk.userHandle, using: key),
                    userName: try decryptOptional(pk.userName, using: key),
                    userDisplayName: try decryptOptional(pk.userDisplayName, using: key),
                    counter: try decryptOptional(pk.counter, using: key),
                    discoverable: try decryptOptional(pk.discoverable, using: key),
                    creationDate: pk.creationDate
                )
            }
            body = .login(PlaintextLogin(
                username: try decryptOptional(l?.username, using: key),
                password: try decryptOptional(l?.password, using: key),
                totp: try decryptOptional(l?.totp, using: key),
                uris: uris,
                passkeys: passkeys,
                passwordRevisionDate: l?.passwordRevisionDate
            ))

        case .secureNote:
            body = .secureNote(PlaintextSecureNote(type: cipher.secureNote?.type ?? .generic))

        case .card:
            let c = cipher.card
            body = .card(PlaintextCard(
                cardholderName: try decryptOptional(c?.cardholderName, using: key),
                brand: try decryptOptional(c?.brand, using: key),
                number: try decryptOptional(c?.number, using: key),
                expMonth: try decryptOptional(c?.expMonth, using: key),
                expYear: try decryptOptional(c?.expYear, using: key),
                code: try decryptOptional(c?.code, using: key)
            ))

        case .identity:
            let id = cipher.identity
            body = .identity(PlaintextIdentity(
                title: try decryptOptional(id?.title, using: key),
                firstName: try decryptOptional(id?.firstName, using: key),
                middleName: try decryptOptional(id?.middleName, using: key),
                lastName: try decryptOptional(id?.lastName, using: key),
                address1: try decryptOptional(id?.address1, using: key),
                address2: try decryptOptional(id?.address2, using: key),
                address3: try decryptOptional(id?.address3, using: key),
                city: try decryptOptional(id?.city, using: key),
                state: try decryptOptional(id?.state, using: key),
                postalCode: try decryptOptional(id?.postalCode, using: key),
                country: try decryptOptional(id?.country, using: key),
                company: try decryptOptional(id?.company, using: key),
                email: try decryptOptional(id?.email, using: key),
                phone: try decryptOptional(id?.phone, using: key),
                ssn: try decryptOptional(id?.ssn, using: key),
                username: try decryptOptional(id?.username, using: key),
                passportNumber: try decryptOptional(id?.passportNumber, using: key),
                licenseNumber: try decryptOptional(id?.licenseNumber, using: key)
            ))

        case .sshKey:
            let s = cipher.sshKey
            body = .sshKey(PlaintextSshKey(
                privateKey: try decryptOptional(s?.privateKey, using: key),
                publicKey: try decryptOptional(s?.publicKey, using: key),
                keyFingerprint: try decryptOptional(s?.keyFingerprint, using: key)
            ))
        }

        let fields: [PlaintextField] = try (cipher.fields ?? []).map { f in
            PlaintextField(
                type: f.type,
                name: try decryptOptional(f.name, using: key),
                value: try decryptOptional(f.value, using: key),
                linkedID: f.linkedId
            )
        }

        let attachments: [PlaintextAttachment] = try (cipher.attachments ?? []).compactMap { a in
            guard let attID = a.id else { return nil }
            return PlaintextAttachment(
                id: attID,
                fileName: try decryptOptional(a.fileName, using: key) ?? "attachment",
                size: a.size,
                sizeName: a.sizeName,
                url: a.url
            )
        }

        let history: [PlaintextPasswordHistory] = try (cipher.passwordHistory ?? []).map { h in
            PlaintextPasswordHistory(
                password: try decryptString(h.password, using: key),
                lastUsedDate: h.lastUsedDate
            )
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

    public static func decryptLoginTOTP(
        _ cipher: CipherResponse,
        using userKey: SymmetricCryptoKey
    ) throws -> String? {
        guard cipher.type == .login, let encTOTP = cipher.login?.totp else { return nil }
        let resolved = try resolveCipherKey(encCipherKey: cipher.key, userKey: userKey)
        defer { if resolved.ownsKey { resolved.key.erase() } }
        return nonEmpty(try decryptString(encTOTP, using: resolved.key))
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
            let wrapped = try fresh.withLiveCombinedSpan { span in
                try SymmetricCrypto.encrypt(span, using: userKey)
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

        let encName = try SymmetricCrypto.encrypt(plaintext.name, using: key)
        let encNotes = try encryptOptional(plaintext.notes, using: key)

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
            let fido2: [Fido2CredentialModel]? = try l.passkeys.isEmpty ? nil : l.passkeys.map { pk in
                Fido2CredentialModel(
                    credentialId: try encryptOptional(pk.credentialID, using: key),
                    keyType: try encryptOptional(pk.keyType, using: key),
                    keyAlgorithm: try encryptOptional(pk.keyAlgorithm, using: key),
                    keyCurve: try encryptOptional(pk.keyCurve, using: key),
                    keyValue: try encryptOptional(pk.keyValue, using: key),
                    rpId: try encryptOptional(pk.rpID, using: key),
                    rpName: try encryptOptional(pk.rpName, using: key),
                    userHandle: try encryptOptional(pk.userHandle, using: key),
                    userName: try encryptOptional(pk.userName, using: key),
                    userDisplayName: try encryptOptional(pk.userDisplayName, using: key),
                    counter: try encryptOptional(pk.counter, using: key),
                    discoverable: try encryptOptional(pk.discoverable, using: key),
                    creationDate: pk.creationDate
                )
            }
            encLogin = LoginModel(
                username: try encryptOptional(l.username, using: key),
                password: try encryptOptional(l.password, using: key),
                totp: try encryptOptional(l.totp, using: key),
                uris: uris,
                fido2Credentials: fido2,
                passwordRevisionDate: l.passwordRevisionDate
            )

        case .secureNote(let n):
            encSecureNote = SecureNoteModel(type: n.type)

        case .card(let c):
            encCard = CardModel(
                cardholderName: try encryptOptional(c.cardholderName, using: key),
                brand: try encryptOptional(c.brand, using: key),
                number: try encryptOptional(c.number, using: key),
                expMonth: try encryptOptional(c.expMonth, using: key),
                expYear: try encryptOptional(c.expYear, using: key),
                code: try encryptOptional(c.code, using: key)
            )

        case .identity(let id):
            encIdentity = IdentityModel(
                title: try encryptOptional(id.title, using: key),
                firstName: try encryptOptional(id.firstName, using: key),
                middleName: try encryptOptional(id.middleName, using: key),
                lastName: try encryptOptional(id.lastName, using: key),
                address1: try encryptOptional(id.address1, using: key),
                address2: try encryptOptional(id.address2, using: key),
                address3: try encryptOptional(id.address3, using: key),
                city: try encryptOptional(id.city, using: key),
                state: try encryptOptional(id.state, using: key),
                postalCode: try encryptOptional(id.postalCode, using: key),
                country: try encryptOptional(id.country, using: key),
                company: try encryptOptional(id.company, using: key),
                email: try encryptOptional(id.email, using: key),
                phone: try encryptOptional(id.phone, using: key),
                ssn: try encryptOptional(id.ssn, using: key),
                username: try encryptOptional(id.username, using: key),
                passportNumber: try encryptOptional(id.passportNumber, using: key),
                licenseNumber: try encryptOptional(id.licenseNumber, using: key)
            )

        case .sshKey(let s):
            encSshKey = SshKeyModel(
                privateKey: try encryptOptional(s.privateKey, using: key),
                publicKey: try encryptOptional(s.publicKey, using: key),
                keyFingerprint: try encryptOptional(s.keyFingerprint, using: key)
            )
        }

        let encFields: [FieldModel]? = try plaintext.fields.isEmpty ? nil : plaintext.fields.map { f in
            FieldModel(
                type: f.type,
                name: try encryptOptional(f.name, using: key),
                value: try encryptOptional(f.value, using: key),
                linkedId: f.linkedID
            )
        }

        let encHistory: [PasswordHistoryModel]? = try plaintext.passwordHistory.isEmpty ? nil : plaintext.passwordHistory.map { h in
            PasswordHistoryModel(
                password: try SymmetricCrypto.encrypt(h.password, using: key),
                lastUsedDate: h.lastUsedDate
            )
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

    public static func makeToggleFavoriteRequest(
        from cipher: CipherResponse,
        favorite: Bool
    ) -> CipherRequest {
        CipherRequest(
            type: cipher.type,
            name: cipher.name,
            notes: cipher.notes,
            folderId: cipher.folderId,
            favorite: favorite,
            reprompt: cipher.reprompt,
            key: cipher.key,
            login: cipher.login,
            card: cipher.card,
            identity: cipher.identity,
            secureNote: cipher.secureNote,
            sshKey: cipher.sshKey,
            fields: cipher.fields,
            passwordHistory: cipher.passwordHistory,
            lastKnownRevision: cipher.revision
        )
    }

    public static func makeMoveFolderRequest(
        from cipher: CipherResponse,
        folderId: String?
    ) -> CipherRequest {
        CipherRequest(
            type: cipher.type,
            name: cipher.name,
            notes: cipher.notes,
            folderId: folderId,
            favorite: cipher.favorite,
            reprompt: cipher.reprompt,
            key: cipher.key,
            login: cipher.login,
            card: cipher.card,
            identity: cipher.identity,
            secureNote: cipher.secureNote,
            sshKey: cipher.sshKey,
            fields: cipher.fields,
            passwordHistory: cipher.passwordHistory,
            lastKnownRevision: cipher.revision
        )
    }

    // MARK: - Folders & Attachments

    public static func decryptFolder(
        _ folder: FolderResponse,
        itemCount: Int = 0,
        using userKey: SymmetricCryptoKey
    ) -> FolderSummary {
        let name = (try? decryptString(folder.name, using: userKey)) ?? "[Unreadable Folder]"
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
        let wrapped = try contentKey.withLiveCombinedSpan { span in
            try SymmetricCrypto.encrypt(span, using: resolved.key)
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
            let copy = try resolved.key.withLiveCombinedSpan { SecretBox(copying: $0) }
            contentKey = try SymmetricCryptoKey(combined: copy)
        }
        return ResolvedAttachmentDecryption(contentKey: contentKey, fileName: fileName)
    }

    // MARK: - Low-Level Helpers

    public static func decryptString(_ enc: EncString, using key: SymmetricCryptoKey) throws -> String {
        guard enc.type == .aesCbc256_HmacSha256_B64 else {
            throw CryptoError.unsupportedEncStringType(enc.type.rawValue)
        }
        return try SymmetricCrypto.decryptString(enc, using: key)
    }

    public static func decryptOptional(_ enc: EncString?, using key: SymmetricCryptoKey) throws -> String? {
        guard let enc else { return nil }
        return try decryptString(enc, using: key)
    }

    public static func encryptOptional(_ raw: String?, using key: SymmetricCryptoKey) throws -> EncString? {
        guard let raw, !raw.isEmpty else { return nil }
        return try SymmetricCrypto.encrypt(raw, using: key)
    }

    private static func decryptData(_ enc: EncString, using key: SymmetricCryptoKey) throws -> Data {
        guard enc.type == .aesCbc256_HmacSha256_B64 else {
            throw CryptoError.unsupportedEncStringType(enc.type.rawValue)
        }
        return try SymmetricCrypto.decrypt(enc, using: key)
    }

    private static func hasNonEmptySecretBytes(_ enc: EncString, using key: SymmetricCryptoKey) throws -> Bool {
        var bytes = try decryptData(enc, using: key)
        defer { bytes.withUnsafeMutableBytes(SecureBytes.erase) }
        return bytes.contains { !isASCIIWhitespace($0) }
    }

    private static func validateTOTPSecretBytes(_ enc: EncString, using key: SymmetricCryptoKey) throws -> (nonEmpty: Bool, valid: Bool) {
        var bytes = try decryptData(enc, using: key)
        defer { bytes.withUnsafeMutableBytes(SecureBytes.erase) }
        let nonEmpty = bytes.contains { !isASCIIWhitespace($0) }
        guard nonEmpty else { return (false, false) }
        let valid = bytes.withUnsafeBytes { TOTP.isValidConfiguration(utf8Bytes: $0) }
        return (true, valid)
    }

    private static func decryptCardLastFourDigits(_ enc: EncString, using key: SymmetricCryptoKey) throws -> String? {
        var bytes = try decryptData(enc, using: key)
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

    private static func isValidPKCS8KeyBytes(_ enc: EncString, using key: SymmetricCryptoKey) throws -> Bool {
        var bytes = try decryptData(enc, using: key)
        defer { bytes.withUnsafeMutableBytes(SecureBytes.erase) }
        var start = bytes.startIndex
        var end = bytes.endIndex
        while start < end && isASCIIWhitespace(bytes[start]) { start += 1 }
        while end > start && isASCIIWhitespace(bytes[end - 1]) { end -= 1 }
        guard start < end else { return false }
        var trimmed = Array(bytes[start..<end])
        defer { trimmed.withUnsafeMutableBytes(SecureBytes.erase) }
        guard var der = Base64Codec.decodeURL(trimmed.span) ?? Base64Codec.decodeStandard(trimmed.span),
              !der.isEmpty else {
            return false
        }
        defer { der.withUnsafeMutableBytes(SecureBytes.erase) }
        return (try? CredentialKey(pkcs8Representation: der)) != nil
    }

    private static func isASCIIWhitespace(_ byte: UInt8) -> Bool {
        byte == 0x20 || byte == 0x09 || byte == 0x0A || byte == 0x0D
    }

    private static func nonEmpty(_ value: String?) -> String? {
        guard let t = value?.trimmingCharacters(in: .whitespacesAndNewlines), !t.isEmpty else { return nil }
        return t
    }
}
