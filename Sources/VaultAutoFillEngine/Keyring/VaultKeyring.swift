import Foundation
import VaultPrimitives

/// Single-account/key-hierarchy actor owning in-memory decrypted personal `UserKey` material,
/// lifecycle lock/unlock events, and cipher/folder/Send cryptography.
public actor VaultKeyring {
    public static let autoFillSnapshotHKDFInfo = "OpenVault.AutoFill.v1"

    package struct AccountKeyContext {
        package let userKey: SymmetricCryptoKey
        package var generation: UInt64

        func erase() {
            userKey.erase()
        }
    }

    private var contexts: [String: AccountKeyContext] = [:]
    /// Upper bound on Argon2id memory in KiB enforced by password-based `unlock(...)`.
    public nonisolated let maximumArgon2MemoryKiB: Int

    private var generationCounter: UInt64 = 0
    private var eventContinuations: [UUID: AsyncStream<VaultLockEvent>.Continuation] = [:]

    public init(maximumArgon2MemoryKiB: Int = KDF.defaultMaximumMemoryKiB) {
        self.maximumArgon2MemoryKiB = maximumArgon2MemoryKiB
    }

    deinit {
        for context in contexts.values {
            context.erase()
        }
        for continuation in eventContinuations.values {
            continuation.finish()
        }
    }

    // MARK: - Event Stream

    public func events() -> AsyncStream<VaultLockEvent> {
        let id = UUID()
        let (stream, continuation) = AsyncStream<VaultLockEvent>.makeStream()
        eventContinuations[id] = continuation
        continuation.onTermination = { [weak self] _ in
            Task { [weak self] in
                await self?.removeEventSubscriber(id: id)
            }
        }
        return stream
    }

    private func removeEventSubscriber(id: UUID) {
        eventContinuations.removeValue(forKey: id)
    }

    private func emit(_ event: VaultLockEvent) {
        for continuation in eventContinuations.values {
            continuation.yield(event)
        }
    }

    // MARK: - State Inspection

    public func isUnlocked(accountID: String) -> Bool {
        contexts[accountID] != nil
    }

    public func unlockedAccountIDs() -> [String] {
        Array(contexts.keys).sorted()
    }

    public func generation(for accountID: String) -> UInt64? {
        contexts[accountID]?.generation
    }

    // MARK: - Unlock / Lock Lifecycle

    /// Unlocks `accountID` using a master password and KDF parameters (PBKDF2-SHA256 or Argon2id).
    @discardableResult
    nonisolated public func unlock(
        accountID: String,
        password: String,
        email: String,
        parameters: KdfParameters,
        protectedUserKey: EncString,
        maximumArgon2MemoryKiB overrideMemoryCapKiB: Int? = nil
    ) async throws -> UInt64 {
        let effectiveCapKiB = min(
            maximumArgon2MemoryKiB,
            overrideMemoryCapKiB ?? maximumArgon2MemoryKiB
        )
        let userKey: SymmetricCryptoKey = try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    let masterKey: SecretBox
                    do {
                        masterKey = try KDF.deriveMasterKey(
                            password: password,
                            email: email,
                            parameters: parameters,
                            maximumMemoryKiB: effectiveCapKiB
                        )
                    } catch {
                        throw VaultKeyringError.unlockFailed
                    }

                    let stretchedKey = KeyStretch.stretchMasterKey(masterKey)
                    defer { stretchedKey.erase() }

                    var userKeyData: Data
                    do {
                        userKeyData = try SymmetricCrypto.decrypt(protectedUserKey, using: stretchedKey)
                    } catch let cryptoError as CryptoError {
                        switch cryptoError {
                        case .unsupportedEncStringType(let raw):
                            throw VaultKeyringError.unsupportedEncryptionType(raw)
                        default:
                            throw VaultKeyringError.unlockFailed
                        }
                    } catch {
                        throw VaultKeyringError.unlockFailed
                    }
                    defer { userKeyData.withUnsafeMutableBytes(SecureBytes.erase) }

                    guard userKeyData.count == 64 else {
                        throw VaultKeyringError.invalidUserKey
                    }
                    let derived: SymmetricCryptoKey
                    do {
                        derived = try SymmetricCryptoKey(combined: userKeyData)
                    } catch {
                        throw VaultKeyringError.invalidUserKey
                    }
                    continuation.resume(returning: derived)
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }

        return await installContext(accountID: accountID, ownedUserKey: userKey)
    }

    /// Unlocks `accountID` using an already-derived 32-byte `masterKey` (avoiding a redundant KDF
    /// run during sign-in when `masterKey` was just derived for the login password hash).
    @discardableResult
    public func unlock(
        accountID: String,
        masterKey: borrowing SecretBox,
        protectedUserKey: EncString
    ) throws -> UInt64 {
        let stretchedKey = KeyStretch.stretchMasterKey(masterKey)
        defer { stretchedKey.erase() }

        var userKeyData: Data
        do {
            userKeyData = try SymmetricCrypto.decrypt(protectedUserKey, using: stretchedKey)
        } catch let cryptoError as CryptoError {
            switch cryptoError {
            case .unsupportedEncStringType(let raw):
                throw VaultKeyringError.unsupportedEncryptionType(raw)
            default:
                throw VaultKeyringError.unlockFailed
            }
        } catch {
            throw VaultKeyringError.unlockFailed
        }
        defer { userKeyData.withUnsafeMutableBytes(SecureBytes.erase) }

        guard userKeyData.count == 64 else {
            throw VaultKeyringError.invalidUserKey
        }
        let derived: SymmetricCryptoKey
        do {
            derived = try SymmetricCryptoKey(combined: userKeyData)
        } catch {
            throw VaultKeyringError.invalidUserKey
        }
        return installContext(accountID: accountID, ownedUserKey: derived)
    }

    /// Unlocks `accountID` directly from an already-unwrapped 64-byte `userKey`.
    @discardableResult
    public func unlock(
        accountID: String,
        userKey: SymmetricCryptoKey
    ) throws -> UInt64 {
        let ownedKey = userKey.isolatedCopy()
        let isAllZero: Bool
        do {
            isAllZero = try ownedKey.withLiveCombinedBytes { bytes in
                bytes.allSatisfy { $0 == 0 }
            }
        } catch {
            ownedKey.erase()
            throw VaultKeyringError.invalidUserKey
        }
        guard !isAllZero else {
            ownedKey.erase()
            throw VaultKeyringError.invalidUserKey
        }

        return installContext(accountID: accountID, ownedUserKey: ownedKey)
    }

    public func lock(accountID: String) {
        guard let existing = contexts.removeValue(forKey: accountID) else { return }
        existing.erase()
        generationCounter &+= 1
        emit(.locked(accountID: accountID, generation: generationCounter))
    }

    public func lockAll() {
        for context in contexts.values {
            context.erase()
        }
        contexts.removeAll(keepingCapacity: false)
        generationCounter &+= 1
        emit(.lockedAll(generation: generationCounter))
    }

    public func exportUserKeyForWrapping(accountID: String) throws -> SymmetricCryptoKey {
        let context = try requireContext(for: accountID)
        return context.userKey.isolatedCopy()
    }

    // MARK: - Core Cryptographic Operations

    public func encrypt(
        _ data: Data,
        accountID: String,
        cipherKey: SymmetricCryptoKey? = nil
    ) throws -> EncString {
        let key = try resolveKey(accountID: accountID, cipherKey: cipherKey)
        return try Self.encryptData(data, using: key)
    }

    public func encryptString(
        _ string: String,
        accountID: String,
        cipherKey: SymmetricCryptoKey? = nil
    ) throws -> EncString {
        let key = try resolveKey(accountID: accountID, cipherKey: cipherKey)
        return try Self.encryptText(string, using: key)
    }

    public func decrypt(
        _ encString: EncString,
        accountID: String,
        cipherKey: SymmetricCryptoKey? = nil
    ) throws -> Data {
        let key = try resolveKey(accountID: accountID, cipherKey: cipherKey)
        return try Self.decryptData(encString, using: key)
    }

    public func decryptString(
        _ encString: EncString,
        accountID: String,
        cipherKey: SymmetricCryptoKey? = nil
    ) throws -> String {
        let key = try resolveKey(accountID: accountID, cipherKey: cipherKey)
        return try Self.decryptText(encString, using: key)
    }

    public func unwrapCipherKey(
        _ protectedKey: EncString,
        accountID: String
    ) throws -> SymmetricCryptoKey {
        let wrappingKey = try resolveKey(accountID: accountID, cipherKey: nil)
        return try Self.unwrapSymmetricKey(protectedKey, using: wrappingKey)
    }

    public func wrapCipherKey(
        _ cipherKey: SymmetricCryptoKey,
        accountID: String
    ) throws -> EncString {
        let wrappingKey = try resolveKey(accountID: accountID, cipherKey: nil)
        return try Self.wrapSymmetricKey(cipherKey, using: wrappingKey)
    }

    /// Derives a dedicated 32-byte HKDF-SHA256 encryption key from `accountID`'s `UserKey`
    /// for encrypting and decrypting `OVS2` AutoFill snapshots. Caller MUST erase when done.
    public func deriveAutoFillSnapshotKey(accountID: String) throws -> ErasableBuffer {
        try derivePurposeKey(accountID: accountID, info: Self.autoFillSnapshotHKDFInfo)
    }

    /// Derives a domain-separated 32-byte HKDF-SHA256 key from `accountID`'s unlocked `UserKey`
    /// (used for offline outbox sealing and sealed SQLite display indexes). Caller MUST erase when done.
    public func derivePurposeKey(accountID: String, info: String) throws -> ErasableBuffer {
        let context = try requireContext(for: accountID)
        let derived = try context.userKey.deriveScopedKey(info: info)
        defer { derived.erase() }
        let buffer = ErasableBuffer(count: 32)
        try derived.withLiveCombinedBytes { bytes in
            buffer.withUnsafeMutableBytes { dest in
                dest.copyMemory(from: UnsafeRawBufferPointer(rebasing: bytes.prefix(32)))
            }
        }
        return buffer
    }

    // MARK: - Internal Key Installation, Resolution & Crypto Primitives

    private func installContext(
        accountID: String,
        ownedUserKey: SymmetricCryptoKey
    ) -> UInt64 {
        generationCounter &+= 1
        let generation = generationCounter

        let context = AccountKeyContext(
            userKey: ownedUserKey,
            generation: generation
        )

        if let previous = contexts.removeValue(forKey: accountID) {
            previous.erase()
        }
        contexts[accountID] = context
        emit(.unlocked(accountID: accountID, generation: generation))
        return generation
    }

    package func requireContext(for accountID: String) throws -> AccountKeyContext {
        guard let context = contexts[accountID] else {
            throw VaultKeyringError.locked
        }
        return context
    }

    func resolveKey(
        accountID: String,
        cipherKey: SymmetricCryptoKey?
    ) throws -> SymmetricCryptoKey {
        let context = try requireContext(for: accountID)
        return cipherKey ?? context.userKey
    }

    package static func encryptData(_ data: Data, using key: SymmetricCryptoKey) throws -> EncString {
        do {
            return try SymmetricCrypto.encrypt(data, using: key)
        } catch CryptoError.keyErased {
            throw VaultKeyringError.locked
        } catch {
            throw VaultKeyringError.encryptionFailed
        }
    }

    package static func encryptText(_ string: String, using key: SymmetricCryptoKey) throws -> EncString {
        do {
            return try SymmetricCrypto.encrypt(string, using: key)
        } catch CryptoError.keyErased {
            throw VaultKeyringError.locked
        } catch {
            throw VaultKeyringError.encryptionFailed
        }
    }

    package static func decryptData(_ encString: EncString, using key: SymmetricCryptoKey) throws -> Data {
        guard encString.type == .aesCbc256_HmacSha256_B64 else {
            throw VaultKeyringError.unsupportedEncryptionType(encString.type.rawValue)
        }
        do {
            return try SymmetricCrypto.decrypt(encString, using: key)
        } catch let cryptoError as CryptoError {
            switch cryptoError {
            case .unsupportedEncStringType(let raw): throw VaultKeyringError.unsupportedEncryptionType(raw)
            case .keyErased: throw VaultKeyringError.locked
            default: throw VaultKeyringError.decryptionFailed
            }
        } catch {
            throw VaultKeyringError.decryptionFailed
        }
    }

    package static func decryptText(_ encString: EncString, using key: SymmetricCryptoKey) throws -> String {
        guard encString.type == .aesCbc256_HmacSha256_B64 else {
            throw VaultKeyringError.unsupportedEncryptionType(encString.type.rawValue)
        }
        do {
            return try SymmetricCrypto.decryptString(encString, using: key)
        } catch let cryptoError as CryptoError {
            switch cryptoError {
            case .unsupportedEncStringType(let raw): throw VaultKeyringError.unsupportedEncryptionType(raw)
            case .keyErased: throw VaultKeyringError.locked
            default: throw VaultKeyringError.decryptionFailed
            }
        } catch {
            throw VaultKeyringError.decryptionFailed
        }
    }

    package static func unwrapSymmetricKey(
        _ protectedKey: EncString,
        using wrappingKey: SymmetricCryptoKey
    ) throws -> SymmetricCryptoKey {
        var raw = try decryptData(protectedKey, using: wrappingKey)
        defer { raw.withUnsafeMutableBytes(SecureBytes.erase) }
        guard raw.count == 64 else {
            throw VaultKeyringError.decryptionFailed
        }
        do {
            return try SymmetricCryptoKey(combined: raw)
        } catch {
            throw VaultKeyringError.decryptionFailed
        }
    }

    package static func wrapSymmetricKey(
        _ key: SymmetricCryptoKey,
        using wrappingKey: SymmetricCryptoKey
    ) throws -> EncString {
        var raw: Data
        do {
            raw = try key.withLiveCombinedBytes { Data($0) }
        } catch {
            throw VaultKeyringError.encryptionFailed
        }
        defer { raw.withUnsafeMutableBytes(SecureBytes.erase) }
        do {
            return try SymmetricCrypto.encrypt(raw, using: wrappingKey)
        } catch {
            throw VaultKeyringError.encryptionFailed
        }
    }

    /// Decodes a passkey `credentialId` (UUID, Base64URL, or standard Base64) into raw bytes.
    ///
    /// UUID must be checked before Base64URL because every 36-character hyphenated UUID is also
    /// syntactically valid unpadded Base64URL (length divisible by 4, charset `[0-9a-fA-F-]`).
    public static func decodeCredentialIDBytes(_ raw: String) -> Data? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if trimmed.count == 36, trimmed.contains("-"), let uuid = UUID(uuidString: trimmed) {
            return withUnsafeBytes(of: uuid.uuid) { Data($0) }
        }
        if let b64url = Base64URL.decode(trimmed), !b64url.isEmpty {
            return b64url
        }
        if let b64 = Data(base64Encoded: trimmed), !b64.isEmpty {
            return b64
        }
        return nil
    }

    /// Canonicalizes a passkey `credentialId` (UUID, standard Base64, or Base64URL) into
    /// unpadded Base64URL over its canonical raw bytes.
    public static func canonicalCredentialID(_ raw: String) -> String? {
        guard let bytes = decodeCredentialIDBytes(raw) else { return nil }
        return Base64URL.encode(bytes)
    }
}
