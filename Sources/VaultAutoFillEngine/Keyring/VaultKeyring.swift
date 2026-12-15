import Foundation
import VaultPrimitives

/// Cryptographic domain-separation purpose for HKDF-derived handoff subkeys in `VaultKeyring`.
public enum HandoffKeyPurpose: Sendable, Equatable, Hashable {
    case passkeyHandoff
    case passwordSave
    case writeOnlyBoxKey
}

/// Single multi-account key-hierarchy actor owning all in-memory decrypted key material,
/// lifecycle lock/unlock events, and high-throughput cipher/folder/Send cryptography.
public actor VaultKeyring {
    public static let passkeyHandoffHKDFInfo = "OpenVault.PasskeyHandoff.v1"
    public static let passwordSaveHandoffHKDFInfo = "OpenVault.PasswordSaveHandoff.v1"
    public static let writeOnlyBoxKeyHKDFInfo = "OpenVault.WriteOnlyBoxKey.v1"
    public static let autoFillSnapshotHKDFInfo = "OpenVault.AutoFillSnapshot.v1"

    package struct AccountKeyContext {
        package let userKey: SymmetricCryptoKey
        package var privateKeyPKCS8: ErasableBuffer?
        package var organizationKeys: [String: SymmetricCryptoKey]
        let passkeyHandoffKey: SymmetricCryptoKey
        let passwordSaveHandoffKey: SymmetricCryptoKey
        let writeOnlyBoxKey: SymmetricCryptoKey
        package var generation: UInt64

        func handoffKey(for purpose: HandoffKeyPurpose) -> SymmetricCryptoKey {
            switch purpose {
            case .passkeyHandoff: return passkeyHandoffKey
            case .passwordSave: return passwordSaveHandoffKey
            case .writeOnlyBoxKey: return writeOnlyBoxKey
            }
        }

        func erase() {
            userKey.erase()
            privateKeyPKCS8?.erase()
            for key in organizationKeys.values {
                key.erase()
            }
            passkeyHandoffKey.erase()
            passwordSaveHandoffKey.erase()
            writeOnlyBoxKey.erase()
        }
    }

    struct SummaryKeySnapshot: Sendable {
        let userKey: SymmetricCryptoKey
        let organizationKeys: [String: SymmetricCryptoKey]
        let generation: UInt64
    }

    static let concurrentSummaryBatchThreshold = 64
    static let maxSummaryConcurrency = 8

    var contexts: [String: AccountKeyContext] = [:]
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

    package func renewGeneration(accountID: String, expected: UInt64) throws -> UInt64 {
        guard contexts[accountID]?.generation == expected else { throw VaultKeyringError.locked }
        generationCounter &+= 1
        contexts[accountID]?.generation = generationCounter
        return generationCounter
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
        protectedPrivateKey: EncString? = nil,
        protectedOrgKeys: [String: EncString] = [:],
        maximumArgon2MemoryKiB overrideMemoryCapKiB: Int? = nil
    ) async throws -> UInt64 {
        let effectiveCapKiB = min(
            maximumArgon2MemoryKiB,
            overrideMemoryCapKiB ?? maximumArgon2MemoryKiB
        )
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
        let userKey: SymmetricCryptoKey
        do {
            userKey = try SymmetricCryptoKey(combined: userKeyData)
        } catch {
            throw VaultKeyringError.invalidUserKey
        }

        return try await installContext(
            accountID: accountID,
            ownedUserKey: userKey,
            protectedPrivateKey: protectedPrivateKey,
            protectedOrgKeys: protectedOrgKeys
        )
    }

    /// Unlocks `accountID` directly from an already-unwrapped 64-byte `userKey`.
    @discardableResult
    public func unlock(
        accountID: String,
        userKey: SymmetricCryptoKey,
        protectedPrivateKey: EncString? = nil,
        protectedOrgKeys: [String: EncString] = [:]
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

        return try installContext(
            accountID: accountID,
            ownedUserKey: ownedKey,
            protectedPrivateKey: protectedPrivateKey,
            protectedOrgKeys: protectedOrgKeys
        )
    }

    /// Installs or refreshes an unlocked account's RSA private key and/or organization keys.
    public func installOrganizationKeys(
        accountID: String,
        protectedPrivateKey: EncString? = nil,
        protectedOrgKeys: [String: EncString],
        replaceExisting: Bool = false,
        expectedGeneration: UInt64? = nil
    ) throws {
        var context = try requireContext(for: accountID)
        if let expectedGeneration, expectedGeneration != context.generation { throw VaultKeyringError.locked }

        var newPrivateKey: ErasableBuffer?
        if let protectedPrivateKey {
            newPrivateKey = try decryptPrivateKey(protectedPrivateKey, using: context.userKey)
        }

        let activePrivateKey = newPrivateKey ?? context.privateKeyPKCS8
        var unwrappedOrgKeys: [String: SymmetricCryptoKey] = [:]
        unwrappedOrgKeys.reserveCapacity(protectedOrgKeys.count)

        do {
            if !protectedOrgKeys.isEmpty {
                guard let privateKeyBuffer = activePrivateKey else {
                    throw VaultKeyringError.privateKeyUnavailable
                }
                for (orgID, encOrgKey) in protectedOrgKeys {
                    unwrappedOrgKeys[orgID] = try unwrapOrganizationKey(
                        encOrgKey,
                        privateKeyBuffer: privateKeyBuffer
                    )
                }
            }
        } catch {
            newPrivateKey?.erase()
            for key in unwrappedOrgKeys.values {
                key.erase()
            }
            throw error
        }

        if let newPrivateKey {
            context.privateKeyPKCS8?.erase()
            context.privateKeyPKCS8 = newPrivateKey
        }

        if replaceExisting {
            for key in context.organizationKeys.values {
                key.erase()
            }
            context.organizationKeys = unwrappedOrgKeys
        } else {
            for (orgID, key) in unwrappedOrgKeys {
                context.organizationKeys[orgID]?.erase()
                context.organizationKeys[orgID] = key
            }
        }

        contexts[accountID] = context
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
        organizationID: String? = nil,
        cipherKey: SymmetricCryptoKey? = nil
    ) throws -> EncString {
        let key = try resolveKey(accountID: accountID, organizationID: organizationID, cipherKey: cipherKey)
        return try Self.encryptData(data, using: key)
    }

    public func encryptString(
        _ string: String,
        accountID: String,
        organizationID: String? = nil,
        cipherKey: SymmetricCryptoKey? = nil
    ) throws -> EncString {
        let key = try resolveKey(accountID: accountID, organizationID: organizationID, cipherKey: cipherKey)
        return try Self.encryptText(string, using: key)
    }

    public func decrypt(
        _ encString: EncString,
        accountID: String,
        organizationID: String? = nil,
        cipherKey: SymmetricCryptoKey? = nil
    ) throws -> Data {
        let key = try resolveKey(accountID: accountID, organizationID: organizationID, cipherKey: cipherKey)
        return try Self.decryptData(encString, using: key)
    }

    public func decryptString(
        _ encString: EncString,
        accountID: String,
        organizationID: String? = nil,
        cipherKey: SymmetricCryptoKey? = nil
    ) throws -> String {
        let key = try resolveKey(accountID: accountID, organizationID: organizationID, cipherKey: cipherKey)
        return try Self.decryptText(encString, using: key)
    }

    public func unwrapCipherKey(
        _ protectedKey: EncString,
        accountID: String,
        organizationID: String? = nil
    ) throws -> SymmetricCryptoKey {
        let wrappingKey = try resolveKey(accountID: accountID, organizationID: organizationID, cipherKey: nil)
        return try Self.unwrapSymmetricKey(protectedKey, using: wrappingKey)
    }

    public func wrapCipherKey(
        _ cipherKey: SymmetricCryptoKey,
        accountID: String,
        organizationID: String? = nil
    ) throws -> EncString {
        let wrappingKey = try resolveKey(accountID: accountID, organizationID: organizationID, cipherKey: nil)
        return try Self.wrapSymmetricKey(cipherKey, using: wrappingKey)
    }

    public func decryptRSA(
        _ encString: EncString,
        accountID: String
    ) throws -> Data {
        let context = try requireContext(for: accountID)
        guard let privateKeyBuffer = context.privateKeyPKCS8 else {
            throw VaultKeyringError.privateKeyUnavailable
        }
        return try Self.decryptRSAWithBuffer(encString, privateKeyBuffer: privateKeyBuffer)
    }

    public func sealPasskeyHandoff(
        _ bytes: Data,
        accountID: String,
        purpose: HandoffKeyPurpose = .passkeyHandoff
    ) throws -> EncString {
        let context = try requireContext(for: accountID)
        return try Self.encryptData(bytes, using: context.handoffKey(for: purpose))
    }

    public func openPasskeyHandoff(
        _ envelope: EncString,
        accountID: String,
        purpose: HandoffKeyPurpose = .passkeyHandoff
    ) throws -> Data {
        let context = try requireContext(for: accountID)
        return try Self.decryptData(envelope, using: context.handoffKey(for: purpose))
    }

    /// Derives a dedicated 32-byte HKDF-SHA256 encryption key from `accountID`'s `UserKey`
    /// for encrypting and decrypting `.ovsnap` AutoFill snapshots. Caller MUST erase when done.
    public func deriveAutoFillSnapshotKey(accountID: String) throws -> ErasableBuffer {
        let context = try requireContext(for: accountID)
        let derived = try context.userKey.deriveScopedKey(info: Self.autoFillSnapshotHKDFInfo)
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
        ownedUserKey: SymmetricCryptoKey,
        protectedPrivateKey: EncString?,
        protectedOrgKeys: [String: EncString]
    ) throws -> UInt64 {
        var privateKeyBuffer: ErasableBuffer?
        var organizationKeys: [String: SymmetricCryptoKey] = [:]
        var passkeyHandoffKey: SymmetricCryptoKey?
        var passwordSaveHandoffKey: SymmetricCryptoKey?
        var writeOnlyBoxKey: SymmetricCryptoKey?

        do {
            if let protectedPrivateKey {
                privateKeyBuffer = try decryptPrivateKey(protectedPrivateKey, using: ownedUserKey)
            }
            if !protectedOrgKeys.isEmpty {
                guard let buffer = privateKeyBuffer else {
                    throw VaultKeyringError.privateKeyUnavailable
                }
                organizationKeys.reserveCapacity(protectedOrgKeys.count)
                for (orgID, encOrgKey) in protectedOrgKeys {
                    organizationKeys[orgID] = try unwrapOrganizationKey(
                        encOrgKey,
                        privateKeyBuffer: buffer
                    )
                }
            }
            passkeyHandoffKey = try ownedUserKey.deriveScopedKey(info: Self.passkeyHandoffHKDFInfo)
            passwordSaveHandoffKey = try ownedUserKey.deriveScopedKey(info: Self.passwordSaveHandoffHKDFInfo)
            writeOnlyBoxKey = try ownedUserKey.deriveScopedKey(info: Self.writeOnlyBoxKeyHKDFInfo)
        } catch {
            ownedUserKey.erase()
            privateKeyBuffer?.erase()
            for key in organizationKeys.values { key.erase() }
            passkeyHandoffKey?.erase()
            passwordSaveHandoffKey?.erase()
            writeOnlyBoxKey?.erase()
            if error is VaultKeyringError { throw error }
            throw VaultKeyringError.invalidUserKey
        }

        guard let passkeyHandoffKey,
              let passwordSaveHandoffKey,
              let writeOnlyBoxKey else {
            ownedUserKey.erase()
            privateKeyBuffer?.erase()
            for key in organizationKeys.values { key.erase() }
            throw VaultKeyringError.invalidUserKey
        }

        generationCounter &+= 1
        let generation = generationCounter

        let context = AccountKeyContext(
            userKey: ownedUserKey,
            privateKeyPKCS8: privateKeyBuffer,
            organizationKeys: organizationKeys,
            passkeyHandoffKey: passkeyHandoffKey,
            passwordSaveHandoffKey: passwordSaveHandoffKey,
            writeOnlyBoxKey: writeOnlyBoxKey,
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

    package func resolveBaseKey(
        in context: AccountKeyContext,
        organizationID: String?
    ) throws -> SymmetricCryptoKey {
        if let organizationID {
            guard let orgKey = context.organizationKeys[organizationID] else {
                throw VaultKeyringError.organizationKeyUnavailable(organizationID)
            }
            return orgKey
        }
        return context.userKey
    }

    func resolveKey(
        accountID: String,
        organizationID: String?,
        cipherKey: SymmetricCryptoKey?
    ) throws -> SymmetricCryptoKey {
        let context = try requireContext(for: accountID)
        if let cipherKey { return cipherKey }
        return try resolveBaseKey(in: context, organizationID: organizationID)
    }

    private func decryptPrivateKey(
        _ protectedPrivateKey: EncString,
        using userKey: SymmetricCryptoKey
    ) throws -> ErasableBuffer {
        var pkcs8Data = try Self.decryptData(protectedPrivateKey, using: userKey)
        defer { pkcs8Data.withUnsafeMutableBytes(SecureBytes.erase) }
        guard !pkcs8Data.isEmpty else {
            throw VaultKeyringError.decryptionFailed
        }
        return ErasableBuffer(copying: pkcs8Data)
    }

    private func unwrapOrganizationKey(
        _ encOrgKey: EncString,
        privateKeyBuffer: ErasableBuffer
    ) throws -> SymmetricCryptoKey {
        var rawOrgKey = try Self.decryptRSAWithBuffer(encOrgKey, privateKeyBuffer: privateKeyBuffer)
        defer { rawOrgKey.withUnsafeMutableBytes(SecureBytes.erase) }
        guard rawOrgKey.count == 64 else {
            throw VaultKeyringError.decryptionFailed
        }
        do {
            return try SymmetricCryptoKey(combined: rawOrgKey)
        } catch {
            throw VaultKeyringError.decryptionFailed
        }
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

    static func decryptOptionalSummaryText(_ encString: EncString, using key: SymmetricCryptoKey) throws -> String? {
        do {
            return try decryptText(encString, using: key)
        } catch VaultKeyringError.locked {
            throw VaultKeyringError.locked
        } catch {
            return nil
        }
    }

    static func decryptCardLastFourDigits(_ encNumber: EncString, using key: SymmetricCryptoKey) throws -> String? {
        var numberBytes = try decryptData(encNumber, using: key)
        defer { numberBytes.withUnsafeMutableBytes(SecureBytes.erase) }
        var lastFourASCII: [UInt8] = []
        lastFourASCII.reserveCapacity(4)
        for byte in numberBytes.reversed() where byte >= UInt8(ascii: "0") && byte <= UInt8(ascii: "9") {
            lastFourASCII.append(byte)
            if lastFourASCII.count == 4 { break }
        }
        guard lastFourASCII.count == 4 else { return nil }
        lastFourASCII.reverse()
        return String(decoding: lastFourASCII, as: UTF8.self)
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

    static func decryptRSAWithBuffer(
        _ encString: EncString,
        privateKeyBuffer: ErasableBuffer
    ) throws -> Data {
        guard encString.type == .rsa2048_OaepSha1_B64 || encString.type == .rsa2048_OaepSha256_B64 else {
            throw VaultKeyringError.unsupportedEncryptionType(encString.type.rawValue)
        }

        var box = SecretBox(count: privateKeyBuffer.count)
        do {
            try privateKeyBuffer.withLiveBytes { source in
                box.withUnsafeMutableBytes { dest in
                    if !source.isEmpty {
                        dest.copyMemory(from: source)
                    }
                }
            }
        } catch {
            throw VaultKeyringError.decryptionFailed
        }

        do {
            return try RSACrypto.decrypt(encString, privateKeyPKCS8: box)
        } catch let cryptoError as CryptoError {
            switch cryptoError {
            case .unsupportedEncStringType(let raw): throw VaultKeyringError.unsupportedEncryptionType(raw)
            default: throw VaultKeyringError.decryptionFailed
            }
        } catch {
            throw VaultKeyringError.decryptionFailed
        }
    }

    /// Canonicalizes a passkey `credentialId` (UUID, standard Base64, or Base64URL) into
    /// unpadded Base64URL over its canonical raw bytes.
    public static func canonicalCredentialID(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let decodedBytes: Data?
        if trimmed.count == 36, trimmed.contains("-"), let uuid = UUID(uuidString: trimmed) {
            decodedBytes = withUnsafeBytes(of: uuid.uuid) { Data($0) }
        } else if let b64url = Base64URL.decode(trimmed) {
            decodedBytes = b64url
        } else if let b64 = Data(base64Encoded: trimmed) {
            decodedBytes = b64
        } else {
            decodedBytes = nil
        }
        guard let bytes = decodedBytes, !bytes.isEmpty else { return nil }
        return Base64URL.encode(bytes)
    }
}
