import Foundation
import VaultPrimitives

/// Cryptographic domain-separation purpose for HKDF-derived handoff subkeys in `VaultKeyring`.
public enum HandoffKeyPurpose: Sendable, Equatable, Hashable {
    case passkeyHandoff
    case passwordSave
    case writeOnlyBoxKey
}

/// Single multi-account key-hierarchy actor owning all in-memory decrypted key material,
/// lifecycle lock/unlock events, blind-index token derivation, and high-throughput batch
/// cipher/folder/Send cryptography.
///
/// Replaces both v1 `KeyVault` and v1 `UserKeyEncryptor` so batch operations execute within
/// a single actor hop and all sensitive buffers are explicitly erased on lock.
public actor VaultKeyring {
    public static let passkeyHandoffHKDFInfo = "OpenVault.PasskeyHandoff.v1"
    public static let passwordSaveHandoffHKDFInfo = "OpenVault.PasswordSaveHandoff.v1"
    public static let writeOnlyBoxKeyHKDFInfo = "OpenVault.WriteOnlyBoxKey.v1"
    public static let autoFillSnapshotHKDFInfo = "OpenVault.AutoFillSnapshot.v1"
    public static let searchIndexDatabaseHKDFInfo = "OpenVault.SearchIndexDB.v1"

    private struct AccountKeyContext {
        let userKey: SymmetricCryptoKey
        let isLegacyUserKey: Bool
        var privateKeyPKCS8: ErasableBuffer?
        var organizationKeys: [String: SymmetricCryptoKey]
        let blindIndexKey: BlindIndexKey
        let passkeyHandoffKey: SymmetricCryptoKey
        let passwordSaveHandoffKey: SymmetricCryptoKey
        let writeOnlyBoxKey: SymmetricCryptoKey
        var generation: UInt64

        func handoffKey(for purpose: HandoffKeyPurpose) -> SymmetricCryptoKey {
            switch purpose {
            case .passkeyHandoff:
                return passkeyHandoffKey
            case .passwordSave:
                return passwordSaveHandoffKey
            case .writeOnlyBoxKey:
                return writeOnlyBoxKey
            }
        }

        func erase() {
            userKey.erase()
            privateKeyPKCS8?.erase()
            for key in organizationKeys.values {
                key.erase()
            }
            blindIndexKey.erase()
            passkeyHandoffKey.erase()
            passwordSaveHandoffKey.erase()
            writeOnlyBoxKey.erase()
        }
    }

    private struct SummaryKeySnapshot: Sendable {
        let userKey: SymmetricCryptoKey
        let organizationKeys: [String: SymmetricCryptoKey]
        let generation: UInt64
        let isLegacyUserKey: Bool
    }

    private static let concurrentSummaryBatchThreshold = 64
    private static let maxSummaryConcurrency = 8

    private struct BlindIndexEntryKey: Hashable {
        let scope: BlindIndexScope
        let tokenHash: Data
    }

    private var contexts: [String: AccountKeyContext] = [:]
    /// Upper bound on Argon2id memory in KiB enforced by password-based `unlock(...)`.
    /// Defaults to `KDF.defaultMaximumMemoryKiB` (1 GiB); AutoFill extensions pass
    /// `KDF.extensionSafeMaximumMemoryKiB` (64 MiB) to prevent Jetsam OOM.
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

    /// Returns a multicast stream of unlock/lock lifecycle events.
    /// Subscribers are automatically cleaned up when their stream terminates or cancels.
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

    /// A resumed host may retain unlocked keys, but not the authority of a
    /// callback that started before its database was closed.
    package func renewGeneration(accountID: String, expected: UInt64) throws -> UInt64 {
        guard contexts[accountID]?.generation == expected else { throw VaultKeyringError.locked }
        generationCounter &+= 1
        contexts[accountID]?.generation = generationCounter
        return generationCounter
    }

    // MARK: - Unlock / Lock Lifecycle

    /// Unlocks `accountID` using a master password and KDF parameters (PBKDF2-SHA256 or Argon2id).
    ///
    /// Executes CPU/memory-intensive KDF derivation off the `VaultKeyring` actor executor so
    /// unlocking one account never stalls concurrent keyring operations for other accounts.
    /// Derives the master key, stretches it via HKDF-Expand (`"enc"` / `"mac"`), unwraps the
    /// 64-byte user symmetric key (or legacy 32-byte key when `allowLegacyUserKey` is `true`),
    /// and optionally decrypts the RSA private key and organization keys.
    @discardableResult
    nonisolated public func unlock(
        accountID: String,
        password: String,
        email: String,
        parameters: KdfParameters,
        protectedUserKey: EncString,
        protectedPrivateKey: EncString? = nil,
        protectedOrgKeys: [String: EncString] = [:],
        allowLegacyUserKey: Bool = false,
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
            if allowLegacyUserKey {
                userKeyData = try Self.decryptProtectedUserKey(
                    protectedUserKey,
                    masterKey: masterKey,
                    stretchedKey: stretchedKey
                )
            } else if protectedUserKey.type == .coseEncrypt0_B64 {
                userKeyData = try COSEEncrypt0.decrypt(protectedUserKey, using: stretchedKey)
            } else {
                userKeyData = try SymmetricCrypto.decrypt(protectedUserKey, using: stretchedKey)
            }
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

        let userKey: SymmetricCryptoKey
        let isLegacyUserKey: Bool
        if userKeyData.count == 64 {
            do {
                userKey = try SymmetricCryptoKey(combined: userKeyData)
                isLegacyUserKey = false
            } catch {
                throw VaultKeyringError.invalidUserKey
            }
        } else if allowLegacyUserKey && userKeyData.count == 32 {
            do {
                userKey = try Self.expandLegacyKey32To64(userKeyData)
                isLegacyUserKey = true
            } catch {
                throw VaultKeyringError.invalidUserKey
            }
        } else {
            throw VaultKeyringError.invalidUserKey
        }

        return try await installContext(
            accountID: accountID,
            ownedUserKey: userKey,
            isLegacyUserKey: isLegacyUserKey,
            protectedPrivateKey: protectedPrivateKey,
            protectedOrgKeys: protectedOrgKeys
        )
    }

    /// Unlocks `accountID` directly from a legacy 32-byte `UserKey`, expanding it into an
    /// internal 64-byte `SymmetricCryptoKey` whose first 32 bytes preserve the exact legacy key
    /// for `CipherEnvelope` types `0` and `1` without crashing on `count != 64`.
    @discardableResult
    public func unlock(
        accountID: String,
        legacyUserKey32: Data,
        protectedPrivateKey: EncString? = nil,
        protectedOrgKeys: [String: EncString] = [:]
    ) throws -> UInt64 {
        guard legacyUserKey32.count == 32,
              !legacyUserKey32.allSatisfy({ $0 == 0 }) else {
            throw VaultKeyringError.invalidUserKey
        }
        let expanded: SymmetricCryptoKey
        do {
            expanded = try Self.expandLegacyKey32To64(legacyUserKey32)
        } catch {
            throw VaultKeyringError.invalidUserKey
        }
        return try installContext(
            accountID: accountID,
            ownedUserKey: expanded,
            isLegacyUserKey: true,
            protectedPrivateKey: protectedPrivateKey,
            protectedOrgKeys: protectedOrgKeys
        )
    }

    /// Unlocks `accountID` directly from an already-unwrapped 64-byte `userKey`
    /// (for example after biometric or Keychain unwrapping).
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
            isLegacyUserKey: false,
            protectedPrivateKey: protectedPrivateKey,
            protectedOrgKeys: protectedOrgKeys
        )
    }

    /// Installs or refreshes an unlocked account's RSA private key and/or organization keys.
    ///
    /// Decrypts `protectedPrivateKey` with `userKey` when provided, then RSA-OAEP unwraps each
    /// organization key (`rsa2048_OaepSha1_B64` / `rsa2048_OaepSha256_B64`) into `organizationKeys[orgID]`.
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
            newPrivateKey = try decryptPrivateKey(
                protectedPrivateKey,
                using: context.userKey,
                allowLegacyEnvelope: context.isLegacyUserKey
            )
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
                        privateKeyBuffer: privateKeyBuffer,
                        userKey: context.userKey,
                        isLegacyUserKey: context.isLegacyUserKey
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

    /// Erases all keys for `accountID`, removes it from the keyring, and broadcasts `.locked`.
    public func lock(accountID: String) {
        guard let existing = contexts.removeValue(forKey: accountID) else {
            return
        }
        existing.erase()
        generationCounter &+= 1
        emit(.locked(accountID: accountID, generation: generationCounter))
    }

    /// Erases all keys for every unlocked account and broadcasts `.lockedAll`.
    public func lockAll() {
        for context in contexts.values {
            context.erase()
        }
        contexts.removeAll(keepingCapacity: false)
        generationCounter &+= 1
        emit(.lockedAll(generation: generationCounter))
    }

    /// Returns an isolated copy of `accountID`'s 64-byte user key for biometric or Keychain wrapping.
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
        let context = try requireContext(for: accountID)
        // Never emit Type 2 ciphertexts under an expanded legacy 32-byte UserKey whose
        // locally-derived MAC key cannot be verified by official Bitwarden clients.
        if context.isLegacyUserKey && organizationID == nil && cipherKey == nil {
            throw VaultKeyringError.encryptionFailed
        }
        let key = try resolveKey(
            accountID: accountID,
            organizationID: organizationID,
            cipherKey: cipherKey
        )
        return try Self.encryptData(data, using: key)
    }

    public func encryptString(
        _ string: String,
        accountID: String,
        organizationID: String? = nil,
        cipherKey: SymmetricCryptoKey? = nil
    ) throws -> EncString {
        let context = try requireContext(for: accountID)
        if context.isLegacyUserKey && organizationID == nil && cipherKey == nil {
            throw VaultKeyringError.encryptionFailed
        }
        let key = try resolveKey(
            accountID: accountID,
            organizationID: organizationID,
            cipherKey: cipherKey
        )
        return try Self.encryptText(string, using: key)
    }

    public func decrypt(
        _ encString: EncString,
        accountID: String,
        organizationID: String? = nil,
        cipherKey: SymmetricCryptoKey? = nil
    ) throws -> Data {
        let context = try requireContext(for: accountID)
        let key = try resolveKey(
            accountID: accountID,
            organizationID: organizationID,
            cipherKey: cipherKey
        )
        let allowLegacy = context.isLegacyUserKey && organizationID == nil && cipherKey == nil
        return try Self.decryptData(encString, using: key, allowLegacyEnvelope: allowLegacy)
    }

    public func decryptString(
        _ encString: EncString,
        accountID: String,
        organizationID: String? = nil,
        cipherKey: SymmetricCryptoKey? = nil
    ) throws -> String {
        let context = try requireContext(for: accountID)
        let key = try resolveKey(
            accountID: accountID,
            organizationID: organizationID,
            cipherKey: cipherKey
        )
        let allowLegacy = context.isLegacyUserKey && organizationID == nil && cipherKey == nil
        return try Self.decryptText(encString, using: key, allowLegacyEnvelope: allowLegacy)
    }

    public func unwrapCipherKey(
        _ protectedKey: EncString,
        accountID: String,
        organizationID: String? = nil
    ) throws -> SymmetricCryptoKey {
        let context = try requireContext(for: accountID)
        let wrappingKey = try resolveKey(
            accountID: accountID,
            organizationID: organizationID,
            cipherKey: nil
        )
        let allowLegacy = context.isLegacyUserKey && organizationID == nil
        return try Self.unwrapSymmetricKey(protectedKey, using: wrappingKey, allowLegacyEnvelope: allowLegacy)
    }

    public func wrapCipherKey(
        _ cipherKey: SymmetricCryptoKey,
        accountID: String,
        organizationID: String? = nil
    ) throws -> EncString {
        let context = try requireContext(for: accountID)
        if context.isLegacyUserKey && organizationID == nil {
            throw VaultKeyringError.encryptionFailed
        }
        let wrappingKey = try resolveKey(
            accountID: accountID,
            organizationID: organizationID,
            cipherKey: nil
        )
        return try Self.wrapSymmetricKey(cipherKey, using: wrappingKey)
    }

    public func decryptRSA(
        _ encString: EncString,
        accountID: String,
        macKey: Data? = nil
    ) throws -> Data {
        let context = try requireContext(for: accountID)
        guard let privateKeyBuffer = context.privateKeyPKCS8 else {
            throw VaultKeyringError.privateKeyUnavailable
        }
        return try Self.decryptRSAWithBuffer(
            encString,
            privateKeyBuffer: privateKeyBuffer,
            macKey: macKey
        )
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
    /// for encrypting and decrypting immutable `.ovsnap` AutoFill snapshots.
    /// Caller MUST erase the returned buffer when done.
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

    /// Derives a dedicated 32-byte HKDF-SHA256 SQLCipher key from `accountID`'s `UserKey`
    /// for encrypting the per-account derived search index database (`index-<acctTag>.sqlite`).
    /// Keeps decrypted titles, usernames, URIs, and notes strictly under Master-Password/biometric
    /// protection instead of the device-level Keychain DB key.
    /// Caller MUST erase the returned buffer when done.
    public func deriveSearchIndexDatabaseKey(accountID: String) throws -> ErasableBuffer {
        let context = try requireContext(for: accountID)
        let derived = try context.userKey.deriveScopedKey(info: Self.searchIndexDatabaseHKDFInfo)
        defer { derived.erase() }
        let buffer = ErasableBuffer(count: 32)
        try derived.withLiveCombinedBytes { bytes in
            buffer.withUnsafeMutableBytes { dest in
                dest.copyMemory(from: UnsafeRawBufferPointer(rebasing: bytes.prefix(32)))
            }
        }
        return buffer
    }

    // MARK: - Blind Indexing

    /// Computes deduplicated 16-byte blind-index tokens for `values` under `scope`,
    /// normalizing domains, RP IDs, and passkey credential IDs according to the requested scope.
    public func blindTokens(
        accountID: String,
        scope: BlindIndexScope,
        values: [String]
    ) throws -> [Data] {
        let context = try requireContext(for: accountID)
        var seen = Set<Data>()
        var tokens: [Data] = []
        tokens.reserveCapacity(values.count)

        for value in values {
            for normalized in Self.normalizeBlindIndexValues(value, for: scope) {
                let hash = try Self.blindIndexToken(
                    using: context.blindIndexKey,
                    scope: scope.rawValue,
                    value: normalized
                )
                if seen.insert(hash).inserted {
                    tokens.append(hash)
                }
            }
        }
        return tokens
    }

    /// Extracts and computes deduplicated blind-index entries from a login cipher payload:
    /// - login URIs -> normalized host (`.domain`) and registrable eTLD+1 (`.etldPlusOne` for `.domain`/`.regex` web URIs only)
    /// - FIDO2 passkeys -> normalized `rpId` (`.rpID`) and both raw + canonicalized `credentialId` (`.credentialID`)
    public func computeCipherBlindIndexes(
        accountID: String,
        payload: CipherPayload,
        encCipherKey: EncString? = nil,
        organizationID: String? = nil
    ) throws -> [(scope: BlindIndexScope, tokenHash: Data)] {
        let context = try requireContext(for: accountID)
        let baseKey = try resolveBaseKey(in: context, organizationID: organizationID)

        guard let login = payload.login else {
            return []
        }

        let allowLegacyBase = context.isLegacyUserKey && organizationID == nil
        let itemKey = try encCipherKey.map {
            try Self.unwrapSymmetricKey($0, using: baseKey, allowLegacyEnvelope: allowLegacyBase)
        }
        defer { itemKey?.erase() }
        let effectiveKey = itemKey ?? baseKey
        let allowLegacyEffective = allowLegacyBase && itemKey == nil

        var seen = Set<BlindIndexEntryKey>()
        var results: [(scope: BlindIndexScope, tokenHash: Data)] = []

        func appendToken(scope: BlindIndexScope, normalizedValue: String) throws {
            let hash = try Self.blindIndexToken(
                using: context.blindIndexKey,
                scope: scope.rawValue,
                value: normalizedValue
            )
            let entryKey = BlindIndexEntryKey(scope: scope, tokenHash: hash)
            if seen.insert(entryKey).inserted {
                results.append((scope: scope, tokenHash: hash))
            }
        }

        if let uris = login.uris {
            for uriEntry in uris {
                guard uriEntry.match != .never, let encURI = uriEntry.uri else { continue }
                let rawURI = try Self.decryptText(encURI, using: effectiveKey, allowLegacyEnvelope: allowLegacyEffective)
                if uriEntry.match == .regex {
                    if !rawURI.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        try appendToken(scope: .regexURI, normalizedValue: BlindIndex.regexSentinelValue)
                    }
                    if let normalized = BlindIndex.normalizeURI(rawURI) {
                        try appendToken(scope: .domain, normalizedValue: normalized.host)
                        if !Self.isMobileAppURI(rawURI) {
                            try appendToken(scope: .etldPlusOne, normalizedValue: normalized.registrableDomain)
                        }
                    }
                    continue
                }
                guard let normalized = BlindIndex.normalizeURI(rawURI) else { continue }
                try appendToken(scope: .domain, normalizedValue: normalized.host)
                // Emit `.etldPlusOne` only for `.domain` (or default `nil`) web URIs; strict
                // `.host`/`.startsWith`/`.exact` match types and mobile app schemes never match
                // sibling subdomains via eTLD+1.
                let effectiveMatch = uriEntry.match ?? .domain
                if effectiveMatch == .domain && !Self.isMobileAppURI(rawURI) {
                    try appendToken(scope: .etldPlusOne, normalizedValue: normalized.registrableDomain)
                }
            }
        }

        if let passkeys = login.fido2Credentials {
            for passkey in passkeys {
                if let encRPID = passkey.rpId {
                    let rawRPID = try Self.decryptText(encRPID, using: effectiveKey, allowLegacyEnvelope: allowLegacyEffective)
                    if let normalizedRPID = BlindIndex.normalizeRPID(rawRPID) {
                        try appendToken(scope: .rpID, normalizedValue: normalizedRPID)
                    }
                }
                if let encCredID = passkey.credentialId {
                    let rawCredID = try Self.decryptText(encCredID, using: effectiveKey, allowLegacyEnvelope: allowLegacyEffective)
                    for candidate in Self.normalizeBlindIndexValues(rawCredID, for: .credentialID) {
                        try appendToken(scope: .credentialID, normalizedValue: candidate)
                    }
                }
            }
        }

        return results
    }

    // MARK: - High-Performance Batch Operations

    /// Decrypts ONLY UI-safe display metadata for a batch of cipher records in a single actor hop.
    ///
    /// Small batches (`< 64` records) execute inline without `TaskGroup` overhead; larger batches
    /// fan out across bounded worker chunks off the actor executor while preserving exact input
    /// ordering and checking lock generation on completion.
    ///
    /// Strictly NEVER decrypts passwords, notes, TOTP seeds, card CVVs, identity SSNs/IDs,
    /// custom field values, password history, or SSH/FIDO2 private keys.
    public func decryptSummaries(
        accountID: String,
        records: [CipherRecordInput],
        onMissingKey: MissingKeyStrategy = .placeholder()
    ) async throws -> [CipherSummary] {
        let context = try requireContext(for: accountID)
        let snapshot = SummaryKeySnapshot(
            userKey: context.userKey,
            organizationKeys: context.organizationKeys,
            generation: context.generation,
            isLegacyUserKey: context.isLegacyUserKey
        )

        if records.count < Self.concurrentSummaryBatchThreshold {
            return try Self.decryptSummaryRange(
                records,
                range: 0..<records.count,
                snapshot: snapshot,
                onMissingKey: onMissingKey
            )
        }

        let summaries = try await Self.decryptSummariesConcurrently(
            records: records,
            snapshot: snapshot,
            onMissingKey: onMissingKey
        )

        guard contexts[accountID]?.generation == snapshot.generation else {
            throw VaultKeyringError.locked
        }

        return summaries
    }

    nonisolated private static func decryptSummariesConcurrently(
        records: [CipherRecordInput],
        snapshot: SummaryKeySnapshot,
        onMissingKey: MissingKeyStrategy
    ) async throws -> [CipherSummary] {
        let total = records.count
        let workerCount = max(1, min(ProcessInfo.processInfo.activeProcessorCount, maxSummaryConcurrency))
        let chunkCount = min(workerCount, total)
        let baseChunkSize = total / chunkCount
        let remainder = total % chunkCount

        return try await withThrowingTaskGroup(of: (Int, [CipherSummary]).self) { group in
            var start = 0
            for chunkIndex in 0..<chunkCount {
                let length = baseChunkSize + (chunkIndex < remainder ? 1 : 0)
                let end = start + length
                let range = start..<end
                start = end

                group.addTask {
                    let chunk = try Self.decryptSummaryRange(
                        records,
                        range: range,
                        snapshot: snapshot,
                        onMissingKey: onMissingKey
                    )
                    return (chunkIndex, chunk)
                }
            }

            var orderedChunks = Array(repeating: [CipherSummary](), count: chunkCount)
            var totalSummaries = 0
            for try await (chunkIndex, chunk) in group {
                orderedChunks[chunkIndex] = chunk
                totalSummaries += chunk.count
            }

            var combined: [CipherSummary] = []
            combined.reserveCapacity(totalSummaries)
            for chunk in orderedChunks {
                combined.append(contentsOf: chunk)
            }
            return combined
        }
    }

    nonisolated private static func decryptSummaryRange(
        _ records: [CipherRecordInput],
        range: Range<Int>,
        snapshot: SummaryKeySnapshot,
        onMissingKey: MissingKeyStrategy
    ) throws -> [CipherSummary] {
        let decoder = BitwardenJSON.decoder()

        var summaries: [CipherSummary] = []
        summaries.reserveCapacity(range.count)

        for index in range {
            if snapshot.userKey.isErased {
                throw VaultKeyringError.locked
            }

            let record = records[index]
            let payload: CipherPayload?
            if let blob = record.encBlob, !blob.isEmpty {
                payload = try? decoder.decode(CipherPayload.self, from: Data(blob.utf8))
            } else {
                payload = nil
            }

            let collectionIDs = payload?.collectionIds ?? []
            let hasAttachments = !(payload?.attachments?.isEmpty ?? true)

            let baseKey: SymmetricCryptoKey
            if let orgID = record.organizationID {
                guard let orgKey = snapshot.organizationKeys[orgID] else {
                    switch onMissingKey {
                    case .placeholder(let placeholderName):
                        summaries.append(
                            Self.makePlaceholderSummary(
                                record: record,
                                name: placeholderName,
                                collectionIDs: collectionIDs,
                                hasAttachments: hasAttachments
                            )
                        )
                        continue
                    case .skip:
                        continue
                    case .fail:
                        throw VaultKeyringError.organizationKeyUnavailable(orgID)
                    }
                }
                baseKey = orgKey
            } else {
                baseKey = snapshot.userKey
            }

            if baseKey.isErased {
                throw VaultKeyringError.locked
            }

            let allowLegacyBase = snapshot.isLegacyUserKey && record.organizationID == nil
            let itemKey: SymmetricCryptoKey?
            if let encCipherKey = record.encCipherKey {
                do {
                    itemKey = try Self.unwrapSymmetricKey(
                        encCipherKey,
                        using: baseKey,
                        allowLegacyEnvelope: allowLegacyBase
                    )
                } catch VaultKeyringError.locked {
                    throw VaultKeyringError.locked
                } catch {
                    switch onMissingKey {
                    case .placeholder(let placeholderName):
                        summaries.append(
                            Self.makePlaceholderSummary(
                                record: record,
                                name: placeholderName,
                                collectionIDs: collectionIDs,
                                hasAttachments: hasAttachments
                            )
                        )
                        continue
                    case .skip:
                        continue
                    case .fail:
                        throw error
                    }
                }
            } else {
                itemKey = nil
            }
            defer { itemKey?.erase() }

            let effectiveKey = itemKey ?? baseKey
            let allowLegacyEffective = allowLegacyBase && itemKey == nil

            let name: String
            do {
                name = try Self.decryptText(
                    record.encName,
                    using: effectiveKey,
                    allowLegacyEnvelope: allowLegacyEffective
                )
            } catch VaultKeyringError.locked {
                throw VaultKeyringError.locked
            } catch {
                switch onMissingKey {
                case .placeholder(let placeholderName):
                    summaries.append(
                        Self.makePlaceholderSummary(
                            record: record,
                            name: placeholderName,
                            collectionIDs: collectionIDs,
                            hasAttachments: hasAttachments
                        )
                    )
                    continue
                case .skip:
                    continue
                case .fail:
                    throw error
                }
            }

            var subtitle: String?
            var domains: [String] = []
            var iconDomain: String?
            var hasTOTP = false
            var hasPasskey = false

            switch record.type {
            case .login:
                if let login = payload?.login {
                    if let encUsername = login.username,
                       let username = try Self.decryptOptionalSummaryText(
                           encUsername,
                           using: effectiveKey,
                           allowLegacyEnvelope: allowLegacyEffective
                       ),
                       !username.isEmpty {
                        subtitle = username
                    }
                    // Presence checks only: never decrypt TOTP seeds or FIDO2 private keys.
                    hasTOTP = login.totp != nil
                    hasPasskey = !(login.fido2Credentials?.isEmpty ?? true)

                    if let uris = login.uris, !uris.isEmpty {
                        var seenDomains = Set<String>()
                        domains.reserveCapacity(uris.count)
                        for uriEntry in uris {
                            guard let encURI = uriEntry.uri,
                                  let rawURI = try Self.decryptOptionalSummaryText(
                                      encURI,
                                      using: effectiveKey,
                                      allowLegacyEnvelope: allowLegacyEffective
                                  ),
                                  let normalized = BlindIndex.normalizeDomain(rawURI) else {
                                continue
                            }
                            if seenDomains.insert(normalized.host).inserted {
                                domains.append(normalized.host)
                            }
                        }
                        iconDomain = domains.first
                    }
                }

            case .card:
                if let card = payload?.card {
                    subtitle = try Self.cardSummarySubtitle(
                        card: card,
                        using: effectiveKey,
                        allowLegacyEnvelope: allowLegacyEffective
                    )
                }

            case .identity:
                if let identity = payload?.identity {
                    subtitle = try Self.identitySummarySubtitle(
                        identity: identity,
                        using: effectiveKey,
                        allowLegacyEnvelope: allowLegacyEffective
                    )
                }

            case .secureNote:
                // Never decrypt secure note body in summary mode.
                subtitle = nil

            case .sshKey:
                // Decrypt only the public fingerprint; never decrypt SSH private keys.
                if let encFingerprint = payload?.sshKey?.keyFingerprint,
                   let fingerprint = try Self.decryptOptionalSummaryText(
                       encFingerprint,
                       using: effectiveKey,
                       allowLegacyEnvelope: allowLegacyEffective
                   ),
                   !fingerprint.isEmpty {
                    subtitle = fingerprint
                }
            }

            summaries.append(
                CipherSummary(
                    id: record.id,
                    accountID: record.accountID,
                    type: record.type,
                    name: name,
                    subtitle: subtitle,
                    folderID: record.folderID,
                    organizationID: record.organizationID,
                    collectionIDs: collectionIDs,
                    favorite: record.favorite,
                    reprompt: record.reprompt,
                    hasTOTP: hasTOTP,
                    hasPasskey: hasPasskey,
                    hasAttachments: hasAttachments,
                    domains: domains,
                    iconDomain: iconDomain,
                    revisionDate: record.revisionDate,
                    creationDate: record.creationDate,
                    deletedDate: record.deletedDate,
                    archivedDate: record.archivedDate,
                    hasPendingChanges: record.hasPendingChanges,
                    pendingIssue: record.pendingIssue
                )
            )
        }

        return summaries
    }

    /// Decrypts only the login TOTP secret field for a single cipher record without decrypting
    /// passwords, notes, URIs, passkeys, custom fields, attachments, or password history.
    public func decryptLoginTOTP(
        accountID: String,
        record: CipherRecordInput
    ) throws -> String? {
        guard record.type == .login,
              let blob = record.encBlob,
              !blob.isEmpty else {
            return nil
        }

        let payload: CipherPayload
        do {
            payload = try CipherPayload.decode(from: blob)
        } catch {
            throw VaultKeyringError.decryptionFailed
        }

        guard let encTOTP = payload.login?.totp else {
            return nil
        }

        let context = try requireContext(for: accountID)
        let baseKey = try resolveBaseKey(in: context, organizationID: record.organizationID)
        let allowLegacyBase = context.isLegacyUserKey && record.organizationID == nil
        let itemKey = try record.encCipherKey.map {
            try Self.unwrapSymmetricKey($0, using: baseKey, allowLegacyEnvelope: allowLegacyBase)
        }
        defer { itemKey?.erase() }
        let effectiveKey = itemKey ?? baseKey
        let allowLegacyEffective = allowLegacyBase && itemKey == nil

        return try Self.decryptText(encTOTP, using: effectiveKey, allowLegacyEnvelope: allowLegacyEffective)
    }

    /// Decrypts ONLY strictly allowlisted non-secret fields of a cipher for encrypted full-field
    /// search indexing.
    ///
    /// Security invariant: passwords, TOTP seeds, full card numbers, CVVs, SSNs, passport/license
    /// numbers, hidden custom fields, password history, SSH/FIDO2 private keys, and `reprompt != 0`
    /// notes or custom fields are NEVER decrypted.
    public func decryptSearchDocument(
        accountID: String,
        record: CipherRecordInput
    ) throws -> SearchDocumentCipher {
        let context = try requireContext(for: accountID)
        let baseKey = try resolveBaseKey(in: context, organizationID: record.organizationID)
        let allowLegacyBase = context.isLegacyUserKey && record.organizationID == nil

        let itemKey = try record.encCipherKey.map {
            try Self.unwrapSymmetricKey($0, using: baseKey, allowLegacyEnvelope: allowLegacyBase)
        }
        defer { itemKey?.erase() }
        let effectiveKey = itemKey ?? baseKey
        let allowLegacy = allowLegacyBase && itemKey == nil

        let payload: CipherPayload
        if let blob = record.encBlob, !blob.isEmpty {
            do {
                payload = try CipherPayload.decode(from: blob)
            } catch {
                throw VaultKeyringError.decryptionFailed
            }
        } else {
            payload = CipherPayload()
        }

        let name = try Self.decryptText(record.encName, using: effectiveKey, allowLegacyEnvelope: allowLegacy)

        // Never decrypt notes or custom fields when reprompt != 0.
        let notes: String?
        if record.reprompt == 0, let encNotes = record.encNotes {
            notes = try Self.decryptText(encNotes, using: effectiveKey, allowLegacyEnvelope: allowLegacy)
        } else {
            notes = nil
        }

        var loginUsername: String?
        var loginURIs: [String] = []
        var passkeyRPIDs: [String] = []
        var hasTOTP = false
        var hasPasskey = false
        if let login = payload.login {
            // Presence checks only: never decrypt password, totp, or fido2Credentials[].keyValue.
            hasTOTP = login.totp != nil
            hasPasskey = !(login.fido2Credentials?.isEmpty ?? true)
            if let encUsername = login.username {
                loginUsername = try Self.decryptText(encUsername, using: effectiveKey, allowLegacyEnvelope: allowLegacy)
            }
            for entry in login.uris ?? [] {
                if let encURI = entry.uri {
                    loginURIs.append(
                        try Self.decryptText(encURI, using: effectiveKey, allowLegacyEnvelope: allowLegacy)
                    )
                }
            }
            for cred in login.fido2Credentials ?? [] {
                if let encRPID = cred.rpId {
                    passkeyRPIDs.append(
                        try Self.decryptText(encRPID, using: effectiveKey, allowLegacyEnvelope: allowLegacy)
                    )
                }
            }
        }

        var cardBrand: String?
        var cardholderName: String?
        var cardLastFour: String?
        if let card = payload.card {
            // Never decrypt card.code (CVV); decrypt card.number strictly into an erasable Data buffer
            // and extract only the last 4 ASCII digits.
            if let encBrand = card.brand {
                cardBrand = try Self.decryptText(encBrand, using: effectiveKey, allowLegacyEnvelope: allowLegacy)
            }
            if let encHolder = card.cardholderName {
                cardholderName = try Self.decryptText(encHolder, using: effectiveKey, allowLegacyEnvelope: allowLegacy)
            }
            if let encNumber = card.number {
                cardLastFour = try Self.decryptCardLastFourDigits(
                    encNumber,
                    using: effectiveKey,
                    allowLegacyEnvelope: allowLegacy
                )
            }
        }

        var identityEmail: String?
        var identityFirstName: String?
        var identityMiddleName: String?
        var identityLastName: String?
        var identityUsername: String?
        var identityCompany: String?
        var identitySearchValues: [String] = []
        if let identity = payload.identity {
            // Strictly allowlisted non-sensitive identity attributes; NEVER ssn, passportNumber, or licenseNumber.
            func decryptAllowed(_ enc: EncString?) throws -> String? {
                guard let enc else { return nil }
                let value = try Self.decryptText(enc, using: effectiveKey, allowLegacyEnvelope: allowLegacy)
                let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty {
                    identitySearchValues.append(trimmed)
                }
                return value
            }
            _ = try decryptAllowed(identity.title)
            identityFirstName = try decryptAllowed(identity.firstName)
            identityMiddleName = try decryptAllowed(identity.middleName)
            identityLastName = try decryptAllowed(identity.lastName)
            identityUsername = try decryptAllowed(identity.username)
            identityCompany = try decryptAllowed(identity.company)
            identityEmail = try decryptAllowed(identity.email)
            _ = try decryptAllowed(identity.phone)
            _ = try decryptAllowed(identity.address1)
            _ = try decryptAllowed(identity.address2)
            _ = try decryptAllowed(identity.address3)
            _ = try decryptAllowed(identity.city)
            _ = try decryptAllowed(identity.state)
            _ = try decryptAllowed(identity.postalCode)
            _ = try decryptAllowed(identity.country)
        }

        var sshFingerprint: String?
        var sshPublicKeyComment: String?
        if let ssh = payload.sshKey {
            // Never decrypt ssh.privateKey; extract only fingerprint and trailing public-key comment.
            if let encFP = ssh.keyFingerprint {
                sshFingerprint = try Self.decryptText(encFP, using: effectiveKey, allowLegacyEnvelope: allowLegacy)
            }
            if let encPub = ssh.publicKey {
                var pubBytes = try Self.decryptData(encPub, using: effectiveKey, allowLegacyEnvelope: allowLegacy)
                defer { pubBytes.withUnsafeMutableBytes(SecureBytes.erase) }
                if let pubText = String(data: pubBytes, encoding: .utf8) {
                    let parts = pubText.trimmingCharacters(in: .whitespacesAndNewlines)
                        .split(maxSplits: 2, omittingEmptySubsequences: true, whereSeparator: \.isWhitespace)
                    if parts.count == 3 {
                        let comment = String(parts[2]).trimmingCharacters(in: .whitespacesAndNewlines)
                        if !comment.isEmpty {
                            sshPublicKeyComment = comment
                        }
                    }
                }
            }
        }

        var customFields: [SearchDocumentCipher.CustomField] = []
        if record.reprompt == 0 {
            for field in payload.fields ?? [] where field.type != .hidden {
                let fieldName = try field.name.map {
                    try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy)
                }
                let fieldValue = try field.value.map {
                    try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy)
                }
                customFields.append(.init(name: fieldName, value: fieldValue))
            }
        }

        return SearchDocumentCipher(
            id: record.id,
            type: record.type,
            name: name,
            notes: notes,
            folderID: record.folderID,
            organizationID: record.organizationID,
            collectionIDs: payload.collectionIds ?? [],
            favorite: record.favorite,
            reprompt: record.reprompt,
            hasTOTP: hasTOTP,
            hasPasskey: hasPasskey,
            hasAttachments: !(payload.attachments?.isEmpty ?? true),
            loginUsername: loginUsername,
            loginURIs: loginURIs,
            passkeyRPIDs: passkeyRPIDs,
            cardBrand: cardBrand,
            cardholderName: cardholderName,
            cardLastFour: cardLastFour,
            identityEmail: identityEmail,
            identityFirstName: identityFirstName,
            identityMiddleName: identityMiddleName,
            identityLastName: identityLastName,
            identityUsername: identityUsername,
            identityCompany: identityCompany,
            identitySearchValues: identitySearchValues,
            sshFingerprint: sshFingerprint,
            sshPublicKeyComment: sshPublicKeyComment,
            customFields: customFields,
            revisionDate: record.revisionDate,
            creationDate: record.creationDate,
            deletedDate: record.deletedDate,
            archivedDate: record.archivedDate
        )
    }

    /// Performs full just-in-time decryption of a single cipher record, including all secret fields.
    public func decryptDetail(
        accountID: String,
        record: CipherRecordInput
    ) throws -> PlaintextCipher {
        let context = try requireContext(for: accountID)
        let baseKey = try resolveBaseKey(in: context, organizationID: record.organizationID)
        let allowLegacyBase = context.isLegacyUserKey && record.organizationID == nil

        let itemKey = try record.encCipherKey.map {
            try Self.unwrapSymmetricKey($0, using: baseKey, allowLegacyEnvelope: allowLegacyBase)
        }
        defer { itemKey?.erase() }
        let effectiveKey = itemKey ?? baseKey
        let allowLegacy = allowLegacyBase && itemKey == nil

        let payload: CipherPayload
        if let blob = record.encBlob, !blob.isEmpty {
            do {
                payload = try CipherPayload.decode(from: blob)
            } catch {
                throw VaultKeyringError.decryptionFailed
            }
        } else {
            payload = CipherPayload()
        }

        let name = try Self.decryptText(record.encName, using: effectiveKey, allowLegacyEnvelope: allowLegacy)
        let notes = try record.encNotes.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) }

        let plaintextLogin: PlaintextLogin? = try payload.login.map { login in
            let username = try login.username.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) }
            let password = try login.password.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) }
            let totp = try login.totp.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) }

            let uris: [PlaintextUri] = try (login.uris ?? []).compactMap { entry in
                guard let encURI = entry.uri else { return nil }
                return PlaintextUri(
                    uri: try Self.decryptText(encURI, using: effectiveKey, allowLegacyEnvelope: allowLegacy),
                    match: entry.match
                )
            }

            let passkeys: [PlaintextPasskey] = try (login.fido2Credentials ?? []).map { cred in
                PlaintextPasskey(
                    credentialID: try cred.credentialId.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                    keyType: try cred.keyType.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                    keyAlgorithm: try cred.keyAlgorithm.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                    keyCurve: try cred.keyCurve.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                    keyValue: try cred.keyValue.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                    rpID: try cred.rpId.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                    rpName: try cred.rpName.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                    userHandle: try cred.userHandle.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                    userName: try cred.userName.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                    userDisplayName: try cred.userDisplayName.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                    counter: try cred.counter.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                    discoverable: try cred.discoverable.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                    creationDate: cred.creationDate
                )
            }

            return PlaintextLogin(
                username: username,
                password: password,
                totp: totp,
                uris: uris,
                passkeys: passkeys,
                passwordRevisionDate: login.passwordRevisionDate
            )
        }

        let plaintextCard: PlaintextCard? = try payload.card.map { card in
            PlaintextCard(
                cardholderName: try card.cardholderName.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                brand: try card.brand.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                number: try card.number.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                expMonth: try card.expMonth.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                expYear: try card.expYear.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                code: try card.code.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) }
            )
        }

        let plaintextIdentity: PlaintextIdentity? = try payload.identity.map { identity in
            PlaintextIdentity(
                title: try identity.title.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                firstName: try identity.firstName.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                middleName: try identity.middleName.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                lastName: try identity.lastName.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                address1: try identity.address1.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                address2: try identity.address2.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                address3: try identity.address3.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                city: try identity.city.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                state: try identity.state.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                postalCode: try identity.postalCode.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                country: try identity.country.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                company: try identity.company.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                email: try identity.email.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                phone: try identity.phone.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                ssn: try identity.ssn.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                username: try identity.username.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                passportNumber: try identity.passportNumber.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                licenseNumber: try identity.licenseNumber.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) }
            )
        }

        let plaintextSecureNote: PlaintextSecureNote? = payload.secureNote.map { note in
            PlaintextSecureNote(type: note.type)
        }

        let plaintextSshKey: PlaintextSshKey? = try payload.sshKey.map { ssh in
            PlaintextSshKey(
                privateKey: try ssh.privateKey.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                publicKey: try ssh.publicKey.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                keyFingerprint: try ssh.keyFingerprint.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) }
            )
        }

        let plaintextFields: [PlaintextField] = try (payload.fields ?? []).map { field in
            PlaintextField(
                type: field.type,
                name: try field.name.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                value: try field.value.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) },
                linkedID: field.linkedId
            )
        }

        let plaintextAttachments: [PlaintextAttachment] = try (payload.attachments ?? []).map { att in
            let fileName = try att.fileName.map { try Self.decryptText($0, using: effectiveKey, allowLegacyEnvelope: allowLegacy) } ?? ""
            return PlaintextAttachment(
                id: att.id ?? "",
                fileName: fileName,
                size: att.size,
                sizeName: att.sizeName,
                url: att.url,
                hasEncryptionKey: att.key != nil
            )
        }

        let plaintextHistory: [PlaintextPasswordHistory] = try (payload.passwordHistory ?? []).map { entry in
            PlaintextPasswordHistory(
                password: try Self.decryptText(entry.password, using: effectiveKey, allowLegacyEnvelope: allowLegacy),
                lastUsedDate: entry.lastUsedDate
            )
        }

        return PlaintextCipher(
            id: record.id,
            type: record.type,
            name: name,
            notes: notes,
            folderID: record.folderID,
            organizationID: record.organizationID,
            collectionIDs: payload.collectionIds ?? [],
            favorite: record.favorite,
            reprompt: record.reprompt,
            edit: record.edit,
            viewPassword: record.viewPassword,
            usesPerItemKey: record.encCipherKey != nil,
            login: plaintextLogin,
            card: plaintextCard,
            identity: plaintextIdentity,
            secureNote: plaintextSecureNote,
            sshKey: plaintextSshKey,
            fields: plaintextFields,
            attachments: plaintextAttachments,
            passwordHistory: plaintextHistory,
            revisionDate: record.revisionDate,
            creationDate: record.creationDate,
            deletedDate: record.deletedDate,
            archivedDate: record.archivedDate
        )
    }

    /// Decrypts a batch of folder names in a single actor hop.
    public func decryptFolderNames(
        accountID: String,
        folders: [(id: String, encName: EncString?, revisionDate: Date)]
    ) throws -> [FolderSummary] {
        let context = try requireContext(for: accountID)
        var summaries: [FolderSummary] = []
        summaries.reserveCapacity(folders.count)

        for folder in folders {
            let name: String
            if let encName = folder.encName {
                name = try Self.decryptText(
                    encName,
                    using: context.userKey,
                    allowLegacyEnvelope: context.isLegacyUserKey
                )
            } else {
                name = ""
            }
            summaries.append(
                FolderSummary(
                    id: folder.id,
                    accountID: accountID,
                    name: name,
                    itemCount: 0,
                    revisionDate: folder.revisionDate
                )
            )
        }

        return summaries
    }

    /// Encrypts a full `PlaintextCipher` using an existing per-item key (when provided),
    /// a fresh per-item key, or the account/organization key directly, populating encrypted
    /// URI checksums for login items and preserving existing encrypted attachment metadata.
    ///
    /// When `existingEncCipherKey` is supplied, the existing per-item key is unwrapped and reused
    /// so server-side attachments remain decryptable. When `existingEncCipherKey` is `nil` and
    /// `existingAttachments` is non-empty, the cipher stays on `baseKey` so legacy user-keyed
    /// attachments are never orphaned.
    public func encryptCipher(
        accountID: String,
        plaintext: PlaintextCipher,
        generatePerItemKey: Bool = true,
        existingEncCipherKey: EncString? = nil,
        existingAttachments: [AttachmentModel]? = nil
    ) throws -> EncryptedCipherResult {
        try encryptCipher(
            accountID: accountID,
            plaintext: plaintext,
            generatePerItemKey: generatePerItemKey,
            existingEncCipherKey: existingEncCipherKey,
            existingAttachments: existingAttachments,
            sourceOrganizationID: plaintext.organizationID
        )
    }

    /// Encrypts a full `PlaintextCipher` with explicit cross-vault `sourceOrganizationID` re-keying.
    ///
    /// When `sourceOrganizationID != plaintext.organizationID` and `existingEncCipherKey` is supplied,
    /// the existing per-item key is unwrapped using `sourceOrganizationID`'s key and re-wrapped using
    /// `plaintext.organizationID`'s key so existing server-side attachments stay decryptable across
    /// personal <-> organization and org <-> org moves.
    public func encryptCipher(
        accountID: String,
        plaintext: PlaintextCipher,
        generatePerItemKey: Bool = true,
        existingEncCipherKey: EncString? = nil,
        existingAttachments: [AttachmentModel]? = nil,
        sourceOrganizationID: String?
    ) throws -> EncryptedCipherResult {
        let context = try requireContext(for: accountID)
        // Refuse to write personal ciphers under an expanded legacy 32-byte UserKey, as no
        // official Bitwarden/Vaultwarden client can verify the locally-derived MAC half.
        if context.isLegacyUserKey && plaintext.organizationID == nil {
            throw VaultKeyringError.encryptionFailed
        }
        let baseKey = try resolveBaseKey(in: context, organizationID: plaintext.organizationID)

        let itemKey: SymmetricCryptoKey?
        let encCipherKey: EncString?
        if let existingEncCipherKey {
            if sourceOrganizationID != plaintext.organizationID {
                let sourceBaseKey = try resolveBaseKey(in: context, organizationID: sourceOrganizationID)
                let unwrapped = try Self.unwrapSymmetricKey(existingEncCipherKey, using: sourceBaseKey)
                itemKey = unwrapped
                encCipherKey = try Self.wrapSymmetricKey(unwrapped, using: baseKey)
            } else {
                itemKey = try Self.unwrapSymmetricKey(existingEncCipherKey, using: baseKey)
                encCipherKey = existingEncCipherKey
            }
        } else if generatePerItemKey && (existingAttachments?.isEmpty ?? true) {
            let generated: SymmetricCryptoKey
            do {
                generated = try SymmetricCryptoKey.random()
            } catch {
                throw VaultKeyringError.encryptionFailed
            }
            itemKey = generated
            encCipherKey = try Self.wrapSymmetricKey(generated, using: baseKey)
        } else {
            itemKey = nil
            encCipherKey = nil
        }
        defer { itemKey?.erase() }

        let effectiveKey = itemKey ?? baseKey

        let encName = try Self.encryptText(plaintext.name, using: effectiveKey)
        let encNotes = try plaintext.notes.map { try Self.encryptText($0, using: effectiveKey) }

        let encLogin: LoginModel? = try plaintext.login.map { login in
            let uris: [LoginUriModel]? = try login.uris.isEmpty ? nil : login.uris.map { entry in
                let checksum = LoginURIChecksum.encoded(entry.uri)
                return LoginUriModel(
                    uri: try Self.encryptText(entry.uri, using: effectiveKey),
                    match: entry.match,
                    uriChecksum: try Self.encryptText(checksum, using: effectiveKey)
                )
            }

            let passkeys: [Fido2CredentialModel]? = try login.passkeys.isEmpty ? nil : login.passkeys.map { pk in
                Fido2CredentialModel(
                    credentialId: try pk.credentialID.map { try Self.encryptText($0, using: effectiveKey) },
                    keyType: try pk.keyType.map { try Self.encryptText($0, using: effectiveKey) },
                    keyAlgorithm: try pk.keyAlgorithm.map { try Self.encryptText($0, using: effectiveKey) },
                    keyCurve: try pk.keyCurve.map { try Self.encryptText($0, using: effectiveKey) },
                    keyValue: try pk.keyValue.map { try Self.encryptText($0, using: effectiveKey) },
                    rpId: try pk.rpID.map { try Self.encryptText($0, using: effectiveKey) },
                    rpName: try pk.rpName.map { try Self.encryptText($0, using: effectiveKey) },
                    userHandle: try pk.userHandle.map { try Self.encryptText($0, using: effectiveKey) },
                    userName: try pk.userName.map { try Self.encryptText($0, using: effectiveKey) },
                    userDisplayName: try pk.userDisplayName.map { try Self.encryptText($0, using: effectiveKey) },
                    counter: try pk.counter.map { try Self.encryptText($0, using: effectiveKey) },
                    discoverable: try pk.discoverable.map { try Self.encryptText($0, using: effectiveKey) },
                    creationDate: pk.creationDate
                )
            }

            return LoginModel(
                username: try login.username.map { try Self.encryptText($0, using: effectiveKey) },
                password: try login.password.map { try Self.encryptText($0, using: effectiveKey) },
                totp: try login.totp.map { try Self.encryptText($0, using: effectiveKey) },
                uris: uris,
                fido2Credentials: passkeys,
                passwordRevisionDate: login.passwordRevisionDate
            )
        }

        let encCard: CardModel? = try plaintext.card.map { card in
            CardModel(
                cardholderName: try card.cardholderName.map { try Self.encryptText($0, using: effectiveKey) },
                brand: try card.brand.map { try Self.encryptText($0, using: effectiveKey) },
                number: try card.number.map { try Self.encryptText($0, using: effectiveKey) },
                expMonth: try card.expMonth.map { try Self.encryptText($0, using: effectiveKey) },
                expYear: try card.expYear.map { try Self.encryptText($0, using: effectiveKey) },
                code: try card.code.map { try Self.encryptText($0, using: effectiveKey) }
            )
        }

        let encIdentity: IdentityModel? = try plaintext.identity.map { identity in
            IdentityModel(
                title: try identity.title.map { try Self.encryptText($0, using: effectiveKey) },
                firstName: try identity.firstName.map { try Self.encryptText($0, using: effectiveKey) },
                middleName: try identity.middleName.map { try Self.encryptText($0, using: effectiveKey) },
                lastName: try identity.lastName.map { try Self.encryptText($0, using: effectiveKey) },
                address1: try identity.address1.map { try Self.encryptText($0, using: effectiveKey) },
                address2: try identity.address2.map { try Self.encryptText($0, using: effectiveKey) },
                address3: try identity.address3.map { try Self.encryptText($0, using: effectiveKey) },
                city: try identity.city.map { try Self.encryptText($0, using: effectiveKey) },
                state: try identity.state.map { try Self.encryptText($0, using: effectiveKey) },
                postalCode: try identity.postalCode.map { try Self.encryptText($0, using: effectiveKey) },
                country: try identity.country.map { try Self.encryptText($0, using: effectiveKey) },
                company: try identity.company.map { try Self.encryptText($0, using: effectiveKey) },
                email: try identity.email.map { try Self.encryptText($0, using: effectiveKey) },
                phone: try identity.phone.map { try Self.encryptText($0, using: effectiveKey) },
                ssn: try identity.ssn.map { try Self.encryptText($0, using: effectiveKey) },
                username: try identity.username.map { try Self.encryptText($0, using: effectiveKey) },
                passportNumber: try identity.passportNumber.map { try Self.encryptText($0, using: effectiveKey) },
                licenseNumber: try identity.licenseNumber.map { try Self.encryptText($0, using: effectiveKey) }
            )
        }

        let encSecureNote: SecureNoteModel? = plaintext.secureNote.map { note in
            SecureNoteModel(type: note.type)
        }

        let encSshKey: SshKeyModel? = try plaintext.sshKey.map { ssh in
            SshKeyModel(
                privateKey: try ssh.privateKey.map { try Self.encryptText($0, using: effectiveKey) },
                publicKey: try ssh.publicKey.map { try Self.encryptText($0, using: effectiveKey) },
                keyFingerprint: try ssh.keyFingerprint.map { try Self.encryptText($0, using: effectiveKey) }
            )
        }

        let encFields: [FieldModel]? = try plaintext.fields.isEmpty ? nil : plaintext.fields.map { field in
            FieldModel(
                type: field.type,
                name: try field.name.map { try Self.encryptText($0, using: effectiveKey) },
                value: try field.value.map { try Self.encryptText($0, using: effectiveKey) },
                linkedId: field.linkedID
            )
        }

        let encHistory: [PasswordHistoryModel]? = try plaintext.passwordHistory.isEmpty ? nil : plaintext.passwordHistory.map { entry in
            PasswordHistoryModel(
                password: try Self.encryptText(entry.password, using: effectiveKey),
                lastUsedDate: entry.lastUsedDate
            )
        }

        let payload = CipherPayload(
            login: encLogin,
            card: encCard,
            identity: encIdentity,
            secureNote: encSecureNote,
            sshKey: encSshKey,
            fields: encFields,
            attachments: existingAttachments?.isEmpty == false ? existingAttachments : nil,
            collectionIds: plaintext.collectionIDs.isEmpty ? nil : plaintext.collectionIDs,
            passwordHistory: encHistory
        )

        return EncryptedCipherResult(
            encName: encName,
            encNotes: encNotes,
            payload: payload,
            encCipherKey: encCipherKey
        )
    }

    // MARK: - Bitwarden Send Cryptography

    /// Decrypts a `SendResponse` by unwrapping its 16-byte secret with `userKey`,
    /// deriving the HKDF Send content key, and decrypting name, notes, text, and file metadata.
    public func decryptSend(
        accountID: String,
        send: SendResponse,
        vaultBaseURL: URL? = nil
    ) throws -> PlaintextSend {
        let context = try requireContext(for: accountID)

        var secret = try Self.decryptData(send.key, using: context.userKey)
        defer { secret.withUnsafeMutableBytes(SecureBytes.erase) }

        let contentKey: SymmetricCryptoKey
        do {
            contentKey = try SendCryptography.contentKey(secret: secret)
        } catch {
            throw VaultKeyringError.decryptionFailed
        }
        defer { contentKey.erase() }

        let name = try Self.decryptText(send.name, using: contentKey)
        let notes = try send.notes.map { try Self.decryptText($0, using: contentKey) }
        let text = try send.text?.text.map { try Self.decryptText($0, using: contentKey) }
        let fileName = try send.file.map { try Self.decryptText($0.fileName, using: contentKey) }

        let shareURL: String?
        if let vaultBaseURL {
            let trimmedBase = vaultBaseURL.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            shareURL = "\(trimmedBase)/#/send/\(send.accessId)/\(Base64URL.encode(secret))"
        } else {
            shareURL = nil
        }

        return PlaintextSend(
            id: send.id,
            accessID: send.accessId,
            type: send.type,
            name: name,
            notes: notes,
            text: text,
            textHidden: send.text?.hidden ?? false,
            fileID: send.file?.id,
            fileName: fileName,
            fileSize: send.file?.size,
            fileSizeName: send.file?.sizeName,
            hasPassword: !(send.password?.isEmpty ?? true),
            maxAccessCount: send.maxAccessCount,
            accessCount: send.accessCount,
            disabled: send.disabled,
            hideEmail: send.hideEmail ?? false,
            revisionDate: send.revisionDate,
            expirationDate: send.expirationDate,
            deletionDate: send.deletionDate,
            shareURL: shareURL
        )
    }

    /// Encrypts a `SendDraft` into a wire `SendRequest`, generating a fresh 16-byte Send secret
    /// (or reusing `existingEncryptedKey` when editing an existing Send).
    public func encryptSend(
        accountID: String,
        draft: SendDraft,
        existingEncryptedKey: EncString? = nil
    ) throws -> EncryptedSendResult {
        let context = try requireContext(for: accountID)

        var secret: Data
        let encryptedKey: EncString
        if let existingEncryptedKey {
            secret = try Self.decryptData(existingEncryptedKey, using: context.userKey)
            guard secret.count == 16 else {
                secret.withUnsafeMutableBytes(SecureBytes.erase)
                throw VaultKeyringError.decryptionFailed
            }
            encryptedKey = existingEncryptedKey
        } else {
            do {
                secret = try SecureRandom.bytes(16)
            } catch {
                throw VaultKeyringError.encryptionFailed
            }
            encryptedKey = try Self.encryptData(secret, using: context.userKey)
        }
        defer { secret.withUnsafeMutableBytes(SecureBytes.erase) }

        let contentKey: SymmetricCryptoKey
        do {
            contentKey = try SendCryptography.contentKey(secret: secret)
        } catch {
            throw VaultKeyringError.encryptionFailed
        }

        do {
            let encName = try Self.encryptText(draft.name, using: contentKey)
            let encNotes = try draft.notes.map { try Self.encryptText($0, using: contentKey) }

            let textModel: SendTextModel?
            let fileModel: SendFileRequest?
            switch draft.type {
            case .text:
                let encText = try draft.text.map { try Self.encryptText($0, using: contentKey) }
                textModel = SendTextModel(text: encText, hidden: draft.textHidden)
                fileModel = nil
            case .file:
                guard let fileName = draft.fileName, !fileName.isEmpty else {
                    throw VaultKeyringError.encryptionFailed
                }
                textModel = nil
                fileModel = SendFileRequest(
                    fileName: try Self.encryptText(fileName, using: contentKey)
                )
            }

            let passwordHash: String?
            if let password = draft.password, !password.isEmpty {
                do {
                    passwordHash = try SendCryptography.passwordVerifier(password, secret: secret)
                } catch {
                    throw VaultKeyringError.encryptionFailed
                }
            } else {
                passwordHash = nil
            }

            let request = SendRequest(
                type: draft.type,
                key: encryptedKey,
                name: encName,
                notes: encNotes,
                text: textModel,
                file: fileModel,
                fileLength: draft.fileLength,
                password: passwordHash,
                authType: draft.authType,
                emails: draft.emails,
                maxAccessCount: draft.maxAccessCount,
                expirationDate: draft.expirationDate,
                deletionDate: draft.deletionDate,
                hideEmail: draft.hideEmail,
                disabled: draft.disabled
            )

            return EncryptedSendResult(
                request: request,
                contentKey: contentKey,
                shareKeyBase64URL: Base64URL.encode(secret)
            )
        } catch {
            contentKey.erase()
            throw error
        }
    }

    // MARK: - Cipher Attachments

    /// Output of `prepareAttachmentUpload(...)`.
    /// Callers MUST erase `contentKey` in a `defer` block once file encryption completes.
    public struct PreparedAttachmentUpload: Sendable {
        public let contentKey: SymmetricCryptoKey
        public let wrappedKey: EncString
        public let encryptedFileName: EncString

        public init(
            contentKey: SymmetricCryptoKey,
            wrappedKey: EncString,
            encryptedFileName: EncString
        ) {
            self.contentKey = contentKey
            self.wrappedKey = wrappedKey
            self.encryptedFileName = encryptedFileName
        }
    }

    /// Output of `resolveAttachmentDecryption(...)`.
    /// Callers MUST erase `contentKey` in a `defer` block once file decryption completes.
    public struct ResolvedAttachmentDecryption: Sendable {
        public let contentKey: SymmetricCryptoKey
        public let fileName: String?

        public init(contentKey: SymmetricCryptoKey, fileName: String?) {
            self.contentKey = contentKey
            self.fileName = fileName
        }
    }

    /// Generates a fresh 64-byte per-attachment symmetric key, wraps it and encrypts `fileName`
    /// under the cipher's effective key (per-item key -> organization key -> user key).
    public func prepareAttachmentUpload(
        accountID: String,
        fileName: String,
        encCipherKey: EncString? = nil,
        organizationID: String? = nil
    ) throws -> PreparedAttachmentUpload {
        let context = try requireContext(for: accountID)
        let baseKey = try resolveBaseKey(in: context, organizationID: organizationID)
        let itemKey = try encCipherKey.map { try Self.unwrapSymmetricKey($0, using: baseKey) }
        defer { itemKey?.erase() }
        let effectiveKey = itemKey ?? baseKey

        let attachmentKey: SymmetricCryptoKey
        do {
            attachmentKey = try SymmetricCryptoKey.random()
        } catch {
            throw VaultKeyringError.encryptionFailed
        }

        do {
            let wrappedKey = try Self.wrapSymmetricKey(attachmentKey, using: effectiveKey)
            let encryptedFileName = try Self.encryptText(fileName, using: effectiveKey)
            return PreparedAttachmentUpload(
                contentKey: attachmentKey,
                wrappedKey: wrappedKey,
                encryptedFileName: encryptedFileName
            )
        } catch {
            attachmentKey.erase()
            throw error
        }
    }

    /// Resolves the symmetric key used to decrypt an attachment binary payload (unwrapping
    /// `encAttachmentKey` under the cipher's effective key, or falling back to an isolated copy of
    /// the cipher's effective key for legacy keyless Bitwarden attachments) and optionally decrypts
    /// `encFileName`.
    public func resolveAttachmentDecryption(
        accountID: String,
        encAttachmentKey: EncString?,
        encFileName: EncString?,
        encCipherKey: EncString? = nil,
        organizationID: String? = nil
    ) throws -> ResolvedAttachmentDecryption {
        let context = try requireContext(for: accountID)
        let baseKey = try resolveBaseKey(in: context, organizationID: organizationID)
        let itemKey = try encCipherKey.map { try Self.unwrapSymmetricKey($0, using: baseKey) }
        defer { itemKey?.erase() }
        let effectiveKey = itemKey ?? baseKey

        let contentKey: SymmetricCryptoKey
        if let encAttachmentKey {
            contentKey = try Self.unwrapSymmetricKey(encAttachmentKey, using: effectiveKey)
        } else {
            contentKey = effectiveKey.isolatedCopy()
        }

        do {
            let decryptedName = try encFileName.map { try Self.decryptText($0, using: effectiveKey) }
            return ResolvedAttachmentDecryption(
                contentKey: contentKey,
                fileName: decryptedName
            )
        } catch {
            contentKey.erase()
            throw error
        }
    }

    /// Re-encrypts the unlocked account's 64-byte `UserKey` under `stretchedMasterKey`
    /// using canonical Bitwarden Type-2 AES-256-CBC + HMAC-SHA256 (`EncString`) for
    /// master password changes and KDF upgrades (`POST /api/accounts/password`, `POST /api/accounts/kdf`).
    public func wrapUserKey(
        accountID: String,
        using stretchedMasterKey: SymmetricCryptoKey
    ) throws -> EncString {
        let context = try requireContext(for: accountID)
        guard !context.isLegacyUserKey else {
            throw VaultKeyringError.unsupportedEncryptionType(EncryptionType.aesCbc256_B64.rawValue)
        }
        var rawUserKey: Data
        do {
            rawUserKey = try context.userKey.withLiveCombinedBytes { Data($0) }
        } catch CryptoError.keyErased {
            throw VaultKeyringError.locked
        } catch {
            throw VaultKeyringError.encryptionFailed
        }
        defer { rawUserKey.withUnsafeMutableBytes(SecureBytes.erase) }

        do {
            return try SymmetricCrypto.encrypt(rawUserKey, using: stretchedMasterKey)
        } catch {
            throw VaultKeyringError.encryptionFailed
        }
    }

    // MARK: - Login with Device Approval

    /// Wraps the unlocked account's 64-byte user key with an approving request's ephemeral
    /// RSA-2048 public key (SPKI DER) using Bitwarden's canonical RSA-OAEP-SHA1 envelope (type `4`).
    public func wrapUserKeyForDeviceApproval(
        accountID: String,
        recipientPublicKeySPKI: Data
    ) throws -> EncString {
        let context = try requireContext(for: accountID)
        // Legacy 32-byte UserKey accounts use a synthetic expanded MAC key locally; refuse to
        // export it as a modern 64-byte key to avoid corrupting legacy decryption on other devices.
        guard !context.isLegacyUserKey else {
            throw VaultKeyringError.unsupportedEncryptionType(EncryptionType.aesCbc256_B64.rawValue)
        }
        var rawUserKey: Data
        do {
            rawUserKey = try context.userKey.withLiveCombinedBytes { Data($0) }
        } catch CryptoError.keyErased {
            throw VaultKeyringError.locked
        } catch {
            throw VaultKeyringError.encryptionFailed
        }
        defer { rawUserKey.withUnsafeMutableBytes(SecureBytes.erase) }

        do {
            return try RSACrypto.encrypt(
                rawUserKey,
                publicKeySPKI: recipientPublicKeySPKI,
                type: .rsa2048_OaepSha1_B64
            )
        } catch {
            throw VaultKeyringError.encryptionFailed
        }
    }

    // MARK: - Private Key Installation & Resolution

    private func installContext(
        accountID: String,
        ownedUserKey: SymmetricCryptoKey,
        isLegacyUserKey: Bool,
        protectedPrivateKey: EncString?,
        protectedOrgKeys: [String: EncString]
    ) throws -> UInt64 {
        var privateKeyBuffer: ErasableBuffer?
        var organizationKeys: [String: SymmetricCryptoKey] = [:]
        var blindIndexKey: BlindIndexKey?
        var passkeyHandoffKey: SymmetricCryptoKey?
        var passwordSaveHandoffKey: SymmetricCryptoKey?
        var writeOnlyBoxKey: SymmetricCryptoKey?

        do {
            if let protectedPrivateKey {
                privateKeyBuffer = try decryptPrivateKey(
                    protectedPrivateKey,
                    using: ownedUserKey,
                    allowLegacyEnvelope: isLegacyUserKey
                )
            }
            if !protectedOrgKeys.isEmpty {
                guard let buffer = privateKeyBuffer else {
                    throw VaultKeyringError.privateKeyUnavailable
                }
                organizationKeys.reserveCapacity(protectedOrgKeys.count)
                for (orgID, encOrgKey) in protectedOrgKeys {
                    organizationKeys[orgID] = try unwrapOrganizationKey(
                        encOrgKey,
                        privateKeyBuffer: buffer,
                        userKey: ownedUserKey,
                        isLegacyUserKey: isLegacyUserKey
                    )
                }
            }
            blindIndexKey = try BlindIndexKey(derivingFrom: ownedUserKey)
            passkeyHandoffKey = try ownedUserKey.deriveScopedKey(info: Self.passkeyHandoffHKDFInfo)
            passwordSaveHandoffKey = try ownedUserKey.deriveScopedKey(info: Self.passwordSaveHandoffHKDFInfo)
            writeOnlyBoxKey = try ownedUserKey.deriveScopedKey(info: Self.writeOnlyBoxKeyHKDFInfo)
        } catch {
            ownedUserKey.erase()
            privateKeyBuffer?.erase()
            for key in organizationKeys.values {
                key.erase()
            }
            blindIndexKey?.erase()
            passkeyHandoffKey?.erase()
            passwordSaveHandoffKey?.erase()
            writeOnlyBoxKey?.erase()
            if error is VaultKeyringError {
                throw error
            }
            throw VaultKeyringError.invalidUserKey
        }

        guard let blindIndexKey,
              let passkeyHandoffKey,
              let passwordSaveHandoffKey,
              let writeOnlyBoxKey else {
            ownedUserKey.erase()
            privateKeyBuffer?.erase()
            for key in organizationKeys.values {
                key.erase()
            }
            throw VaultKeyringError.invalidUserKey
        }

        generationCounter &+= 1
        let generation = generationCounter

        let context = AccountKeyContext(
            userKey: ownedUserKey,
            isLegacyUserKey: isLegacyUserKey,
            privateKeyPKCS8: privateKeyBuffer,
            organizationKeys: organizationKeys,
            blindIndexKey: blindIndexKey,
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

    private func requireContext(for accountID: String) throws -> AccountKeyContext {
        guard let context = contexts[accountID] else {
            throw VaultKeyringError.locked
        }
        return context
    }

    private func resolveBaseKey(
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

    private func resolveKey(
        accountID: String,
        organizationID: String?,
        cipherKey: SymmetricCryptoKey?
    ) throws -> SymmetricCryptoKey {
        let context = try requireContext(for: accountID)
        if let cipherKey {
            return cipherKey
        }
        return try resolveBaseKey(in: context, organizationID: organizationID)
    }

    private func decryptPrivateKey(
        _ protectedPrivateKey: EncString,
        using userKey: SymmetricCryptoKey,
        allowLegacyEnvelope: Bool = false
    ) throws -> ErasableBuffer {
        var pkcs8Data = try Self.decryptData(
            protectedPrivateKey,
            using: userKey,
            allowLegacyEnvelope: allowLegacyEnvelope
        )
        defer { pkcs8Data.withUnsafeMutableBytes(SecureBytes.erase) }
        guard !pkcs8Data.isEmpty else {
            throw VaultKeyringError.decryptionFailed
        }
        return ErasableBuffer(copying: pkcs8Data)
    }

    private func unwrapOrganizationKey(
        _ encOrgKey: EncString,
        privateKeyBuffer: ErasableBuffer,
        userKey: SymmetricCryptoKey,
        isLegacyUserKey: Bool
    ) throws -> SymmetricCryptoKey {
        var macKeyData: Data?
        defer { macKeyData?.withUnsafeMutableBytes(SecureBytes.erase) }
        if encOrgKey.type == .rsa2048_OaepSha256_HmacSha256_B64
            || encOrgKey.type == .rsa2048_OaepSha1_HmacSha256_B64 {
            do {
                if isLegacyUserKey {
                    macKeyData = try userKey.withLiveEncryptionSpan { span in
                        var copy = Data(count: span.count)
                        copy.withUnsafeMutableBytes { dest in
                            for i in 0..<span.count {
                                dest[i] = span[unchecked: i]
                            }
                        }
                        return copy
                    }
                } else {
                    macKeyData = try userKey.withLiveCombinedBytes { bytes in
                        Data(bytes[32..<64])
                    }
                }
            } catch {
                throw VaultKeyringError.decryptionFailed
            }
        }
        var rawOrgKey = try Self.decryptRSAWithBuffer(
            encOrgKey,
            privateKeyBuffer: privateKeyBuffer,
            macKey: macKeyData
        )
        defer { rawOrgKey.withUnsafeMutableBytes(SecureBytes.erase) }
        if rawOrgKey.count == 64 {
            do {
                return try SymmetricCryptoKey(combined: rawOrgKey)
            } catch {
                throw VaultKeyringError.decryptionFailed
            }
        } else if rawOrgKey.count == 32 {
            do {
                return try Self.expandLegacyKey32To64(rawOrgKey)
            } catch {
                throw VaultKeyringError.decryptionFailed
            }
        } else {
            throw VaultKeyringError.decryptionFailed
        }
    }

    // MARK: - Static Crypto Primitives

    private static func decryptProtectedUserKey(
        _ protectedUserKey: EncString,
        masterKey: borrowing SecretBox,
        stretchedKey: SymmetricCryptoKey
    ) throws -> Data {
        switch protectedUserKey.type {
        case .aesCbc256_B64:
            // Legacy Bitwarden Type 0 user keys were encrypted with the raw 32-byte masterKey;
            // fall back to stretchedKey's 32-byte encryption half if masterKey padding fails.
            do {
                return try CipherEnvelope.decrypt(protectedUserKey, usingRawKey: masterKey)
            } catch CryptoError.decryptionFailed {
                return try CipherEnvelope.decrypt(protectedUserKey, using: stretchedKey)
            }
        case .aesCbc128_HmacSha256_B64, .aesCbc256_HmacSha256_B64, .coseEncrypt0_B64:
            return try CipherEnvelope.decrypt(protectedUserKey, using: stretchedKey)
        default:
            throw CryptoError.unsupportedEncStringType(protectedUserKey.type.rawValue)
        }
    }

    /// Expands a legacy 32-byte Bitwarden key into a 64-byte `SymmetricCryptoKey` whose first
    /// 32 bytes preserve the exact legacy key material (used directly by `CipherEnvelope` types
    /// `0` and `1`) while the upper 32 bytes carry a deterministic HKDF-Expanded MAC key.
    private static func expandLegacyKey32To64(_ raw32: Data) throws -> SymmetricCryptoKey {
        guard raw32.count == 32 else {
            throw CryptoError.invalidKeyLength
        }
        let prk = SecretBox(copying: raw32)
        let derivedMacBox = KeyStretch.hkdfExpand(prk: prk, info: "mac", length: 32)
        var macKey = derivedMacBox.withUnsafeBytes { Data($0) }
        defer { macKey.withUnsafeMutableBytes(SecureBytes.erase) }
        return try SymmetricCryptoKey(encKey: raw32, macKey: macKey)
    }

    private static func blindIndexToken(
        using key: BlindIndexKey,
        scope: String,
        value: String
    ) throws -> Data {
        let hash: Data
        do {
            hash = try key.token(scope: scope, value: value)
        } catch CryptoError.keyErased {
            throw VaultKeyringError.locked
        } catch {
            throw VaultKeyringError.encryptionFailed
        }
        guard !hash.isEmpty else {
            throw VaultKeyringError.locked
        }
        return hash
    }

    private static func encryptData(_ data: Data, using key: SymmetricCryptoKey) throws -> EncString {
        do {
            return try SymmetricCrypto.encrypt(data, using: key)
        } catch CryptoError.keyErased {
            throw VaultKeyringError.locked
        } catch {
            throw VaultKeyringError.encryptionFailed
        }
    }

    private static func encryptText(_ string: String, using key: SymmetricCryptoKey) throws -> EncString {
        do {
            return try SymmetricCrypto.encrypt(string, using: key)
        } catch CryptoError.keyErased {
            throw VaultKeyringError.locked
        } catch {
            throw VaultKeyringError.encryptionFailed
        }
    }

    private static func decryptData(
        _ encString: EncString,
        using key: SymmetricCryptoKey,
        allowLegacyEnvelope: Bool = false
    ) throws -> Data {
        let isAuthenticatedModern = encString.type == .aesCbc256_HmacSha256_B64
            || encString.type == .coseEncrypt0_B64
        if !allowLegacyEnvelope, !isAuthenticatedModern {
            throw VaultKeyringError.unsupportedEncryptionType(encString.type.rawValue)
        }
        do {
            if allowLegacyEnvelope || encString.type == .coseEncrypt0_B64 {
                return try CipherEnvelope.decrypt(encString, using: key)
            }
            return try SymmetricCrypto.decrypt(encString, using: key)
        } catch let cryptoError as CryptoError {
            switch cryptoError {
            case .unsupportedEncStringType(let raw):
                throw VaultKeyringError.unsupportedEncryptionType(raw)
            case .keyErased:
                throw VaultKeyringError.locked
            default:
                throw VaultKeyringError.decryptionFailed
            }
        } catch {
            throw VaultKeyringError.decryptionFailed
        }
    }

    private static func decryptText(
        _ encString: EncString,
        using key: SymmetricCryptoKey,
        allowLegacyEnvelope: Bool = false
    ) throws -> String {
        let isAuthenticatedModern = encString.type == .aesCbc256_HmacSha256_B64
            || encString.type == .coseEncrypt0_B64
        if !allowLegacyEnvelope, !isAuthenticatedModern {
            throw VaultKeyringError.unsupportedEncryptionType(encString.type.rawValue)
        }
        do {
            if allowLegacyEnvelope || encString.type == .coseEncrypt0_B64 {
                return try CipherEnvelope.decryptString(encString, using: key)
            }
            return try SymmetricCrypto.decryptString(encString, using: key)
        } catch let cryptoError as CryptoError {
            switch cryptoError {
            case .unsupportedEncStringType(let raw):
                throw VaultKeyringError.unsupportedEncryptionType(raw)
            case .keyErased:
                throw VaultKeyringError.locked
            default:
                throw VaultKeyringError.decryptionFailed
            }
        } catch {
            throw VaultKeyringError.decryptionFailed
        }
    }

    private static func decryptOptionalSummaryText(
        _ encString: EncString,
        using key: SymmetricCryptoKey,
        allowLegacyEnvelope: Bool = false
    ) throws -> String? {
        do {
            return try decryptText(encString, using: key, allowLegacyEnvelope: allowLegacyEnvelope)
        } catch VaultKeyringError.locked {
            throw VaultKeyringError.locked
        } catch {
            return nil
        }
    }

    private static func decryptCardLastFourDigits(
        _ encNumber: EncString,
        using key: SymmetricCryptoKey,
        allowLegacyEnvelope: Bool = false
    ) throws -> String? {
        var numberBytes = try decryptData(encNumber, using: key, allowLegacyEnvelope: allowLegacyEnvelope)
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

    private static func unwrapSymmetricKey(
        _ protectedKey: EncString,
        using wrappingKey: SymmetricCryptoKey,
        allowLegacyEnvelope: Bool = false
    ) throws -> SymmetricCryptoKey {
        var raw = try decryptData(
            protectedKey,
            using: wrappingKey,
            allowLegacyEnvelope: allowLegacyEnvelope
        )
        defer { raw.withUnsafeMutableBytes(SecureBytes.erase) }
        if raw.count == 64 {
            do {
                return try SymmetricCryptoKey(combined: raw)
            } catch {
                throw VaultKeyringError.decryptionFailed
            }
        } else if raw.count == 32 {
            do {
                return try expandLegacyKey32To64(raw)
            } catch {
                throw VaultKeyringError.decryptionFailed
            }
        } else {
            throw VaultKeyringError.decryptionFailed
        }
    }

    static func wrapSymmetricKey(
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

    private static func decryptRSAWithBuffer(
        _ encString: EncString,
        privateKeyBuffer: ErasableBuffer,
        macKey: Data? = nil
    ) throws -> Data {
        switch encString.type {
        case .rsa2048_OaepSha1_B64, .rsa2048_OaepSha256_B64,
             .rsa2048_OaepSha256_HmacSha256_B64, .rsa2048_OaepSha1_HmacSha256_B64:
            break
        default:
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
            return try CipherEnvelope.decryptRSA(encString, privateKeyPKCS8: box, macKey: macKey)
        } catch let cryptoError as CryptoError {
            switch cryptoError {
            case .unsupportedEncStringType(let raw):
                throw VaultKeyringError.unsupportedEncryptionType(raw)
            default:
                throw VaultKeyringError.decryptionFailed
            }
        } catch {
            throw VaultKeyringError.decryptionFailed
        }
    }

    // MARK: - Blind Index & Summary Helpers

    /// Canonicalizes a passkey `credentialId` (UUID, standard Base64, or Base64URL) into
    /// unpadded Base64URL over its canonical raw bytes so differing encodings match in O(1).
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

    private static func isMobileAppURI(_ raw: String) -> Bool {
        let lower = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return lower.hasPrefix("iosapp://") || lower.hasPrefix("androidapp://")
    }

    private static func normalizeBlindIndexValues(
        _ raw: String,
        for scope: BlindIndexScope
    ) -> [String] {
        switch scope {
        case .domain:
            if let host = BlindIndex.normalizeURI(raw)?.host {
                return [host]
            }
            return []
        case .etldPlusOne:
            if let reg = BlindIndex.normalizeDomain(raw)?.registrableDomain {
                return [reg]
            }
            return []
        case .rpID:
            if let rpID = BlindIndex.normalizeRPID(raw) {
                return [rpID]
            }
            return []
        case .credentialID:
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { return [] }
            if let canonical = canonicalCredentialID(trimmed), canonical != trimmed {
                return [trimmed, canonical]
            }
            return [trimmed]
        case .regexURI:
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty ? [] : [trimmed]
        }
    }

    private static func makePlaceholderSummary(
        record: CipherRecordInput,
        name: String,
        collectionIDs: [String],
        hasAttachments: Bool
    ) -> CipherSummary {
        CipherSummary(
            id: record.id,
            accountID: record.accountID,
            type: record.type,
            name: name,
            subtitle: nil,
            folderID: record.folderID,
            organizationID: record.organizationID,
            collectionIDs: collectionIDs,
            favorite: record.favorite,
            reprompt: record.reprompt,
            hasTOTP: false,
            hasPasskey: false,
            hasAttachments: hasAttachments,
            domains: [],
            iconDomain: nil,
            revisionDate: record.revisionDate,
            creationDate: record.creationDate,
            deletedDate: record.deletedDate,
            archivedDate: record.archivedDate,
            hasPendingChanges: record.hasPendingChanges,
            pendingIssue: record.pendingIssue
        )
    }

    private static func cardSummarySubtitle(
        card: CardModel,
        using key: SymmetricCryptoKey,
        allowLegacyEnvelope: Bool = false
    ) throws -> String? {
        // Never decrypt card.code (CVV) in summary mode, and never materialize full card numbers as String.
        let brand: String?
        if let encBrand = card.brand {
            brand = try decryptOptionalSummaryText(encBrand, using: key, allowLegacyEnvelope: allowLegacyEnvelope)?
                .trimmingCharacters(in: .whitespacesAndNewlines)
        } else {
            brand = nil
        }
        let nonEmptyBrand = (brand?.isEmpty == false) ? brand : nil

        if let encNumber = card.number {
            do {
                if let last4 = try decryptCardLastFourDigits(
                    encNumber,
                    using: key,
                    allowLegacyEnvelope: allowLegacyEnvelope
                ) {
                    let masked = "•••• \(last4)"
                    if let nonEmptyBrand {
                        return "\(nonEmptyBrand) \(masked)"
                    }
                    return masked
                }
            } catch VaultKeyringError.locked {
                throw VaultKeyringError.locked
            } catch {
                // Ignore corrupt optional subtitle field in summary mode.
            }
        }

        if let nonEmptyBrand {
            return nonEmptyBrand
        }

        if let encHolder = card.cardholderName,
           let holder = try decryptOptionalSummaryText(encHolder, using: key, allowLegacyEnvelope: allowLegacyEnvelope) {
            let trimmed = holder.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                return trimmed
            }
        }

        return nil
    }

    private static func identitySummarySubtitle(
        identity: IdentityModel,
        using key: SymmetricCryptoKey,
        allowLegacyEnvelope: Bool = false
    ) throws -> String? {
        // Never decrypt SSN, passportNumber, or licenseNumber in summary mode.
        if let encEmail = identity.email,
           let email = try decryptOptionalSummaryText(encEmail, using: key, allowLegacyEnvelope: allowLegacyEnvelope) {
            let trimmed = email.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                return trimmed
            }
        }

        let firstName: String?
        if let encFirst = identity.firstName {
            firstName = try decryptOptionalSummaryText(encFirst, using: key, allowLegacyEnvelope: allowLegacyEnvelope)?
                .trimmingCharacters(in: .whitespacesAndNewlines)
        } else {
            firstName = nil
        }
        let lastName: String?
        if let encLast = identity.lastName {
            lastName = try decryptOptionalSummaryText(encLast, using: key, allowLegacyEnvelope: allowLegacyEnvelope)?
                .trimmingCharacters(in: .whitespacesAndNewlines)
        } else {
            lastName = nil
        }
        let fullName = [firstName, lastName]
            .compactMap { ($0?.isEmpty == false) ? $0 : nil }
            .joined(separator: " ")
        if !fullName.isEmpty {
            return fullName
        }

        if let encUsername = identity.username,
           let username = try decryptOptionalSummaryText(
               encUsername,
               using: key,
               allowLegacyEnvelope: allowLegacyEnvelope
           ) {
            let trimmed = username.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                return trimmed
            }
        }

        return nil
    }
}
