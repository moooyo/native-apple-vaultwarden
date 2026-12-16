import Foundation
import VaultPrimitives

#if canImport(Security)
import Security
#endif
#if canImport(LocalAuthentication)
import LocalAuthentication
#endif

// MARK: - Storage Seams

/// Low-level Keychain generic-password storage seam.
public protocol KeychainItemStore: Sendable {
    /// Stores `data` for `account` in `accessGroup`, updating in place when possible.
    func set(_ data: Data, account: String, accessGroup: String) throws
    /// Inserts `data` for `account` in `accessGroup` only when absent; throws `.duplicate` on collision.
    func add(_ data: Data, account: String, accessGroup: String) throws
    /// Reads the stored bytes for `account` in `accessGroup`, or returns `nil` when absent.
    func get(account: String, accessGroup: String) async throws -> Data?
    /// Deletes the stored item for `account` in `accessGroup` (succeeding if already absent).
    func remove(account: String, accessGroup: String) throws
}

/// Low-level Secure Enclave key lifecycle and ECIES wrap/unwrap seam.
public protocol SecureEnclaveKeyStore: Sendable {
    func createBiometricKey(tag: String, accessGroup: String) throws
    func hasKey(tag: String, accessGroup: String) -> Bool
    func deleteKey(tag: String, accessGroup: String)
    func wrap(_ plaintext: Data, tag: String, accessGroup: String) throws -> Data
    func unwrap(_ ciphertext: Data, tag: String, accessGroup: String, reason: String) async throws -> Data
}

// MARK: - Data Protection Keychain Store (iOS + Signed macOS)

/// Generic-password store backed by the Data Protection Keychain (`kSecUseDataProtectionKeychain`),
/// shared across the main app and AutoFill extension via `kSecAttrAccessGroup`.
public struct DataProtectionKeychainItemStore: KeychainItemStore {
    public let service: String?

    public init(service: String? = nil) {
        self.service = service
    }

    public func set(_ data: Data, account: String, accessGroup: String) throws {
        let query = baseQuery(account: account, accessGroup: accessGroup)
        let update: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        let status = SecItemUpdate(query as CFDictionary, update as CFDictionary)
        switch status {
        case errSecSuccess:
            return
        case errSecItemNotFound:
            do {
                try add(data, account: account, accessGroup: accessGroup)
            } catch SecurityBridgeError.duplicate {
                let retryStatus = SecItemUpdate(query as CFDictionary, update as CFDictionary)
                guard retryStatus == errSecSuccess else {
                    throw SecurityBridgeError.unexpected(retryStatus)
                }
            }
        default:
            throw SecurityBridgeError.unexpected(status)
        }
    }

    public func add(_ data: Data, account: String, accessGroup: String) throws {
        var attributes = baseQuery(account: account, accessGroup: accessGroup)
        attributes[kSecValueData as String] = data
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly

        let status = SecItemAdd(attributes as CFDictionary, nil)
        switch status {
        case errSecSuccess:
            return
        case errSecDuplicateItem:
            throw SecurityBridgeError.duplicate
        default:
            throw SecurityBridgeError.unexpected(status)
        }
    }

    public func get(account: String, accessGroup: String) async throws -> Data? {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                continuation.resume(with: Result {
                    var readQuery = self.baseQuery(account: account, accessGroup: accessGroup)
                    readQuery[kSecReturnData as String] = true
                    readQuery[kSecMatchLimit as String] = kSecMatchLimitOne

                    return try autoreleasepool {
                        var item: CFTypeRef?
                        let status = SecItemCopyMatching(readQuery as CFDictionary, &item)
                        switch status {
                        case errSecSuccess:
                            guard let cfData = item, CFGetTypeID(cfData) == CFDataGetTypeID() else {
                                throw SecurityBridgeError.unexpected(errSecDecode)
                            }
                            // Copy into uniquely-owned mutable Swift `Data` so callers' `SecureBytes.erase`
                            // wipes the live buffer in place without triggering CoW on bridged `CFData`.
                            return Self.copyMutableData(from: cfData as! CFData)
                        case errSecItemNotFound:
                            return nil
                        case errSecUserCanceled:
                            throw SecurityBridgeError.userCanceled
                        case errSecAuthFailed:
                            throw SecurityBridgeError.authenticationFailed
                        default:
                            throw SecurityBridgeError.unexpected(status)
                        }
                    }
                })
            }
        }
    }

    private static func copyMutableData(from cfData: CFData) -> Data {
        let count = CFDataGetLength(cfData)
        guard count > 0, let bytes = CFDataGetBytePtr(cfData) else {
            return Data()
        }
        var copy = Data(count: count)
        copy.withUnsafeMutableBytes { dest in
            if let base = dest.baseAddress {
                memcpy(base, bytes, count)
            }
        }
        return copy
    }

    public func remove(account: String, accessGroup: String) throws {
        let query = baseQuery(account: account, accessGroup: accessGroup)
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw SecurityBridgeError.unexpected(status)
        }
    }

    private func baseQuery(account: String, accessGroup: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: account,
            kSecAttrAccessGroup as String: accessGroup,
            kSecUseDataProtectionKeychain as String: true,
        ]
        if let service, !service.isEmpty {
            query[kSecAttrService as String] = service
        }
        return query
    }
}

// MARK: - Data Protection Secure Enclave Key Store

/// Secure Enclave P-256 biometric key store using ECIES (`X9.63 SHA-256 + AES-GCM`, variable IV).
///
/// Each unwrap allocates a fresh `LAContext` with `touchIDAuthenticationAllowableReuseDuration = 0`,
/// evaluates biometrics once, and sets `interactionNotAllowed = true` before invoking SE decryption
/// so the key operation cannot trigger a second prompt.
public struct DataProtectionSecureEnclaveKeyStore: SecureEnclaveKeyStore {
    private static let algorithm: SecKeyAlgorithm = .eciesEncryptionStandardVariableIVX963SHA256AESGCM

    public init() {}

    public func createBiometricKey(tag: String, accessGroup: String) throws {
        var acError: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet],
            &acError
        ) else {
            acError?.release()
            throw SecurityBridgeError.unavailable
        }

        let privateKeyAttrs: [String: Any] = [
            kSecAttrIsPermanent as String: true,
            kSecAttrApplicationTag as String: Data(tag.utf8),
            kSecAttrAccessControl as String: access,
            kSecAttrAccessGroup as String: accessGroup,
        ]
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecUseDataProtectionKeychain as String: true,
            kSecPrivateKeyAttrs as String: privateKeyAttrs,
        ]

        var error: Unmanaged<CFError>?
        guard SecKeyCreateRandomKey(attributes as CFDictionary, &error) != nil else {
            error?.release()
            throw SecurityBridgeError.unavailable
        }
    }

    public func hasKey(tag: String, accessGroup: String) -> Bool {
        let query = baseKeyQuery(tag: tag, accessGroup: accessGroup, returnRef: false)
        return SecItemCopyMatching(query as CFDictionary, nil) == errSecSuccess
    }

    public func deleteKey(tag: String, accessGroup: String) {
        _ = SecItemDelete(keyMatchQuery(tag: tag, accessGroup: accessGroup) as CFDictionary)
    }

    public func wrap(_ plaintext: Data, tag: String, accessGroup: String) throws -> Data {
        let privateKey = try fetchPrivateKey(tag: tag, accessGroup: accessGroup, context: nil)
        guard let publicKey = SecKeyCopyPublicKey(privateKey),
              SecKeyIsAlgorithmSupported(publicKey, .encrypt, Self.algorithm) else {
            throw SecurityBridgeError.unavailable
        }
        return try autoreleasepool {
            try plaintext.withUnsafeBytes { rawBuffer -> Data in
                let base = rawBuffer.baseAddress?.assumingMemoryBound(to: UInt8.self)
                guard let cfPlaintext = CFDataCreateWithBytesNoCopy(
                    kCFAllocatorDefault,
                    base,
                    rawBuffer.count,
                    kCFAllocatorNull
                ) else {
                    throw SecurityBridgeError.unavailable
                }
                var error: Unmanaged<CFError>?
                guard let ciphertext = SecKeyCreateEncryptedData(
                    publicKey,
                    Self.algorithm,
                    cfPlaintext,
                    &error
                ) else {
                    error?.release()
                    throw SecurityBridgeError.unavailable
                }
                return ciphertext as Data
            }
        }
    }

    public func unwrap(
        _ ciphertext: Data,
        tag: String,
        accessGroup: String,
        reason: String
    ) async throws -> Data {
        let session = BiometricAuthSession(reason: reason)
        defer { session.cancel() }

        return try await withTaskCancellationHandler {
            try Task.checkCancellation()
            do {
                try await session.evaluateIfNeeded()
                try Task.checkCancellation()

                var plaintext: Data = try await withCheckedThrowingContinuation { continuation in
                    DispatchQueue.global(qos: .userInitiated).async {
                        continuation.resume(with: Result {
                            let privateKey = try fetchPrivateKey(
                                tag: tag,
                                accessGroup: accessGroup,
                                context: session.context
                            )
                            guard SecKeyIsAlgorithmSupported(privateKey, .decrypt, Self.algorithm) else {
                                throw SecurityBridgeError.unavailable
                            }
                            return try autoreleasepool {
                                var error: Unmanaged<CFError>?
                                guard let decrypted = SecKeyCreateDecryptedData(
                                    privateKey,
                                    Self.algorithm,
                                    ciphertext as CFData,
                                    &error
                                ) else {
                                    let mapped = error.map { Self.mapAuthenticationError($0.takeRetainedValue() as Error) }
                                        ?? .unavailable
                                    throw mapped
                                }
                                let length = CFDataGetLength(decrypted)
                                guard length > 0, let ptr = CFDataGetBytePtr(decrypted) else {
                                    return Data()
                                }
                                // Copy into uniquely-owned mutable Swift `Data` so `SecureBytes.erase`
                                // overwrites the buffer in place instead of CoW-allocating a new copy.
                                var owned = Data(count: length)
                                owned.withUnsafeMutableBytes { dest in
                                    if let base = dest.baseAddress {
                                        memcpy(base, ptr, length)
                                    }
                                }
                                return owned
                            }
                        })
                    }
                }
                if Task.isCancelled {
                    plaintext.withUnsafeMutableBytes(SecureBytes.erase)
                    throw SecurityBridgeError.userCanceled
                }
                return plaintext
            } catch {
                if Task.isCancelled {
                    throw SecurityBridgeError.userCanceled
                }
                throw Self.mapAuthenticationError(error)
            }
        } onCancel: {
            session.cancel()
        }
    }

    private final class BiometricAuthSession: @unchecked Sendable {
        let context: LAContext
        private let reason: String

        init(reason: String) {
            self.reason = reason
            let fresh = LAContext()
            fresh.touchIDAuthenticationAllowableReuseDuration = 0
            fresh.localizedFallbackTitle = "Use Master Password"
            self.context = fresh
        }

        func evaluateIfNeeded() async throws {
            guard try await context.evaluatePolicy(
                .deviceOwnerAuthenticationWithBiometrics,
                localizedReason: reason
            ) else {
                throw SecurityBridgeError.authenticationFailed
            }
            // Prevent the SE key operation from triggering an independent prompt.
            context.interactionNotAllowed = true
        }

        func cancel() {
            context.invalidate()
        }
    }

    private func keyMatchQuery(tag: String, accessGroup: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrApplicationTag as String: Data(tag.utf8),
            kSecAttrAccessGroup as String: accessGroup,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    private func baseKeyQuery(tag: String, accessGroup: String, returnRef: Bool) -> [String: Any] {
        var query = keyMatchQuery(tag: tag, accessGroup: accessGroup)
        if returnRef {
            query[kSecReturnRef as String] = true
        } else {
            query[kSecMatchLimit as String] = kSecMatchLimitOne
        }
        return query
    }

    private func fetchPrivateKey(tag: String, accessGroup: String, context: LAContext?) throws -> SecKey {
        var query = baseKeyQuery(tag: tag, accessGroup: accessGroup, returnRef: true)
        if let context {
            query[kSecUseAuthenticationContext as String] = context
        }
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess else {
            throw Self.mapKeyStatus(status)
        }
        guard let item else {
            throw SecurityBridgeError.notFound
        }
        return item as! SecKey
    }

    package static func mapAuthenticationError(_ error: any Error) -> SecurityBridgeError {
        if let bridgeError = error as? SecurityBridgeError {
            return bridgeError
        }
        let nsError = error as NSError
        if nsError.domain == LAError.errorDomain {
            switch LAError.Code(rawValue: nsError.code) {
            case .authenticationFailed:
                return .authenticationFailed
            case .userCancel, .systemCancel, .appCancel, .invalidContext:
                return .userCanceled
            case .userFallback:
                return .passwordFallback
            case .biometryNotEnrolled, .biometryLockout:
                return .biometricInvalidated
            default:
                return .unavailable
            }
        }
        if nsError.domain == NSOSStatusErrorDomain {
            return mapKeyStatus(OSStatus(truncatingIfNeeded: nsError.code))
        }
        return .unavailable
    }

    private static func mapKeyStatus(_ status: OSStatus) -> SecurityBridgeError {
        switch status {
        case errSecUserCanceled:
            return .userCanceled
        case errSecItemNotFound:
            return .notFound
        case errSecAuthFailed:
            return .authenticationFailed
        case errSecInteractionNotAllowed, errSecMissingEntitlement, errSecNotAvailable:
            return .unavailable
        default:
            return .unexpected(status)
        }
    }
}

// MARK: - Unavailable Store (Fixtures & Disabled Storage)

private struct UnavailableKeychainItemStore: KeychainItemStore {
    func set(_ data: Data, account: String, accessGroup: String) throws {
        throw SecurityBridgeError.unavailable
    }

    func add(_ data: Data, account: String, accessGroup: String) throws {
        throw SecurityBridgeError.unavailable
    }

    func get(account: String, accessGroup: String) async throws -> Data? {
        throw SecurityBridgeError.unavailable
    }

    func remove(account: String, accessGroup: String) throws {
        throw SecurityBridgeError.unavailable
    }
}

// MARK: - KeychainBridge Facade

/// Unified actor facade mediating Data Protection Keychain secret storage and Secure Enclave
/// biometric key wrapping across macOS and iOS (plus unavailable fixtures for previews/tests).
public actor KeychainBridge {
    public enum Configuration: Sendable, Equatable {
        case dataProtection(accessGroup: String, service: String)
        case unavailable
    }

    public nonisolated let configuration: Configuration

    private let itemStore: any KeychainItemStore
    private let secureEnclave: (any SecureEnclaveKeyStore)?
    private let scope: String
    private let service: String

    public init(
        configuration: Configuration,
        itemStore: (any KeychainItemStore)? = nil,
        secureEnclave: (any SecureEnclaveKeyStore)? = nil
    ) {
        self.configuration = configuration
        switch configuration {
        case .dataProtection(let accessGroup, let service):
            self.scope = accessGroup
            self.service = service
            self.itemStore = itemStore ?? DataProtectionKeychainItemStore(service: service)
            self.secureEnclave = secureEnclave ?? DataProtectionSecureEnclaveKeyStore()
        case .unavailable:
            self.scope = ""
            self.service = ""
            self.itemStore = UnavailableKeychainItemStore()
            self.secureEnclave = nil
        }
    }

    /// Convenience factory for a disabled / fixture bridge with no backing Keychain storage.
    public static func unavailable() -> KeychainBridge {
        KeychainBridge(configuration: .unavailable)
    }

    // MARK: - Biometric Unlock

    private static let biometricEnvelopeMagic = Data("OVBK2:".utf8)

    /// Non-destructively rotates the account's Secure Enclave biometric key: creates a fresh
    /// `.biometryCurrentSet` SE key under a unique generation tag, ECIES-wraps `userKey`,
    /// commits the versioned envelope to Keychain, and only THEN deletes any previous SE key.
    public func enableBiometricUnlock(
        userKey: SymmetricCryptoKey,
        accountID: String? = nil
    ) async throws {
        guard let secureEnclave else {
            throw SecurityBridgeError.unavailable
        }

        let baseTag = biometricKeyTag(accountID: accountID)
        let account = biometricWrappedKeyAccount(accountID: accountID)

        let previousTag: String?
        if let existing = try? await itemStore.get(account: account, accessGroup: scope) {
            previousTag = Self.decodeBiometricEnvelope(existing, defaultTag: baseTag).tag
        } else {
            previousTag = nil
        }

        let nextTag = "\(baseTag).\(UUID().uuidString.prefix(8).lowercased())"
        let ciphertext: Data
        do {
            ciphertext = try autoreleasepool {
                var rawKey: Data
                do {
                    rawKey = try userKey.withLiveCombinedBytes { Data($0) }
                } catch {
                    throw SecurityBridgeError.invalidUserKey
                }
                defer { rawKey.withUnsafeMutableBytes(SecureBytes.erase) }

                guard rawKey.count == 64, !rawKey.allSatisfy({ $0 == 0 }) else {
                    throw SecurityBridgeError.invalidUserKey
                }

                try secureEnclave.createBiometricKey(tag: nextTag, accessGroup: scope)
                return try secureEnclave.wrap(rawKey, tag: nextTag, accessGroup: scope)
            }
        } catch {
            secureEnclave.deleteKey(tag: nextTag, accessGroup: scope)
            throw error
        }

        let envelope = Self.encodeBiometricEnvelope(tag: nextTag, ciphertext: ciphertext)
        do {
            // The ciphertext is protected by the SE biometric key; no second Keychain ACL needed.
            try itemStore.set(envelope, account: account, accessGroup: scope)
        } catch {
            secureEnclave.deleteKey(tag: nextTag, accessGroup: scope)
            throw error
        }

        if let previousTag, previousTag != nextTag {
            secureEnclave.deleteKey(tag: previousTag, accessGroup: scope)
        }
        if baseTag != nextTag {
            secureEnclave.deleteKey(tag: baseTag, accessGroup: scope)
        }
    }

    /// Evaluates biometrics, unwraps the stored 64-byte `SymmetricCryptoKey`, and erases all
    /// temporary plaintext buffers before returning.
    public func unlockWithBiometrics(
        reason: String,
        accountID: String? = nil
    ) async throws -> SymmetricCryptoKey {
        guard let secureEnclave else {
            throw SecurityBridgeError.unavailable
        }

        let baseTag = biometricKeyTag(accountID: accountID)
        let account = biometricWrappedKeyAccount(accountID: accountID)

        guard let stored = try await itemStore.get(account: account, accessGroup: scope) else {
            throw SecurityBridgeError.notFound
        }
        let (tag, ciphertext) = Self.decodeBiometricEnvelope(stored, defaultTag: baseTag)
        guard secureEnclave.hasKey(tag: tag, accessGroup: scope) else {
            throw SecurityBridgeError.biometricInvalidated
        }

        var rawKey: Data
        do {
            rawKey = try await secureEnclave.unwrap(
                ciphertext,
                tag: tag,
                accessGroup: scope,
                reason: reason
            )
        } catch SecurityBridgeError.notFound {
            // Wrapped blob existed in Keychain, but `.biometryCurrentSet` invalidated the SE key.
            throw SecurityBridgeError.biometricInvalidated
        } catch let error as SecurityBridgeError where error == .unavailable || error == .authenticationFailed {
            // With `interactionNotAllowed = true`, an invalidated `.biometryCurrentSet` key may
            // surface `errSecInteractionNotAllowed` or `errSecAuthFailed` instead of `errSecItemNotFound`.
            if !secureEnclave.hasKey(tag: tag, accessGroup: scope) {
                throw SecurityBridgeError.biometricInvalidated
            }
            throw error
        }
        defer { rawKey.withUnsafeMutableBytes(SecureBytes.erase) }

        guard rawKey.count == 64, !rawKey.allSatisfy({ $0 == 0 }) else {
            throw SecurityBridgeError.invalidUserKey
        }

        do {
            return try SymmetricCryptoKey(combined: rawKey)
        } catch {
            throw SecurityBridgeError.invalidUserKey
        }
    }

    /// Returns `true` only when both the Secure Enclave key and the wrapped-key ciphertext exist.
    public func isBiometricUnlockEnabled(accountID: String? = nil) async -> Bool {
        guard let secureEnclave else { return false }
        let baseTag = biometricKeyTag(accountID: accountID)
        let account = biometricWrappedKeyAccount(accountID: accountID)
        guard let stored = (try? await itemStore.get(account: account, accessGroup: scope)) ?? nil else {
            return false
        }
        let (tag, _) = Self.decodeBiometricEnvelope(stored, defaultTag: baseTag)
        return secureEnclave.hasKey(tag: tag, accessGroup: scope)
    }

    /// Removes both the wrapped-key ciphertext and the Secure Enclave key for `accountID`.
    public func disableBiometricUnlock(accountID: String? = nil) async {
        guard let secureEnclave else { return }
        let baseTag = biometricKeyTag(accountID: accountID)
        let account = biometricWrappedKeyAccount(accountID: accountID)
        if let stored = (try? await itemStore.get(account: account, accessGroup: scope)) ?? nil {
            let (activeTag, _) = Self.decodeBiometricEnvelope(stored, defaultTag: baseTag)
            secureEnclave.deleteKey(tag: activeTag, accessGroup: scope)
        }
        try? itemStore.remove(account: account, accessGroup: scope)
        secureEnclave.deleteKey(tag: baseTag, accessGroup: scope)
    }

    private static func encodeBiometricEnvelope(tag: String, ciphertext: Data) -> Data {
        var data = Data()
        data.append(biometricEnvelopeMagic)
        data.append(contentsOf: tag.utf8)
        data.append(0)
        data.append(ciphertext)
        return data
    }

    private static func decodeBiometricEnvelope(_ data: Data, defaultTag: String) -> (tag: String, ciphertext: Data) {
        guard data.starts(with: biometricEnvelopeMagic) else {
            return (defaultTag, data)
        }
        let body = data.dropFirst(biometricEnvelopeMagic.count)
        guard let sep = body.firstIndex(of: 0),
              let tag = String(data: body[..<sep], encoding: .utf8),
              !tag.isEmpty else {
            return (defaultTag, data)
        }
        let payloadStart = body.index(after: sep)
        return (tag, Data(body[payloadStart...]))
    }

    // MARK: - Generic Secrets

    /// Stores `data` for `account`, atomically updating in place.
    public func setSecret(_ data: Data, account: String) throws {
        try itemStore.set(data, account: account, accessGroup: scope)
    }

    /// Inserts `data` for `account` only if absent; throws `SecurityBridgeError.duplicate` on collision.
    public func addSecret(_ data: Data, account: String) throws {
        try itemStore.add(data, account: account, accessGroup: scope)
    }

    /// Reads the secret stored for `account`, or returns `nil` when absent.
    public func getSecret(account: String) async throws -> Data? {
        try await itemStore.get(account: account, accessGroup: scope)
    }

    /// Deletes the secret stored for `account`, succeeding if already absent.
    public func removeSecret(account: String) throws {
        try itemStore.remove(account: account, accessGroup: scope)
    }

    // MARK: - Naming Helpers

    package func biometricKeyTag(accountID: String?) -> String {
        if let accountID, !accountID.isEmpty {
            return "\(service).biometric-sekey.\(accountID)"
        }
        return "\(service).biometric-sekey"
    }

    package func biometricWrappedKeyAccount(accountID: String?) -> String {
        if let accountID, !accountID.isEmpty {
            return "\(service).biometric-userkey.\(accountID)"
        }
        return "\(service).biometric-userkey"
    }
}
