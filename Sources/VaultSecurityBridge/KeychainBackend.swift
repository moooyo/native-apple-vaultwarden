import Foundation
import VaultCrypto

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
    func set(_ data: Data, account: String, accessGroup: String, biometryGated: Bool) throws
    /// Inserts `data` for `account` in `accessGroup` only when absent; throws `.duplicate` on collision.
    func add(_ data: Data, account: String, accessGroup: String, biometryGated: Bool) throws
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
    func unwrap(
        _ ciphertext: Data,
        tag: String,
        accessGroup: String,
        reason: String,
        externalizedContext: Data?
    ) async throws -> Data
}

extension SecureEnclaveKeyStore {
    public func unwrap(
        _ ciphertext: Data,
        tag: String,
        accessGroup: String,
        reason: String,
        externalizedContext: Data?
    ) async throws -> Data {
        _ = externalizedContext
        return try await unwrap(ciphertext, tag: tag, accessGroup: accessGroup, reason: reason)
    }
}

// MARK: - Data Protection Keychain Store (iOS + Signed macOS)

/// Generic-password store backed by the Data Protection Keychain (`kSecUseDataProtectionKeychain`),
/// shared across the main app, embedded XPC service, and AutoFill extension via `kSecAttrAccessGroup`.
///
/// Uses **atomic update-first** semantics in `set(_:account:accessGroup:biometryGated:)` when
/// `biometryGated == false`, avoiding the non-atomic delete-then-add data-loss window on crash.
public struct DataProtectionKeychainItemStore: KeychainItemStore {
    public let service: String?

    public init(service: String? = nil) {
        self.service = service
    }

    public func set(_ data: Data, account: String, accessGroup: String, biometryGated: Bool) throws {
        if !biometryGated {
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
                    try add(data, account: account, accessGroup: accessGroup, biometryGated: false)
                } catch SecurityBridgeError.duplicate {
                    // Concurrent creator inserted the item between update and add; retry update once.
                    let retryStatus = SecItemUpdate(query as CFDictionary, update as CFDictionary)
                    guard retryStatus == errSecSuccess else {
                        throw SecurityBridgeError.unexpected(retryStatus)
                    }
                }
                return
            default:
                throw SecurityBridgeError.unexpected(status)
            }
        }

        // Security.framework rejects changing kSecAttrAccessControl via SecItemUpdate;
        // validate the new ACL before touching any existing item.
        let access = try makeBiometricAccessControl()
        try remove(account: account, accessGroup: accessGroup)

        var attributes = baseQuery(account: account, accessGroup: accessGroup)
        attributes[kSecValueData as String] = data
        attributes[kSecAttrAccessControl as String] = access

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

    public func add(_ data: Data, account: String, accessGroup: String, biometryGated: Bool) throws {
        var attributes = baseQuery(account: account, accessGroup: accessGroup)
        attributes[kSecValueData as String] = data

        if biometryGated {
            attributes[kSecAttrAccessControl as String] = try makeBiometricAccessControl()
        } else {
            attributes[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        }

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
        var query = baseQuery(account: account, accessGroup: accessGroup)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        switch status {
        case errSecSuccess:
            guard let data = item as? Data else {
                throw SecurityBridgeError.unexpected(errSecDecode)
            }
            return data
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

    private func makeBiometricAccessControl() throws -> SecAccessControl {
        var acError: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            [.userPresence],
            &acError
        ) else {
            acError?.release()
            throw SecurityBridgeError.unavailable
        }
        return access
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
        // Always rotate the Secure Enclave key on enrollment so re-enabling biometrics after
        // adding/removing a fingerprint never wraps under a permanently invalidated .biometryCurrentSet key.
        deleteKey(tag: tag, accessGroup: accessGroup)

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
        try await unwrap(
            ciphertext,
            tag: tag,
            accessGroup: accessGroup,
            reason: reason,
            externalizedContext: nil
        )
    }

    public func unwrap(
        _ ciphertext: Data,
        tag: String,
        accessGroup: String,
        reason: String,
        externalizedContext: Data?
    ) async throws -> Data {
        let session = BiometricAuthSession(reason: reason, externalizedContext: externalizedContext)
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
                            return decrypted as Data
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
        private let isPreAuthenticated: Bool

        init(reason: String, externalizedContext: Data? = nil) {
            _ = externalizedContext
            self.reason = reason
            let fresh = LAContext()
            fresh.touchIDAuthenticationAllowableReuseDuration = 0
            fresh.localizedFallbackTitle = "Use Master Password"
            self.context = fresh
            self.isPreAuthenticated = false
        }

        func evaluateIfNeeded() async throws {
            if isPreAuthenticated {
                context.interactionNotAllowed = true
                return
            }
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

// MARK: - Local macOS Login Keychain Store (Unsigned / Local Profile)

#if os(macOS)
/// Legacy Login Keychain generic-password store for unsigned or locally signed macOS builds
/// that lack the Data Protection Keychain / shared access-group entitlements.
///
/// Uses `SecItemUpdate`-first semantics in `set` to replace values atomically without a delete gap.
public struct LocalMacLoginKeychainStore: KeychainItemStore {
    public init() {}

    package static func itemQuery(account: String, service: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
    }

    public func set(_ data: Data, account: String, accessGroup service: String, biometryGated: Bool) throws {
        guard !biometryGated else { throw SecurityBridgeError.unavailable }
        let query = Self.itemQuery(account: account, service: service)
        let update: [String: Any] = [kSecValueData as String: data]

        let status = SecItemUpdate(query as CFDictionary, update as CFDictionary)
        switch status {
        case errSecSuccess:
            return
        case errSecItemNotFound:
            var attributes = query
            attributes[kSecValueData as String] = data
            let addStatus = SecItemAdd(attributes as CFDictionary, nil)
            if addStatus == errSecSuccess {
                return
            }
            if addStatus == errSecDuplicateItem {
                let retryStatus = SecItemUpdate(query as CFDictionary, update as CFDictionary)
                guard retryStatus == errSecSuccess else {
                    throw SecurityBridgeError.unexpected(retryStatus)
                }
                return
            }
            throw SecurityBridgeError.unexpected(addStatus)
        default:
            throw SecurityBridgeError.unexpected(status)
        }
    }

    public func add(_ data: Data, account: String, accessGroup service: String, biometryGated: Bool) throws {
        guard !biometryGated else { throw SecurityBridgeError.unavailable }
        var attributes = Self.itemQuery(account: account, service: service)
        attributes[kSecValueData as String] = data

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

    public func get(account: String, accessGroup service: String) async throws -> Data? {
        var query = Self.itemQuery(account: account, service: service)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        switch status {
        case errSecSuccess:
            guard let data = item as? Data else {
                throw SecurityBridgeError.unexpected(errSecDecode)
            }
            return data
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

    public func remove(account: String, accessGroup service: String) throws {
        let status = SecItemDelete(Self.itemQuery(account: account, service: service) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw SecurityBridgeError.unexpected(status)
        }
    }
}
#endif

// MARK: - Unavailable Store (Fixtures & Disabled Storage)

private struct UnavailableKeychainItemStore: KeychainItemStore {
    func set(_ data: Data, account: String, accessGroup: String, biometryGated: Bool) throws {
        throw SecurityBridgeError.unavailable
    }

    func add(_ data: Data, account: String, accessGroup: String, biometryGated: Bool) throws {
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

/// Unified actor facade mediating Keychain secret storage and Secure Enclave biometric key wrapping
/// across signed Data Protection profiles, unsigned local macOS profiles, and unavailable fixtures.
public actor KeychainBridge {
    public enum Configuration: Sendable, Equatable {
        case dataProtection(accessGroup: String, service: String)
        #if os(macOS)
        case localMac(service: String)
        #endif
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
        #if os(macOS)
        case .localMac(let service):
            self.scope = service
            self.service = service
            self.itemStore = itemStore ?? LocalMacLoginKeychainStore()
            self.secureEnclave = secureEnclave
        #endif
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

    /// Generates (or reuses) the account's Secure Enclave biometric key, ECIES-wraps `userKey`,
    /// and stores the ciphertext in Keychain. All temporary plaintext buffers are zeroed via `SecureBytes.erase`.
    public func enableBiometricUnlock(
        userKey: SymmetricCryptoKey,
        accountID: String? = nil
    ) throws {
        guard let secureEnclave else {
            throw SecurityBridgeError.unavailable
        }

        let tag = biometricKeyTag(accountID: accountID)
        let account = biometricWrappedKeyAccount(accountID: accountID)

        let ciphertext: Data = try autoreleasepool {
            var rawKey = userKey.withCombinedBytes { Data($0) }
            defer { rawKey.withUnsafeMutableBytes(SecureBytes.erase) }

            guard rawKey.count == 64, !rawKey.allSatisfy({ $0 == 0 }) else {
                throw SecurityBridgeError.invalidUserKey
            }

            try secureEnclave.createBiometricKey(tag: tag, accessGroup: scope)
            // Bridge via a zero-copy CFData view inside an inner autoreleasepool so
            // Swift `Data` refcount never exceeds 1 and `defer` erases `rawKey` in place.
            return try autoreleasepool {
                try rawKey.withUnsafeBytes { rawBuffer -> Data in
                    guard let base = rawBuffer.baseAddress?.assumingMemoryBound(to: UInt8.self),
                          let cfPlaintext = CFDataCreateWithBytesNoCopy(
                              kCFAllocatorDefault,
                              base,
                              rawBuffer.count,
                              kCFAllocatorNull
                          ),
                          let bytePtr = CFDataGetBytePtr(cfPlaintext) else {
                        throw SecurityBridgeError.unavailable
                    }
                    let nonOwning = Data(
                        bytesNoCopy: UnsafeMutableRawPointer(mutating: bytePtr),
                        count: CFDataGetLength(cfPlaintext),
                        deallocator: .none
                    )
                    return try withExtendedLifetime(cfPlaintext) {
                        try secureEnclave.wrap(nonOwning, tag: tag, accessGroup: scope)
                    }
                }
            }
        }
        // The ciphertext is protected by the SE biometric key; no second Keychain ACL needed.
        try itemStore.set(ciphertext, account: account, accessGroup: scope, biometryGated: false)
    }

    /// Evaluates biometrics (or reuses a pre-authenticated cross-XPC `externalizedContext`),
    /// unwraps the stored 64-byte `SymmetricCryptoKey`, and erases all temporary plaintext
    /// buffers before returning.
    public func unlockWithBiometrics(
        reason: String,
        accountID: String? = nil,
        externalizedContext: Data? = nil
    ) async throws -> SymmetricCryptoKey {
        guard let secureEnclave else {
            throw SecurityBridgeError.unavailable
        }

        let tag = biometricKeyTag(accountID: accountID)
        let account = biometricWrappedKeyAccount(accountID: accountID)

        guard let ciphertext = try await itemStore.get(account: account, accessGroup: scope) else {
            throw SecurityBridgeError.notFound
        }

        var rawKey = try await secureEnclave.unwrap(
            ciphertext,
            tag: tag,
            accessGroup: scope,
            reason: reason,
            externalizedContext: externalizedContext
        )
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
        let tag = biometricKeyTag(accountID: accountID)
        guard secureEnclave.hasKey(tag: tag, accessGroup: scope) else { return false }
        let account = biometricWrappedKeyAccount(accountID: accountID)
        let ciphertext = try? await itemStore.get(account: account, accessGroup: scope)
        return (ciphertext ?? nil) != nil
    }

    /// Removes both the wrapped-key ciphertext and the Secure Enclave key for `accountID`.
    public func disableBiometricUnlock(accountID: String? = nil) {
        guard let secureEnclave else { return }
        let tag = biometricKeyTag(accountID: accountID)
        let account = biometricWrappedKeyAccount(accountID: accountID)
        try? itemStore.remove(account: account, accessGroup: scope)
        secureEnclave.deleteKey(tag: tag, accessGroup: scope)
    }

    // MARK: - Generic Secrets

    /// Stores `data` for `account`, atomically updating in place when `biometryGated == false`.
    public func setSecret(_ data: Data, account: String, biometryGated: Bool = false) throws {
        try itemStore.set(data, account: account, accessGroup: scope, biometryGated: biometryGated)
    }

    /// Inserts `data` for `account` only if absent; throws `SecurityBridgeError.duplicate` on collision.
    public func addSecret(_ data: Data, account: String, biometryGated: Bool = false) throws {
        try itemStore.add(data, account: account, accessGroup: scope, biometryGated: biometryGated)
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
