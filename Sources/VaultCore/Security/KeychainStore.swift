import Foundation
import LocalAuthentication
import Security
import VaultBase

/// Errors thrown by the Keychain and Secure Enclave biometric key store.
public enum SecurityBridgeError: Error, LocalizedError, Sendable, Equatable {
    case unavailable
    case notFound
    case biometricInvalidated
    case userCancelled
    case authenticationFailed
    case invalidUserKey
    case invalidEnvelope
    case keychainFailure(Int32)

    public var errorDescription: String? {
        switch self {
        case .unavailable:
            return "Keychain or Secure Enclave is unavailable."
        case .notFound:
            return "Stored security item was not found."
        case .biometricInvalidated:
            return "Biometric unlock was invalidated and must be re-enabled with your master password."
        case .userCancelled:
            return "Biometric authentication was cancelled."
        case .authenticationFailed:
            return "Biometric authentication failed."
        case .invalidUserKey:
            return "Invalid vault key material."
        case .invalidEnvelope:
            return "Malformed security envelope."
        case .keychainFailure(let status):
            return "Keychain operation failed (OSStatus \(status))."
        }
    }
}

// MARK: - Protocols (Testable Seams)

public protocol KeychainItemStore: Sendable {
    func set(_ data: Data, account: String, accessGroup: String) async throws
    func get(account: String, accessGroup: String) async throws -> Data?
    func remove(account: String, accessGroup: String) async throws
}

public protocol SecureEnclaveKeyStore: Sendable {
    func createBiometricKey(tag: String, accessGroup: String) async throws
    func hasKey(tag: String, accessGroup: String) async -> Bool
    func deleteKey(tag: String, accessGroup: String) async
    func wrap(_ plaintext: Data, tag: String, accessGroup: String) async throws -> Data
    func unwrap(_ ciphertext: Data, tag: String, accessGroup: String, reason: String) async throws -> Data
}

// MARK: - Data Protection Keychain Backend (Off Cooperative Pool)

private let keychainIOQueue = DispatchQueue(
    label: "dev.moooyo.openvault.keychain",
    qos: .userInitiated,
    attributes: .concurrent
)

private func runKeychainBlocking<T: Sendable>(
    _ work: @escaping @Sendable () throws -> T
) async throws -> T {
    try await withCheckedThrowingContinuation { continuation in
        keychainIOQueue.async {
            do {
                continuation.resume(returning: try work())
            } catch {
                continuation.resume(throwing: error)
            }
        }
    }
}

public final class DataProtectionKeychainItemStore: KeychainItemStore, Sendable {
    public let service: String

    public init(service: String) {
        self.service = service
    }

    public func set(_ data: Data, account: String, accessGroup: String) async throws {
        let service = self.service
        try await runKeychainBlocking {
            let query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: account,
                kSecAttrAccessGroup as String: accessGroup,
                kSecUseDataProtectionKeychain as String: true,
            ]
            let update: [String: Any] = [
                kSecValueData as String: data,
                kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            ]
            let updateStatus = SecItemUpdate(query as CFDictionary, update as CFDictionary)
            if updateStatus == errSecSuccess { return }
            if updateStatus != errSecItemNotFound {
                throw Self.mapStatus(updateStatus)
            }

            var insert = query
            insert[kSecValueData as String] = data
            insert[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            let addStatus = SecItemAdd(insert as CFDictionary, nil)
            if addStatus != errSecSuccess {
                throw Self.mapStatus(addStatus)
            }
        }
    }

    public func get(account: String, accessGroup: String) async throws -> Data? {
        let service = self.service
        return try await runKeychainBlocking {
            let query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: account,
                kSecAttrAccessGroup as String: accessGroup,
                kSecUseDataProtectionKeychain as String: true,
                kSecReturnData as String: true,
                kSecMatchLimit as String: kSecMatchLimitOne,
            ]
            var item: CFTypeRef?
            let status = SecItemCopyMatching(query as CFDictionary, &item)
            if status == errSecItemNotFound { return nil }
            guard status == errSecSuccess else {
                throw Self.mapStatus(status)
            }
            guard let cfData = item as? Data else {
                throw SecurityBridgeError.invalidEnvelope
            }
            // Return an independent uniquely-owned buffer so callers can safely wipe in place.
            var copy = Data(count: cfData.count)
            copy.withUnsafeMutableBytes { dst in
                cfData.withUnsafeBytes { src in
                    if let s = src.baseAddress, let d = dst.baseAddress, !src.isEmpty {
                        d.copyMemory(from: s, byteCount: src.count)
                    }
                }
            }
            return copy
        }
    }

    public func remove(account: String, accessGroup: String) async throws {
        let service = self.service
        try await runKeychainBlocking {
            let query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: account,
                kSecAttrAccessGroup as String: accessGroup,
                kSecUseDataProtectionKeychain as String: true,
            ]
            let status = SecItemDelete(query as CFDictionary)
            if status != errSecSuccess && status != errSecItemNotFound {
                throw Self.mapStatus(status)
            }
        }
    }

    static func mapStatus(_ status: OSStatus) -> SecurityBridgeError {
        switch status {
        case errSecItemNotFound:
            return .notFound
        case errSecUserCanceled:
            return .userCancelled
        case errSecAuthFailed:
            return .authenticationFailed
        case errSecInteractionNotAllowed, errSecMissingEntitlement:
            return .unavailable
        default:
            return .keychainFailure(status)
        }
    }
}

// MARK: - Secure Enclave Biometric Key Store

public final class DataProtectionSecureEnclaveKeyStore: SecureEnclaveKeyStore, Sendable {
    public init() {}

    public func createBiometricKey(tag: String, accessGroup: String) async throws {
        try await runKeychainBlocking {
            var accessError: Unmanaged<CFError>?
            guard let accessControl = SecAccessControlCreateWithFlags(
                kCFAllocatorDefault,
                kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                [.privateKeyUsage, .biometryCurrentSet],
                &accessError
            ) else {
                throw SecurityBridgeError.unavailable
            }

            let attributes: [String: Any] = [
                kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                kSecAttrKeySizeInBits as String: 256,
                kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
                kSecUseDataProtectionKeychain as String: true,
                kSecAttrAccessGroup as String: accessGroup,
                kSecPrivateKeyAttrs as String: [
                    kSecAttrIsPermanent as String: true,
                    kSecAttrApplicationTag as String: Data(tag.utf8),
                    kSecAttrAccessControl as String: accessControl,
                ] as [String: Any],
            ]

            var keyError: Unmanaged<CFError>?
            guard SecKeyCreateRandomKey(attributes as CFDictionary, &keyError) != nil else {
                throw SecurityBridgeError.unavailable
            }
        }
    }

    public func hasKey(tag: String, accessGroup: String) async -> Bool {
        (try? await runKeychainBlocking {
            let query: [String: Any] = [
                kSecClass as String: kSecClassKey,
                kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
                kSecAttrApplicationTag as String: Data(tag.utf8),
                kSecAttrAccessGroup as String: accessGroup,
                kSecUseDataProtectionKeychain as String: true,
                kSecReturnRef as String: false,
            ]
            return SecItemCopyMatching(query as CFDictionary, nil) == errSecSuccess
        }) ?? false
    }

    public func deleteKey(tag: String, accessGroup: String) async {
        _ = try? await runKeychainBlocking {
            let query: [String: Any] = [
                kSecClass as String: kSecClassKey,
                kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
                kSecAttrApplicationTag as String: Data(tag.utf8),
                kSecAttrAccessGroup as String: accessGroup,
                kSecUseDataProtectionKeychain as String: true,
            ]
            SecItemDelete(query as CFDictionary)
        }
    }

    public func wrap(_ plaintext: Data, tag: String, accessGroup: String) async throws -> Data {
        try await runKeychainBlocking {
            let privateKey = try Self.copyPrivateKeyRef(tag: tag, accessGroup: accessGroup, context: nil)
            guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
                throw SecurityBridgeError.unavailable
            }
            var error: Unmanaged<CFError>?
            guard let encrypted = SecKeyCreateEncryptedData(
                publicKey,
                .eciesEncryptionStandardVariableIVX963SHA256AESGCM,
                plaintext as CFData,
                &error
            ) as Data? else {
                throw SecurityBridgeError.unavailable
            }
            return encrypted
        }
    }

    public func unwrap(_ ciphertext: Data, tag: String, accessGroup: String, reason: String) async throws -> Data {
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        context.localizedFallbackTitle = String(localized: "Use Master Password")

        var evalError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &evalError) else {
            throw SecurityBridgeError.unavailable
        }

        do {
            let ok = try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
            guard ok else { throw SecurityBridgeError.authenticationFailed }
        } catch let laError as LAError {
            switch laError.code {
            case .userCancel, .appCancel, .systemCancel, .userFallback:
                throw SecurityBridgeError.userCancelled
            case .biometryNotAvailable, .biometryNotEnrolled, .passcodeNotSet:
                throw SecurityBridgeError.unavailable
            default:
                throw SecurityBridgeError.authenticationFailed
            }
        } catch {
            throw SecurityBridgeError.authenticationFailed
        }

        context.interactionNotAllowed = true
        defer { context.invalidate() }
        struct UncheckedLAContext: @unchecked Sendable { let value: LAContext }
        let boxedContext = UncheckedLAContext(value: context)

        return try await runKeychainBlocking {
            let privateKey = try Self.copyPrivateKeyRef(tag: tag, accessGroup: accessGroup, context: boxedContext.value)
            var error: Unmanaged<CFError>?
            guard let decrypted = SecKeyCreateDecryptedData(
                privateKey,
                .eciesEncryptionStandardVariableIVX963SHA256AESGCM,
                ciphertext as CFData,
                &error
            ) as Data? else {
                let nsErr = error?.takeRetainedValue() as Error? as NSError?
                if let code = nsErr?.code, code == Int(errSecAuthFailed) {
                    throw SecurityBridgeError.authenticationFailed
                }
                throw SecurityBridgeError.unavailable
            }
            var copy = Data(count: decrypted.count)
            copy.withUnsafeMutableBytes { dst in
                decrypted.withUnsafeBytes { src in
                    if let s = src.baseAddress, let d = dst.baseAddress, !src.isEmpty {
                        d.copyMemory(from: s, byteCount: src.count)
                    }
                }
            }
            return copy
        }
    }

    private static func copyPrivateKeyRef(
        tag: String,
        accessGroup: String,
        context: LAContext?
    ) throws -> SecKey {
        var query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrApplicationTag as String: Data(tag.utf8),
            kSecAttrAccessGroup as String: accessGroup,
            kSecUseDataProtectionKeychain as String: true,
            kSecReturnRef as String: true,
        ]
        if let context {
            query[kSecUseAuthenticationContext as String] = context
        }
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let item else {
            throw DataProtectionKeychainItemStore.mapStatus(status)
        }
        // swiftlint:disable:next force_cast
        return (item as! SecKey)
    }
}

private struct UnavailableKeychainItemStore: KeychainItemStore {
    func set(_ data: Data, account: String, accessGroup: String) async throws {
        throw SecurityBridgeError.unavailable
    }
    func get(account: String, accessGroup: String) async throws -> Data? { nil }
    func remove(account: String, accessGroup: String) async throws {}
}

// MARK: - Single-Account Shared KeychainStore

/// Single-account Data Protection Keychain & Secure Enclave biometric store shared by host and AutoFill.
public actor KeychainStore {
    public enum Configuration: Sendable, Equatable {
        case dataProtection(accessGroup: String, service: String)
        case unavailable
    }

    public nonisolated let configuration: Configuration

    private let itemStore: any KeychainItemStore
    private let secureEnclave: (any SecureEnclaveKeyStore)?
    private let accessGroup: String
    private static let biometricEnvelopeMagic = Data("OVBK2:".utf8)

    public init(
        configuration: Configuration,
        itemStore: (any KeychainItemStore)? = nil,
        secureEnclave: (any SecureEnclaveKeyStore)? = nil
    ) {
        self.configuration = configuration
        switch configuration {
        case .dataProtection(let group, let service):
            self.accessGroup = group
            self.itemStore = itemStore ?? DataProtectionKeychainItemStore(service: service)
            self.secureEnclave = secureEnclave ?? DataProtectionSecureEnclaveKeyStore()
        case .unavailable:
            self.accessGroup = ""
            self.itemStore = UnavailableKeychainItemStore()
            self.secureEnclave = nil
        }
    }

    public static func unavailable() -> KeychainStore {
        KeychainStore(configuration: .unavailable)
    }

    // MARK: - Generic Secrets

    public func setSecret(_ data: Data, item: String) async throws {
        try await itemStore.set(data, account: item, accessGroup: accessGroup)
    }

    public func getSecret(item: String) async throws -> Data? {
        try await itemStore.get(account: item, accessGroup: accessGroup)
    }

    public func removeSecret(item: String) async throws {
        try await itemStore.remove(account: item, accessGroup: accessGroup)
    }

    // MARK: - Biometric Unlock (Non-Destructive SE Rotation)

    public func enableBiometricUnlock(userKey: SymmetricCryptoKey) async throws {
        guard let secureEnclave else { throw SecurityBridgeError.unavailable }

        let baseTag = OpenVaultConstants.KeychainItem.biometricSEKeyBaseTag
        let item = OpenVaultConstants.KeychainItem.biometricWrappedKey

        let previousTag: String?
        if let existing = try await itemStore.get(account: item, accessGroup: accessGroup) {
            previousTag = Self.decodeBiometricEnvelope(existing, defaultTag: baseTag).tag
        } else {
            previousTag = nil
        }

        let nextTag = "\(baseTag).\(UUID().uuidString.prefix(8).lowercased())"
        let ciphertext: Data
        do {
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

            try await secureEnclave.createBiometricKey(tag: nextTag, accessGroup: accessGroup)
            ciphertext = try await secureEnclave.wrap(rawKey, tag: nextTag, accessGroup: accessGroup)
        } catch {
            await secureEnclave.deleteKey(tag: nextTag, accessGroup: accessGroup)
            throw error
        }

        let envelope = Self.encodeBiometricEnvelope(tag: nextTag, ciphertext: ciphertext)
        do {
            try await itemStore.set(envelope, account: item, accessGroup: accessGroup)
        } catch {
            await secureEnclave.deleteKey(tag: nextTag, accessGroup: accessGroup)
            throw error
        }

        if let previousTag, previousTag != nextTag {
            await secureEnclave.deleteKey(tag: previousTag, accessGroup: accessGroup)
        }
        await secureEnclave.deleteKey(tag: baseTag, accessGroup: accessGroup)
    }

    public func unlockWithBiometrics(reason: String) async throws -> SymmetricCryptoKey {
        guard let secureEnclave else { throw SecurityBridgeError.unavailable }

        let baseTag = OpenVaultConstants.KeychainItem.biometricSEKeyBaseTag
        let item = OpenVaultConstants.KeychainItem.biometricWrappedKey

        guard let stored = try await itemStore.get(account: item, accessGroup: accessGroup) else {
            throw SecurityBridgeError.notFound
        }
        let (tag, ciphertext) = Self.decodeBiometricEnvelope(stored, defaultTag: baseTag)
        guard await secureEnclave.hasKey(tag: tag, accessGroup: accessGroup) else {
            throw SecurityBridgeError.biometricInvalidated
        }

        var rawKey: Data
        do {
            rawKey = try await secureEnclave.unwrap(
                ciphertext,
                tag: tag,
                accessGroup: accessGroup,
                reason: reason
            )
        } catch SecurityBridgeError.notFound {
            throw SecurityBridgeError.biometricInvalidated
        } catch let error as SecurityBridgeError where error == .unavailable || error == .authenticationFailed {
            if await !secureEnclave.hasKey(tag: tag, accessGroup: accessGroup) {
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

    public func isBiometricUnlockEnabled() async -> Bool {
        guard let secureEnclave else { return false }
        let baseTag = OpenVaultConstants.KeychainItem.biometricSEKeyBaseTag
        let item = OpenVaultConstants.KeychainItem.biometricWrappedKey
        guard let stored = (try? await itemStore.get(account: item, accessGroup: accessGroup)) ?? nil else {
            return false
        }
        let (tag, _) = Self.decodeBiometricEnvelope(stored, defaultTag: baseTag)
        return await secureEnclave.hasKey(tag: tag, accessGroup: accessGroup)
    }

    public func disableBiometricUnlock() async {
        let baseTag = OpenVaultConstants.KeychainItem.biometricSEKeyBaseTag
        let item = OpenVaultConstants.KeychainItem.biometricWrappedKey
        if let stored = (try? await itemStore.get(account: item, accessGroup: accessGroup)) ?? nil {
            let (tag, _) = Self.decodeBiometricEnvelope(stored, defaultTag: baseTag)
            await secureEnclave?.deleteKey(tag: tag, accessGroup: accessGroup)
        }
        await secureEnclave?.deleteKey(tag: baseTag, accessGroup: accessGroup)
        try? await itemStore.remove(account: item, accessGroup: accessGroup)
    }

    private static func encodeBiometricEnvelope(tag: String, ciphertext: Data) -> Data {
        var out = biometricEnvelopeMagic
        out.append(Data(tag.utf8))
        out.append(0x00)
        out.append(ciphertext)
        return out
    }

    private static func decodeBiometricEnvelope(_ data: Data, defaultTag: String) -> (tag: String, ciphertext: Data) {
        guard data.starts(with: biometricEnvelopeMagic),
              let separator = data[biometricEnvelopeMagic.count...].firstIndex(of: 0x00) else {
            return (defaultTag, data)
        }
        let tagData = data[biometricEnvelopeMagic.count..<separator]
        let tag = String(data: tagData, encoding: .utf8) ?? defaultTag
        let ciphertext = Data(data[(separator + 1)...])
        return (tag.isEmpty ? defaultTag : tag, ciphertext)
    }
}
