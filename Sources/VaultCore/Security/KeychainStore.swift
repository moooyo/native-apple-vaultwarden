import Foundation
import LocalAuthentication
import Security
import Synchronization
import VaultBase

/// Errors thrown by the Keychain and Secure Enclave biometric key store.
public enum SecurityBridgeError: Error, LocalizedError, Sendable, Equatable {
    case unavailable
    case notFound
    case biometricInvalidated
    case userCancelled
    case userFallback
    case authenticationFailed
    case embeddedPresentationUnavailable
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
        case .userFallback:
            return "Master password unlock was requested."
        case .authenticationFailed:
            return "Biometric authentication failed."
        case .embeddedPresentationUnavailable:
            return "Embedded biometric authentication view is unavailable."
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
    func exists(account: String, accessGroup: String) async -> Bool
    func remove(account: String, accessGroup: String) async throws
}

extension KeychainItemStore {
    public func exists(account: String, accessGroup: String) async -> Bool {
        (try? await get(account: account, accessGroup: accessGroup)) != nil
    }
}

public protocol SecureEnclaveKeyStore: Sendable {
    func createBiometricKey(tag: String, accessGroup: String) async throws
    func hasKey(tag: String, accessGroup: String) async -> Bool
    func checkKeyPresence(tag: String, accessGroup: String) async throws -> Bool
    func deleteKey(tag: String, accessGroup: String) async
    func wrap(_ plaintext: Data, tag: String, accessGroup: String) async throws -> Data
    func unwrap(_ ciphertext: Data, tag: String, accessGroup: String, reason: String, fallbackTitle: String?) async throws -> Data
    func unwrap(
        _ ciphertext: Data,
        tag: String,
        accessGroup: String,
        reason: String,
        fallbackTitle: String?,
        using externalContext: BiometricContextBox?
    ) async throws -> Data
}

extension SecureEnclaveKeyStore {
    public func checkKeyPresence(tag: String, accessGroup: String) async throws -> Bool {
        try Task.checkCancellation()
        return await hasKey(tag: tag, accessGroup: accessGroup)
    }

    public func unwrap(_ ciphertext: Data, tag: String, accessGroup: String, reason: String) async throws -> Data {
        try await unwrap(ciphertext, tag: tag, accessGroup: accessGroup, reason: reason, fallbackTitle: nil, using: nil)
    }

    public func unwrap(
        _ ciphertext: Data,
        tag: String,
        accessGroup: String,
        reason: String,
        fallbackTitle: String?,
        using externalContext: BiometricContextBox?
    ) async throws -> Data {
        try await unwrap(ciphertext, tag: tag, accessGroup: accessGroup, reason: reason, fallbackTitle: fallbackTitle)
    }
}

// MARK: - Data Protection Keychain Backend (Off Cooperative Pool)

/// Serial queue bounding Keychain/SE XPC fan-out and serializing Secure Enclave key lifecycle mutations
/// so concurrent `createBiometricKey` / `deleteKey` calls cannot leave duplicate keys under the same tag.
private let keychainIOQueue = DispatchQueue(
    label: "dev.moooyo.openvault.keychain",
    qos: .userInitiated
)

private final class OneShotWorkBox<T: Sendable>: @unchecked Sendable {
    private var work: (@Sendable () throws -> T)?

    init(_ work: @escaping @Sendable () throws -> T) {
        self.work = work
    }

    func executeAndRelease() -> Result<T, Error> {
        autoreleasepool {
            let closure = work!
            work = nil
            return Result { try closure() }
        }
    }
}

private func runKeychainBlocking<T: Sendable>(
    _ work: @escaping @Sendable () throws -> T
) async throws -> T {
    try Task.checkCancellation()
    let box = OneShotWorkBox(work)
    return try await withCheckedThrowingContinuation { continuation in
        keychainIOQueue.async {
            // Execute and release the closure (and any captured `Data` buffers) inside an
            // autoreleasepool BEFORE resuming the caller so in-place CoW zeroization never races.
            let result = box.executeAndRelease()
            continuation.resume(with: result)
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
            if addStatus == errSecDuplicateItem {
                let retryStatus = SecItemUpdate(query as CFDictionary, update as CFDictionary)
                if retryStatus != errSecSuccess {
                    throw Self.mapStatus(retryStatus)
                }
            } else if addStatus != errSecSuccess {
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

    public func exists(account: String, accessGroup: String) async -> Bool {
        let service = self.service
        return (try? await runKeychainBlocking {
            let query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: account,
                kSecAttrAccessGroup as String: accessGroup,
                kSecUseDataProtectionKeychain as String: true,
                kSecReturnData as String: false,
                kSecMatchLimit as String: kSecMatchLimitOne,
            ]
            return SecItemCopyMatching(query as CFDictionary, nil) == errSecSuccess
        }) ?? false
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

/// Sendable wrapper around `LAContext` so UI layers can share an embedded `LAAuthenticationView` context with `KeychainStore`.
public final class BiometricContextBox: @unchecked Sendable {
    public let context: LAContext
    private let didInvalidate = Atomic<Bool>(false)

    public init(_ context: LAContext = LAContext()) {
        self.context = context
    }

    public var isInvalidated: Bool {
        didInvalidate.load(ordering: .acquiring)
    }

    public func invalidate() {
        guard didInvalidate.exchange(true, ordering: .acquiringAndReleasing) == false else {
            return
        }
        context.invalidate()
    }
}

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
                _ = accessError?.takeRetainedValue()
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
                _ = keyError?.takeRetainedValue()
                throw SecurityBridgeError.unavailable
            }
        }
    }

    public func checkKeyPresence(tag: String, accessGroup: String) async throws -> Bool {
        try await runKeychainBlocking {
            let query: [String: Any] = [
                kSecClass as String: kSecClassKey,
                kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
                kSecAttrApplicationTag as String: Data(tag.utf8),
                kSecAttrAccessGroup as String: accessGroup,
                kSecUseDataProtectionKeychain as String: true,
                kSecReturnRef as String: false,
            ]
            let status = SecItemCopyMatching(query as CFDictionary, nil)
            if status == errSecSuccess {
                return true
            }
            if status == errSecItemNotFound {
                return false
            }
            throw DataProtectionKeychainItemStore.mapStatus(status)
        }
    }

    public func hasKey(tag: String, accessGroup: String) async -> Bool {
        (try? await checkKeyPresence(tag: tag, accessGroup: accessGroup)) ?? false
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
                _ = error?.takeRetainedValue()
                throw SecurityBridgeError.unavailable
            }
            return encrypted
        }
    }

    public func unwrap(
        _ ciphertext: Data,
        tag: String,
        accessGroup: String,
        reason: String,
        fallbackTitle: String? = nil
    ) async throws -> Data {
        try await unwrap(ciphertext, tag: tag, accessGroup: accessGroup, reason: reason, fallbackTitle: fallbackTitle, using: nil)
    }

    public func unwrap(
        _ ciphertext: Data,
        tag: String,
        accessGroup: String,
        reason: String,
        fallbackTitle: String? = nil,
        using externalContext: BiometricContextBox?
    ) async throws -> Data {
        let box = externalContext ?? BiometricContextBox()
        defer { box.invalidate() }
        let context = box.context
        context.touchIDAuthenticationAllowableReuseDuration = 0
        context.localizedFallbackTitle = fallbackTitle ?? ""

        let canEvalError: SecurityBridgeError? = try await runKeychainBlocking {
            var evalError: NSError?
            if box.context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &evalError) {
                return nil
            }
            if let laError = evalError as? LAError, laError.code == .biometryLockout {
                return .authenticationFailed
            }
            return .unavailable
        }
        if let canEvalError {
            throw canEvalError
        }

        do {
            let ok = try await withTaskCancellationHandler {
                try await box.context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
            } onCancel: {
                box.invalidate()
            }
            guard ok else { throw SecurityBridgeError.authenticationFailed }
        } catch let laError as LAError {
            #if os(macOS)
            // If attaching an embedded LAAuthenticationView fails with invalidDimensions or -1007,
            // surface a dedicated error so the UI can cleanly switch to the standard system dialog.
            if externalContext != nil && (laError.code == .invalidDimensions || laError.code.rawValue == -1007) {
                throw SecurityBridgeError.embeddedPresentationUnavailable
            }
            #endif
            switch laError.code {
            case .userFallback:
                throw SecurityBridgeError.userFallback
            case .userCancel, .appCancel, .systemCancel:
                throw SecurityBridgeError.userCancelled
            case .biometryNotAvailable, .biometryNotEnrolled, .passcodeNotSet:
                throw SecurityBridgeError.unavailable
            case .biometryLockout:
                throw SecurityBridgeError.authenticationFailed
            default:
                throw SecurityBridgeError.authenticationFailed
            }
        } catch {
            if Task.isCancelled || box.isInvalidated {
                throw SecurityBridgeError.userCancelled
            }
            throw SecurityBridgeError.authenticationFailed
        }

        if Task.isCancelled || box.isInvalidated {
            throw SecurityBridgeError.userCancelled
        }

        context.interactionNotAllowed = true

        do {
            let decrypted = try await withTaskCancellationHandler {
                try await runKeychainBlocking {
                    if box.isInvalidated {
                        throw SecurityBridgeError.userCancelled
                    }
                    let privateKey: SecKey
                    do {
                        privateKey = try Self.copyPrivateKeyRef(tag: tag, accessGroup: accessGroup, context: box.context)
                    } catch SecurityBridgeError.notFound {
                        if box.isInvalidated {
                            throw SecurityBridgeError.userCancelled
                        }
                        throw SecurityBridgeError.biometricInvalidated
                    }
                    if box.isInvalidated {
                        throw SecurityBridgeError.userCancelled
                    }
                    var error: Unmanaged<CFError>?
                    guard let decrypted = SecKeyCreateDecryptedData(
                        privateKey,
                        .eciesEncryptionStandardVariableIVX963SHA256AESGCM,
                        ciphertext as CFData,
                        &error
                    ) as Data? else {
                        let nsErr = error?.takeRetainedValue() as Error? as NSError?
                        throw Self.mapUnwrapDecryptionError(
                            nsErr,
                            isCancelled: false,
                            contextInvalidated: box.isInvalidated
                        )
                    }
                    if box.isInvalidated {
                        throw SecurityBridgeError.userCancelled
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
            } onCancel: {
                box.invalidate()
            }
            if Task.isCancelled || box.isInvalidated {
                var wipe = decrypted
                wipe.withUnsafeMutableBytes(SecureBytes.erase)
                throw SecurityBridgeError.userCancelled
            }
            return decrypted
        } catch is CancellationError {
            throw SecurityBridgeError.userCancelled
        } catch {
            if Task.isCancelled || box.isInvalidated {
                throw SecurityBridgeError.userCancelled
            }
            throw error
        }
    }

    /// Maps a `SecKeyCreateDecryptedData` failure into `SecurityBridgeError`, ensuring cancellation,
    /// invalidated `LAContext`s, non-OSStatus domains, and transient `errSecInteractionNotAllowed`
    /// errors are never misclassified as `.biometricInvalidated`.
    static func mapUnwrapDecryptionError(
        _ nsErr: NSError?,
        isCancelled: Bool,
        contextInvalidated: Bool
    ) -> SecurityBridgeError {
        if isCancelled || contextInvalidated {
            return .userCancelled
        }
        guard let nsErr, nsErr.domain == NSOSStatusErrorDomain else {
            return .unavailable
        }
        switch OSStatus(nsErr.code) {
        case errSecAuthFailed, errSecItemNotFound:
            return .biometricInvalidated
        case errSecUserCanceled:
            return .userCancelled
        default:
            return .unavailable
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
    func exists(account: String, accessGroup: String) async -> Bool { false }
    func remove(account: String, accessGroup: String) async throws {}
}

// MARK: - Single-Account Shared KeychainStore

/// Single-account Data Protection Keychain & Secure Enclave biometric store shared by host and AutoFill.
/// Stateless `Sendable` wrapper so independent keychain reads/writes do not serialize behind an unnecessary actor.
public final class KeychainStore: Sendable {
    public enum Configuration: Sendable, Equatable {
        case dataProtection(accessGroup: String, service: String)
        case unavailable
    }

    public let configuration: Configuration

    private let itemStore: any KeychainItemStore
    private let secureEnclave: (any SecureEnclaveKeyStore)?
    private let accessGroup: String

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

    // MARK: - Generic & Typed Session Secrets

    public func setSecret(_ data: Data, item: String) async throws {
        try await itemStore.set(data, account: item, accessGroup: accessGroup)
    }

    public func getSecret(item: String) async throws -> Data? {
        try await itemStore.get(account: item, accessGroup: accessGroup)
    }

    public func removeSecret(item: String) async throws {
        try await itemStore.remove(account: item, accessGroup: accessGroup)
    }

    public func refreshToken() async throws -> String? {
        guard var data = try await getSecret(item: OpenVaultConstants.KeychainItem.refreshToken) else { return nil }
        defer { data.withUnsafeMutableBytes(SecureBytes.erase) }
        return String(data: data, encoding: .utf8)
    }

    public func setRefreshToken(_ token: String?) async throws {
        guard let token, !token.isEmpty else {
            try await removeSecret(item: OpenVaultConstants.KeychainItem.refreshToken)
            return
        }
        var data = Data(token.utf8)
        defer { data.withUnsafeMutableBytes(SecureBytes.erase) }
        try await setSecret(data, item: OpenVaultConstants.KeychainItem.refreshToken)
    }

    public func rememberedDevice() async throws -> String? {
        guard var data = try await getSecret(item: OpenVaultConstants.KeychainItem.rememberedDevice) else { return nil }
        defer { data.withUnsafeMutableBytes(SecureBytes.erase) }
        return String(data: data, encoding: .utf8)
    }

    public func setRememberedDevice(_ token: String?) async throws {
        guard let token, !token.isEmpty else {
            try await removeSecret(item: OpenVaultConstants.KeychainItem.rememberedDevice)
            return
        }
        var data = Data(token.utf8)
        defer { data.withUnsafeMutableBytes(SecureBytes.erase) }
        try await setSecret(data, item: OpenVaultConstants.KeychainItem.rememberedDevice)
    }

    public func customHeaders() async throws -> [String: String] {
        guard var data = try await getSecret(item: OpenVaultConstants.KeychainItem.homelabHeaders) else { return [:] }
        defer { data.withUnsafeMutableBytes(SecureBytes.erase) }
        return (try? JSONDecoder().decode([String: String].self, from: data)) ?? [:]
    }

    public func setCustomHeaders(_ headers: [String: String]) async throws {
        let sanitized = ServerEnvironment.sanitizeCustomHeaders(headers)
        if sanitized.isEmpty {
            try await removeSecret(item: OpenVaultConstants.KeychainItem.homelabHeaders)
        } else {
            var encoded = try JSONEncoder().encode(sanitized)
            defer { encoded.withUnsafeMutableBytes(SecureBytes.erase) }
            try await setSecret(encoded, item: OpenVaultConstants.KeychainItem.homelabHeaders)
        }
    }

    public func clearSessionSecrets() async {
        try? await removeSecret(item: OpenVaultConstants.KeychainItem.refreshToken)
        try? await removeSecret(item: OpenVaultConstants.KeychainItem.rememberedDevice)
        try? await removeSecret(item: OpenVaultConstants.KeychainItem.homelabHeaders)
        try? await removeSecret(item: OpenVaultConstants.KeychainItem.autoFillSessionKey)
    }

    // MARK: - Biometric Unlock (Fixed Secure Enclave Key Tag)

    public func enableBiometricUnlock(userKey: SymmetricCryptoKey) async throws {
        guard let secureEnclave else { throw SecurityBridgeError.unavailable }
        let tag = OpenVaultConstants.KeychainItem.biometricSEKeyTag
        let item = OpenVaultConstants.KeychainItem.biometricWrappedKey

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

        await secureEnclave.deleteKey(tag: tag, accessGroup: accessGroup)
        do {
            try await secureEnclave.createBiometricKey(tag: tag, accessGroup: accessGroup)
            let ciphertext = try await secureEnclave.wrap(rawKey, tag: tag, accessGroup: accessGroup)
            try await itemStore.set(ciphertext, account: item, accessGroup: accessGroup)
        } catch {
            await secureEnclave.deleteKey(tag: tag, accessGroup: accessGroup)
            try? await itemStore.remove(account: item, accessGroup: accessGroup)
            throw error
        }
    }

    public func unlockWithBiometrics(
        reason: String,
        fallbackTitle: String? = nil,
        context externalContext: BiometricContextBox? = nil
    ) async throws -> SymmetricCryptoKey {
        guard let secureEnclave else { throw SecurityBridgeError.unavailable }
        let tag = OpenVaultConstants.KeychainItem.biometricSEKeyTag
        let item = OpenVaultConstants.KeychainItem.biometricWrappedKey

        guard let ciphertext = try await itemStore.get(account: item, accessGroup: accessGroup) else {
            throw SecurityBridgeError.notFound
        }
        guard try await secureEnclave.checkKeyPresence(tag: tag, accessGroup: accessGroup) else {
            throw SecurityBridgeError.biometricInvalidated
        }

        var rawKey: Data
        do {
            rawKey = try await secureEnclave.unwrap(
                ciphertext,
                tag: tag,
                accessGroup: accessGroup,
                reason: reason,
                fallbackTitle: fallbackTitle,
                using: externalContext
            )
        } catch SecurityBridgeError.notFound {
            throw SecurityBridgeError.biometricInvalidated
        } catch let error as SecurityBridgeError where error == .unavailable || error == .authenticationFailed {
            let keyPresent = try await secureEnclave.checkKeyPresence(tag: tag, accessGroup: accessGroup)
            if !keyPresent {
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
        let tag = OpenVaultConstants.KeychainItem.biometricSEKeyTag
        let item = OpenVaultConstants.KeychainItem.biometricWrappedKey
        guard await itemStore.exists(account: item, accessGroup: accessGroup) else {
            return false
        }
        return await secureEnclave.hasKey(tag: tag, accessGroup: accessGroup)
    }

    public func disableBiometricUnlock() async {
        await secureEnclave?.deleteKey(tag: OpenVaultConstants.KeychainItem.biometricSEKeyTag, accessGroup: accessGroup)
        try? await itemStore.remove(account: OpenVaultConstants.KeychainItem.biometricWrappedKey, accessGroup: accessGroup)
    }
}
