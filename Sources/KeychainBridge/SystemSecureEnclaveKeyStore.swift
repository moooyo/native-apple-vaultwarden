import Foundation

#if canImport(Security)
import Security
#endif
#if canImport(LocalAuthentication)
import LocalAuthentication
#endif

/// Real Secure-Enclave seam. The P-256 private key is generated inside the SE
/// (`kSecAttrTokenIDSecureEnclave`), is non-exportable, and is access-controlled with
/// `.privateKeyUsage + .biometryCurrentSet` so any decryption forces a fresh biometric
/// check and is invalidated when the enrolled biometric set changes.
///
/// ENVIRONMENT NOTE: this type COMPILES on a Command-Line-Tools host (the SDK headers are
/// present) but cannot RUN here — `SecKeyCreateRandomKey` with the SE token and
/// `kSecAttrAccessGroup` require entitlements + signing + a device/simulator. It is
/// exercised only in Xcode. The orchestration is tested via the in-memory fake.
public struct SystemSecureEnclaveKeyStore: SecureEnclaveKeyStore {
    /// ECIES with X9.63 KDF (SHA-256) + AES-GCM, variable-IV — the standard variant whose
    /// ciphertext embeds the ephemeral public key, so wrap (pub only) / unwrap (priv) pair.
    private static let algorithm: SecKeyAlgorithm = .eciesEncryptionStandardVariableIVX963SHA256AESGCM

    public init() {}

    // MARK: - Key lifecycle

    public func createBiometricKey(tag: String, accessGroup: String) throws {
        if hasKey(tag: tag, accessGroup: accessGroup) { return }

        var acError: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet],
            &acError
        ) else {
            acError?.release()
            throw KeychainError.unavailable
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
            kSecPrivateKeyAttrs as String: privateKeyAttrs,
        ]

        var error: Unmanaged<CFError>?
        guard SecKeyCreateRandomKey(attributes as CFDictionary, &error) != nil else {
            error?.release()
            // Key generation failures here are SE-unavailability/entitlement problems.
            throw KeychainError.unavailable
        }
    }

    public func hasKey(tag: String, accessGroup: String) -> Bool {
        let query = baseKeyQuery(tag: tag, accessGroup: accessGroup, returnRef: false)
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        return status == errSecSuccess
    }

    public func deleteKey(tag: String, accessGroup: String) {
        var query = baseKeyQuery(tag: tag, accessGroup: accessGroup, returnRef: false)
        query.removeValue(forKey: kSecReturnAttributes as String)
        query.removeValue(forKey: kSecMatchLimit as String)
        SecItemDelete(query as CFDictionary)
    }

    // MARK: - ECIES wrap / unwrap

    public func wrap(_ plaintext: Data, tag: String, accessGroup: String) throws -> Data {
        let privateKey = try fetchPrivateKey(tag: tag, accessGroup: accessGroup, context: nil)
        guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
            throw KeychainError.unavailable
        }
        guard SecKeyIsAlgorithmSupported(publicKey, .encrypt, Self.algorithm) else {
            throw KeychainError.unavailable
        }
        var error: Unmanaged<CFError>?
        guard let ciphertext = SecKeyCreateEncryptedData(
            publicKey, Self.algorithm, plaintext as CFData, &error
        ) else {
            error?.release()
            throw KeychainError.unavailable
        }
        return ciphertext as Data
    }

    public func unwrap(_ ciphertext: Data, tag: String, accessGroup: String, reason: String) async throws -> Data {
        let request = AuthenticationRequest(reason: reason)
        defer { request.cancel() }
        return try await withTaskCancellationHandler {
            try Task.checkCancellation()
            do {
                try await request.evaluate()
                try Task.checkCancellation()
                let privateKey = try fetchPrivateKey(tag: tag, accessGroup: accessGroup, context: request.context)
                guard SecKeyIsAlgorithmSupported(privateKey, .decrypt, Self.algorithm) else {
                    throw KeychainError.unavailable
                }
                var error: Unmanaged<CFError>?
                guard let plaintext = SecKeyCreateDecryptedData(privateKey, Self.algorithm, ciphertext as CFData, &error) else {
                    throw error.map { Self.mapAuthenticationError($0.takeRetainedValue() as Error) } ?? .unavailable
                }
                try Task.checkCancellation()
                return plaintext as Data
            } catch {
                try Task.checkCancellation()
                throw Self.mapAuthenticationError(error)
            }
        } onCancel: { request.cancel() }
    }

    private final class AuthenticationRequest: @unchecked Sendable {
        let context = LAContext()
        private let reason: String

        init(reason: String) {
            self.reason = reason
            // An empty title suppresses the button in clients such as AutoFill that
            // have no master-password entry of their own.
            context.localizedFallbackTitle = Bundle.main.url(forResource: "Unlock", withExtension: "strings") == nil
                ? "" : String(localized: "Use Master Password", table: "Unlock")
            context.touchIDAuthenticationAllowableReuseDuration = 0
        }

        func evaluate() async throws {
            guard try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) else {
                throw KeychainError.authenticationFailed
            }
            // Reuse only this context for the protected key operation. If the stored
            // biometric constraint cannot be satisfied, fail rather than prompt again.
            context.interactionNotAllowed = true
        }

        func cancel() { context.invalidate() }
    }

    // MARK: - Private helpers

    private func baseKeyQuery(tag: String, accessGroup: String, returnRef: Bool) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrApplicationTag as String: Data(tag.utf8),
            kSecAttrAccessGroup as String: accessGroup,
        ]
        if returnRef {
            query[kSecReturnRef as String] = true
        } else {
            query[kSecMatchLimit as String] = kSecMatchLimitOne
        }
        return query
    }

    private func fetchPrivateKey(tag: String, accessGroup: String, context: AnyObject?) throws -> SecKey {
        var query = baseKeyQuery(tag: tag, accessGroup: accessGroup, returnRef: true)
        if let context {
            query[kSecUseAuthenticationContext as String] = context
        }
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        switch status {
        case errSecSuccess:
            guard let item else { throw KeychainError.notFound }
            // SecItemCopyMatching for a key with kSecReturnRef yields a SecKey.
            return item as! SecKey
        default:
            throw Self.mapKeyStatus(status)
        }
    }

    package static func mapAuthenticationError(_ error: any Error) -> KeychainError {
        if let error = error as? KeychainError { return error }
        let nsError = error as NSError
        if nsError.domain == LAError.errorDomain {
            switch LAError.Code(rawValue: nsError.code) {
            case .authenticationFailed: return .authenticationFailed
            case .userCancel, .systemCancel, .appCancel: return .userCanceled
            case .userFallback: return .passwordFallback
            default: return .unavailable
            }
        }
        return nsError.domain == NSOSStatusErrorDomain ? mapKeyStatus(OSStatus(truncatingIfNeeded: nsError.code)) : .unavailable
    }

    private static func mapKeyStatus(_ status: OSStatus) -> KeychainError {
        switch status {
        case errSecUserCanceled: .userCanceled
        case errSecItemNotFound: .notFound
        case errSecInteractionNotAllowed, errSecMissingEntitlement, errSecNotAvailable, errSecAuthFailed:
            // Authentication already passed; a key constraint or the stored material
            // could not be used, rather than a new biometric mismatch.
            .unavailable
        default: .unexpected(status)
        }
    }
}
