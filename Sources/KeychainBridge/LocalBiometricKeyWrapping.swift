import CryptoCore
import Foundation

public protocol LocalBiometricKeyWrapping: Sendable {
    func wrap(_ userKey: SymmetricCryptoKey, binding: Data) throws -> Data
    func unwrap(_ envelope: Data, binding: Data, reason: String, fallbackTitle: String) async throws -> SymmetricCryptoKey
}

#if os(macOS)
import CryptoKit
import LocalAuthentication
import Security

/// A single, fresh Touch ID evaluation. The presentation and Secure Enclave operation
/// must use this same context; a replacement context would require another evaluation.
public final class MacTouchIDRequest: @unchecked Sendable {
    public struct IncompatiblePresentation: Error {
        public init() {}
    }

    public let context = LAContext()
    public let isEmbedded: Bool
    private let consumptionLock = NSLock()
    private var hasEvaluated = false

    public init(embedded: Bool) {
        isEmbedded = embedded
        context.touchIDAuthenticationAllowableReuseDuration = 0
    }

    public static var isAvailable: Bool { supportsTouchID(LAContext()) }

    private static func supportsTouchID(_ context: LAContext) -> Bool {
        context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) && context.biometryType == .touchID
    }

    public func evaluate(reason: String, fallbackTitle: String) async throws {
        try await withTaskCancellationHandler {
            try Task.checkCancellation()
            let isFresh = consumptionLock.withLock {
                guard !hasEvaluated else { return false }
                hasEvaluated = true
                return true
            }
            guard isFresh else { throw KeychainError.userCanceled }
            do {
                var error: NSError?
                guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error),
                      context.biometryType == .touchID else { throw error.map { $0 as Error } ?? KeychainError.unavailable }
                context.localizedFallbackTitle = fallbackTitle
                guard try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) else {
                    throw KeychainError.authenticationFailed
                }
                try Task.checkCancellation()
            } catch {
                if Task.isCancelled { throw CancellationError() }
                if isEmbedded, Self.isIncompatiblePresentation(error) { throw IncompatiblePresentation() }
                throw SystemLocalBiometricKeyWrapper.mapAuthenticationError(error)
            }
        } onCancel: { self.cancel() }
    }

    package static func isIncompatiblePresentation(_ error: Error) -> Bool {
        let error = error as NSError
        // The SDK exposes invalidDimensions; some macOS 27 seeds instead reported -1007.
        return error.domain == LAError.errorDomain &&
            (error.code == LAError.invalidDimensions.rawValue || error.code == -1007)
    }

    public func cancel() { context.invalidate() }

    deinit { cancel() }
}

public protocol MacTouchIDKeyWrapping: LocalBiometricKeyWrapping {
    func unwrap(_ envelope: Data, binding: Data, reason: String, fallbackTitle: String,
                request: MacTouchIDRequest) async throws -> SymmetricCryptoKey
}

public struct SystemLocalBiometricKeyWrapper: MacTouchIDKeyWrapping {
    public init() {}

    public func wrap(_ userKey: SymmetricCryptoKey, binding: Data) throws -> Data {
        let context = LAContext()
        context.interactionNotAllowed = true
        defer { context.invalidate() }
        try Self.requireTouchID(context)
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet], nil
        ) else { throw KeychainError.unavailable }

        var salt = [UInt8](repeating: 0, count: LocalBiometricEnvelope.saltLength)
        guard SecRandomCopyBytes(kSecRandomDefault, salt.count, &salt) == errSecSuccess else {
            throw KeychainError.unavailable
        }

        do {
            let hardwareKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access, authenticationContext: context)
            let ephemeralKey = P256.KeyAgreement.PrivateKey()
            let secret = try ephemeralKey.sharedSecretFromKeyAgreement(with: hardwareKey.publicKey)
            return try LocalBiometricEnvelope.seal(userKey, hardwareKey: hardwareKey.dataRepresentation,
                                                   peerPublicKey: ephemeralKey.publicKey, secret: secret, salt: Data(salt), binding: binding)
        } catch {
            throw Self.mapAuthenticationError(error)
        }
    }

    public func unwrap(_ envelope: Data, binding: Data, reason: String, fallbackTitle: String) async throws -> SymmetricCryptoKey {
        let request = MacTouchIDRequest(embedded: false)
        defer { request.cancel() }
        do {
            return try await unwrap(envelope, binding: binding, reason: reason, fallbackTitle: fallbackTitle, request: request)
        } catch is CancellationError {
            throw KeychainError.userCanceled
        }
    }

    public func unwrap(_ envelope: Data, binding: Data, reason: String, fallbackTitle: String,
                       request: MacTouchIDRequest) async throws -> SymmetricCryptoKey {
        try Task.checkCancellation()
        guard SecureEnclave.isAvailable else { throw KeychainError.unavailable }
        let contents = try LocalBiometricEnvelope(encoded: envelope)
        return try await withTaskCancellationHandler {
            try await request.evaluate(reason: reason, fallbackTitle: fallbackTitle)
            try Task.checkCancellation()
            // Key agreement must reuse the biometric proof; it may never prompt independently.
            request.context.interactionNotAllowed = true
            let userKey = try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<SymmetricCryptoKey, Error>) in
                DispatchQueue.global(qos: .userInitiated).async {
                    continuation.resume(with: Result {
                        do {
                            let hardwareKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(
                                dataRepresentation: contents.hardwareKey, authenticationContext: request.context)
                            let secret = try hardwareKey.sharedSecretFromKeyAgreement(with: contents.peerPublicKey)
                            return try contents.open(secret: secret, binding: binding)
                        } catch { throw Self.mapAuthenticationError(error) }
                    })
                }
            }
            try Task.checkCancellation()
            return userKey
        } onCancel: { request.cancel() }
    }

    private static func requireTouchID(_ context: LAContext) throws {
        guard SecureEnclave.isAvailable,
              context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil),
              context.biometryType == .touchID else { throw KeychainError.unavailable }
    }

    fileprivate static func mapAuthenticationError(_ error: Error) -> KeychainError {
        if let error = error as? KeychainError { return error }
        let error = error as NSError
        if error.domain == LAError.errorDomain {
            switch LAError.Code(rawValue: error.code) {
            case .userFallback:
                return .passwordFallback
            case .appCancel, .systemCancel, .userCancel, .invalidContext:
                return .userCanceled
            case .authenticationFailed:
                return .authenticationFailed
            default:
                return .unavailable
            }
        }
        if error.domain == NSOSStatusErrorDomain {
            switch error.code {
            case Int(errSecUserCanceled), Int(errSecAuthFailed): return .userCanceled
            case Int(errSecItemNotFound): return .notFound
            default: break
            }
        }
        return .unavailable
    }

}

package struct LocalBiometricEnvelope: Sendable {
    package static let saltLength = 32
    private static let version: UInt8 = 1
    private static let domain = Data("openvault.local-biometric.p256-hkdf-sha256-aes-gcm.v1".utf8)
    private static let peerKeyLength = 65
    private static let sealedLength = 12 + 64 + 16
    private static let maxHardwareKeyLength = 4096

    package let hardwareKey: Data
    package let peerPublicKey: P256.KeyAgreement.PublicKey
    private let salt: Data
    private let sealedUserKey: Data

    package init(encoded: Data) throws {
        let headerLength = 1 + Self.saltLength + Self.peerKeyLength
        let hardwareKeyLength = encoded.count - headerLength - Self.sealedLength
        guard encoded.first == Self.version, (1...Self.maxHardwareKeyLength).contains(hardwareKeyLength) else {
            throw KeychainError.invalidUserKey
        }
        salt = Data(encoded.dropFirst().prefix(Self.saltLength))
        let peerBytes = encoded.dropFirst(1 + Self.saltLength).prefix(Self.peerKeyLength)
        guard let peer = try? P256.KeyAgreement.PublicKey(x963Representation: peerBytes) else {
            throw KeychainError.invalidUserKey
        }
        peerPublicKey = peer
        hardwareKey = Data(encoded.dropFirst(headerLength).prefix(hardwareKeyLength))
        sealedUserKey = Data(encoded.suffix(Self.sealedLength))
    }

    package static func seal(_ userKey: SymmetricCryptoKey, hardwareKey: Data, peerPublicKey: P256.KeyAgreement.PublicKey,
                             secret: SharedSecret, salt: Data, binding: Data) throws -> Data {
        guard salt.count == saltLength, (1...maxHardwareKeyLength).contains(hardwareKey.count) else {
            throw KeychainError.invalidUserKey
        }
        let header = Self.header(salt: salt, peerPublicKey: peerPublicKey, hardwareKey: hardwareKey)
        let context = Self.authenticatedData(header: header, hardwareKeyLength: hardwareKey.count, binding: binding)
        let key = Self.wrappingKey(secret: secret, salt: salt)
        let sealed = try userKey.withCombinedBytes { bytes in
            try AES.GCM.seal(bytes, using: key, authenticating: context)
        }
        guard let combined = sealed.combined else { throw KeychainError.invalidUserKey }
        return header + combined
    }

    package func open(secret: SharedSecret, binding: Data) throws -> SymmetricCryptoKey {
        let header = Self.header(salt: salt, peerPublicKey: peerPublicKey, hardwareKey: hardwareKey)
        let context = Self.authenticatedData(header: header, hardwareKeyLength: hardwareKey.count, binding: binding)
        do {
            let ciphertext = try AES.GCM.SealedBox(combined: sealedUserKey)
            let plaintext = try AES.GCM.open(ciphertext, using: Self.wrappingKey(secret: secret, salt: salt), authenticating: context)
            return try SymmetricCryptoKey(combined: plaintext)
        } catch {
            throw KeychainError.invalidUserKey
        }
    }

    private static func header(salt: Data, peerPublicKey: P256.KeyAgreement.PublicKey, hardwareKey: Data) -> Data {
        Data([version]) + salt + peerPublicKey.x963Representation + hardwareKey
    }

    private static func authenticatedData(header: Data, hardwareKeyLength: Int, binding: Data) -> Data {
        let length = UInt16(hardwareKeyLength).bigEndian
        return withUnsafeBytes(of: length) { domain + Data($0) + header + binding }
    }

    private static func wrappingKey(secret: SharedSecret, salt: Data) -> SymmetricKey {
        secret.hkdfDerivedSymmetricKey(using: SHA256.self, salt: salt, sharedInfo: domain, outputByteCount: 32)
    }
}
#endif
