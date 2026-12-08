import CryptoKit
import Foundation
import VaultCrypto

/// Wrapping interface for hardware-backed local biometric user-key envelopes
/// (used by the local macOS profile and XPC biometric handoff).
public protocol LocalBiometricKeyWrapping: Sendable {
    func wrap(_ userKey: SymmetricCryptoKey, binding: Data) throws -> Data
    func unwrap(
        _ envelope: Data,
        binding: Data,
        reason: String,
        fallbackTitle: String
    ) async throws -> SymmetricCryptoKey
}

/// Authenticated P-256 ECDH + HKDF-SHA256 + AES-256-GCM envelope that binds the wrapped
/// 64-byte `SymmetricCryptoKey` to its hardware key handle, ephemeral peer public key,
/// random salt, and caller-supplied `binding` AAD (e.g., account identifier + device scope).
public struct LocalBiometricEnvelope: Sendable {
    public static let saltLength = 32
    private static let version: UInt8 = 1
    private static let domain = Data("openvault.local-biometric.p256-hkdf-sha256-aes-gcm.v1".utf8)
    private static let peerKeyLength = 65
    private static let sealedLength = 12 + 64 + 16
    private static let maxHardwareKeyLength = 4096

    public let hardwareKey: Data
    public let peerPublicKey: P256.KeyAgreement.PublicKey
    private let salt: Data
    private let sealedUserKey: Data

    public init(encoded: Data) throws {
        let headerLength = 1 + Self.saltLength + Self.peerKeyLength
        let hardwareKeyLength = encoded.count - headerLength - Self.sealedLength
        guard encoded.first == Self.version,
              (1...Self.maxHardwareKeyLength).contains(hardwareKeyLength) else {
            throw SecurityBridgeError.invalidUserKey
        }

        let saltRangeStart = encoded.index(after: encoded.startIndex)
        let saltRangeEnd = encoded.index(saltRangeStart, offsetBy: Self.saltLength)
        self.salt = Data(encoded[saltRangeStart..<saltRangeEnd])

        let peerRangeEnd = encoded.index(saltRangeEnd, offsetBy: Self.peerKeyLength)
        let peerBytes = encoded[saltRangeEnd..<peerRangeEnd]
        guard let peer = try? P256.KeyAgreement.PublicKey(x963Representation: peerBytes) else {
            throw SecurityBridgeError.invalidUserKey
        }
        self.peerPublicKey = peer

        let hwRangeEnd = encoded.index(peerRangeEnd, offsetBy: hardwareKeyLength)
        self.hardwareKey = Data(encoded[peerRangeEnd..<hwRangeEnd])
        self.sealedUserKey = Data(encoded[hwRangeEnd...])
    }

    public static func seal(
        _ userKey: SymmetricCryptoKey,
        hardwareKey: Data,
        peerPublicKey: P256.KeyAgreement.PublicKey,
        secret: SharedSecret,
        salt: Data,
        binding: Data
    ) throws -> Data {
        guard salt.count == saltLength,
              (1...maxHardwareKeyLength).contains(hardwareKey.count) else {
            throw SecurityBridgeError.invalidUserKey
        }

        let isAllZero = userKey.withCombinedBytes { bytes in
            bytes.count != 64 || bytes.allSatisfy { $0 == 0 }
        }
        guard !isAllZero else {
            throw SecurityBridgeError.invalidUserKey
        }

        let header = Self.header(salt: salt, peerPublicKey: peerPublicKey, hardwareKey: hardwareKey)
        let aad = Self.authenticatedData(header: header, hardwareKeyLength: hardwareKey.count, binding: binding)
        let wrappingKey = Self.wrappingKey(secret: secret, salt: salt)

        let sealed = try userKey.withCombinedBytes { bytes in
            try AES.GCM.seal(bytes, using: wrappingKey, authenticating: aad)
        }
        return header + Data(sealed.nonce) + sealed.ciphertext + sealed.tag
    }

    public func open(secret: SharedSecret, binding: Data) throws -> SymmetricCryptoKey {
        let header = Self.header(salt: salt, peerPublicKey: peerPublicKey, hardwareKey: hardwareKey)
        let aad = Self.authenticatedData(header: header, hardwareKeyLength: hardwareKey.count, binding: binding)
        let wrappingKey = Self.wrappingKey(secret: secret, salt: salt)

        do {
            let box = try AES.GCM.SealedBox(combined: sealedUserKey)
            var plaintext = try AES.GCM.open(box, using: wrappingKey, authenticating: aad)
            defer { plaintext.withUnsafeMutableBytes(SecureBytes.erase) }

            guard plaintext.count == 64, !plaintext.allSatisfy({ $0 == 0 }) else {
                throw SecurityBridgeError.invalidUserKey
            }
            return try SymmetricCryptoKey(combined: plaintext)
        } catch let error as SecurityBridgeError {
            throw error
        } catch {
            throw SecurityBridgeError.invalidUserKey
        }
    }

    private static func header(
        salt: Data,
        peerPublicKey: P256.KeyAgreement.PublicKey,
        hardwareKey: Data
    ) -> Data {
        Data([version]) + salt + peerPublicKey.x963Representation + hardwareKey
    }

    private static func authenticatedData(
        header: Data,
        hardwareKeyLength: Int,
        binding: Data
    ) -> Data {
        let length = UInt16(hardwareKeyLength).bigEndian
        return withUnsafeBytes(of: length) { domain + Data($0) + header + binding }
    }

    private static func wrappingKey(secret: SharedSecret, salt: Data) -> SymmetricKey {
        secret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: salt,
            sharedInfo: domain,
            outputByteCount: 32
        )
    }
}

#if os(macOS)
import LocalAuthentication
import ObjectiveC
import Security

/// A single, fresh Touch ID authentication request on macOS.
///
/// Supports both:
/// 1. Direct interactive evaluation in the UI process (`init(embedded:)`), exposing
///    `externalizedContext` afterward so the authenticated token can be handed across XPC.
/// 2. Pre-authenticated non-interactive reconstruction in an XPC service
///    (`init(externalizedContext:)` or `init(context:preAuthenticated:)`), where
///    `interactionNotAllowed = true` prevents prompts.
public final class MacTouchIDRequest: @unchecked Sendable {
    public struct IncompatiblePresentation: Error, Sendable {
        public init() {}
    }

    public let context: LAContext
    public let isEmbedded: Bool
    public let isPreAuthenticated: Bool

    private let stateLock = NSLock()
    private var hasEvaluated: Bool

    /// Creates a fresh interactive Touch ID request.
    public init(embedded: Bool) {
        self.context = LAContext()
        self.isEmbedded = embedded
        self.isPreAuthenticated = false
        self.hasEvaluated = false
        self.context.touchIDAuthenticationAllowableReuseDuration = 0
    }

    /// Wraps an already-constructed `LAContext` (for example one delivered over `NSXPCConnection`).
    public init(context: LAContext, preAuthenticated: Bool = true) {
        self.context = context
        self.isEmbedded = false
        self.isPreAuthenticated = preAuthenticated
        self.hasEvaluated = preAuthenticated
        self.context.touchIDAuthenticationAllowableReuseDuration = 0
        if preAuthenticated {
            self.context.interactionNotAllowed = true
        }
    }

    /// Reconstructs a pre-authenticated `LAContext` from an externalized context blob
    /// sent over XPC after the UI process completed Touch ID evaluation.
    public init(externalizedContext: Data) {
        let restored = Self.makeContext(externalizedContext: externalizedContext) ?? LAContext()
        self.context = restored
        self.isEmbedded = false
        self.isPreAuthenticated = true
        self.hasEvaluated = true
        self.context.touchIDAuthenticationAllowableReuseDuration = 0
        self.context.interactionNotAllowed = true
    }

    /// Externalized authentication context suitable for XPC handoff after successful evaluation.
    public var externalizedContext: Data? {
        Self.readExternalizedContext(context)
    }

    private static func makeContext(externalizedContext data: Data) -> LAContext? {
        guard !data.isEmpty else { return nil }
        let allocSel = NSSelectorFromString("alloc")
        let initSel = NSSelectorFromString("initWithExternalizedContext:")
        guard let metaClass = object_getClass(LAContext.self),
              let allocMethod = class_getInstanceMethod(metaClass, allocSel),
              let initMethod = class_getInstanceMethod(LAContext.self, initSel) else {
            return nil
        }
        typealias AllocFn = @convention(c) (AnyClass, Selector) -> Unmanaged<AnyObject>?
        typealias InitFn = @convention(c) (Unmanaged<AnyObject>, Selector, NSData) -> Unmanaged<AnyObject>?
        let allocFn = unsafeBitCast(method_getImplementation(allocMethod), to: AllocFn.self)
        let initFn = unsafeBitCast(method_getImplementation(initMethod), to: InitFn.self)
        guard let raw = allocFn(LAContext.self, allocSel),
              let initialized = initFn(raw, initSel, data as NSData) else {
            return nil
        }
        return initialized.takeRetainedValue() as? LAContext
    }

    private static func readExternalizedContext(_ context: LAContext) -> Data? {
        let sel = NSSelectorFromString("externalizedContext")
        guard context.responds(to: sel),
              let value = context.perform(sel)?.takeUnretainedValue() as? Data,
              !value.isEmpty else {
            return nil
        }
        return value
    }

    public static var isAvailable: Bool {
        supportsTouchID(LAContext())
    }

    private static func supportsTouchID(_ context: LAContext) -> Bool {
        context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
            && context.biometryType == .touchID
    }

    /// Evaluates Touch ID once for interactive requests; no-ops safely for pre-authenticated XPC contexts.
    public func evaluate(reason: String, fallbackTitle: String) async throws {
        if isPreAuthenticated {
            try Task.checkCancellation()
            context.interactionNotAllowed = true
            return
        }

        try await withTaskCancellationHandler {
            try Task.checkCancellation()
            let isFresh = stateLock.withLock {
                guard !hasEvaluated else { return false }
                hasEvaluated = true
                return true
            }
            guard isFresh else {
                throw SecurityBridgeError.userCanceled
            }
            do {
                var policyError: NSError?
                guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &policyError),
                      context.biometryType == .touchID else {
                    throw policyError.map { $0 as Error } ?? SecurityBridgeError.unavailable
                }
                context.localizedFallbackTitle = fallbackTitle
                let ok = try await context.evaluatePolicy(
                    .deviceOwnerAuthenticationWithBiometrics,
                    localizedReason: reason
                )
                guard ok else {
                    throw SecurityBridgeError.authenticationFailed
                }
                context.interactionNotAllowed = true
                try Task.checkCancellation()
            } catch {
                if Task.isCancelled { throw CancellationError() }
                if isEmbedded, Self.isIncompatiblePresentation(error) {
                    throw IncompatiblePresentation()
                }
                throw SystemLocalBiometricKeyWrapper.mapAuthenticationError(error)
            }
        } onCancel: {
            self.cancel()
        }
    }

    package static func isIncompatiblePresentation(_ error: Error) -> Bool {
        let nsError = error as NSError
        // Some macOS seeds reported -1007 alongside LAError.invalidDimensions.
        return nsError.domain == LAError.errorDomain
            && (nsError.code == LAError.invalidDimensions.rawValue || nsError.code == -1007)
    }

    public func cancel() {
        context.invalidate()
    }

    deinit {
        cancel()
    }
}

public protocol MacTouchIDKeyWrapping: LocalBiometricKeyWrapping {
    func unwrap(
        _ envelope: Data,
        binding: Data,
        reason: String,
        fallbackTitle: String,
        request: MacTouchIDRequest
    ) async throws -> SymmetricCryptoKey

    func unwrap(
        _ envelope: Data,
        binding: Data,
        externalizedContext: Data
    ) async throws -> SymmetricCryptoKey
}

/// System Secure Enclave P-256 KeyAgreement wrapper for macOS Touch ID (direct or via XPC handoff).
public struct SystemLocalBiometricKeyWrapper: MacTouchIDKeyWrapping {
    public init() {}

    public func wrap(_ userKey: SymmetricCryptoKey, binding: Data) throws -> Data {
        let context = LAContext()
        context.interactionNotAllowed = true
        defer { context.invalidate() }

        try Self.requireTouchID(context)
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet],
            nil
        ) else {
            throw SecurityBridgeError.unavailable
        }

        let salt: Data
        do {
            salt = try SecureRandom.bytes(LocalBiometricEnvelope.saltLength)
        } catch {
            throw SecurityBridgeError.unavailable
        }

        do {
            let hardwareKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(
                accessControl: access,
                authenticationContext: context
            )
            let ephemeralKey = P256.KeyAgreement.PrivateKey()
            let secret = try ephemeralKey.sharedSecretFromKeyAgreement(with: hardwareKey.publicKey)
            return try LocalBiometricEnvelope.seal(
                userKey,
                hardwareKey: hardwareKey.dataRepresentation,
                peerPublicKey: ephemeralKey.publicKey,
                secret: secret,
                salt: salt,
                binding: binding
            )
        } catch {
            throw Self.mapAuthenticationError(error)
        }
    }

    public func unwrap(
        _ envelope: Data,
        binding: Data,
        reason: String,
        fallbackTitle: String
    ) async throws -> SymmetricCryptoKey {
        let request = MacTouchIDRequest(embedded: false)
        defer { request.cancel() }
        do {
            return try await unwrap(
                envelope,
                binding: binding,
                reason: reason,
                fallbackTitle: fallbackTitle,
                request: request
            )
        } catch is CancellationError {
            throw SecurityBridgeError.userCanceled
        }
    }

    /// Unwraps using a pre-authenticated `externalizedContext` received from the UI process over XPC.
    /// Never prompts interactively (`interactionNotAllowed = true`).
    public func unwrap(
        _ envelope: Data,
        binding: Data,
        externalizedContext: Data
    ) async throws -> SymmetricCryptoKey {
        guard !externalizedContext.isEmpty else {
            throw SecurityBridgeError.authenticationFailed
        }
        let request = MacTouchIDRequest(externalizedContext: externalizedContext)
        defer { request.cancel() }
        do {
            return try await unwrap(
                envelope,
                binding: binding,
                reason: "",
                fallbackTitle: "",
                request: request
            )
        } catch is CancellationError {
            throw SecurityBridgeError.userCanceled
        }
    }

    public func unwrap(
        _ envelope: Data,
        binding: Data,
        reason: String,
        fallbackTitle: String,
        request: MacTouchIDRequest
    ) async throws -> SymmetricCryptoKey {
        try Task.checkCancellation()
        guard SecureEnclave.isAvailable else {
            throw SecurityBridgeError.unavailable
        }

        let contents = try LocalBiometricEnvelope(encoded: envelope)

        return try await withTaskCancellationHandler {
            try await request.evaluate(reason: reason, fallbackTitle: fallbackTitle)
            try Task.checkCancellation()

            // Key agreement must reuse the evaluated biometric proof and never prompt independently.
            request.context.interactionNotAllowed = true

            let userKey = try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<SymmetricCryptoKey, Error>) in
                DispatchQueue.global(qos: .userInitiated).async {
                    continuation.resume(with: Result {
                        do {
                            let hardwareKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(
                                dataRepresentation: contents.hardwareKey,
                                authenticationContext: request.context
                            )
                            let secret = try hardwareKey.sharedSecretFromKeyAgreement(
                                with: contents.peerPublicKey
                            )
                            return try contents.open(secret: secret, binding: binding)
                        } catch {
                            throw Self.mapAuthenticationError(error)
                        }
                    })
                }
            }
            try Task.checkCancellation()
            return userKey
        } onCancel: {
            request.cancel()
        }
    }

    private static func requireTouchID(_ context: LAContext) throws {
        guard SecureEnclave.isAvailable,
              context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil),
              context.biometryType == .touchID else {
            throw SecurityBridgeError.unavailable
        }
    }

    fileprivate static func mapAuthenticationError(_ error: Error) -> SecurityBridgeError {
        if let bridgeError = error as? SecurityBridgeError {
            return bridgeError
        }
        let nsError = error as NSError
        if nsError.domain == LAError.errorDomain {
            switch LAError.Code(rawValue: nsError.code) {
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
        if nsError.domain == NSOSStatusErrorDomain {
            switch nsError.code {
            case Int(errSecUserCanceled):
                return .userCanceled
            case Int(errSecAuthFailed):
                return .authenticationFailed
            case Int(errSecItemNotFound):
                return .notFound
            default:
                break
            }
        }
        return .unavailable
    }
}
#endif
