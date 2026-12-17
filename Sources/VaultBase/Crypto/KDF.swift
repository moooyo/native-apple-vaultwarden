import CArgon2
import CommonCrypto
import CryptoKit
import Foundation

public enum KdfParameters: Sendable, Equatable, Hashable, Codable {
    case pbkdf2(iterations: Int)
    case argon2id(iterations: Int, memoryMiB: Int, parallelism: Int)

    /// Bitwarden wire KDF type identifier (`0` = PBKDF2-SHA256, `1` = Argon2id).
    public var kdfType: Int {
        switch self {
        case .pbkdf2: return 0
        case .argon2id: return 1
        }
    }

    public var iterations: Int {
        switch self {
        case .pbkdf2(let iterations): return iterations
        case .argon2id(let iterations, _, _): return iterations
        }
    }

    public var memoryMiB: Int? {
        switch self {
        case .pbkdf2: return nil
        case .argon2id(_, let memoryMiB, _): return memoryMiB
        }
    }

    public var parallelism: Int? {
        switch self {
        case .pbkdf2: return nil
        case .argon2id(_, _, let parallelism): return parallelism
        }
    }

    public static func fromWire(
        kdf: Int,
        iterations: Int,
        memory: Int? = nil,
        parallelism: Int? = nil
    ) -> KdfParameters? {
        switch kdf {
        case 0:
            return .pbkdf2(iterations: iterations)
        case 1:
            return .argon2id(
                iterations: iterations,
                memoryMiB: memory ?? 64,
                parallelism: parallelism ?? 4
            )
        default:
            return nil
        }
    }
}

public enum KDF {
    public static let minimumPBKDF2Iterations = 5_000
    public static let recommendedPBKDF2Iterations = 600_000
    public static let maximumPBKDF2Iterations = 2_000_000

    public static let pbkdf2IterationBounds = minimumPBKDF2Iterations...maximumPBKDF2Iterations
    public static let argon2IterationsBounds = 1...100
    public static let argon2MemoryMiBBounds = 15...1024
    public static let argon2ParallelismBounds = 1...16
    public static let maximumArgon2WorkMiBPasses: Int = 4_096
    public static let defaultMaximumMemoryKiB: Int = argon2MemoryMiBBounds.upperBound * 1024
    public static let extensionSafeMaximumMemoryKiB: Int = 64 * 1024

    public static let defaultArgon2idParameters = KdfParameters.argon2id(
        iterations: 3,
        memoryMiB: 64,
        parallelism: 4
    )

    public enum HashPurpose: Int, Sendable, Equatable {
        case serverAuthorization = 1
        case localAuthorization = 2
    }

    public static func validate(
        _ parameters: KdfParameters,
        maximumMemoryKiB: Int = defaultMaximumMemoryKiB
    ) throws {
        switch parameters {
        case .pbkdf2(let iterations):
            guard iterations >= minimumPBKDF2Iterations else {
                throw CryptoError.insufficientKdfParameters
            }
            guard iterations <= maximumPBKDF2Iterations else {
                throw CryptoError.excessiveKdfParameters
            }

        case .argon2id(let iterations, let memoryMiB, let parallelism):
            guard iterations >= argon2IterationsBounds.lowerBound,
                  memoryMiB >= argon2MemoryMiBBounds.lowerBound,
                  parallelism >= argon2ParallelismBounds.lowerBound else {
                throw CryptoError.insufficientKdfParameters
            }
            let effectiveMaximumMemoryKiB = min(defaultMaximumMemoryKiB, maximumMemoryKiB)
            let (workMiBPasses, workOverflow) = iterations.multipliedReportingOverflow(by: memoryMiB)
            guard iterations <= argon2IterationsBounds.upperBound,
                  memoryMiB <= argon2MemoryMiBBounds.upperBound,
                  memoryMiB * 1024 <= effectiveMaximumMemoryKiB,
                  parallelism <= argon2ParallelismBounds.upperBound,
                  !workOverflow,
                  workMiBPasses <= maximumArgon2WorkMiBPasses else {
                throw CryptoError.excessiveKdfParameters
            }
        }
    }

    /// Derives a 32-byte Bitwarden Master Key into a `SecretBox`.
    public static func deriveMasterKey(
        password: String,
        email: String,
        parameters: KdfParameters,
        maximumMemoryKiB: Int = defaultMaximumMemoryKiB
    ) throws -> SecretBox {
        let normalizedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return try deriveKey(
            password: password,
            rawSalt: Data(normalizedEmail.utf8),
            parameters: parameters,
            maximumMemoryKiB: maximumMemoryKiB
        )
    }

    package static func deriveKey(
        password: String,
        rawSalt: Data,
        parameters: KdfParameters,
        maximumMemoryKiB: Int = defaultMaximumMemoryKiB
    ) throws -> SecretBox {
        try validate(parameters, maximumMemoryKiB: maximumMemoryKiB)

        var passwordBytes = Array(password.utf8)
        defer { passwordBytes.withUnsafeMutableBytes(SecureBytes.erase) }

        switch parameters {
        case .pbkdf2(let iterations):
            var output = SecretBox(count: 32)
            try passwordBytes.withUnsafeBytes { pwBuf in
                try rawSalt.withUnsafeBytes { saltBuf in
                    try pbkdf2SHA256(password: pwBuf, salt: saltBuf, iterations: iterations, into: &output)
                }
            }
            return output

        case .argon2id(let iterations, let memoryMiB, let parallelism):
            let saltDigest = SHA256.hash(data: rawSalt)
            let output = SecretBox(count: 32)
            let status: Int32 = passwordBytes.withUnsafeBytes { pwBuf in
                saltDigest.withUnsafeBytes { saltBuf in
                    output.withUnsafeMutableBytes { outBuf in
                        ov_argon2id_hash_raw(
                            UInt32(iterations),
                            UInt32(memoryMiB) * 1024,
                            UInt32(parallelism),
                            pwBuf.baseAddress, pwBuf.count,
                            saltBuf.baseAddress, saltBuf.count,
                            outBuf.baseAddress, outBuf.count
                        )
                    }
                }
            }
            guard status == OV_ARGON2_OK else { throw CryptoError.kdfFailed }
            return output
        }
    }

    /// Computes Bitwarden's Base64-encoded master password authorization hash.
    public static func masterPasswordHash(
        masterKey: borrowing SecretBox,
        password: String,
        purpose: HashPurpose = .serverAuthorization
    ) throws -> String {
        guard masterKey.count == 32 else { throw CryptoError.invalidKeyLength }
        var passwordBytes = Array(password.utf8)
        defer { passwordBytes.withUnsafeMutableBytes(SecureBytes.erase) }
        var derived = SecretBox(count: 32)
        try masterKey.withLiveBytes { mkBuf in
            try passwordBytes.withUnsafeBytes { pwBuf in
                try pbkdf2SHA256(
                    password: mkBuf,
                    salt: pwBuf,
                    iterations: purpose.rawValue,
                    into: &derived
                )
            }
        }
        return try derived.withLiveBytes { raw in
            var copy = Data(raw)
            defer { copy.withUnsafeMutableBytes(SecureBytes.erase) }
            return copy.base64EncodedString()
        }
    }

    /// Low-level RFC 9106 Argon2id entry point for test vector verification.
    package static func argon2idRaw(
        iterations: UInt32,
        memoryKiB: UInt32,
        parallelism: UInt32,
        password: Data,
        salt: Data,
        secret: Data = Data(),
        associatedData: Data = Data(),
        hashLength: Int = 32
    ) throws -> SecretBox {
        guard hashLength >= 4 else { throw CryptoError.invalidKeyLength }
        let output = SecretBox(count: hashLength)
        let status: Int32 = password.withUnsafeBytes { pwBuf in
            salt.withUnsafeBytes { saltBuf in
                secret.withUnsafeBytes { secretBuf in
                    associatedData.withUnsafeBytes { adBuf in
                        output.withUnsafeMutableBytes { outBuf in
                            ov_argon2id_hash_raw_ext(
                                iterations,
                                memoryKiB,
                                parallelism,
                                pwBuf.baseAddress, pwBuf.count,
                                saltBuf.baseAddress, saltBuf.count,
                                secretBuf.baseAddress, secretBuf.count,
                                adBuf.baseAddress, adBuf.count,
                                outBuf.baseAddress, outBuf.count
                            )
                        }
                    }
                }
            }
        }
        guard status == OV_ARGON2_OK else { throw CryptoError.kdfFailed }
        return output
    }

    package static func pbkdf2SHA256(
        password: UnsafeRawBufferPointer,
        salt: UnsafeRawBufferPointer,
        iterations: Int,
        into output: inout SecretBox
    ) throws {
        let keyLength = output.count
        guard keyLength > 0 else { throw CryptoError.invalidKeyLength }
        guard iterations > 0 else { throw CryptoError.insufficientKdfParameters }
        guard iterations <= maximumPBKDF2Iterations else { throw CryptoError.excessiveKdfParameters }

        func withNonNil<R>(_ buf: UnsafeRawBufferPointer, _ body: (UnsafeRawPointer, Int) -> R) -> R {
            if let base = buf.baseAddress, !buf.isEmpty { return body(base, buf.count) }
            var zero: UInt8 = 0
            return withUnsafePointer(to: &zero) { body(UnsafeRawPointer($0), 0) }
        }

        let status: Int32 = withNonNil(password) { pwPtr, pwLen in
            withNonNil(salt) { saltPtr, saltLen in
                output.withUnsafeMutableBytes { outPtr in
                    pwPtr.assumingMemoryBound(to: UInt8.self)
                        .withMemoryRebound(to: Int8.self, capacity: max(1, pwLen)) { pwInt8 in
                            CCKeyDerivationPBKDF(
                                CCPBKDFAlgorithm(kCCPBKDF2),
                                pwInt8, pwLen,
                                saltPtr.assumingMemoryBound(to: UInt8.self), saltLen,
                                CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                                UInt32(iterations),
                                outPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                                keyLength
                            )
                        }
                }
            }
        }
        guard status == kCCSuccess else { throw CryptoError.kdfFailed }
    }
}
