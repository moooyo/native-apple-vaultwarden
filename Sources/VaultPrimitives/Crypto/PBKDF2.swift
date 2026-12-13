import CommonCrypto
import Foundation

public enum PBKDF2 {
    /// Derives a key using PBKDF2-HMAC-SHA256 directly into a `SecretBox`.
    public static func deriveSHA256(
        password: UnsafeRawBufferPointer,
        salt: UnsafeRawBufferPointer,
        iterations: Int,
        keyLength: Int
    ) throws -> SecretBox {
        var derived = SecretBox(count: keyLength)
        try deriveSHA256(
            password: password,
            salt: salt,
            iterations: iterations,
            into: &derived
        )
        return derived
    }

    /// Derives a key using PBKDF2-HMAC-SHA256 directly into a pre-allocated `SecretBox`.
    public static func deriveSHA256(
        password: UnsafeRawBufferPointer,
        salt: UnsafeRawBufferPointer,
        iterations: Int,
        into output: inout SecretBox
    ) throws {
        let keyLength = output.count
        guard keyLength > 0 else { throw CryptoError.invalidKeyLength }
        guard iterations > 0 else { throw CryptoError.insufficientKdfParameters }
        guard iterations <= KDF.maximumPBKDF2Iterations else {
            throw CryptoError.excessiveKdfParameters
        }

        let rounds = UInt32(iterations)
        let status: Int32 = withNonNilPointer(password) { pwPtr, pwLen in
            withNonNilPointer(salt) { saltPtr, saltLen in
                output.withUnsafeMutableBytes { outPtr in
                    pwPtr.assumingMemoryBound(to: UInt8.self)
                        .withMemoryRebound(to: Int8.self, capacity: max(1, pwLen)) { pwInt8Ptr in
                            CCKeyDerivationPBKDF(
                                CCPBKDFAlgorithm(kCCPBKDF2),
                                pwInt8Ptr, pwLen,
                                saltPtr.assumingMemoryBound(to: UInt8.self), saltLen,
                                CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                                rounds,
                                outPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                                keyLength
                            )
                        }
                }
            }
        }

        guard status == kCCSuccess else { throw CryptoError.kdfFailed }
    }

    public static func deriveSHA256(
        password: Data,
        salt: Data,
        iterations: Int,
        keyLength: Int
    ) throws -> SecretBox {
        guard keyLength > 0 else { throw CryptoError.invalidKeyLength }
        var derived = SecretBox(count: keyLength)
        try password.withUnsafeBytes { pwBytes in
            try salt.withUnsafeBytes { saltBytes in
                try deriveSHA256(
                    password: pwBytes,
                    salt: saltBytes,
                    iterations: iterations,
                    into: &derived
                )
            }
        }
        return derived
    }

    public static func deriveSHA256(
        password: borrowing SecretBox,
        salt: Data,
        iterations: Int,
        keyLength: Int
    ) throws -> SecretBox {
        guard keyLength > 0 else { throw CryptoError.invalidKeyLength }
        var derived = SecretBox(count: keyLength)
        try password.withUnsafeBytes { pwBytes in
            try salt.withUnsafeBytes { saltBytes in
                try deriveSHA256(
                    password: pwBytes,
                    salt: saltBytes,
                    iterations: iterations,
                    into: &derived
                )
            }
        }
        return derived
    }

    private static func withNonNilPointer<R>(
        _ buffer: UnsafeRawBufferPointer,
        _ body: (UnsafeRawPointer, Int) throws -> R
    ) rethrows -> R {
        if let base = buffer.baseAddress, !buffer.isEmpty {
            return try body(base, buffer.count)
        }
        var scratch: UInt8 = 0
        return try withUnsafePointer(to: &scratch) {
            try body(UnsafeRawPointer($0), 0)
        }
    }
}
