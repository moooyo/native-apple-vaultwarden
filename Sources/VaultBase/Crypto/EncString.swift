import Foundation

public struct EncString: Equatable, Hashable, Sendable {
    public let type: EncryptionType
    public let iv: Data?
    public let ciphertext: Data
    public let mac: Data?

    /// Validates that `iv`, `ciphertext`, and `mac` satisfy the wire-format invariants of `type`.
    public static func isValidComponents(
        type: EncryptionType,
        iv: Data?,
        ciphertext: Data,
        mac: Data?
    ) -> Bool {
        guard !ciphertext.isEmpty else { return false }
        switch type {
        case .aesCbc256_B64:
            return iv.map { !$0.isEmpty } == true && mac == nil
        case .aesCbc128_HmacSha256_B64, .aesCbc256_HmacSha256_B64:
            return iv.map { !$0.isEmpty } == true && mac.map { !$0.isEmpty } == true
        case .rsa2048_OaepSha256_B64, .rsa2048_OaepSha1_B64, .coseEncrypt0_B64:
            return iv == nil && mac == nil
        case .rsa2048_OaepSha256_HmacSha256_B64, .rsa2048_OaepSha1_HmacSha256_B64:
            return iv == nil && mac.map { !$0.isEmpty } == true
        }
    }

    public init(type: EncryptionType, iv: Data?, ciphertext: Data, mac: Data?) {
        precondition(
            Self.isValidComponents(type: type, iv: iv, ciphertext: ciphertext, mac: mac),
            "EncString components violate wire format invariants for EncryptionType.\(type)"
        )
        self.type = type
        self.iv = iv
        self.ciphertext = ciphertext
        self.mac = mac
    }

    public init(validating type: EncryptionType, iv: Data?, ciphertext: Data, mac: Data?) throws {
        guard Self.isValidComponents(type: type, iv: iv, ciphertext: ciphertext, mac: mac) else {
            throw CryptoError.invalidEncString
        }
        self.type = type
        self.iv = iv
        self.ciphertext = ciphertext
        self.mac = mac
    }

    public init(parsing string: String) throws {
        guard let dot = string.firstIndex(of: "."), dot > string.startIndex else {
            throw CryptoError.invalidEncString
        }
        let typePart = string[..<dot]
        guard typePart.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }),
              let rawType = Int(typePart) else {
            throw CryptoError.invalidEncString
        }
        guard let type = EncryptionType(rawValue: rawType) else {
            throw CryptoError.unsupportedEncStringType(rawType)
        }

        let parts = string[string.index(after: dot)...].split(separator: "|", omittingEmptySubsequences: false)
        switch type {
        case .aesCbc256_B64:
            guard parts.count == 2 else { throw CryptoError.invalidEncString }
            try self.init(
                validating: type,
                iv: try Self.decodeBase64Part(parts[0]),
                ciphertext: try Self.decodeBase64Part(parts[1]),
                mac: nil
            )
        case .aesCbc128_HmacSha256_B64, .aesCbc256_HmacSha256_B64:
            guard parts.count == 3 else { throw CryptoError.invalidEncString }
            try self.init(
                validating: type,
                iv: try Self.decodeBase64Part(parts[0]),
                ciphertext: try Self.decodeBase64Part(parts[1]),
                mac: try Self.decodeBase64Part(parts[2])
            )
        case .rsa2048_OaepSha256_B64, .rsa2048_OaepSha1_B64, .coseEncrypt0_B64:
            guard parts.count == 1 else { throw CryptoError.invalidEncString }
            try self.init(
                validating: type,
                iv: nil,
                ciphertext: try Self.decodeBase64Part(parts[0]),
                mac: nil
            )
        case .rsa2048_OaepSha256_HmacSha256_B64, .rsa2048_OaepSha1_HmacSha256_B64:
            guard parts.count == 2 else { throw CryptoError.invalidEncString }
            try self.init(
                validating: type,
                iv: nil,
                ciphertext: try Self.decodeBase64Part(parts[0]),
                mac: try Self.decodeBase64Part(parts[1])
            )
        }
    }

    public var stringValue: String {
        switch type {
        case .aesCbc256_B64:
            return "\(type.rawValue).\((iv ?? Data()).base64EncodedString())|\(ciphertext.base64EncodedString())"
        case .aesCbc128_HmacSha256_B64, .aesCbc256_HmacSha256_B64:
            return "\(type.rawValue).\((iv ?? Data()).base64EncodedString())|\(ciphertext.base64EncodedString())|\((mac ?? Data()).base64EncodedString())"
        case .rsa2048_OaepSha256_B64, .rsa2048_OaepSha1_B64, .coseEncrypt0_B64:
            return "\(type.rawValue).\(ciphertext.base64EncodedString())"
        case .rsa2048_OaepSha256_HmacSha256_B64, .rsa2048_OaepSha1_HmacSha256_B64:
            return "\(type.rawValue).\(ciphertext.base64EncodedString())|\((mac ?? Data()).base64EncodedString())"
        }
    }

    private static func decodeBase64Part(_ part: Substring) throws -> Data {
        let str = String(part)
        guard !str.isEmpty,
              let decoded = Data(base64Encoded: str),
              !decoded.isEmpty,
              decoded.base64EncodedString() == str else {
            throw CryptoError.invalidEncString
        }
        return decoded
    }
}

extension EncString: Codable {
    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = try container.decode(String.self)
        do {
            try self.init(parsing: raw)
        } catch {
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Invalid EncString wire representation"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(stringValue)
    }
}
