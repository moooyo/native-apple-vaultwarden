import Foundation

public struct EncString: Equatable, Hashable, Sendable {
    public let type: EncryptionType
    public let iv: Data?
    public let ciphertext: Data
    public let mac: Data?

    public init(type: EncryptionType, iv: Data?, ciphertext: Data, mac: Data?) {
        self.type = type
        self.iv = iv
        self.ciphertext = ciphertext
        self.mac = mac
    }

    public init(parsing string: String) throws {
        guard let dot = string.firstIndex(of: ".") else { throw CryptoError.invalidEncString }
        guard let rawType = Int(string[string.startIndex..<dot]),
              let type = EncryptionType(rawValue: rawType) else {
            throw CryptoError.invalidEncString
        }
        let body = String(string[string.index(after: dot)...])
        let parts = body.split(separator: "|", maxSplits: 3, omittingEmptySubsequences: false).map(String.init)

        func decodePart(_ s: String) throws -> Data {
            guard let d = Data(base64Encoded: s), !d.isEmpty else {
                throw CryptoError.invalidEncString
            }
            return d
        }

        switch type {
        case .aesCbc256_B64:
            guard parts.count == 2 else { throw CryptoError.invalidEncString }
            self.init(type: type, iv: try decodePart(parts[0]), ciphertext: try decodePart(parts[1]), mac: nil)
        case .aesCbc128_HmacSha256_B64, .aesCbc256_HmacSha256_B64:
            guard parts.count == 3 else { throw CryptoError.invalidEncString }
            self.init(type: type, iv: try decodePart(parts[0]), ciphertext: try decodePart(parts[1]), mac: try decodePart(parts[2]))
        case .rsa2048_OaepSha256_B64, .rsa2048_OaepSha1_B64, .coseEncrypt0_B64:
            guard parts.count == 1 else { throw CryptoError.invalidEncString }
            self.init(type: type, iv: nil, ciphertext: try decodePart(parts[0]), mac: nil)
        case .rsa2048_OaepSha256_HmacSha256_B64, .rsa2048_OaepSha1_HmacSha256_B64:
            guard parts.count == 2 else { throw CryptoError.invalidEncString }
            self.init(type: type, iv: nil, ciphertext: try decodePart(parts[0]), mac: try decodePart(parts[1]))
        }
    }

    public var stringValue: String {
        let b = ciphertext.base64EncodedString()
        switch type {
        case .aesCbc256_B64:
            return "\(type.rawValue).\(iv?.base64EncodedString() ?? "")|\(b)"
        case .aesCbc128_HmacSha256_B64, .aesCbc256_HmacSha256_B64:
            return "\(type.rawValue).\(iv?.base64EncodedString() ?? "")|\(b)|\(mac?.base64EncodedString() ?? "")"
        case .rsa2048_OaepSha256_B64, .rsa2048_OaepSha1_B64, .coseEncrypt0_B64:
            return "\(type.rawValue).\(b)"
        case .rsa2048_OaepSha256_HmacSha256_B64, .rsa2048_OaepSha1_HmacSha256_B64:
            return "\(type.rawValue).\(b)|\(mac?.base64EncodedString() ?? "")"
        }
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
