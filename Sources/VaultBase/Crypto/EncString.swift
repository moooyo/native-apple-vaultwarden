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
        let utf8 = string.utf8
        guard let dot = utf8.firstIndex(of: 0x2E), dot > utf8.startIndex else { // '.'
            throw CryptoError.invalidEncString
        }

        let prefix = utf8[..<dot]
        if prefix.count > 1, prefix.first == 0x30 {
            throw CryptoError.invalidEncString
        }

        var rawType = 0
        for byte in prefix {
            guard byte >= 0x30, byte <= 0x39 else { throw CryptoError.invalidEncString }
            let (shifted, ov1) = rawType.multipliedReportingOverflow(by: 10)
            let (next, ov2) = shifted.addingReportingOverflow(Int(byte - 0x30))
            guard !ov1, !ov2 else { throw CryptoError.invalidEncString }
            rawType = next
        }
        guard let type = EncryptionType(rawValue: rawType) else {
            throw CryptoError.unsupportedEncStringType(rawType)
        }

        let bodyStart = utf8.index(after: dot)
        let body = utf8[bodyStart...]

        switch type {
        case .aesCbc256_B64:
            guard let pipe1 = body.firstIndex(of: 0x7C) else { throw CryptoError.invalidEncString }
            let p2Start = body.index(after: pipe1)
            guard body[p2Start...].firstIndex(of: 0x7C) == nil else { throw CryptoError.invalidEncString }
            try self.init(
                validating: type,
                iv: try Self.decodeCanonicalBase64(body[..<pipe1]),
                ciphertext: try Self.decodeCanonicalBase64(body[p2Start...]),
                mac: nil
            )

        case .aesCbc128_HmacSha256_B64, .aesCbc256_HmacSha256_B64:
            guard let pipe1 = body.firstIndex(of: 0x7C) else { throw CryptoError.invalidEncString }
            let p2Start = body.index(after: pipe1)
            guard let pipe2 = body[p2Start...].firstIndex(of: 0x7C) else { throw CryptoError.invalidEncString }
            let p3Start = body.index(after: pipe2)
            guard body[p3Start...].firstIndex(of: 0x7C) == nil else { throw CryptoError.invalidEncString }
            try self.init(
                validating: type,
                iv: try Self.decodeCanonicalBase64(body[..<pipe1]),
                ciphertext: try Self.decodeCanonicalBase64(body[p2Start..<pipe2]),
                mac: try Self.decodeCanonicalBase64(body[p3Start...])
            )

        case .rsa2048_OaepSha256_B64, .rsa2048_OaepSha1_B64, .coseEncrypt0_B64:
            guard body.firstIndex(of: 0x7C) == nil else { throw CryptoError.invalidEncString }
            try self.init(
                validating: type,
                iv: nil,
                ciphertext: try Self.decodeCanonicalBase64(body),
                mac: nil
            )

        case .rsa2048_OaepSha256_HmacSha256_B64, .rsa2048_OaepSha1_HmacSha256_B64:
            guard let pipe1 = body.firstIndex(of: 0x7C) else { throw CryptoError.invalidEncString }
            let p2Start = body.index(after: pipe1)
            guard body[p2Start...].firstIndex(of: 0x7C) == nil else { throw CryptoError.invalidEncString }
            try self.init(
                validating: type,
                iv: nil,
                ciphertext: try Self.decodeCanonicalBase64(body[..<pipe1]),
                mac: try Self.decodeCanonicalBase64(body[p2Start...])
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

    private static let base64DecodeTable: [UInt8] = {
        var table = [UInt8](repeating: 0xFF, count: 256)
        for i in 0..<26 {
            table[Int(0x41 + i)] = UInt8(i)       // 'A'...'Z' -> 0...25
            table[Int(0x61 + i)] = UInt8(26 + i)  // 'a'...'z' -> 26...51
        }
        for i in 0..<10 {
            table[Int(0x30 + i)] = UInt8(52 + i)  // '0'...'9' -> 52...61
        }
        table[Int(0x2B)] = 62 // '+'
        table[Int(0x2F)] = 63 // '/'
        return table
    }()

    /// Single-pass strict RFC 4648 canonical Base64 decoder directly on UTF-8 bytes.
    /// Rejects empty inputs, whitespace, non-Base64 characters, malformed padding,
    /// and non-zero unused trailing bits without re-encoding back to a String.
    private static func decodeCanonicalBase64(_ slice: Substring.UTF8View) throws -> Data {
        let len = slice.count
        guard len >= 4, (len & 3) == 0 else {
            throw CryptoError.invalidEncString
        }

        func decodeBytes(_ buf: UnsafeBufferPointer<UInt8>) throws -> Data {
            let last0 = buf[len - 4]
            let last1 = buf[len - 3]
            let last2 = buf[len - 2]
            let last3 = buf[len - 1]

            let padCount: Int
            if last3 == 0x3D { // '='
                padCount = (last2 == 0x3D) ? 2 : 1
            } else {
                padCount = 0
            }

            let outLen = (len / 4) * 3 - padCount
            guard outLen > 0 else { throw CryptoError.invalidEncString }

            var out = Data(count: outLen)
            try Self.base64DecodeTable.withUnsafeBufferPointer { table in
                try out.withUnsafeMutableBytes { outRaw in
                    guard let dst = outRaw.bindMemory(to: UInt8.self).baseAddress else {
                        throw CryptoError.invalidEncString
                    }
                    let fullEnd = padCount == 0 ? len : len - 4
                    var srcIdx = 0
                    var dstIdx = 0
                    while srcIdx < fullEnd {
                        let v0 = table[Int(buf[srcIdx])]
                        let v1 = table[Int(buf[srcIdx + 1])]
                        let v2 = table[Int(buf[srcIdx + 2])]
                        let v3 = table[Int(buf[srcIdx + 3])]
                        guard (v0 | v1 | v2 | v3) < 64 else {
                            throw CryptoError.invalidEncString
                        }
                        dst[dstIdx] = (v0 << 2) | (v1 >> 4)
                        dst[dstIdx + 1] = (v1 << 4) | (v2 >> 2)
                        dst[dstIdx + 2] = (v2 << 6) | v3
                        srcIdx += 4
                        dstIdx += 3
                    }

                    if padCount == 1 {
                        let v0 = table[Int(last0)]
                        let v1 = table[Int(last1)]
                        let v2 = table[Int(last2)]
                        guard (v0 | v1 | v2) < 64, (v2 & 0x03) == 0 else {
                            throw CryptoError.invalidEncString
                        }
                        dst[dstIdx] = (v0 << 2) | (v1 >> 4)
                        dst[dstIdx + 1] = (v1 << 4) | (v2 >> 2)
                    } else if padCount == 2 {
                        let v0 = table[Int(last0)]
                        let v1 = table[Int(last1)]
                        guard (v0 | v1) < 64, (v1 & 0x0F) == 0 else {
                            throw CryptoError.invalidEncString
                        }
                        dst[dstIdx] = (v0 << 2) | (v1 >> 4)
                    }
                }
            }
            return out
        }

        if let result = try slice.withContiguousStorageIfAvailable(decodeBytes) {
            return result
        }
        let contiguous = Array(slice)
        return try contiguous.withUnsafeBufferPointer(decodeBytes)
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
