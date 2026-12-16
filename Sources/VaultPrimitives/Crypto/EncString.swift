import Foundation

public struct EncString: Equatable, Hashable, Sendable {
    public let type: EncryptionType
    public let iv: Data?
    public let ciphertext: Data
    public let mac: Data?

    private static let base64Invalid: UInt8 = 0xFF

    private static let base64EncodeTable: InlineArray<64, UInt8> = {
        var table = InlineArray<64, UInt8>(repeating: 0)
        var index = 0
        for byte in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".utf8 {
            table[index] = byte
            index += 1
        }
        return table
    }()

    private static let base64DecodeTable: InlineArray<128, UInt8> = {
        var table = InlineArray<128, UInt8>(repeating: base64Invalid)
        for i in 0..<26 {
            table[0x41 + i] = UInt8(i)        // 'A'...'Z'
            table[0x61 + i] = UInt8(26 + i)   // 'a'...'z'
        }
        for i in 0..<10 {
            table[0x30 + i] = UInt8(52 + i)   // '0'...'9'
        }
        table[0x2B] = 62                      // '+'
        table[0x2F] = 63                      // '/'
        return table
    }()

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
            guard let iv, !iv.isEmpty, mac == nil else { return false }
            return true
        case .aesCbc128_HmacSha256_B64, .aesCbc256_HmacSha256_B64:
            guard let iv, !iv.isEmpty, let mac, !mac.isEmpty else { return false }
            return true
        case .rsa2048_OaepSha256_B64, .rsa2048_OaepSha1_B64, .coseEncrypt0_B64:
            return iv == nil && mac == nil
        case .rsa2048_OaepSha256_HmacSha256_B64, .rsa2048_OaepSha1_HmacSha256_B64:
            guard iv == nil, let mac, !mac.isEmpty else { return false }
            return true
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

    /// Throwing initializer that validates component invariants for untrusted inputs.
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
        if let parsed: EncString = try string.utf8.withContiguousStorageIfAvailable({ buf in
            try EncString(parsingUTF8: buf.span)
        }) {
            self = parsed
            return
        }
        var copy = string
        self = try copy.withUTF8 { buf in
            try EncString(parsingUTF8: buf.span)
        }
    }

    public init(parsingUTF8 span: Span<UInt8>) throws {
        let count = span.count
        var dotIndex = -1
        for i in 0..<count {
            if span[unchecked: i] == 0x2E { // '.'
                dotIndex = i
                break
            }
        }
        guard dotIndex > 0 else { throw CryptoError.invalidEncString }

        var rawType = 0
        for i in 0..<dotIndex {
            let byte = span[unchecked: i]
            guard byte >= 0x30 && byte <= 0x39 else {
                throw CryptoError.invalidEncString
            }
            let (mul, overflow1) = rawType.multipliedReportingOverflow(by: 10)
            let (add, overflow2) = mul.addingReportingOverflow(Int(byte - 0x30))
            guard !overflow1 && !overflow2 else {
                throw CryptoError.invalidEncString
            }
            rawType = add
        }
        guard let type = EncryptionType(rawValue: rawType) else {
            throw CryptoError.unsupportedEncStringType(rawType)
        }

        let bodyStart = dotIndex + 1
        var parts = InlineArray<3, Range<Int>>(repeating: 0..<0)
        var partCount = 0
        var segmentStart = bodyStart
        for i in bodyStart..<count {
            if span[unchecked: i] == 0x7C { // '|'
                guard partCount < 3 else {
                    throw CryptoError.invalidEncString
                }
                parts[partCount] = segmentStart..<i
                partCount += 1
                segmentStart = i + 1
            }
        }
        guard partCount < 3 else {
            throw CryptoError.invalidEncString
        }
        parts[partCount] = segmentStart..<count
        partCount += 1

        switch type {
        case .aesCbc256_B64:
            guard partCount == 2 else { throw CryptoError.invalidEncString }
            self.init(
                type: type,
                iv: try Self.decodeBase64Part(span.extracting(parts[0])),
                ciphertext: try Self.decodeBase64Part(span.extracting(parts[1])),
                mac: nil
            )
        case .aesCbc128_HmacSha256_B64, .aesCbc256_HmacSha256_B64:
            guard partCount == 3 else { throw CryptoError.invalidEncString }
            self.init(
                type: type,
                iv: try Self.decodeBase64Part(span.extracting(parts[0])),
                ciphertext: try Self.decodeBase64Part(span.extracting(parts[1])),
                mac: try Self.decodeBase64Part(span.extracting(parts[2]))
            )
        case .rsa2048_OaepSha256_B64, .rsa2048_OaepSha1_B64, .coseEncrypt0_B64:
            guard partCount == 1 else { throw CryptoError.invalidEncString }
            self.init(
                type: type,
                iv: nil,
                ciphertext: try Self.decodeBase64Part(span.extracting(parts[0])),
                mac: nil
            )
        case .rsa2048_OaepSha256_HmacSha256_B64, .rsa2048_OaepSha1_HmacSha256_B64:
            guard partCount == 2 else { throw CryptoError.invalidEncString }
            self.init(
                type: type,
                iv: nil,
                ciphertext: try Self.decodeBase64Part(span.extracting(parts[0])),
                mac: try Self.decodeBase64Part(span.extracting(parts[1]))
            )
        }
    }

    public var stringValue: String {
        let prefixLen = Self.asciiDecimalLength(type.rawValue) + 1 // "<type>."
        let ctLen = Self.base64EncodedLength(ciphertext)

        let totalCapacity: Int
        switch type {
        case .aesCbc256_B64:
            totalCapacity = prefixLen + Self.base64EncodedLength(iv) + 1 + ctLen
        case .aesCbc128_HmacSha256_B64, .aesCbc256_HmacSha256_B64:
            totalCapacity = prefixLen + Self.base64EncodedLength(iv) + 1 + ctLen + 1 + Self.base64EncodedLength(mac)
        case .rsa2048_OaepSha256_B64, .rsa2048_OaepSha1_B64, .coseEncrypt0_B64:
            totalCapacity = prefixLen + ctLen
        case .rsa2048_OaepSha256_HmacSha256_B64, .rsa2048_OaepSha1_HmacSha256_B64:
            totalCapacity = prefixLen + ctLen + 1 + Self.base64EncodedLength(mac)
        }

        return String(unsafeUninitializedCapacity: totalCapacity) { buffer in
            var offset = 0
            Self.writeASCIIDecimal(type.rawValue, into: buffer, at: &offset)
            buffer[offset] = 0x2E // '.'
            offset += 1

            switch type {
            case .aesCbc256_B64:
                Self.encodeBase64(iv, into: buffer, at: &offset)
                buffer[offset] = 0x7C // '|'
                offset += 1
                Self.encodeBase64(ciphertext, into: buffer, at: &offset)
            case .aesCbc128_HmacSha256_B64, .aesCbc256_HmacSha256_B64:
                Self.encodeBase64(iv, into: buffer, at: &offset)
                buffer[offset] = 0x7C // '|'
                offset += 1
                Self.encodeBase64(ciphertext, into: buffer, at: &offset)
                buffer[offset] = 0x7C // '|'
                offset += 1
                Self.encodeBase64(mac, into: buffer, at: &offset)
            case .rsa2048_OaepSha256_B64, .rsa2048_OaepSha1_B64, .coseEncrypt0_B64:
                Self.encodeBase64(ciphertext, into: buffer, at: &offset)
            case .rsa2048_OaepSha256_HmacSha256_B64, .rsa2048_OaepSha1_HmacSha256_B64:
                Self.encodeBase64(ciphertext, into: buffer, at: &offset)
                buffer[offset] = 0x7C // '|'
                offset += 1
                Self.encodeBase64(mac, into: buffer, at: &offset)
            }

            return offset
        }
    }

    @inline(__always)
    private static func decodeBase64Sextet(_ byte: UInt8) -> UInt8 {
        guard byte < 128 else { return base64Invalid }
        return base64DecodeTable[Int(byte)]
    }

    private static func decodeBase64Part(_ span: Span<UInt8>) throws -> Data {
        let count = span.count
        guard count > 0, (count & 3) == 0 else {
            throw CryptoError.invalidEncString
        }

        let last0 = span[unchecked: count - 4]
        let last1 = span[unchecked: count - 3]
        let last2 = span[unchecked: count - 2]
        let last3 = span[unchecked: count - 1]

        let padding: Int
        if last3 == 0x3D { // '='
            padding = (last2 == 0x3D) ? 2 : 1
        } else {
            padding = 0
        }

        let decodedLength = (count >> 2) * 3 - padding
        guard decodedLength > 0 else {
            throw CryptoError.invalidEncString
        }

        var out = Data(count: decodedLength)
        let ok: Bool = out.withUnsafeMutableBytes { rawOut in
            let fullGroups = (padding == 0) ? (count >> 2) : ((count >> 2) - 1)
            var i = 0
            var o = 0
            for _ in 0..<fullGroups {
                let v0 = decodeBase64Sextet(span[unchecked: i])
                let v1 = decodeBase64Sextet(span[unchecked: i + 1])
                let v2 = decodeBase64Sextet(span[unchecked: i + 2])
                let v3 = decodeBase64Sextet(span[unchecked: i + 3])
                guard ((v0 | v1 | v2 | v3) & 0xC0) == 0 else {
                    return false
                }
                rawOut[o] = (v0 << 2) | (v1 >> 4)
                rawOut[o + 1] = ((v1 & 0x0F) << 4) | (v2 >> 2)
                rawOut[o + 2] = ((v2 & 0x03) << 6) | v3
                i += 4
                o += 3
            }

            if padding == 1 {
                let v0 = decodeBase64Sextet(last0)
                let v1 = decodeBase64Sextet(last1)
                let v2 = decodeBase64Sextet(last2)
                guard ((v0 | v1 | v2) & 0xC0) == 0, (v2 & 0x03) == 0 else {
                    return false
                }
                rawOut[o] = (v0 << 2) | (v1 >> 4)
                rawOut[o + 1] = ((v1 & 0x0F) << 4) | (v2 >> 2)
            } else if padding == 2 {
                let v0 = decodeBase64Sextet(last0)
                let v1 = decodeBase64Sextet(last1)
                guard ((v0 | v1) & 0xC0) == 0, (v1 & 0x0F) == 0 else {
                    return false
                }
                rawOut[o] = (v0 << 2) | (v1 >> 4)
            }

            return true
        }

        guard ok else {
            throw CryptoError.invalidEncString
        }
        return out
    }

    @inline(__always)
    private static func base64EncodedLength(_ data: Data?) -> Int {
        guard let count = data?.count, count > 0 else { return 0 }
        return ((count + 2) / 3) * 4
    }

    /// Encodes `raw` directly into a standard Base64 `String` without allocating an intermediate `Data` copy.
    package static func encodeBase64String(_ raw: UnsafeRawBufferPointer) -> String {
        guard !raw.isEmpty else { return "" }
        let encodedLength = ((raw.count + 2) / 3) * 4
        return String(unsafeUninitializedCapacity: encodedLength) { dst in
            var offset = 0
            encodeBase64Raw(raw, into: dst, at: &offset)
            return offset
        }
    }

    private static func encodeBase64(
        _ data: Data?,
        into dst: UnsafeMutableBufferPointer<UInt8>,
        at offset: inout Int
    ) {
        guard let data, !data.isEmpty else { return }
        data.withUnsafeBytes { raw in
            encodeBase64Raw(raw, into: dst, at: &offset)
        }
    }

    private static func encodeBase64Raw(
        _ raw: UnsafeRawBufferPointer,
        into dst: UnsafeMutableBufferPointer<UInt8>,
        at offset: inout Int
    ) {
        let count = raw.count
        var i = 0
        while i + 2 < count {
            let b0 = raw[i]
            let b1 = raw[i + 1]
            let b2 = raw[i + 2]
            dst[offset] = base64EncodeTable[Int(b0 >> 2)]
            dst[offset + 1] = base64EncodeTable[Int(((b0 & 0x03) << 4) | (b1 >> 4))]
            dst[offset + 2] = base64EncodeTable[Int(((b1 & 0x0F) << 2) | (b2 >> 6))]
            dst[offset + 3] = base64EncodeTable[Int(b2 & 0x3F)]
            offset += 4
            i += 3
        }

        let remaining = count - i
        if remaining == 1 {
            let b0 = raw[i]
            dst[offset] = base64EncodeTable[Int(b0 >> 2)]
            dst[offset + 1] = base64EncodeTable[Int((b0 & 0x03) << 4)]
            dst[offset + 2] = 0x3D // '='
            dst[offset + 3] = 0x3D // '='
            offset += 4
        } else if remaining == 2 {
            let b0 = raw[i]
            let b1 = raw[i + 1]
            dst[offset] = base64EncodeTable[Int(b0 >> 2)]
            dst[offset + 1] = base64EncodeTable[Int(((b0 & 0x03) << 4) | (b1 >> 4))]
            dst[offset + 2] = base64EncodeTable[Int((b1 & 0x0F) << 2)]
            dst[offset + 3] = 0x3D // '='
            offset += 4
        }
    }

    @inline(__always)
    private static func asciiDecimalLength(_ value: Int) -> Int {
        if value < 10 { return 1 }
        var n = value
        var digits = 0
        while n > 0 {
            digits += 1
            n /= 10
        }
        return digits
    }

    private static func writeASCIIDecimal(
        _ value: Int,
        into dst: UnsafeMutableBufferPointer<UInt8>,
        at offset: inout Int
    ) {
        if value < 10 {
            dst[offset] = 0x30 + UInt8(value)
            offset += 1
            return
        }
        var digits = InlineArray<20, UInt8>(repeating: 0)
        var n = value
        var count = 0
        while n > 0 {
            digits[count] = 0x30 + UInt8(n % 10)
            n /= 10
            count += 1
        }
        var i = count - 1
        while i >= 0 {
            dst[offset] = digits[i]
            offset += 1
            i -= 1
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
