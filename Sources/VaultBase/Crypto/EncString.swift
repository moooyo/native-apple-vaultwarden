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
                guard partCount < 3 else { throw CryptoError.invalidEncString }
                parts[partCount] = segmentStart..<i
                partCount += 1
                segmentStart = i + 1
            }
        }
        guard partCount < 3 else { throw CryptoError.invalidEncString }
        parts[partCount] = segmentStart..<count
        partCount += 1

        switch type {
        case .aesCbc256_B64:
            guard partCount == 2 else { throw CryptoError.invalidEncString }
            try self.init(
                validating: type,
                iv: try Self.decodeBase64Part(span.extracting(parts[0])),
                ciphertext: try Self.decodeBase64Part(span.extracting(parts[1])),
                mac: nil
            )
        case .aesCbc128_HmacSha256_B64, .aesCbc256_HmacSha256_B64:
            guard partCount == 3 else { throw CryptoError.invalidEncString }
            try self.init(
                validating: type,
                iv: try Self.decodeBase64Part(span.extracting(parts[0])),
                ciphertext: try Self.decodeBase64Part(span.extracting(parts[1])),
                mac: try Self.decodeBase64Part(span.extracting(parts[2]))
            )
        case .rsa2048_OaepSha256_B64, .rsa2048_OaepSha1_B64, .coseEncrypt0_B64:
            guard partCount == 1 else { throw CryptoError.invalidEncString }
            try self.init(
                validating: type,
                iv: nil,
                ciphertext: try Self.decodeBase64Part(span.extracting(parts[0])),
                mac: nil
            )
        case .rsa2048_OaepSha256_HmacSha256_B64, .rsa2048_OaepSha1_HmacSha256_B64:
            guard partCount == 2 else { throw CryptoError.invalidEncString }
            try self.init(
                validating: type,
                iv: nil,
                ciphertext: try Self.decodeBase64Part(span.extracting(parts[0])),
                mac: try Self.decodeBase64Part(span.extracting(parts[1]))
            )
        }
    }

    public var stringValue: String {
        let prefixLen = Self.asciiDecimalLength(type.rawValue) + 1 // "<type>."
        let ctLen = Base64Codec.standardEncodedLength(byteCount: ciphertext.count)
        let ivLen = Base64Codec.standardEncodedLength(byteCount: iv?.count ?? 0)
        let macLen = Base64Codec.standardEncodedLength(byteCount: mac?.count ?? 0)

        let totalCapacity: Int
        switch type {
        case .aesCbc256_B64:
            totalCapacity = prefixLen + ivLen + 1 + ctLen
        case .aesCbc128_HmacSha256_B64, .aesCbc256_HmacSha256_B64:
            totalCapacity = prefixLen + ivLen + 1 + ctLen + 1 + macLen
        case .rsa2048_OaepSha256_B64, .rsa2048_OaepSha1_B64, .coseEncrypt0_B64:
            totalCapacity = prefixLen + ctLen
        case .rsa2048_OaepSha256_HmacSha256_B64, .rsa2048_OaepSha1_HmacSha256_B64:
            totalCapacity = prefixLen + ctLen + 1 + macLen
        }

        return String(unsafeUninitializedCapacity: totalCapacity) { buffer in
            var offset = 0
            Self.writeASCIIDecimal(type.rawValue, into: buffer, at: &offset)
            buffer[offset] = 0x2E // '.'
            offset += 1

            switch type {
            case .aesCbc256_B64:
                Self.encodeBase64(iv, into: buffer, at: &offset)
                buffer[offset] = 0x7C
                offset += 1
                Self.encodeBase64(ciphertext, into: buffer, at: &offset)
            case .aesCbc128_HmacSha256_B64, .aesCbc256_HmacSha256_B64:
                Self.encodeBase64(iv, into: buffer, at: &offset)
                buffer[offset] = 0x7C
                offset += 1
                Self.encodeBase64(ciphertext, into: buffer, at: &offset)
                buffer[offset] = 0x7C
                offset += 1
                Self.encodeBase64(mac, into: buffer, at: &offset)
            case .rsa2048_OaepSha256_B64, .rsa2048_OaepSha1_B64, .coseEncrypt0_B64:
                Self.encodeBase64(ciphertext, into: buffer, at: &offset)
            case .rsa2048_OaepSha256_HmacSha256_B64, .rsa2048_OaepSha1_HmacSha256_B64:
                Self.encodeBase64(ciphertext, into: buffer, at: &offset)
                buffer[offset] = 0x7C
                offset += 1
                Self.encodeBase64(mac, into: buffer, at: &offset)
            }

            return offset
        }
    }

    private static func decodeBase64Part(_ span: Span<UInt8>) throws -> Data {
        guard let decoded = Base64Codec.decodeStandard(span), !decoded.isEmpty else {
            throw CryptoError.invalidEncString
        }
        return decoded
    }

    /// Encodes `raw` directly into a standard Base64 `String` without allocating an intermediate `Data` copy.
    package static func encodeBase64String(_ raw: UnsafeRawBufferPointer) -> String {
        Base64Codec.encodeStandardString(raw)
    }

    private static func encodeBase64(
        _ data: Data?,
        into dst: UnsafeMutableBufferPointer<UInt8>,
        at offset: inout Int
    ) {
        guard let data, !data.isEmpty else { return }
        data.withUnsafeBytes { raw in
            Base64Codec.encodeStandard(raw, into: dst, at: &offset)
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
