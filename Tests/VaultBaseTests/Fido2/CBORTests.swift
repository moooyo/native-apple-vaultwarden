import Foundation
import Testing
@testable import VaultBase

@Suite("CBOR Deterministic Codec")
struct CBORTests {
    @Test("Unsigned integer boundary encodings match RFC 8949")
    func unsignedIntegerBoundaries() throws {
        let cases: [(UInt64, [UInt8])] = [
            (0, [0x00]),
            (1, [0x01]),
            (23, [0x17]),
            (24, [0x18, 0x18]),
            (255, [0x18, 0xFF]),
            (256, [0x19, 0x01, 0x00]),
            (65_535, [0x19, 0xFF, 0xFF]),
            (65_536, [0x1A, 0x00, 0x01, 0x00, 0x00]),
            (UInt64(UInt32.max), [0x1A, 0xFF, 0xFF, 0xFF, 0xFF]),
            (UInt64(UInt32.max) + 1, [0x1B, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]),
            (UInt64.max, [0x1B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]),
        ]

        for (value, expected) in cases {
            let encoded = CBOR.unsigned(value).encoded()
            #expect(encoded == Data(expected))
            let decoded = try CBOR.decode(encoded, strictCanonical: true)
            #expect(decoded == .unsigned(value))
            #expect(decoded.uint64Value == value)
        }
    }

    @Test("Negative integer boundary encodings match RFC 8949")
    func negativeIntegerBoundaries() throws {
        let cases: [(CBOR, [UInt8], Int?)] = [
            (.int(-1), [0x20], -1),
            (.int(-7), [0x26], -7),
            (.int(-8), [0x27], -8),
            (.int(-24), [0x37], -24),
            (.int(-25), [0x38, 0x18], -25),
            (.int(-256), [0x38, 0xFF], -256),
            (.int(-257), [0x39, 0x01, 0x00], -257),
            (.int(-65_536), [0x39, 0xFF, 0xFF], -65_536),
            (.int(-65_537), [0x3A, 0x00, 0x01, 0x00, 0x00], -65_537),
            (.int(Int.min), [0x3B, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], Int.min),
            (.negative(UInt64.max), [0x3B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], nil),
        ]

        for (item, expected, expectedInt) in cases {
            let encoded = item.encoded()
            #expect(encoded == Data(expected))
            let decoded = try CBOR.decode(encoded, strictCanonical: true)
            #expect(decoded == item)
            #expect(decoded.intValue == expectedInt)
        }
    }

    @Test("Primitives, byte strings, text strings, and arrays round-trip canonically")
    func primitivesAndCollections() throws {
        #expect(CBOR.bool(false).encoded() == Data([0xF4]))
        #expect(CBOR.bool(true).encoded() == Data([0xF5]))

        let sample = CBOR.array([
            .bytes(Data()),
            .bytes(Data([0x01, 0x02, 0x03])),
            .bytes(Data(repeating: 0xAB, count: 300)),
            .text(""),
            .text("hello"),
            .text("passkey-\u{2713}-\u{1F511}"),
            .bool(true),
            .bool(false),
            .array([.int(0), .int(-1)]),
        ])

        let encoded = sample.encoded()
        let decoded = try CBOR.decode(encoded, strictCanonical: true)
        #expect(decoded == sample)
        #expect(decoded.arrayValue?[6].boolValue == true)
        #expect(decoded.arrayValue?[7].boolValue == false)
    }

    @Test("Map keys are sorted by RFC 8949 Section 4.2.1 bytewise lexicographic order")
    func canonicalMapKeySorting() throws {
        // RFC 8949 Section 4.2.1 canonical ordering example:
        // 10 (0x0A) < 100 (0x18 0x64) < -1 (0x20) < "z" (0x61 0x7A)
        // < "aa" (0x62 0x61 0x61) < [100] (0x81 0x18 0x64) < [-1] (0x81 0x20) < false (0xF4)
        let map = CBOR.map([
            .bool(false): .int(8),
            .array([.int(-1)]): .int(7),
            .array([.int(100)]): .int(6),
            .text("aa"): .int(5),
            .text("z"): .int(4),
            .int(-1): .int(3),
            .int(100): .int(2),
            .int(10): .int(1),
        ])

        let encoded = map.encoded()
        // Expected byte sequence with keys strictly sorted by encoded bytes.
        var expected = Data([0xA8]) // map(8)
        let orderedPairs: [(CBOR, CBOR)] = [
            (.int(10), .int(1)),
            (.int(100), .int(2)),
            (.int(-1), .int(3)),
            (.text("z"), .int(4)),
            (.text("aa"), .int(5)),
            (.array([.int(100)]), .int(6)),
            (.array([.int(-1)]), .int(7)),
            (.bool(false), .int(8)),
        ]
        for (k, v) in orderedPairs {
            expected.append(k.encoded())
            expected.append(v.encoded())
        }

        #expect(encoded == expected)
        let decoded = try CBOR.decode(encoded, strictCanonical: true)
        #expect(decoded == map)
        #expect(decoded["z"] == .int(4))
        #expect(decoded[-1] == .int(3))
    }

    @Test("decodePrefix consumes only the first CBOR item")
    func decodePrefixConsumesExactBytes() throws {
        let first = CBOR.map([.int(1): .int(2), .int(-1): .int(1)])
        let suffix = Data([0xDE, 0xAD, 0xBE, 0xEF])
        let combined = first.encoded() + suffix

        let (decoded, bytesRead) = try CBOR.decodePrefix(combined, strictCanonical: true)
        #expect(decoded == first)
        #expect(bytesRead == first.encoded().count)
        #expect(Data(combined.dropFirst(bytesRead)) == suffix)
    }

    @Test("Rejects malformed, non-canonical, and malicious CBOR inputs")
    func invalidCBORInputsRejected() throws {
        // Empty input.
        #expect(throws: TestCBORDecodeError.unexpectedEndOfInput) {
            _ = try CBOR.decode(Data())
        }

        // Truncated integer argument.
        #expect(throws: TestCBORDecodeError.unexpectedEndOfInput) {
            _ = try CBOR.decode(Data([0x19, 0x01]))
        }

        // Truncated byte string.
        #expect(throws: TestCBORDecodeError.unexpectedEndOfInput) {
            _ = try CBOR.decode(Data([0x44, 0x01, 0x02]))
        }

        // Malicious huge array count must not allocate or trap.
        #expect(throws: TestCBORDecodeError.unexpectedEndOfInput) {
            _ = try CBOR.decode(Data([0x9A, 0xFF, 0xFF, 0xFF, 0xFF]))
        }

        // Malicious huge map count must not allocate or trap.
        #expect(throws: TestCBORDecodeError.unexpectedEndOfInput) {
            _ = try CBOR.decode(Data([0xBA, 0xFF, 0xFF, 0xFF, 0xFF]))
        }

        // Indefinite-length array.
        #expect(throws: TestCBORDecodeError.unsupportedAdditionalInfo(31)) {
            _ = try CBOR.decode(Data([0x9F, 0xFF]))
        }

        // Reserved additional info 28.
        #expect(throws: TestCBORDecodeError.unsupportedAdditionalInfo(28)) {
            _ = try CBOR.decode(Data([0x1C]))
        }

        // Unsupported major type 6 (tag) and unsupported simple/float values (null, undefined, float16).
        #expect(throws: TestCBORDecodeError.unsupportedMajorType(6)) {
            _ = try CBOR.decode(Data([0xC0, 0x60]))
        }
        #expect(throws: TestCBORDecodeError.unsupportedAdditionalInfo(22)) {
            _ = try CBOR.decode(Data([0xF6]))
        }
        #expect(throws: TestCBORDecodeError.unsupportedAdditionalInfo(23)) {
            _ = try CBOR.decode(Data([0xF7]))
        }
        #expect(throws: TestCBORDecodeError.unsupportedAdditionalInfo(25)) {
            _ = try CBOR.decode(Data([0xF9, 0x3C, 0x00]))
        }

        // Invalid UTF-8 bytes in text string.
        #expect(throws: TestCBORDecodeError.invalidUTF8) {
            _ = try CBOR.decode(Data([0x62, 0xFF, 0xFE]))
        }

        // Duplicate map keys.
        #expect(throws: TestCBORDecodeError.duplicateMapKey) {
            // {1: 1, 1: 2}
            _ = try CBOR.decode(Data([0xA2, 0x01, 0x01, 0x01, 0x02]))
        }

        // Trailing bytes.
        #expect(throws: TestCBORDecodeError.trailingBytes) {
            _ = try CBOR.decode(Data([0x01, 0x02]))
        }

        // Non-minimal integer encoding rejected under strictCanonical.
        let nonMinimalInt = Data([0x18, 0x05]) // 5 encoded with 1-byte argument instead of 0x05
        #expect(try CBOR.decode(nonMinimalInt, strictCanonical: false) == .unsigned(5))
        #expect(throws: TestCBORDecodeError.nonCanonicalEncoding) {
            _ = try CBOR.decode(nonMinimalInt, strictCanonical: true)
        }

        // Unsorted map keys rejected under strictCanonical.
        let unsortedMap = Data([0xA2, 0x02, 0x00, 0x01, 0x00]) // {2: 0, 1: 0}
        #expect(try CBOR.decode(unsortedMap, strictCanonical: false) == .map([.int(1): .int(0), .int(2): .int(0)]))
        #expect(throws: TestCBORDecodeError.nonCanonicalEncoding) {
            _ = try CBOR.decode(unsortedMap, strictCanonical: true)
        }

        // Excessive nesting depth (> 64).
        let deepArrays = Data(repeating: 0x81, count: 66) + Data([0x00])
        #expect(throws: TestCBORDecodeError.depthLimitExceeded) {
            _ = try CBOR.decode(deepArrays)
        }
    }
}
