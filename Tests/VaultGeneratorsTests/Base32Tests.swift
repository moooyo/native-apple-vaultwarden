import Foundation
import Testing
@testable import VaultGenerators

@Suite("Base32")
struct Base32Tests {
    // RFC 4648 Section 10 test vectors
    static let rfc4648Vectors: [(plain: String, padded: String, unpadded: String)] = [
        ("", "", ""),
        ("f", "MY======", "MY"),
        ("fo", "MZXQ====", "MZXQ"),
        ("foo", "MZXW6===", "MZXW6"),
        ("foob", "MZXW6YQ=", "MZXW6YQ"),
        ("fooba", "MZXW6YTB", "MZXW6YTB"),
        ("foobar", "MZXW6YTBOI======", "MZXW6YTBOI"),
    ]

    @Test("RFC 4648 encode and decode vectors", arguments: rfc4648Vectors)
    func rfc4648RoundTrip(vector: (plain: String, padded: String, unpadded: String)) throws {
        let data = Data(vector.plain.utf8)

        #expect(Base32.encode(data, padding: true) == vector.padded)
        #expect(Base32.encode(data, padding: false) == vector.unpadded)
        #expect(try Base32.decode(vector.padded) == data)
        #expect(try Base32.decode(vector.unpadded) == data)
    }

    @Test("Decode is case-insensitive and ignores spaces, hyphens, and padding")
    func lenientFormatting() throws {
        let expected = Data("foobar".utf8)
        #expect(try Base32.decode("mzxw6ytboi======") == expected)
        #expect(try Base32.decode("mzxw-6ytb-oi") == expected)
        #expect(try Base32.decode("  MZXW 6YTB\tOI\n==  ") == expected)
        #expect(try Base32.decode("====") == Data())
    }

    @Test("Decode rejects invalid characters")
    func invalidCharacters() {
        #expect(throws: Base32Error.invalidCharacter("0")) {
            _ = try Base32.decode("MZXW0===")
        }
        #expect(throws: Base32Error.invalidCharacter("1")) {
            _ = try Base32.decode("MZXW1===")
        }
        #expect(throws: Base32Error.invalidCharacter("8")) {
            _ = try Base32.decode("MZXW8===")
        }
        #expect(throws: Base32Error.invalidCharacter("9")) {
            _ = try Base32.decode("MZXW9===")
        }
        #expect(throws: Base32Error.invalidCharacter("!")) {
            _ = try Base32.decode("MZXW!YTB")
        }
        #expect(throws: Base32Error.invalidCharacter("é")) {
            _ = try Base32.decode("MZXWéYTB")
        }
    }

    @Test("Decode rejects invalid unpadded lengths (1, 3, 6 mod 8)")
    func invalidLengths() {
        for invalid in ["A", "AAA", "AAAAAA", "MZXW6YTBA", "MZXW6YTBAAA", "MZXW6YTBAAAAAA"] {
            #expect(throws: Base32Error.invalidLength) {
                _ = try Base32.decode(invalid)
            }
        }
    }

    @Test("Binary round-trip across lengths 0...32")
    func binaryRoundTrip() throws {
        for length in 0...32 {
            let input = Data((0..<length).map { UInt8(($0 * 37 + 13) & 0xFF) })
            let encoded = Base32.encode(input)
            let decoded = try Base32.decode(encoded)
            #expect(decoded == input)
        }
    }
}
