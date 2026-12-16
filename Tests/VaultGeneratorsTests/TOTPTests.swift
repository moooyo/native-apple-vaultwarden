import Foundation
import Testing
@testable import VaultPrimitives

@Suite("TOTP")
struct TOTPTests {
    // RFC 6238 Appendix B test vectors
    struct RFC6238Vector: Sendable {
        let timestamp: TimeInterval
        let algorithm: TOTPAlgorithm
        let expected: String
    }

    static let sha1Secret = Data("12345678901234567890".utf8)
    static let sha256Secret = Data("12345678901234567890123456789012".utf8)
    static let sha512Secret = Data("1234567890123456789012345678901234567890123456789012345678901234".utf8)

    static let rfc6238Vectors: [RFC6238Vector] = [
        RFC6238Vector(timestamp: 59, algorithm: .sha1, expected: "94287082"),
        RFC6238Vector(timestamp: 59, algorithm: .sha256, expected: "46119246"),
        RFC6238Vector(timestamp: 59, algorithm: .sha512, expected: "90693936"),
        RFC6238Vector(timestamp: 1_111_111_109, algorithm: .sha1, expected: "07081804"),
        RFC6238Vector(timestamp: 1_111_111_109, algorithm: .sha256, expected: "68084774"),
        RFC6238Vector(timestamp: 1_111_111_109, algorithm: .sha512, expected: "25091201"),
        RFC6238Vector(timestamp: 1_111_111_111, algorithm: .sha1, expected: "14050471"),
        RFC6238Vector(timestamp: 1_111_111_111, algorithm: .sha256, expected: "67062674"),
        RFC6238Vector(timestamp: 1_111_111_111, algorithm: .sha512, expected: "99943326"),
        RFC6238Vector(timestamp: 1_234_567_890, algorithm: .sha1, expected: "89005924"),
        RFC6238Vector(timestamp: 1_234_567_890, algorithm: .sha256, expected: "91819424"),
        RFC6238Vector(timestamp: 1_234_567_890, algorithm: .sha512, expected: "93441116"),
        RFC6238Vector(timestamp: 2_000_000_000, algorithm: .sha1, expected: "69279037"),
        RFC6238Vector(timestamp: 2_000_000_000, algorithm: .sha256, expected: "90698825"),
        RFC6238Vector(timestamp: 2_000_000_000, algorithm: .sha512, expected: "38618901"),
        RFC6238Vector(timestamp: 20_000_000_000, algorithm: .sha1, expected: "65353130"),
        RFC6238Vector(timestamp: 20_000_000_000, algorithm: .sha256, expected: "77737706"),
        RFC6238Vector(timestamp: 20_000_000_000, algorithm: .sha512, expected: "47863826"),
    ]

    @Test("RFC 6238 SHA1/SHA256/SHA512 test vectors", arguments: rfc6238Vectors)
    func rfc6238TestVectors(vector: RFC6238Vector) {
        let secret: Data
        switch vector.algorithm {
        case .sha1:
            secret = Self.sha1Secret
        case .sha256:
            secret = Self.sha256Secret
        case .sha512:
            secret = Self.sha512Secret
        }

        let config = TOTPConfiguration(
            secret: secret,
            algorithm: vector.algorithm,
            digits: 8,
            period: 30
        )
        let date = Date(timeIntervalSince1970: vector.timestamp)
        #expect(TOTP.code(for: config, at: date) == vector.expected)
    }

    @Test("Steam Guard vectors via steam:// URI and otpauth encoder=steam")
    func steamGuardVectors() throws {
        let steamConfig1 = try TOTP.parse("steam://GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        #expect(steamConfig1.isSteam == true)
        #expect(steamConfig1.digits == 5)
        #expect(steamConfig1.period == 30)
        #expect(steamConfig1.algorithm == .sha1)
        #expect(TOTP.code(for: steamConfig1, at: Date(timeIntervalSince1970: 59)) == "PV9M4")
        #expect(TOTP.code(for: steamConfig1, at: Date(timeIntervalSince1970: 1_234_567_890)) == "VHHQY")

        let steamConfig2 = try TOTP.parse("STEAM://jbsw-y3dp-ehpk-3pxp")
        #expect(TOTP.code(for: steamConfig2, at: Date(timeIntervalSince1970: 1_500_000_000)) == "PXD9Q")

        let otpauthSteam = try TOTP.parse("otpauth://totp/Steam:player?secret=JBSWY3DPEHPK3PXP&encoder=steam")
        #expect(otpauthSteam.isSteam == true)
        #expect(otpauthSteam.digits == 5)
        #expect(otpauthSteam.issuer == "Steam")
        #expect(otpauthSteam.accountName == "player")
        #expect(TOTP.code(for: otpauthSteam, at: Date(timeIntervalSince1970: 1_500_000_000)) == "PXD9Q")
    }

    @Test("Parses raw Base32 secret and full otpauth://totp URI")
    func parsingFormats() throws {
        let raw = try TOTP.parse("gezd-gnbv gy3t-qojq gezd-gnbv gy3t-qojq")
        #expect(raw.secret == Self.sha1Secret)
        #expect(raw.algorithm == .sha1)
        #expect(raw.digits == 6)
        #expect(raw.period == 30)
        #expect(raw.isSteam == false)

        let uri = "otpauth://totp/Acme%20Corp:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Acme&algorithm=SHA256&digits=8&period=60"
        let parsed = try TOTP.parse(uri)
        #expect(parsed.secret == Self.sha1Secret)
        #expect(parsed.algorithm == .sha256)
        #expect(parsed.digits == 8)
        #expect(parsed.period == 60)
        #expect(parsed.isSteam == false)
        #expect(parsed.issuer == "Acme")
        #expect(parsed.accountName == "alice@example.com")
    }

    @Test("Parse-time validation rejects invalid URIs, digits, periods, and algorithms")
    func parseValidationErrors() {
        #expect(throws: TOTPError.emptyInput) {
            _ = try TOTP.parse("   ")
        }
        #expect(throws: TOTPError.unsupportedScheme("otpauth://unknown")) {
            _ = try TOTP.parse("otpauth://unknown/Test?secret=JBSWY3DPEHPK3PXP")
        }
        #expect(throws: TOTPError.unsupportedScheme("otpauth://hotp")) {
            _ = try TOTP.parse("otpauth://hotp/Example:bob?secret=JBSWY3DPEHPK3PXP&counter=42")
        }
        #expect(throws: TOTPError.unsupportedScheme("https")) {
            _ = try TOTP.parse("https://example.com")
        }
        #expect(throws: TOTPError.missingSecret) {
            _ = try TOTP.parse("otpauth://totp/Test?issuer=Acme")
        }
        #expect(throws: TOTPError.missingSecret) {
            _ = try TOTP.parse("steam://")
        }
        #expect(throws: TOTPError.emptySecret) {
            _ = try TOTP.parse("====")
        }
        #expect(throws: TOTPError.invalidSecret) {
            _ = try TOTP.parse("otpauth://totp/Test?secret=INVALID0189")
        }
        #expect(throws: TOTPError.unsupportedAlgorithm("MD5")) {
            _ = try TOTP.parse("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&algorithm=MD5")
        }
        #expect(throws: TOTPError.invalidDigits(0)) {
            _ = try TOTP.parse("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&digits=0")
        }
        #expect(throws: TOTPError.invalidDigits(10)) {
            _ = try TOTP.parse("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&digits=10")
        }
        #expect(throws: TOTPError.invalidParameter("digits")) {
            _ = try TOTP.parse("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&digits=abc")
        }
        #expect(throws: TOTPError.invalidPeriod(0)) {
            _ = try TOTP.parse("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&period=0")
        }
        #expect(throws: TOTPError.invalidPeriod(-30)) {
            _ = try TOTP.parse("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&period=-30")
        }
        #expect(throws: TOTPError.invalidParameter("period")) {
            _ = try TOTP.parse("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&period=nope")
        }
    }

    @Test("Total-by-construction clamping in code(for:at:) and secondsRemaining(for:at:)")
    func totalByConstructionClamping() {
        let zeroConfig = TOTPConfiguration(secret: Self.sha1Secret, digits: 0, period: 0)
        let codeZero = TOTP.code(for: zeroConfig, at: Date(timeIntervalSince1970: 59))
        #expect(codeZero.count == 1)
        #expect(TOTP.secondsRemaining(for: zeroConfig, at: Date(timeIntervalSince1970: 59)) == 1)

        let negativeConfig = TOTPConfiguration(secret: Self.sha1Secret, digits: -10, period: -30)
        let codeNegative = TOTP.code(for: negativeConfig, at: Date(timeIntervalSince1970: -100))
        #expect(codeNegative.count == 1)
        #expect(TOTP.secondsRemaining(for: negativeConfig, at: Date(timeIntervalSince1970: -100)) == 1)

        let hugeDigitsConfig = TOTPConfiguration(secret: Self.sha1Secret, digits: 99, period: 30)
        let codeHuge = TOTP.code(for: hugeDigitsConfig, at: Date(timeIntervalSince1970: 59))
        #expect(codeHuge.count == 9)

        let standard = TOTPConfiguration(secret: Self.sha1Secret, digits: 6, period: 30)
        #expect(TOTP.secondsRemaining(for: standard, at: Date(timeIntervalSince1970: 0)) == 30)
        #expect(TOTP.secondsRemaining(for: standard, at: Date(timeIntervalSince1970: 1)) == 29)
        #expect(TOTP.secondsRemaining(for: standard, at: Date(timeIntervalSince1970: 29.9)) == 1)
        #expect(TOTP.secondsRemaining(for: standard, at: Date(timeIntervalSince1970: 30)) == 30)
        #expect(TOTP.secondsRemaining(for: standard, at: .distantPast) >= 1)
        #expect(TOTP.secondsRemaining(for: standard, at: .distantFuture) >= 1)

        let maxPeriodConfig = TOTPConfiguration(secret: Self.sha1Secret, digits: 6, period: Int.max)
        #expect(TOTP.secondsRemaining(for: maxPeriodConfig, at: Date(timeIntervalSince1970: -0.5)) == 1)
        #expect(TOTP.secondsRemaining(for: maxPeriodConfig, at: Date(timeIntervalSince1970: 0)) == Int.max)
    }

    @Test("Byte-level isValidConfiguration(utf8Bytes:) matches TOTP.parse across otpauth://, steam://, raw Base32, and invalid inputs")
    func byteLevelIsValidConfigurationMatchesParse() {
        let cases: [String] = [
            // Valid raw Base32
            "JBSWY3DPEHPK3PXP",
            "  gezd-gnbv gy3t-qojq gezd-gnbv gy3t-qojq \n",
            "MY======",
            "MY",
            // Valid steam://
            "steam://GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
            "STEAM://jbsw-y3dp-ehpk-3pxp/",
            "  steam://  JBSWY3DPEHPK3PXP///  ",
            // Valid otpauth://
            "otpauth://totp/Acme%20Corp:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Acme&algorithm=SHA256&digits=8&period=60",
            "otpauth://totp/Steam:player?secret=JBSWY3DPEHPK3PXP&encoder=steam",
            "otpauth://hotp/Example:bob?secret=JBSWY3DPEHPK3PXP&counter=42&algorithm=SHA-512&digits=7",
            "OTPAUTH://TOTP/Test?SECRET=JBSWY3DPEHPK3PXP%3D%3D&ALGORITHM=sha-1&DIGITS=6&PERIOD=30",
            "otpauth://totp/Test?secret=INVALID0189&secret=JBSWY3DPEHPK3PXP",
            // Invalid inputs
            "",
            "   \t\r\n  ",
            "====",
            "A",
            "INVALID0189",
            "https://example.com",
            "steam://",
            "steam://///",
            "steam://INVALID0189",
            "otpauth://unknown/Test?secret=JBSWY3DPEHPK3PXP",
            "otpauth://totp/Test?issuer=Acme",
            "otpauth://totp/Test?secret=",
            "otpauth://totp/Test?secret====",
            "otpauth://totp/Test?secret=INVALID0189",
            "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
            "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&digits=0",
            "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&digits=10",
            "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&digits=abc",
            "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&period=0",
            "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&period=-30",
            "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&period=nope",
            "otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP&counter=-1",
            "otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP&counter=abc",
            "otpauth://totp/Test",
        ]

        for input in cases {
            let parseSucceeded = (try? TOTP.parse(input)) != nil
            let byteValid = Data(input.utf8).withUnsafeBytes { raw in
                TOTP.isValidConfiguration(utf8Bytes: raw)
            }
            #expect(byteValid == parseSucceeded, "Mismatch for input: \(input)")
        }

        // Empty raw buffer pointer must return false.
        let emptyResult = Data().withUnsafeBytes { TOTP.isValidConfiguration(utf8Bytes: $0) }
        #expect(emptyResult == false)
    }
}
