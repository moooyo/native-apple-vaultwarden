import CryptoKit
import Foundation
import VaultBase

// Test-only FIDO2/WebAuthn decoding and signature verification helpers.
// Production OpenVault only acts as a software authenticator (encoding + signing);
// parsing attestation objects, authenticator data, and verifying COSE signatures
// exists solely to verify our encoder/signer outputs in unit tests.

enum TestCBORDecodeError: Error, Sendable, Equatable {
    case unexpectedEndOfInput
    case unsupportedAdditionalInfo(UInt8)
    case unsupportedMajorType(UInt8)
    case invalidUTF8
    case duplicateMapKey
    case nonCanonicalEncoding
    case trailingBytes
    case depthLimitExceeded
    case integerOverflow
}

extension CBOR {
    var intValue: Int? {
        switch self {
        case .unsigned(let value): return Int(exactly: value)
        case .negative(let value):
            guard let signed = Int(exactly: value) else { return nil }
            return ~signed
        default: return nil
        }
    }

    var uint64Value: UInt64? {
        guard case .unsigned(let value) = self else { return nil }
        return value
    }

    var bytesValue: Data? {
        guard case .bytes(let data) = self else { return nil }
        return data
    }

    var boolValue: Bool? {
        guard case .bool(let value) = self else { return nil }
        return value
    }

    var arrayValue: [CBOR]? {
        guard case .array(let elements) = self else { return nil }
        return elements
    }

    var mapValue: [CBOR: CBOR]? {
        guard case .map(let entries) = self else { return nil }
        return entries
    }

    subscript(_ key: CBOR) -> CBOR? {
        guard case .map(let entries) = self else { return nil }
        return entries[key]
    }

    subscript(_ key: String) -> CBOR? {
        self[.text(key)]
    }

    subscript(_ key: Int) -> CBOR? {
        self[.int(key)]
    }

    /// Decodes a single complete CBOR value from `data`.
    public static func decode(_ data: Data, strictCanonical: Bool = false) throws -> CBOR {
        let (value, bytesRead) = try decodePrefix(data, strictCanonical: strictCanonical)
        guard bytesRead == data.count else {
            throw TestCBORDecodeError.trailingBytes
        }
        return value
    }

    /// Decodes a single CBOR value from the start of `data` and returns both
    /// the decoded value and the number of bytes consumed.
    public static func decodePrefix(
        _ data: Data,
        strictCanonical: Bool = false
    ) throws -> (value: CBOR, bytesRead: Int) {
        var decoder = TestCBORDecoder(bytes: Array(data), strictCanonical: strictCanonical)
        let value = try decoder.decodeItem(depth: 0)
        return (value, decoder.offset)
    }
}

private struct TestCBORDecoder {
    static let maxDepth = 64

    let bytes: [UInt8]
    let strictCanonical: Bool
    var offset: Int = 0

    var remaining: Int {
        bytes.count - offset
    }

    mutating func decodeItem(depth: Int) throws -> CBOR {
        guard depth <= Self.maxDepth else {
            throw TestCBORDecodeError.depthLimitExceeded
        }
        let initialByte = try readByte()
        let majorType = initialByte >> 5
        let additionalInfo = initialByte & 0x1F

        switch majorType {
        case 0:
            let value = try readArgument(additionalInfo: additionalInfo)
            return .unsigned(value)

        case 1:
            let value = try readArgument(additionalInfo: additionalInfo)
            return .negative(value)

        case 2:
            let length = try readLength(additionalInfo: additionalInfo)
            let slice = try readSlice(count: length)
            return .bytes(Data(slice))

        case 3:
            let length = try readLength(additionalInfo: additionalInfo)
            let slice = try readSlice(count: length)
            guard let string = String(validating: slice, as: UTF8.self) else {
                throw TestCBORDecodeError.invalidUTF8
            }
            return .text(string)

        case 4:
            let count = try readLength(additionalInfo: additionalInfo)
            guard count <= remaining else {
                throw TestCBORDecodeError.unexpectedEndOfInput
            }
            var elements: [CBOR] = []
            elements.reserveCapacity(count)
            for _ in 0..<count {
                elements.append(try decodeItem(depth: depth + 1))
            }
            return .array(elements)

        case 5:
            let count = try readLength(additionalInfo: additionalInfo)
            guard count <= remaining / 2 else {
                throw TestCBORDecodeError.unexpectedEndOfInput
            }
            var entries: [CBOR: CBOR] = Dictionary(minimumCapacity: count)
            var previousKeyBytes: ArraySlice<UInt8>?
            for _ in 0..<count {
                let keyStart = offset
                let key = try decodeItem(depth: depth + 1)
                let keyBytes = bytes[keyStart..<offset]

                if let previous = previousKeyBytes {
                    if previous.elementsEqual(keyBytes) {
                        throw TestCBORDecodeError.duplicateMapKey
                    }
                    if strictCanonical && !previous.lexicographicallyPrecedes(keyBytes) {
                        throw TestCBORDecodeError.nonCanonicalEncoding
                    }
                }
                previousKeyBytes = keyBytes

                guard entries[key] == nil else {
                    throw TestCBORDecodeError.duplicateMapKey
                }
                let value = try decodeItem(depth: depth + 1)
                entries[key] = value
            }
            return .map(entries)

        case 7:
            switch additionalInfo {
            case 20:
                return .bool(false)
            case 21:
                return .bool(true)
            default:
                throw TestCBORDecodeError.unsupportedAdditionalInfo(additionalInfo)
            }

        default:
            throw TestCBORDecodeError.unsupportedMajorType(majorType)
        }
    }

    private mutating func readByte() throws -> UInt8 {
        guard offset < bytes.count else {
            throw TestCBORDecodeError.unexpectedEndOfInput
        }
        let byte = bytes[offset]
        offset += 1
        return byte
    }

    private mutating func readSlice(count: Int) throws -> ArraySlice<UInt8> {
        guard count >= 0, count <= remaining else {
            throw TestCBORDecodeError.unexpectedEndOfInput
        }
        let end = offset + count
        let slice = bytes[offset..<end]
        offset = end
        return slice
    }

    private mutating func readLength(additionalInfo: UInt8) throws -> Int {
        let arg = try readArgument(additionalInfo: additionalInfo)
        guard let length = Int(exactly: arg) else {
            throw TestCBORDecodeError.integerOverflow
        }
        return length
    }

    private mutating func readArgument(additionalInfo: UInt8) throws -> UInt64 {
        switch additionalInfo {
        case 0..<24:
            return UInt64(additionalInfo)

        case 24:
            let value = UInt64(try readByte())
            if strictCanonical && value < 24 {
                throw TestCBORDecodeError.nonCanonicalEncoding
            }
            return value

        case 25:
            let slice = try readSlice(count: 2)
            var value: UInt64 = 0
            for byte in slice {
                value = (value << 8) | UInt64(byte)
            }
            if strictCanonical && value <= UInt64(UInt8.max) {
                throw TestCBORDecodeError.nonCanonicalEncoding
            }
            return value

        case 26:
            let slice = try readSlice(count: 4)
            var value: UInt64 = 0
            for byte in slice {
                value = (value << 8) | UInt64(byte)
            }
            if strictCanonical && value <= UInt64(UInt16.max) {
                throw TestCBORDecodeError.nonCanonicalEncoding
            }
            return value

        case 27:
            let slice = try readSlice(count: 8)
            var value: UInt64 = 0
            for byte in slice {
                value = (value << 8) | UInt64(byte)
            }
            if strictCanonical && value <= UInt64(UInt32.max) {
                throw TestCBORDecodeError.nonCanonicalEncoding
            }
            return value

        default:
            throw TestCBORDecodeError.unsupportedAdditionalInfo(additionalInfo)
        }
    }
}

extension COSEKey {
    public init(cbor: CBOR) throws {
        guard let map = cbor.mapValue,
              let kty = map[.int(1)]?.intValue,
              let alg = map[.int(3)]?.intValue
        else {
            throw Fido2Error.invalidKey
        }

        switch (kty, alg) {
        case (2, COSEAlgorithm.es256.rawValue):
            guard map[.int(-1)]?.intValue == 1,
                  let x = map[.int(-2)]?.bytesValue,
                  let y = map[.int(-3)]?.bytesValue,
                  x.count == 32,
                  y.count == 32
            else {
                throw Fido2Error.invalidKey
            }
            do {
                _ = try P256.Signing.PublicKey(rawRepresentation: x + y)
            } catch {
                throw Fido2Error.invalidKey
            }
            self = .es256(x: x, y: y)

        case (1, COSEAlgorithm.edDSA.rawValue):
            guard map[.int(-1)]?.intValue == 6,
                  let x = map[.int(-2)]?.bytesValue,
                  x.count == 32
            else {
                throw Fido2Error.invalidKey
            }
            do {
                _ = try Curve25519.Signing.PublicKey(rawRepresentation: x)
            } catch {
                throw Fido2Error.invalidKey
            }
            self = .edDSA(x: x)

        default:
            throw Fido2Error.invalidKey
        }
    }

    public static func decode(_ data: Data, strictCanonical: Bool = false) throws -> COSEKey {
        let cbor = try CBOR.decode(data, strictCanonical: strictCanonical)
        return try COSEKey(cbor: cbor)
    }

    public func verify(signature: Data, for payload: Data) throws -> Bool {
        switch self {
        case .es256(let x, let y):
            guard x.count == 32, y.count == 32 else {
                throw Fido2Error.invalidKey
            }
            let publicKey: P256.Signing.PublicKey
            do {
                publicKey = try P256.Signing.PublicKey(rawRepresentation: x + y)
            } catch {
                throw Fido2Error.invalidKey
            }
            guard let ecdsaSignature = try? P256.Signing.ECDSASignature(derRepresentation: signature) else {
                return false
            }
            return publicKey.isValidSignature(ecdsaSignature, for: payload)

        case .edDSA(let x):
            guard x.count == 32 else {
                throw Fido2Error.invalidKey
            }
            let publicKey: Curve25519.Signing.PublicKey
            do {
                publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: x)
            } catch {
                throw Fido2Error.invalidKey
            }
            return publicKey.isValidSignature(signature, for: payload)
        }
    }
}

extension CredentialKey {
    public func verify(signature: Data, for payload: Data) throws -> Bool {
        try cosePublicKey.verify(signature: signature, for: payload)
    }
}

extension AuthenticatorData {
    /// Parses raw WebAuthn `authenticatorData` bytes back into a structured `AuthenticatorData`.
    public static func parse(_ data: Data, strictCanonical: Bool = false) throws -> AuthenticatorData {
        let count = data.count
        guard count >= 37 else {
            throw Fido2Error.invalidAuthenticatorData
        }

        let start = data.startIndex
        let rpIdHash = Data(data[start..<(start + 32)])
        let flags = Flags(rawValue: data[start + 32])
        if flags.contains(.backupState) && !flags.contains(.backupEligible) {
            throw Fido2Error.invalidFlags
        }

        let signCount: UInt32 =
            (UInt32(data[start + 33]) << 24) |
            (UInt32(data[start + 34]) << 16) |
            (UInt32(data[start + 35]) << 8) |
            UInt32(data[start + 36])

        var offset = 37
        var attested: AttestedCredentialData?
        if flags.contains(.attestedCredentialData) {
            guard count - offset >= 18 else {
                throw Fido2Error.invalidAuthenticatorData
            }
            let aaguid = Data(data[(start + offset)..<(start + offset + 16)])
            offset += 16
            let credIdLength = Int((UInt16(data[start + offset]) << 8) | UInt16(data[start + offset + 1]))
            offset += 2
            guard credIdLength > 0, credIdLength <= count - offset else {
                throw Fido2Error.invalidAuthenticatorData
            }
            let credentialId = Data(data[(start + offset)..<(start + offset + credIdLength)])
            offset += credIdLength

            let (coseCBOR, consumed) = try CBOR.decodePrefix(data[(start + offset)...], strictCanonical: strictCanonical)
            let coseKey = try COSEKey(cbor: coseCBOR)
            offset += consumed

            attested = try AttestedCredentialData(
                aaguid: aaguid,
                credentialId: credentialId,
                cosePublicKey: coseKey
            )
        }

        if flags.contains(.extensionDataIncluded) {
            guard offset < count else {
                throw Fido2Error.invalidAuthenticatorData
            }
            let (extCBOR, consumed) = try CBOR.decodePrefix(data[(start + offset)...], strictCanonical: strictCanonical)
            guard case .map(let extMap) = extCBOR, !extMap.isEmpty else {
                throw Fido2Error.invalidAuthenticatorData
            }
            offset += consumed
        }

        guard offset == count else {
            throw Fido2Error.invalidAuthenticatorData
        }

        return try AuthenticatorData(
            rpIdHash: rpIdHash,
            flags: flags,
            signCount: signCount,
            attestedCredentialData: attested
        )
    }
}
