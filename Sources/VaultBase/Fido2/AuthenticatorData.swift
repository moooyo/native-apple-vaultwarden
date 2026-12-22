import CryptoKit
import Foundation

/// WebAuthn Level 3 authenticator data (`authData`) builder.
/// Binary layout: `rpIdHash (32B) || flags (1B) || signCount (4B BE) [|| attestedCredentialData]`
public struct AuthenticatorData: Sendable, Equatable {
    public struct Flags: OptionSet, Sendable, Equatable, Hashable {
        public let rawValue: UInt8
        public init(rawValue: UInt8) { self.rawValue = rawValue }

        public static let userPresent = Flags(rawValue: 0x01)
        public static let userVerified = Flags(rawValue: 0x04)
        public static let backupEligible = Flags(rawValue: 0x08)
        public static let backupState = Flags(rawValue: 0x10)
        public static let attestedCredentialData = Flags(rawValue: 0x40)
        public static let extensionDataIncluded = Flags(rawValue: 0x80)
        /// Reserved WebAuthn flags bits (RFU1 = 0x02, RFU2 = 0x20) that MUST remain zero.
        internal static let reservedBitsMask: UInt8 = 0x22
    }

    public struct AttestedCredentialData: Sendable, Equatable {
        public let aaguid: Data
        public let credentialId: Data
        public let cosePublicKey: COSEKey

        public init(aaguid: Data, credentialId: Data, cosePublicKey: COSEKey) throws {
            guard aaguid.count == 16 else { throw Fido2Error.invalidAAGUIDLength(aaguid.count) }
            guard !credentialId.isEmpty, credentialId.count <= Int(UInt16.max) else {
                throw Fido2Error.invalidCredentialIDLength(credentialId.count)
            }
            _ = try cosePublicKey.cbor()
            self.aaguid = aaguid
            self.credentialId = credentialId
            self.cosePublicKey = cosePublicKey
        }

        internal init(validatedAAGUID aaguid: Data, credentialId: Data, cosePublicKey: COSEKey) {
            self.aaguid = aaguid
            self.credentialId = credentialId
            self.cosePublicKey = cosePublicKey
        }

        public func encoded() throws -> Data {
            let encodedKey = try cosePublicKey.encoded()
            return encoded(preencodedCOSEKey: encodedKey)
        }

        internal func encoded(preencodedCOSEKey encodedKey: Data) -> Data {
            let credIdLength = UInt16(credentialId.count)
            var output = Data()
            output.reserveCapacity(16 + 2 + credentialId.count + encodedKey.count)
            output.append(aaguid)
            var bigEndianLength = credIdLength.bigEndian
            withUnsafeBytes(of: &bigEndianLength) { output.append(contentsOf: $0) }
            output.append(credentialId)
            output.append(encodedKey)
            return output
        }
    }

    public let rpIdHash: Data
    public let flags: Flags
    public let signCount: UInt32
    public let attestedCredentialData: AttestedCredentialData?

    public static func rpIdHash(for rpId: String) throws -> Data {
        guard let normalized = DomainNormalizer.normalizeRPID(rpId) else {
            throw Fido2Error.invalidRelyingPartyID
        }
        return Data(SHA256.hash(data: Data(normalized.utf8)))
    }

    public init(
        rpId: String,
        flags: Flags,
        signCount: UInt32 = 0,
        attestedCredentialData: AttestedCredentialData? = nil
    ) throws {
        try self.init(
            rpIdHash: try Self.rpIdHash(for: rpId),
            flags: flags,
            signCount: signCount,
            attestedCredentialData: attestedCredentialData
        )
    }

    public init(
        rpIdHash: Data,
        flags: Flags,
        signCount: UInt32 = 0,
        attestedCredentialData: AttestedCredentialData? = nil
    ) throws {
        guard rpIdHash.count == 32 else { throw Fido2Error.invalidAuthenticatorData }
        guard (flags.rawValue & Flags.reservedBitsMask) == 0 else {
            throw Fido2Error.invalidFlags
        }

        var effectiveFlags = flags
        if attestedCredentialData != nil {
            effectiveFlags.insert(.attestedCredentialData)
        } else if effectiveFlags.contains(.attestedCredentialData) {
            throw Fido2Error.invalidAuthenticatorData
        }
        if effectiveFlags.contains(.extensionDataIncluded) {
            throw Fido2Error.invalidAuthenticatorData
        }
        if effectiveFlags.contains(.backupState) && !effectiveFlags.contains(.backupEligible) {
            throw Fido2Error.invalidFlags
        }

        self.rpIdHash = rpIdHash
        self.flags = effectiveFlags
        self.signCount = signCount
        self.attestedCredentialData = attestedCredentialData
    }

    public func encoded() throws -> Data {
        let attestedBytes = try attestedCredentialData?.encoded()
        return encoded(attestedBytes: attestedBytes)
    }

    internal func encoded(preencodedCOSEKey: Data) -> Data {
        let attestedBytes = attestedCredentialData?.encoded(preencodedCOSEKey: preencodedCOSEKey)
        return encoded(attestedBytes: attestedBytes)
    }

    private func encoded(attestedBytes: Data?) -> Data {
        var output = Data()
        output.reserveCapacity(37 + (attestedBytes?.count ?? 0))
        output.append(rpIdHash)
        output.append(flags.rawValue)
        var bigEndianCount = signCount.bigEndian
        withUnsafeBytes(of: &bigEndianCount) { output.append(contentsOf: $0) }
        if let attestedBytes {
            output.append(attestedBytes)
        }
        return output
    }
}
