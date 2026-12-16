import CryptoKit
import Foundation

/// WebAuthn Level 3 authenticator data (`authData`) builder and parser.
///
/// Binary layout (WebAuthn Level 3 Section 6.1):
/// `rpIdHash (32B) || flags (1B) || signCount (4B BE) [|| attestedCredentialData] [|| extensions]`
public struct AuthenticatorData: Sendable, Equatable {
    /// WebAuthn Level 3 authenticator data flags (byte offset 32).
    public struct Flags: OptionSet, Sendable, Equatable, Hashable {
        public let rawValue: UInt8

        public init(rawValue: UInt8) {
            self.rawValue = rawValue
        }

        /// UP (bit 0, `0x01`) — User Present.
        public static let userPresent = Flags(rawValue: 0x01)
        /// UV (bit 2, `0x04`) — User Verified.
        public static let userVerified = Flags(rawValue: 0x04)
        /// BE (bit 3, `0x08`) — Backup Eligibility (WebAuthn Level 3).
        public static let backupEligible = Flags(rawValue: 0x08)
        /// BS (bit 4, `0x10`) — Backup State (WebAuthn Level 3).
        public static let backupState = Flags(rawValue: 0x10)
        /// AT (bit 6, `0x40`) — Attested credential data included.
        public static let attestedCredentialData = Flags(rawValue: 0x40)
        /// ED (bit 7, `0x80`) — Extension data included.
        public static let extensionDataIncluded = Flags(rawValue: 0x80)
    }

    /// Attested credential data embedded during registration when the `AT` flag is set.
    ///
    /// Binary layout (WebAuthn Level 3 Section 6.5.1):
    /// `aaguid (16B) || credentialIdLength (2B BE) || credentialId || cosePublicKey (CBOR)`
    public struct AttestedCredentialData: Sendable, Equatable {
        /// 16-byte Authenticator Attestation GUID.
        public let aaguid: Data
        /// Credential identifier (1 ... 65,535 bytes).
        public let credentialId: Data
        /// Public key encoded as a COSE_Key map.
        public let cosePublicKey: COSEKey

        public init(aaguid: Data, credentialId: Data, cosePublicKey: COSEKey) throws {
            guard aaguid.count == 16 else {
                throw Fido2Error.invalidAAGUIDLength(aaguid.count)
            }
            guard !credentialId.isEmpty, credentialId.count <= Int(UInt16.max) else {
                throw Fido2Error.invalidCredentialIDLength(credentialId.count)
            }
            _ = try cosePublicKey.cbor()
            self.aaguid = aaguid
            self.credentialId = credentialId
            self.cosePublicKey = cosePublicKey
        }

        /// Encodes this attested credential data into its WebAuthn binary wire format.
        public func encoded() throws -> Data {
            guard aaguid.count == 16 else {
                throw Fido2Error.invalidAAGUIDLength(aaguid.count)
            }
            guard let credIdLength = UInt16(exactly: credentialId.count), credIdLength > 0 else {
                throw Fido2Error.invalidCredentialIDLength(credentialId.count)
            }
            let encodedKey = try cosePublicKey.encoded()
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

    /// SHA-256 hash of the Relying Party ID (32 bytes).
    public let rpIdHash: Data
    /// Authenticator data flags byte.
    public let flags: Flags
    /// Signature counter (32-bit unsigned big-endian integer).
    public let signCount: UInt32
    /// Optional attested credential data (present iff `.attestedCredentialData` is set).
    public let attestedCredentialData: AttestedCredentialData?
    /// Optional CBOR extension map (present iff `.extensionDataIncluded` is set).
    public let extensions: [CBOR: CBOR]?

    /// Computes the 32-byte SHA-256 hash of `rpId`.
    public static func rpIdHash(for rpId: String) throws -> Data {
        guard !rpId.isEmpty else {
            throw Fido2Error.invalidRelyingPartyID
        }
        return Data(SHA256.hash(data: Data(rpId.utf8)))
    }

    /// Creates authenticator data by hashing `rpId` with SHA-256.
    ///
    /// Automatically sets `.attestedCredentialData` when `attestedCredentialData != nil`
    /// and `.extensionDataIncluded` when `extensions != nil`.
    public init(
        rpId: String,
        flags: Flags,
        signCount: UInt32 = 0,
        attestedCredentialData: AttestedCredentialData? = nil,
        extensions: [CBOR: CBOR]? = nil
    ) throws {
        let hash = try Self.rpIdHash(for: rpId)
        try self.init(
            rpIdHash: hash,
            flags: flags,
            signCount: signCount,
            attestedCredentialData: attestedCredentialData,
            extensions: extensions
        )
    }

    /// Creates authenticator data from a precomputed 32-byte `rpIdHash`.
    ///
    /// Automatically sets `.attestedCredentialData` when `attestedCredentialData != nil`
    /// and `.extensionDataIncluded` when `extensions != nil`.
    public init(
        rpIdHash: Data,
        flags: Flags,
        signCount: UInt32 = 0,
        attestedCredentialData: AttestedCredentialData? = nil,
        extensions: [CBOR: CBOR]? = nil
    ) throws {
        guard rpIdHash.count == 32 else {
            throw Fido2Error.invalidAuthenticatorData
        }

        var effectiveFlags = flags
        if attestedCredentialData != nil {
            effectiveFlags.insert(.attestedCredentialData)
        } else if effectiveFlags.contains(.attestedCredentialData) {
            throw Fido2Error.invalidAuthenticatorData
        }

        if let extensions {
            guard !extensions.isEmpty else {
                throw Fido2Error.invalidExtensions
            }
            effectiveFlags.insert(.extensionDataIncluded)
        } else if effectiveFlags.contains(.extensionDataIncluded) {
            throw Fido2Error.invalidAuthenticatorData
        }

        // WebAuthn Level 3 Section 6.1: BS MUST NOT be set when BE is not set.
        if effectiveFlags.contains(.backupState) && !effectiveFlags.contains(.backupEligible) {
            throw Fido2Error.invalidFlags
        }

        self.rpIdHash = rpIdHash
        self.flags = effectiveFlags
        self.signCount = signCount
        self.attestedCredentialData = attestedCredentialData
        self.extensions = extensions
    }

    /// Encodes this authenticator data into its WebAuthn binary wire format.
    public func encoded() throws -> Data {
        var output = Data()
        output.reserveCapacity(37)
        output.append(rpIdHash)
        output.append(flags.rawValue)
        var bigEndianCount = signCount.bigEndian
        withUnsafeBytes(of: &bigEndianCount) { output.append(contentsOf: $0) }
        if let attestedCredentialData {
            output.append(try attestedCredentialData.encoded())
        }
        if let extensions {
            output.append(CBOR.map(extensions).encoded())
        }
        return output
    }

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

        var extensions: [CBOR: CBOR]?
        if flags.contains(.extensionDataIncluded) {
            guard offset < count else {
                throw Fido2Error.invalidAuthenticatorData
            }
            let (extCBOR, consumed) = try CBOR.decodePrefix(data[(start + offset)...], strictCanonical: strictCanonical)
            guard case .map(let extMap) = extCBOR, !extMap.isEmpty else {
                throw Fido2Error.invalidExtensions
            }
            offset += consumed
            extensions = extMap
        }

        guard offset == count else {
            throw Fido2Error.invalidAuthenticatorData
        }

        return try AuthenticatorData(
            rpIdHash: rpIdHash,
            flags: flags,
            signCount: signCount,
            attestedCredentialData: attested,
            extensions: extensions
        )
    }
}
