#if os(macOS)
import CryptoKit
import Foundation
import Security

/// Per-connection OpenSSH `session-bind@openssh.com` verification state.
///
/// Tracks the verified remote host key fingerprint and forwarding flag so SSH approval
/// caches can scope authorizations by `(key, host)` — matching official Bitwarden Desktop.
public struct SSHSessionBindState: Sendable, Equatable {
    public static let extensionName = "session-bind@openssh.com"

    public private(set) var isForwarding: Bool = false
    public private(set) var hostFingerprint: String?

    public init() {}

    /// Authorization cache scope aligned with Bitwarden's `authorizedHostsCacheKey`:
    /// - `"local:<SHA256:...>"` for direct SSH connections to a verified host
    /// - `"forwarded:<SHA256:...>"` for agent-forwarded (`ssh -A`) connections
    /// - `"local"` for hostless local signing (e.g. `SSHSIG` git commit signing)
    public var authorizationScopeKey: String {
        let prefix = isForwarding ? "forwarded" : "local"
        if let hostFingerprint, !hostFingerprint.isEmpty {
            return "\(prefix):\(hostFingerprint)"
        }
        return "local"
    }

    /// Parses and cryptographically verifies a `session-bind@openssh.com` extension payload.
    /// Returns `true` on success; on any parse or signature failure the state is left unchanged.
    public mutating func apply(payload: Data) -> Bool {
        var reader = SSHWireReader(data: payload)
        guard let hostKeyBlob = try? reader.readLengthPrefixedData(maxLength: 16_384),
              let sessionID = try? reader.readLengthPrefixedData(maxLength: 1024),
              let signatureOuter = try? reader.readLengthPrefixedData(maxLength: 4096),
              let forwardingByte = try? reader.readByte(),
              reader.isAtEnd else {
            return false
        }

        var sigReader = SSHWireReader(data: signatureOuter)
        guard let sigAlg = try? sigReader.readString(maxLength: 128),
              let rawSig = try? sigReader.readLengthPrefixedData(maxLength: 4096),
              sigReader.isAtEnd else {
            return false
        }

        guard Self.verifyHostSignature(
            hostKeyBlob: hostKeyBlob,
            signatureAlgorithm: sigAlg,
            sessionID: sessionID,
            rawSignature: rawSig
        ) else {
            return false
        }

        if forwardingByte != 0 {
            // Subsequent session-bind messages on a forwarded connection can never clear forwarding.
            isForwarding = true
        }
        hostFingerprint = SSHPublicKey.sha256Fingerprint(for: hostKeyBlob)
        return true
    }

    // MARK: - Host Key Signature Verification

    private static func verifyHostSignature(
        hostKeyBlob: Data,
        signatureAlgorithm: String,
        sessionID: Data,
        rawSignature: Data
    ) -> Bool {
        var keyReader = SSHWireReader(data: hostKeyBlob)
        guard let keyType = try? keyReader.readString(maxLength: 128) else { return false }

        switch keyType {
        case "ssh-ed25519":
            guard signatureAlgorithm == "ssh-ed25519",
                  let rawPub = try? keyReader.readLengthPrefixedData(maxLength: 64),
                  keyReader.isAtEnd,
                  let pubKey = try? Curve25519.Signing.PublicKey(rawRepresentation: rawPub) else {
                return false
            }
            return pubKey.isValidSignature(rawSignature, for: sessionID)

        case "ecdsa-sha2-nistp256":
            return verifyECDSA(
                keyReader: &keyReader,
                expectedCurve: "nistp256",
                expectedAlgorithm: "ecdsa-sha2-nistp256",
                signatureAlgorithm: signatureAlgorithm,
                coordinateSize: 32,
                sessionID: sessionID,
                rawSignature: rawSignature
            ) { point, rawRS, msg in
                guard let pub = try? P256.Signing.PublicKey(x963Representation: point),
                      let sig = try? P256.Signing.ECDSASignature(rawRepresentation: rawRS) else { return false }
                return pub.isValidSignature(sig, for: msg)
            }

        case "ecdsa-sha2-nistp384":
            return verifyECDSA(
                keyReader: &keyReader,
                expectedCurve: "nistp384",
                expectedAlgorithm: "ecdsa-sha2-nistp384",
                signatureAlgorithm: signatureAlgorithm,
                coordinateSize: 48,
                sessionID: sessionID,
                rawSignature: rawSignature
            ) { point, rawRS, msg in
                guard let pub = try? P384.Signing.PublicKey(x963Representation: point),
                      let sig = try? P384.Signing.ECDSASignature(rawRepresentation: rawRS) else { return false }
                return pub.isValidSignature(sig, for: msg)
            }

        case "ecdsa-sha2-nistp521":
            return verifyECDSA(
                keyReader: &keyReader,
                expectedCurve: "nistp521",
                expectedAlgorithm: "ecdsa-sha2-nistp521",
                signatureAlgorithm: signatureAlgorithm,
                coordinateSize: 66,
                sessionID: sessionID,
                rawSignature: rawSignature
            ) { point, rawRS, msg in
                guard let pub = try? P521.Signing.PublicKey(x963Representation: point),
                      let sig = try? P521.Signing.ECDSASignature(rawRepresentation: rawRS) else { return false }
                return pub.isValidSignature(sig, for: msg)
            }

        case "ssh-rsa":
            return verifyRSA(
                keyReader: &keyReader,
                signatureAlgorithm: signatureAlgorithm,
                sessionID: sessionID,
                rawSignature: rawSignature
            )

        default:
            return false
        }
    }

    private static func verifyECDSA(
        keyReader: inout SSHWireReader,
        expectedCurve: String,
        expectedAlgorithm: String,
        signatureAlgorithm: String,
        coordinateSize: Int,
        sessionID: Data,
        rawSignature: Data,
        verify: (Data, Data, Data) -> Bool
    ) -> Bool {
        guard signatureAlgorithm == expectedAlgorithm,
              let curveName = try? keyReader.readString(maxLength: 64),
              curveName == expectedCurve,
              let ecPoint = try? keyReader.readLengthPrefixedData(maxLength: 256),
              keyReader.isAtEnd else {
            return false
        }
        var sigReader = SSHWireReader(data: rawSignature)
        guard let rMPInt = try? sigReader.readLengthPrefixedData(maxLength: 128),
              let sMPInt = try? sigReader.readLengthPrefixedData(maxLength: 128),
              sigReader.isAtEnd,
              let r = decodePositiveMPInt(rMPInt, fixedWidth: coordinateSize),
              let s = decodePositiveMPInt(sMPInt, fixedWidth: coordinateSize) else {
            return false
        }
        var rawRS = Data(capacity: coordinateSize * 2)
        rawRS.append(r)
        rawRS.append(s)
        return verify(ecPoint, rawRS, sessionID)
    }

    private static func verifyRSA(
        keyReader: inout SSHWireReader,
        signatureAlgorithm: String,
        sessionID: Data,
        rawSignature: Data
    ) -> Bool {
        let secAlg: SecKeyAlgorithm
        switch signatureAlgorithm {
        case "rsa-sha2-256":
            secAlg = .rsaSignatureMessagePKCS1v15SHA256
        case "rsa-sha2-512":
            secAlg = .rsaSignatureMessagePKCS1v15SHA512
        default:
            return false
        }

        // OpenSSH `ssh-rsa` wire format encodes exponent `e` first, then modulus `n`.
        guard let eMPInt = try? keyReader.readLengthPrefixedData(maxLength: 64),
              let nMPInt = try? keyReader.readLengthPrefixedData(maxLength: 2048),
              keyReader.isAtEnd,
              let nDER = encodeDERPositiveInteger(fromMPInt: nMPInt),
              let eDER = encodeDERPositiveInteger(fromMPInt: eMPInt) else {
            return false
        }

        // PKCS#1 RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
        var body = Data(capacity: nDER.count + eDER.count)
        body.append(nDER)
        body.append(eDER)
        let pkcs1DER = wrapDER(tag: 0x30, content: body)

        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
        ]
        var keyError: Unmanaged<CFError>?
        guard let secKey = SecKeyCreateWithData(pkcs1DER as CFData, attrs as CFDictionary, &keyError) else {
            _ = keyError?.takeRetainedValue()
            return false
        }
        var verifyError: Unmanaged<CFError>?
        let verified = SecKeyVerifySignature(secKey, secAlg, sessionID as CFData, rawSignature as CFData, &verifyError)
        if !verified {
            _ = verifyError?.takeRetainedValue()
        }
        return verified
    }

    private static func decodePositiveMPInt(_ mpint: Data, fixedWidth: Int) -> Data? {
        guard let first = mpint.first, (first & 0x80) == 0 else { return nil }
        let trimmed = mpint.drop(while: { $0 == 0 })
        guard !trimmed.isEmpty, trimmed.count <= fixedWidth else { return nil }
        var out = Data(repeating: 0, count: fixedWidth - trimmed.count)
        out.append(contentsOf: trimmed)
        return out
    }

    private static func encodeDERPositiveInteger(fromMPInt mpint: Data) -> Data? {
        guard let first = mpint.first, (first & 0x80) == 0 else { return nil }
        let trimmed = mpint.drop(while: { $0 == 0 })
        guard !trimmed.isEmpty else { return nil }
        var payload = Data()
        if let top = trimmed.first, (top & 0x80) != 0 {
            payload.append(0x00)
        }
        payload.append(contentsOf: trimmed)
        return wrapDER(tag: 0x02, content: payload)
    }

    private static func wrapDER(tag: UInt8, content: Data) -> Data {
        var out = Data([tag])
        let len = content.count
        if len < 0x80 {
            out.append(UInt8(len))
        } else {
            var lenBytes: [UInt8] = []
            var rem = len
            while rem > 0 {
                lenBytes.insert(UInt8(rem & 0xFF), at: 0)
                rem >>= 8
            }
            out.append(UInt8(0x80 | lenBytes.count))
            out.append(contentsOf: lenBytes)
        }
        out.append(content)
        return out
    }
}
#endif
