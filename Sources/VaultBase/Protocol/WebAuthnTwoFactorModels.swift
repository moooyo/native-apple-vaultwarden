import Foundation

/// Parsed WebAuthn / FIDO2 two-factor authentication challenge from Bitwarden / Vaultwarden
/// (`TwoFactorProviders2["7"]`).
public struct WebAuthnTwoFactorChallenge: Codable, Sendable, Equatable {
    public struct AllowedCredential: Codable, Sendable, Equatable, Hashable {
        public let id: Data
        public let transports: [String]

        public init(id: Data, transports: [String] = []) {
            self.id = id
            self.transports = transports
        }
    }

    public let challenge: Data
    public let relyingPartyID: String
    public let allowCredentials: [AllowedCredential]
    public let userVerification: String?
    public let timeoutMilliseconds: Int?

    public init(
        challenge: Data,
        relyingPartyID: String,
        allowCredentials: [AllowedCredential] = [],
        userVerification: String? = nil,
        timeoutMilliseconds: Int? = nil
    ) {
        self.challenge = challenge
        self.relyingPartyID = relyingPartyID
        self.allowCredentials = allowCredentials
        self.userVerification = userVerification
        self.timeoutMilliseconds = timeoutMilliseconds
    }

    /// Decodes a `WebAuthnTwoFactorChallenge` directly from the JSON bytes of `TwoFactorProviders2["7"]`
    /// (supports both flat Vaultwarden JSON and Bitwarden `{ "data": "<json>" }` wrapper).
    public static func parse(jsonData: Data, fallbackServerURL: String? = nil) -> WebAuthnTwoFactorChallenge? {
        struct WireCredential: Decodable {
            let id: String
            let transports: [String]?
        }
        struct WireChallenge: Decodable {
            let challenge: String?
            let rpId: String?
            let allowCredentials: [WireCredential]?
            let userVerification: String?
            let timeout: Int?
        }
        struct WrappedString: Decodable { let data: String? }
        struct WrappedObject: Decodable { let data: WireChallenge? }

        let decoder = BitwardenJSON.decoder()
        let wire: WireChallenge?
        if let wrapped = try? decoder.decode(WrappedString.self, from: jsonData),
           let inner = wrapped.data,
           let innerData = inner.data(using: .utf8),
           let decoded = try? decoder.decode(WireChallenge.self, from: innerData),
           decoded.challenge != nil {
            wire = decoded
        } else if let wrapped = try? decoder.decode(WrappedObject.self, from: jsonData),
                  let inner = wrapped.data,
                  inner.challenge != nil {
            wire = inner
        } else if let direct = try? decoder.decode(WireChallenge.self, from: jsonData),
                  direct.challenge != nil {
            wire = direct
        } else {
            wire = nil
        }

        guard let wire,
              let challengeStr = wire.challenge,
              let challengeBytes = decodeBinary(challengeStr),
              !challengeBytes.isEmpty else {
            return nil
        }

        let explicitRPID = wire.rpId?.trimmingCharacters(in: .whitespacesAndNewlines)
        let fallbackHost = fallbackServerURL.flatMap { URL(string: $0)?.host }
        let resolvedRPID: String
        if let explicitRPID, !explicitRPID.isEmpty {
            guard let normalizedRPID = DomainNormalizer.normalizeRPID(explicitRPID) else { return nil }
            if let fallbackHost, !fallbackHost.isEmpty {
                guard let normalizedHost = DomainNormalizer.normalizeRPID(fallbackHost),
                      isValidRPID(normalizedRPID, forOriginHost: normalizedHost) else {
                    return nil
                }
            }
            resolvedRPID = normalizedRPID
        } else if let fallbackHost, let normalizedHost = DomainNormalizer.normalizeRPID(fallbackHost) {
            resolvedRPID = normalizedHost
        } else {
            return nil
        }

        let credentials: [AllowedCredential] = (wire.allowCredentials ?? []).compactMap { entry in
            guard let idBytes = decodeBinary(entry.id), !idBytes.isEmpty else { return nil }
            return AllowedCredential(id: idBytes, transports: entry.transports ?? [])
        }

        return WebAuthnTwoFactorChallenge(
            challenge: challengeBytes,
            relyingPartyID: resolvedRPID,
            allowCredentials: credentials,
            userVerification: wire.userVerification?.trimmingCharacters(in: .whitespacesAndNewlines),
            timeoutMilliseconds: wire.timeout
        )
    }

    private static func isValidRPID(_ rpID: String, forOriginHost originHost: String) -> Bool {
        if rpID == originHost { return true }
        guard originHost.hasSuffix("." + rpID) else { return false }
        let labels = rpID.split(separator: ".").map(String.init)
        guard labels.count >= 2 else { return false }
        return labels.count > PublicSuffixList.publicSuffixLabelCount(for: labels)
    }

    static func decodeBinary(_ raw: String) -> Data? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if let decoded = Base64URL.decode(trimmed) { return decoded }
        var padded = trimmed
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = padded.count % 4
        if rem != 0 { padded.append(String(repeating: "=", count: 4 - rem)) }
        return Data(base64Encoded: padded)
    }
}

/// Completed WebAuthn / FIDO2 assertion ready to encode as Bitwarden's `twoFactorToken`
/// for `twoFactorProvider = 7` (`TwoFactorProvider.webAuthn`).
public struct WebAuthnTwoFactorAssertion: Sendable, Equatable {
    public let credentialID: Data
    public let authenticatorData: Data
    public let clientDataJSON: Data
    public let signature: Data
    public let userHandle: Data?

    public init(
        credentialID: Data,
        authenticatorData: Data,
        clientDataJSON: Data,
        signature: Data,
        userHandle: Data? = nil
    ) {
        self.credentialID = credentialID
        self.authenticatorData = authenticatorData
        self.clientDataJSON = clientDataJSON
        self.signature = signature
        self.userHandle = userHandle
    }

    public func encodedBitwardenToken() throws -> String {
        struct ResponsePayload: Encodable {
            let authenticatorData: String
            let clientDataJSON: String
            let signature: String
            let userHandle: String?
        }
        struct TokenPayload: Encodable {
            let id: String
            let rawId: String
            let type: String
            let response: ResponsePayload
            let extensions: [String: String]
        }

        let b64ID = Base64URL.encode(credentialID)
        let payload = TokenPayload(
            id: b64ID,
            rawId: b64ID,
            type: "public-key",
            response: ResponsePayload(
                authenticatorData: Base64URL.encode(authenticatorData),
                clientDataJSON: Base64URL.encode(clientDataJSON),
                signature: Base64URL.encode(signature),
                userHandle: userHandle.flatMap { $0.isEmpty ? nil : Base64URL.encode($0) }
            ),
            extensions: [:]
        )

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let data = try encoder.encode(payload)
        guard let json = String(data: data, encoding: .utf8) else {
            throw CryptoError.encryptionFailed
        }
        return json
    }
}
