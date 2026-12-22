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
        struct WireEnvelope: Decodable {
            let wire: WireChallenge?

            enum CodingKeys: String, CodingKey {
                case data
                case challenge
                case rpId
                case allowCredentials
                case userVerification
                case timeout
            }

            init(from decoder: any Decoder) throws {
                let c = try decoder.container(keyedBy: CodingKeys.self)
                if let directChallenge = try c.decodeIfPresent(String.self, forKey: .challenge) {
                    self.wire = WireChallenge(
                        challenge: directChallenge,
                        rpId: try c.decodeIfPresent(String.self, forKey: .rpId),
                        allowCredentials: try c.decodeIfPresent([WireCredential].self, forKey: .allowCredentials),
                        userVerification: try c.decodeIfPresent(String.self, forKey: .userVerification),
                        timeout: try c.decodeIfPresent(Int.self, forKey: .timeout)
                    )
                    return
                }
                if c.contains(.data) {
                    if let innerObj = try? c.decode(WireChallenge.self, forKey: .data), innerObj.challenge != nil {
                        self.wire = innerObj
                        return
                    }
                    if let innerStr = try? c.decode(String.self, forKey: .data),
                       let innerData = innerStr.data(using: .utf8),
                       let innerObj = try? BitwardenJSON.decoder().decode(WireChallenge.self, from: innerData),
                       innerObj.challenge != nil {
                        self.wire = innerObj
                        return
                    }
                }
                self.wire = nil
            }
        }

        let decoder = BitwardenJSON.decoder()
        guard let envelope = try? decoder.decode(WireEnvelope.self, from: jsonData),
              let wire = envelope.wire,
              let challengeStr = wire.challenge,
              let challengeBytes = CredentialIDCodec.decodeBinary(challengeStr),
              !challengeBytes.isEmpty else {
            return nil
        }

        // Fail closed whenever caller supplied a fallbackServerURL that cannot yield a valid RP ID origin host.
        let normalizedOriginHost: String?
        if let fallbackServerURL {
            guard let rawHost = URL(string: fallbackServerURL)?.host,
                  !rawHost.isEmpty,
                  let normalized = DomainNormalizer.normalizeRPID(rawHost) else {
                return nil
            }
            normalizedOriginHost = normalized
        } else {
            normalizedOriginHost = nil
        }

        let explicitRPID = wire.rpId?.trimmingCharacters(in: .whitespacesAndNewlines)
        let resolvedRPID: String
        if let explicitRPID, !explicitRPID.isEmpty {
            guard let normalizedRPID = DomainNormalizer.normalizeRPID(explicitRPID) else { return nil }
            if let normalizedOriginHost {
                guard isValidRPID(normalizedRPID, forOriginHost: normalizedOriginHost) else {
                    return nil
                }
            }
            resolvedRPID = normalizedRPID
        } else if let normalizedOriginHost {
            resolvedRPID = normalizedOriginHost
        } else {
            return nil
        }

        let credentials: [AllowedCredential]
        if let wireCredentials = wire.allowCredentials, !wireCredentials.isEmpty {
            let parsed: [AllowedCredential] = wireCredentials.compactMap { entry in
                guard let idBytes = CredentialIDCodec.decode(entry.id), !idBytes.isEmpty else { return nil }
                return AllowedCredential(id: idBytes, transports: entry.transports ?? [])
            }
            // Never silently downgrade a scoped allowCredentials challenge to discoverable `[]`.
            guard !parsed.isEmpty else { return nil }
            credentials = parsed
        } else {
            credentials = []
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
        let labelCount = rpID.utf8.reduce(1) { $0 + ($1 == 0x2E ? 1 : 0) }
        guard labelCount >= 2 else { return false }
        return labelCount > PublicSuffixList.publicSuffixLabelCount(forHost: rpID)
    }

    static func decodeBinary(_ raw: String) -> Data? {
        CredentialIDCodec.decodeBinary(raw)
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
