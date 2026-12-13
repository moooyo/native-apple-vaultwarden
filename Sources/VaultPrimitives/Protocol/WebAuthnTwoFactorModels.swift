import Foundation

/// Parsed WebAuthn / FIDO2 two-factor authentication challenge from Bitwarden / Vaultwarden
/// (`TwoFactorProviders2["7"]`).
public struct WebAuthnTwoFactorChallenge: Codable, Sendable, Equatable {
    /// Dedicated key in `TwoFactorChallenge.details` holding the raw JSON object of
    /// `TwoFactorProviders2["7"]` so nested `allowCredentials` arrays are preserved intact.
    public static let rawPayloadDetailKey = "__webauthn_payload"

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

    /// Parses a `WebAuthnTwoFactorChallenge` from `TwoFactorChallenge.details`.
    ///
    /// Supports both Bitwarden official (`TwoFactorProviders2["7"]` or nested `"data"` JSON string)
    /// and Vaultwarden flat/nested JSON payloads, decoding either Base64URL or standard Base64
    /// challenge and credential IDs.
    public init?(
        fromTwoFactorDetails details: [String: String],
        fallbackServerURL: String? = nil
    ) {
        let rootObject: [String: Any]
        if let rawPayload = details[Self.rawPayloadDetailKey],
           let parsed = Self.parseJSONObject(from: rawPayload) {
            if let nestedDataString = Self.caseInsensitiveValue(in: parsed, key: "data") as? String,
               let nestedParsed = Self.parseJSONObject(from: nestedDataString) {
                rootObject = nestedParsed
            } else if let nestedDict = Self.caseInsensitiveValue(in: parsed, key: "data") as? [String: Any] {
                rootObject = nestedDict
            } else {
                rootObject = parsed
            }
        } else if let nestedData = details["data"] ?? details["Data"],
                  let parsed = Self.parseJSONObject(from: nestedData) {
            rootObject = parsed
        } else {
            var flat: [String: Any] = [:]
            for (k, v) in details {
                if let parsedArr = Self.parseJSONArray(from: v) {
                    flat[k] = parsedArr
                } else {
                    flat[k] = v
                }
            }
            rootObject = flat
        }

        guard let challengeStr = Self.caseInsensitiveValue(in: rootObject, key: "challenge") as? String,
              let challengeBytes = Self.decodeBinary(challengeStr),
              !challengeBytes.isEmpty else {
            return nil
        }

        let explicitRPID = (Self.caseInsensitiveValue(in: rootObject, key: "rpid") as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let fallbackHost = fallbackServerURL.flatMap { URL(string: $0)?.host }
        let resolvedRPID: String
        if let explicitRPID, !explicitRPID.isEmpty {
            guard let normalizedRPID = Self.normalizedValidRPID(explicitRPID) else {
                return nil
            }
            // Enforce W3C WebAuthn §5.5 / §7.1: server-supplied `rpId` MUST equal or be a valid
            // registrable suffix of the server's host so a malicious server cannot phish assertions
            // for unrelated domains via hardware security keys.
            if let fallbackHost, !fallbackHost.isEmpty {
                guard let normalizedHost = Self.normalizedValidRPID(fallbackHost),
                      Self.isValidRPID(normalizedRPID, forOriginHost: normalizedHost) else {
                    return nil
                }
            }
            resolvedRPID = normalizedRPID
        } else if let fallbackHost,
                  let normalizedHost = Self.normalizedValidRPID(fallbackHost) {
            resolvedRPID = normalizedHost
        } else {
            return nil
        }

        var credentials: [AllowedCredential] = []
        if let rawAllowed = Self.caseInsensitiveValue(in: rootObject, key: "allowcredentials") as? [[String: Any]] {
            for entry in rawAllowed {
                guard let idStr = Self.caseInsensitiveValue(in: entry, key: "id") as? String,
                      let idBytes = Self.decodeBinary(idStr),
                      !idBytes.isEmpty else {
                    continue
                }
                let transports = (Self.caseInsensitiveValue(in: entry, key: "transports") as? [String]) ?? []
                credentials.append(AllowedCredential(id: idBytes, transports: transports))
            }
        }

        let userVerification = (Self.caseInsensitiveValue(in: rootObject, key: "userverification") as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let timeout: Int?
        if let intVal = Self.caseInsensitiveValue(in: rootObject, key: "timeout") as? Int {
            timeout = intVal
        } else if let numVal = Self.caseInsensitiveValue(in: rootObject, key: "timeout") as? NSNumber {
            timeout = numVal.intValue
        } else if let strVal = Self.caseInsensitiveValue(in: rootObject, key: "timeout") as? String {
            timeout = Int(strVal)
        } else {
            timeout = nil
        }

        self.init(
            challenge: challengeBytes,
            relyingPartyID: resolvedRPID,
            allowCredentials: credentials,
            userVerification: userVerification,
            timeoutMilliseconds: timeout
        )
    }

    private static func parseJSONObject(from raw: String) -> [String: Any]? {
        guard let data = raw.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }
        return obj
    }

    private static func parseJSONArray(from raw: String) -> [[String: Any]]? {
        guard raw.first == "[",
              let data = raw.data(using: .utf8),
              let arr = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
            return nil
        }
        return arr
    }

    private static func caseInsensitiveValue(in dict: [String: Any], key: String) -> Any? {
        let lower = key.lowercased()
        for (k, v) in dict where k.lowercased() == lower {
            return v
        }
        return nil
    }

    private static func normalizedValidRPID(_ raw: String) -> String? {
        for scalar in raw.unicodeScalars {
            if scalar.value <= 0x20 || scalar.value == 0x7F || scalar == "%" {
                return nil
            }
        }
        if raw.contains(":") || raw.contains("[") || raw.contains("]") {
            return nil
        }
        var host = raw.lowercased()
        if host.hasSuffix(".") {
            host.removeLast()
        }
        guard !host.isEmpty,
              let ascii = PublicSuffixList.toASCIIHostname(host) else {
            return nil
        }
        var v4 = in_addr()
        if inet_pton(AF_INET, ascii, &v4) == 1 {
            return nil
        }
        var ipv6 = in6_addr()
        if inet_pton(AF_INET6, ascii, &ipv6) == 1 {
            return nil
        }
        let labels = ascii.split(separator: ".", omittingEmptySubsequences: false)
        guard !labels.isEmpty, !labels.contains(where: \.isEmpty) else {
            return nil
        }
        return ascii
    }

    private static func isValidRPID(_ rpID: String, forOriginHost originHost: String) -> Bool {
        if rpID == originHost {
            return true
        }
        guard originHost.hasSuffix("." + rpID) else {
            return false
        }
        // Reject bare public suffixes (e.g. "com", "co.uk") as a parent rpId.
        let labels = rpID.split(separator: ".").map(String.init)
        guard labels.count >= 2 else { return false }
        let suffixCount = PublicSuffixList.publicSuffixLabelCount(for: labels)
        return labels.count > suffixCount
    }

    static func decodeBinary(_ raw: String) -> Data? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if let decoded = Base64URL.decode(trimmed) {
            return decoded
        }
        // Fallback for padded standard Base64 strings.
        var padded = trimmed
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = padded.count % 4
        if remainder != 0 {
            padded.append(String(repeating: "=", count: 4 - remainder))
        }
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

    /// Encodes the canonical Bitwarden / Vaultwarden `twoFactorToken` JSON string using
    /// unpadded Base64URL encoding for all binary WebAuthn fields.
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
