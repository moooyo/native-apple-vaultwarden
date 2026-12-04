import Foundation

/// A provider returned by the server's account-level two-step login list.
public struct TwoFactorMethodStatus: Decodable, Sendable, Equatable, Identifiable {
    public let type: Int
    public let enabled: Bool
    public var id: Int { type }
    public var provider: TwoFactorProvider? { TwoFactorProvider(rawValue: type) }
}

/// Vaultwarden's management ID, not a credential ID or an account passkey.
public struct TwoFactorSecurityKey: Decodable, Sendable, Equatable, Identifiable {
    public let id: Int32
    public let name: String
    public let migrated: Bool
}

package struct TwoFactorRequestContext: Sendable {
    package let accountID: String
    package let contextID: UUID

    package init(accountID: String, contextID: UUID) {
        self.accountID = accountID
        self.contextID = contextID
    }
}

package struct VerifiedTwoFactorAuthenticator: Decodable, Sendable {
    struct Authenticator: Decodable, Sendable {
        let enabled: Bool
        let key: String
    }

    let authenticator: Authenticator
    package let userVerificationToken: String
    package var enabled: Bool { authenticator.enabled }
    package var key: String { authenticator.key }

    private enum CodingKeys: String, CodingKey {
        case authenticator
        case userVerificationToken = "userverificationtoken"
    }
}

package struct VerifiedTwoFactorEmail: Decodable, Sendable {
    struct Email: Decodable, Sendable {
        let enabled: Bool
        let email: String?
    }

    let email: Email
    package let userVerificationToken: String
    package var enabled: Bool { email.enabled }
    package var address: String? { email.email }

    private enum CodingKeys: String, CodingKey {
        case email
        case userVerificationToken = "userverificationtoken"
    }
}

package struct VerifiedTwoFactorSecurityKeys: Decodable, Sendable {
    let webAuthn: TwoFactorKeyState
    package let userVerificationToken: String
    package var enabled: Bool { webAuthn.enabled }
    package var keys: [TwoFactorSecurityKey] { webAuthn.keys }

    private enum CodingKeys: String, CodingKey {
        case webAuthn = "webauthn"
        case userVerificationToken = "userverificationtoken"
    }
}

struct TwoFactorKeyState: Decodable, Sendable {
    let enabled: Bool
    let keys: [TwoFactorSecurityKey]

    var isConsistent: Bool {
        enabled == !keys.isEmpty && Set(keys.map(\.id)).count == keys.count
    }
}

/// The ES256-only native registration subset of Vaultwarden's password-grant second factor.
public struct TwoFactorSecurityKeyRegistrationChallenge: Sendable {
    public let relyingPartyIdentifier: String
    public let challenge: Data
    public let userID: Data
    public let userName: String
    public let displayName: String
    public let excludedCredentialIDs: [Data]
    public let timeoutMilliseconds: Int

    public static func relyingPartyIdentifier(for environment: ServerEnvironment) throws -> String {
        let host = try WebAuthnSecondFactorChallenge.relyingPartyIdentifier(for: environment)
        // The native request takes the RP ID, not a browser origin or port.
        guard environment.base.port == nil || environment.base.port == 443 else {
            throw WebAuthnSecondFactorError.unsupported
        }
        return host
    }

    fileprivate init(_ options: SecurityKeyCreationOptions, environment: ServerEnvironment, email: String,
                     existingKeyCount: Int) throws {
        let host = try Self.relyingPartyIdentifier(for: environment)
        let excluded = options.excludeCredentials ?? []
        guard options.status == "ok", options.errorMessage.isEmpty, options.rp.id == host,
              options.attestation == "none", options.attestationFormats == nil, options.extensions == nil,
              options.authenticatorSelection.authenticatorAttachment == nil ||
                options.authenticatorSelection.authenticatorAttachment == "cross-platform",
              options.authenticatorSelection.residentKey == "discouraged", !options.authenticatorSelection.requireResidentKey,
              options.authenticatorSelection.userVerification == "discouraged",
              (1...32).contains(options.pubKeyCredParams.count),
              options.pubKeyCredParams.contains(where: { $0.type == "public-key" && $0.alg == -7 }),
              (1...120_000).contains(options.timeout),
              options.user.name.caseInsensitiveCompare(email) == .orderedSame,
              Self.isDisplayText(options.user.name, limit: 254), Self.isDisplayText(options.user.displayName, limit: 512),
              let userID = RegistrationBase64URL.decode(options.user.id, size: 16...16),
              let challenge = RegistrationBase64URL.decode(options.challenge, size: 16...1_024),
              excluded.count == existingKeyCount, excluded.count <= 64 else {
            throw NetworkingError.decoding("Unsupported security key creation options")
        }
        let ids = excluded.compactMap { descriptor in
            descriptor.type == "public-key" ? RegistrationBase64URL.decode(descriptor.id, size: 1...1_023) : nil
        }
        guard ids.count == excluded.count, Set(ids).count == ids.count else {
            throw NetworkingError.decoding("Invalid security key exclusion list")
        }
        self.relyingPartyIdentifier = host
        self.challenge = challenge
        self.userID = userID
        self.userName = options.user.name
        self.displayName = options.user.displayName
        self.excludedCredentialIDs = ids
        self.timeoutMilliseconds = options.timeout
    }

    package struct ValidatedCredential: Encodable, Sendable {
        struct Response: Encodable, Sendable {
            let attestationObject: String
            let clientDataJson: String
        }

        let id: String
        let rawId: String
        let type = "public-key"
        let response: Response
    }

    package func validatedCredential(for attestation: TwoFactorSecurityKeyAttestation) throws -> ValidatedCredential {
        guard (1...1_023).contains(attestation.credentialID.count),
              !excludedCredentialIDs.contains(attestation.credentialID),
              (1...16_384).contains(attestation.clientDataJSON.count),
              (1...32_768).contains(attestation.attestationObject.count),
              let client = try? JSONDecoder().decode(RegistrationClientData.self, from: attestation.clientDataJSON),
              client.type == "webauthn.create", client.crossOrigin != true, client.topOrigin == nil,
              client.origin == "https://\(relyingPartyIdentifier)",
              RegistrationBase64URL.decode(client.challenge, size: 16...1_024) == challenge else {
            throw WebAuthnSecondFactorError.invalidAssertion
        }
        let id = RegistrationBase64URL.encode(attestation.credentialID)
        return .init(id: id, rawId: id, response: .init(
            attestationObject: RegistrationBase64URL.encode(attestation.attestationObject),
            clientDataJson: RegistrationBase64URL.encode(attestation.clientDataJSON)
        ))
    }

    private static func isDisplayText(_ text: String, limit: Int) -> Bool {
        (1...limit).contains(text.utf8.count) && text.rangeOfCharacter(from: .controlCharacters) == nil
    }
}

/// The unmodified credential fields returned by AuthenticationServices, not a private key.
public struct TwoFactorSecurityKeyAttestation: Sendable {
    let credentialID: Data
    let clientDataJSON: Data
    let attestationObject: Data

    public init(credentialID: Data, clientDataJSON: Data, attestationObject: Data) {
        self.credentialID = credentialID
        self.clientDataJSON = clientDataJSON
        self.attestationObject = attestationObject
    }
}

private struct TwoFactorMethodList: Decodable, Sendable {
    let object: String
    let data: [TwoFactorMethodStatus]
    let continuationToken: String?

    private enum CodingKeys: String, CodingKey {
        case object, data
        case continuationToken = "continuationtoken"
    }
}

private struct TwoFactorPasswordProof: Encodable {
    let masterPasswordHash: String
}

private struct TwoFactorVerification: Encodable {
    let userVerificationToken: String
}

private struct TwoFactorAuthenticatorActivation: Encodable {
    let key: String
    let token: String
    let userVerificationToken: String
}

private struct TwoFactorAuthenticatorRemoval: Encodable {
    let key: String
    let userVerificationToken: String
}

private struct TwoFactorEmailSend: Encodable {
    let email: String
    let userVerificationToken: String
}

private struct TwoFactorEmailActivation: Encodable {
    let email: String
    let token: String
    let userVerificationToken: String
}

private struct TwoFactorKeyRemoval: Encodable {
    let id: Int32
    let userVerificationToken: String
}

private struct RegistrationClientData: Decodable {
    let type: String
    let challenge: String
    let origin: String
    let crossOrigin: Bool?
    let topOrigin: String?
}

private enum RegistrationBase64URL {
    static func encode(_ bytes: Data) -> String {
        bytes.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    static func decode(_ text: String, size: ClosedRange<Int>) -> Data? {
        let count = text.utf8.count
        guard (1...(size.upperBound * 4 + 2) / 3).contains(count), count % 4 != 1,
              text.utf8.allSatisfy({ byte in
                  switch byte {
                  case 45, 48...57, 65...90, 95, 97...122: true
                  default: false
                  }
              }) else { return nil }
        let encoded = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
            + String(repeating: "=", count: (4 - count % 4) % 4)
        guard let data = Data(base64Encoded: encoded), size.contains(data.count), encode(data) == text else { return nil }
        return data
    }
}

private struct SecurityKeyCreationOptions: Decodable, Sendable {
    struct RP: Decodable, Sendable { let id: String }
    struct User: Decodable, Sendable {
        let id: String
        let name: String
        let displayName: String
        private enum CodingKeys: String, CodingKey { case id, name; case displayName = "displayname" }
    }
    struct Parameter: Decodable, Sendable { let type: String; let alg: Int }
    struct Descriptor: Decodable, Sendable { let type: String; let id: String }
    struct Selection: Decodable, Sendable {
        let authenticatorAttachment: String?
        let residentKey: String
        let requireResidentKey: Bool
        let userVerification: String
        private enum CodingKeys: String, CodingKey {
            case authenticatorAttachment = "authenticatorattachment", residentKey = "residentkey"
            case requireResidentKey = "requireresidentkey", userVerification = "userverification"
        }
    }
    // Extensions are intentionally absent. Decoding an object rather than null as this
    // placeholder fails closed instead of ignoring requirements the native API cannot meet.
    let extensions: Bool?
    let attestationFormats: [String]?
    let rp: RP
    let user: User
    let challenge: String
    let timeout: Int
    let attestation: String
    let status: String
    let errorMessage: String
    let authenticatorSelection: Selection
    let excludeCredentials: [Descriptor]?
    let pubKeyCredParams: [Parameter]

    private enum CodingKeys: String, CodingKey {
        case extensions, rp, user, challenge, timeout, attestation, status
        case attestationFormats = "attestationformats", errorMessage = "errormessage"
        case authenticatorSelection = "authenticatorselection", excludeCredentials = "excludecredentials"
        case pubKeyCredParams = "pubkeycredparams"
    }
}

private struct SecurityKeyCreationResponse: Decodable, Sendable { let options: SecurityKeyCreationOptions }

private struct SecurityKeyEnrollment: Encodable {
    let id: Int32
    let name: String
    let deviceResponse: TwoFactorSecurityKeyRegistrationChallenge.ValidatedCredential
    let userVerificationToken: String
}

private struct EmptyJSONObject: Decodable, Sendable {}

private struct TwoFactorAuthenticatorResult: Decodable, Sendable {
    let authenticator: VerifiedTwoFactorAuthenticator.Authenticator
}

private struct TwoFactorKeysResult: Decodable, Sendable {
    let webAuthn: TwoFactorKeyState

    private enum CodingKeys: String, CodingKey { case webAuthn = "webauthn" }
}

private struct TwoFactorRecoveryResult: Decodable, Sendable {
    let code: String?
    let object: String

    private enum CodingKeys: String, CodingKey { case code, object }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        code = try container.decode(String?.self, forKey: .code)
        object = try container.decode(String.self, forKey: .object)
    }
}

// Vaultwarden 1.37.5's nested provider-specific state and short-lived verification-token
// protocol. Do not fall back to legacy disable or registration endpoints.
extension APIClient {
    package func listTwoFactorMethods(_ context: TwoFactorRequestContext) async throws -> [TwoFactorMethodStatus] {
        let result: TwoFactorMethodList = try await twoFactorJSON(context, "GET", [])
        guard result.object == "list", result.continuationToken == nil,
              Set(result.data.map(\.type)).count == result.data.count else {
            throw Self.invalidTwoFactorResponse
        }
        return result.data
    }

    package func getTwoFactorAuthenticator(_ context: TwoFactorRequestContext, proof: String) async throws
        -> VerifiedTwoFactorAuthenticator {
        let result: VerifiedTwoFactorAuthenticator = try await twoFactorJSON(
            context, "POST", ["get-authenticator"], body: TwoFactorPasswordProof(masterPasswordHash: proof)
        )
        guard Self.isTwoFactorSecret(result.key), !result.userVerificationToken.isEmpty else {
            throw Self.invalidTwoFactorResponse
        }
        return result
    }

    package func enableTwoFactorAuthenticator(_ context: TwoFactorRequestContext, key: String, code: String,
                                               verificationToken: String) async throws {
        let result: TwoFactorAuthenticatorResult = try await twoFactorJSON(
            context, "PUT", ["authenticator"],
            body: TwoFactorAuthenticatorActivation(key: key, token: code, userVerificationToken: verificationToken)
        )
        guard result.authenticator.enabled, result.authenticator.key == key else { throw Self.invalidTwoFactorResponse }
    }

    package func removeTwoFactorAuthenticator(_ context: TwoFactorRequestContext,
                                               verified: VerifiedTwoFactorAuthenticator) async throws {
        try await twoFactorEmpty(context, "DELETE", ["authenticator"], body: TwoFactorAuthenticatorRemoval(
            key: verified.key, userVerificationToken: verified.userVerificationToken
        ))
    }

    package func getTwoFactorEmail(_ context: TwoFactorRequestContext, proof: String) async throws -> VerifiedTwoFactorEmail {
        let result: VerifiedTwoFactorEmail = try await twoFactorJSON(
            context, "POST", ["get-email"], body: TwoFactorPasswordProof(masterPasswordHash: proof)
        )
        guard !result.userVerificationToken.isEmpty,
              result.enabled ? result.address?.isEmpty == false : result.address == nil else {
            throw Self.invalidTwoFactorResponse
        }
        return result
    }

    package func sendTwoFactorSetupEmail(_ context: TwoFactorRequestContext, address: String,
                                         verified: VerifiedTwoFactorEmail) async throws {
        let _: EmptyJSONObject = try await twoFactorJSON(
            context, "POST", ["send-email"],
            body: TwoFactorEmailSend(email: address, userVerificationToken: verified.userVerificationToken)
        )
    }

    package func enableTwoFactorEmail(_ context: TwoFactorRequestContext, address: String, code: String,
                                      verified: VerifiedTwoFactorEmail) async throws {
        let _: EmptyJSONObject = try await twoFactorJSON(
            context, "PUT", ["email"],
            body: TwoFactorEmailActivation(email: address, token: code, userVerificationToken: verified.userVerificationToken)
        )
    }

    package func removeTwoFactorEmail(_ context: TwoFactorRequestContext, verified: VerifiedTwoFactorEmail) async throws {
        try await twoFactorEmpty(context, "DELETE", ["email"], body: TwoFactorVerification(
            userVerificationToken: verified.userVerificationToken
        ))
    }

    package func getTwoFactorSecurityKeys(_ context: TwoFactorRequestContext, proof: String) async throws
        -> VerifiedTwoFactorSecurityKeys {
        let result: VerifiedTwoFactorSecurityKeys = try await twoFactorJSON(
            context, "POST", ["get-webauthn"], body: TwoFactorPasswordProof(masterPasswordHash: proof)
        )
        guard !result.userVerificationToken.isEmpty, result.webAuthn.isConsistent else { throw Self.invalidTwoFactorResponse }
        return result
    }

    package func removeTwoFactorSecurityKey(_ context: TwoFactorRequestContext, id: Int32,
                                             verified: VerifiedTwoFactorSecurityKeys) async throws -> [TwoFactorSecurityKey] {
        let result: TwoFactorKeysResult = try await twoFactorJSON(
            context, "DELETE", ["webauthn"],
            body: TwoFactorKeyRemoval(id: id, userVerificationToken: verified.userVerificationToken)
        )
        guard result.webAuthn.isConsistent, !result.webAuthn.keys.contains(where: { $0.id == id }) else {
            throw Self.invalidTwoFactorResponse
        }
        return result.webAuthn.keys
    }

    package func getTwoFactorSecurityKeyChallenge(_ context: TwoFactorRequestContext, environment: ServerEnvironment,
                                                 email: String, verified: VerifiedTwoFactorSecurityKeys) async throws
        -> TwoFactorSecurityKeyRegistrationChallenge {
        let result: SecurityKeyCreationResponse = try await twoFactorJSON(
            context, "POST", ["get-webauthn-challenge"],
            body: TwoFactorVerification(userVerificationToken: verified.userVerificationToken)
        )
        return try TwoFactorSecurityKeyRegistrationChallenge(result.options, environment: environment, email: email,
                                                             existingKeyCount: verified.keys.count)
    }

    package func registerTwoFactorSecurityKey(_ context: TwoFactorRequestContext, id: Int32, name: String,
                                              credential: TwoFactorSecurityKeyRegistrationChallenge.ValidatedCredential,
                                              verified: VerifiedTwoFactorSecurityKeys) async throws -> [TwoFactorSecurityKey] {
        let result: TwoFactorKeysResult = try await twoFactorJSON(
            context, "PUT", ["webauthn"], body: SecurityKeyEnrollment(
                id: id, name: name, deviceResponse: credential, userVerificationToken: verified.userVerificationToken
            )
        )
        guard result.webAuthn.isConsistent, result.webAuthn.enabled,
              let added = result.webAuthn.keys.first(where: { $0.id == id }), added.name == name, !added.migrated,
              Set(result.webAuthn.keys.map(\.id)) == Set(verified.keys.map(\.id) + [id]) else {
            throw Self.invalidTwoFactorResponse
        }
        return result.webAuthn.keys
    }

    package func getTwoFactorRecoveryCode(_ context: TwoFactorRequestContext, proof: String) async throws -> String? {
        let result: TwoFactorRecoveryResult = try await twoFactorJSON(
            context, "POST", ["get-recover"], body: TwoFactorPasswordProof(masterPasswordHash: proof)
        )
        guard result.object == "twoFactorRecover", result.code.map(Self.isTwoFactorSecret) != false else {
            throw Self.invalidTwoFactorResponse
        }
        return result.code
    }

    private func twoFactorJSON<Response: Decodable & Sendable>(_ context: TwoFactorRequestContext, _ method: String,
                                                              _ path: [String], body: (any Encodable)? = nil) async throws
        -> Response {
        try await authenticatedJSON(accountID: context.accountID, contextID: context.contextID, method: method,
                                    path: ["two-factor"] + path, body: try body.map { try JSONEncoder().encode($0) })
    }

    private func twoFactorEmpty(_ context: TwoFactorRequestContext, _ method: String,
                                _ path: [String], body: any Encodable) async throws {
        try await authenticatedEmpty(accountID: context.accountID, contextID: context.contextID, method: method,
                                     path: ["two-factor"] + path, body: try JSONEncoder().encode(body))
    }

    private static let invalidTwoFactorResponse = NetworkingError.decoding("Unexpected two-step login response")

    private static func isTwoFactorSecret(_ value: String) -> Bool {
        value.utf8.count == 32 && value.utf8.allSatisfy { (65...90).contains($0) || (50...55).contains($0) }
    }
}
