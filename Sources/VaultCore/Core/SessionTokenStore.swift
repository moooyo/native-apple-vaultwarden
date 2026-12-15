import Foundation
import VaultAutoFillEngine
import VaultPrimitives

/// Sensitive per-account Homelab networking secrets stored strictly inside Core's private
/// Keychain access group (inaccessible to AutoFill extensions and never stored in SQLCipher).
public struct HomelabSecretBundle: Codable, Sendable, Equatable {
    public let version: UUID?
    public let customHeaders: [String: String]
    public let clientCertificatePKCS12: Data?
    public let clientCertificatePassword: String?

    public var isEmpty: Bool {
        customHeaders.isEmpty && clientCertificatePKCS12 == nil && (clientCertificatePassword?.isEmpty ?? true)
    }

    public init(
        version: UUID? = nil,
        customHeaders: [String: String] = [:],
        clientCertificatePKCS12: Data? = nil,
        clientCertificatePassword: String? = nil
    ) {
        self.version = version
        self.customHeaders = customHeaders
        self.clientCertificatePKCS12 = clientCertificatePKCS12
        self.clientCertificatePassword = clientCertificatePassword
    }
}

/// Core-exclusive storage abstraction for OAuth refresh tokens, 2FA remembered-device tokens,
/// and sensitive per-account Homelab networking credentials (custom header values and mTLS PKCS#12).
///
/// Architectural invariant: these secrets MUST NEVER be stored in SQLCipher (`openvault.sqlite`)
/// or in the shared AutoFill Keychain access group (`*.shared`), ensuring read-only AutoFill
/// extensions cannot harvest long-lived authentication or mTLS credentials even while locked.
public protocol SessionTokenStoring: Sendable {
    func setRefreshToken(_ token: String, accountID: String, sessionID: UUID) async throws
    func refreshToken(accountID: String, sessionID: UUID) async throws -> String?
    func rotateRefreshToken(
        _ newToken: String,
        accountID: String,
        sessionID: UUID,
        expectedToken: String
    ) async throws -> Bool
    func removeRefreshToken(accountID: String) async throws
    func setRememberedDevice(_ token: String?, accountID: String) async throws
    func rememberedDevice(accountID: String) async throws -> String?
    func setHomelabSecrets(_ bundle: HomelabSecretBundle?, accountID: String) async throws
    func homelabSecrets(accountID: String) async throws -> HomelabSecretBundle?
    func clearAccount(accountID: String) async
}

public extension SessionTokenStoring {
    func setHomelabSecrets(_ bundle: HomelabSecretBundle?, accountID: String) async throws {
        _ = (bundle, accountID)
    }

    func homelabSecrets(accountID: String) async throws -> HomelabSecretBundle? {
        _ = accountID
        return nil
    }
}

/// Core-private Keychain-backed `SessionTokenStoring` implementation for signed macOS XPC
/// (`OpenVaultCore.xpc`) and iOS (`OpenVault-iOS`), bound to the process's private
/// `application-identifier` Keychain access group (inaccessible to AutoFill extensions).
public actor KeychainSessionTokenStore: SessionTokenStoring {
    private struct RefreshTokenEnvelope: Codable, Sendable, Equatable {
        let sessionID: UUID
        let token: String
    }

    private let keychain: KeychainBridge

    public init(keychain: KeychainBridge) {
        self.keychain = keychain
    }

    public func setRefreshToken(_ token: String, accountID: String, sessionID: UUID) async throws {
        guard !accountID.isEmpty, !token.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        var data = try JSONEncoder().encode(RefreshTokenEnvelope(sessionID: sessionID, token: token))
        defer { data.withUnsafeMutableBytes(SecureBytes.erase) }
        try await keychain.setSecret(
            data,
            account: OpenVaultConstants.KeychainAccount.refreshToken(accountID: accountID),
            biometryGated: false
        )
    }

    public func refreshToken(accountID: String, sessionID: UUID) async throws -> String? {
        guard !accountID.isEmpty else { return nil }
        guard var data = try await keychain.getSecret(
            account: OpenVaultConstants.KeychainAccount.refreshToken(accountID: accountID)
        ) else {
            return nil
        }
        defer { data.withUnsafeMutableBytes(SecureBytes.erase) }
        guard let envelope = try? JSONDecoder().decode(RefreshTokenEnvelope.self, from: data),
              envelope.sessionID == sessionID,
              !envelope.token.isEmpty else {
            return nil
        }
        return envelope.token
    }

    public func rotateRefreshToken(
        _ newToken: String,
        accountID: String,
        sessionID: UUID,
        expectedToken: String
    ) async throws -> Bool {
        guard !accountID.isEmpty, !newToken.isEmpty else { return false }
        let current = try await refreshToken(accountID: accountID, sessionID: sessionID)
        guard current == expectedToken else {
            return false
        }
        try await setRefreshToken(newToken, accountID: accountID, sessionID: sessionID)
        return true
    }

    public func removeRefreshToken(accountID: String) async throws {
        guard !accountID.isEmpty else { return }
        try await keychain.removeSecret(
            account: OpenVaultConstants.KeychainAccount.refreshToken(accountID: accountID)
        )
    }

    public func setRememberedDevice(_ token: String?, accountID: String) async throws {
        guard !accountID.isEmpty else { return }
        let account = OpenVaultConstants.KeychainAccount.rememberedDevice(accountID: accountID)
        if let token, !token.isEmpty {
            var data = Data(token.utf8)
            defer { data.withUnsafeMutableBytes(SecureBytes.erase) }
            try await keychain.setSecret(data, account: account, biometryGated: false)
        } else {
            try await keychain.removeSecret(account: account)
        }
    }

    public func rememberedDevice(accountID: String) async throws -> String? {
        guard !accountID.isEmpty else { return nil }
        guard var data = try await keychain.getSecret(
            account: OpenVaultConstants.KeychainAccount.rememberedDevice(accountID: accountID)
        ) else {
            return nil
        }
        defer { data.withUnsafeMutableBytes(SecureBytes.erase) }
        guard let token = String(data: data, encoding: .utf8), !token.isEmpty else {
            return nil
        }
        return token
    }

    public func setHomelabSecrets(_ bundle: HomelabSecretBundle?, accountID: String) async throws {
        guard !accountID.isEmpty else { return }
        let account = OpenVaultConstants.KeychainAccount.homelabSecrets(accountID: accountID)
        if let bundle, !bundle.isEmpty {
            var data = try JSONEncoder().encode(bundle)
            defer { data.withUnsafeMutableBytes(SecureBytes.erase) }
            try await keychain.setSecret(data, account: account, biometryGated: false)
        } else {
            try await keychain.removeSecret(account: account)
        }
    }

    public func homelabSecrets(accountID: String) async throws -> HomelabSecretBundle? {
        guard !accountID.isEmpty else { return nil }
        guard var data = try await keychain.getSecret(
            account: OpenVaultConstants.KeychainAccount.homelabSecrets(accountID: accountID)
        ) else {
            return nil
        }
        defer { data.withUnsafeMutableBytes(SecureBytes.erase) }
        return try JSONDecoder().decode(HomelabSecretBundle.self, from: data)
    }

    public func clearAccount(accountID: String) async {
        guard !accountID.isEmpty else { return }
        try? await keychain.removeSecret(
            account: OpenVaultConstants.KeychainAccount.refreshToken(accountID: accountID)
        )
        try? await keychain.removeSecret(
            account: OpenVaultConstants.KeychainAccount.rememberedDevice(accountID: accountID)
        )
        try? await keychain.removeSecret(
            account: OpenVaultConstants.KeychainAccount.homelabSecrets(accountID: accountID)
        )
    }
}
