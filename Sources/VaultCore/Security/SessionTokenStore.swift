import Foundation
import VaultBase

/// Sensitive custom HTTP headers (e.g. Cloudflare Access) stored strictly in Data Protection Keychain.
public struct HomelabSecretBundle: Codable, Sendable, Equatable {
    public let customHeaders: [String: String]

    public var isEmpty: Bool { customHeaders.isEmpty }

    public init(customHeaders: [String: String] = [:]) {
        self.customHeaders = customHeaders
    }
}

/// Single-account storage abstraction for OAuth refresh tokens, 2FA remembered-device tokens,
/// and Homelab custom HTTP headers (stored strictly in Data Protection Keychain, never SQLite).
public protocol SessionTokenStoring: Sendable {
    func setRefreshToken(_ token: String, sessionID: UUID) async throws
    func refreshToken(sessionID: UUID) async throws -> String?
    func rotateRefreshToken(_ newToken: String, sessionID: UUID, expectedToken: String) async throws -> Bool
    func removeRefreshToken() async throws
    func setRememberedDevice(_ token: String?) async throws
    func rememberedDevice() async throws -> String?
    func setHomelabSecrets(_ bundle: HomelabSecretBundle?) async throws
    func homelabSecrets() async throws -> HomelabSecretBundle?
    func clearAll() async
}

/// Shared Data Protection Keychain-backed `SessionTokenStoring` used by both the host app and AutoFill.
public actor KeychainSessionTokenStore: SessionTokenStoring {
    private struct RefreshTokenEnvelope: Codable, Sendable, Equatable {
        let sessionID: UUID
        let token: String
    }

    private let keychain: KeychainStore

    public init(keychain: KeychainStore) {
        self.keychain = keychain
    }

    public func setRefreshToken(_ token: String, sessionID: UUID) async throws {
        guard !token.isEmpty else { throw SecurityBridgeError.invalidEnvelope }
        var data = try JSONEncoder().encode(RefreshTokenEnvelope(sessionID: sessionID, token: token))
        defer { data.withUnsafeMutableBytes(SecureBytes.erase) }
        try await keychain.setSecret(data, item: OpenVaultConstants.KeychainItem.refreshToken)
    }

    public func refreshToken(sessionID: UUID) async throws -> String? {
        guard var data = try await keychain.getSecret(item: OpenVaultConstants.KeychainItem.refreshToken) else {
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

    public func rotateRefreshToken(_ newToken: String, sessionID: UUID, expectedToken: String) async throws -> Bool {
        guard !newToken.isEmpty else { return false }
        let current = try await refreshToken(sessionID: sessionID)
        guard current == expectedToken else { return false }
        try await setRefreshToken(newToken, sessionID: sessionID)
        return true
    }

    public func removeRefreshToken() async throws {
        try await keychain.removeSecret(item: OpenVaultConstants.KeychainItem.refreshToken)
    }

    public func setRememberedDevice(_ token: String?) async throws {
        if let token, !token.isEmpty {
            var data = Data(token.utf8)
            defer { data.withUnsafeMutableBytes(SecureBytes.erase) }
            try await keychain.setSecret(data, item: OpenVaultConstants.KeychainItem.rememberedDevice)
        } else {
            try await keychain.removeSecret(item: OpenVaultConstants.KeychainItem.rememberedDevice)
        }
    }

    public func rememberedDevice() async throws -> String? {
        guard var data = try await keychain.getSecret(item: OpenVaultConstants.KeychainItem.rememberedDevice) else {
            return nil
        }
        defer { data.withUnsafeMutableBytes(SecureBytes.erase) }
        guard let token = String(data: data, encoding: .utf8), !token.isEmpty else {
            return nil
        }
        return token
    }

    public func setHomelabSecrets(_ bundle: HomelabSecretBundle?) async throws {
        if let bundle, !bundle.isEmpty {
            var data = try JSONEncoder().encode(bundle)
            defer { data.withUnsafeMutableBytes(SecureBytes.erase) }
            try await keychain.setSecret(data, item: OpenVaultConstants.KeychainItem.homelabSecrets)
        } else {
            try await keychain.removeSecret(item: OpenVaultConstants.KeychainItem.homelabSecrets)
        }
    }

    public func homelabSecrets() async throws -> HomelabSecretBundle? {
        guard var data = try await keychain.getSecret(item: OpenVaultConstants.KeychainItem.homelabSecrets) else {
            return nil
        }
        defer { data.withUnsafeMutableBytes(SecureBytes.erase) }
        return try JSONDecoder().decode(HomelabSecretBundle.self, from: data)
    }

    public func clearAll() async {
        try? await keychain.removeSecret(item: OpenVaultConstants.KeychainItem.refreshToken)
        try? await keychain.removeSecret(item: OpenVaultConstants.KeychainItem.rememberedDevice)
        try? await keychain.removeSecret(item: OpenVaultConstants.KeychainItem.homelabSecrets)
    }
}
