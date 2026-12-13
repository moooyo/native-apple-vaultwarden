import CryptoKit
import Darwin
import Foundation
import VaultCrypto
import VaultProtocol

/// Core-exclusive storage abstraction for OAuth refresh tokens and 2FA remembered-device tokens.
///
/// Architectural invariant: these tokens MUST NEVER be stored in SQLCipher (`openvault.sqlite`)
/// or in the shared AutoFill Keychain access group (`*.shared`), ensuring read-only AutoFill
/// extensions cannot harvest long-lived authentication credentials even while locked.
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
    func clearAccount(accountID: String) async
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

    public func clearAccount(accountID: String) async {
        guard !accountID.isEmpty else { return }
        try? await keychain.removeSecret(
            account: OpenVaultConstants.KeychainAccount.refreshToken(accountID: accountID)
        )
        try? await keychain.removeSecret(
            account: OpenVaultConstants.KeychainAccount.rememberedDevice(accountID: accountID)
        )
    }
}

/// Authenticated AES-256-GCM file-backed `SessionTokenStoring` for unsigned local macOS XPC builds
/// where Data Protection Keychain is unavailable and no AutoFill extension is embedded.
///
/// Stored strictly inside `OpenVaultCore.xpc`'s private sandbox data directory with POSIX `0o600`
/// permissions and completely separate from `openvault.sqlite`.
public actor EncryptedFileSessionTokenStore: SessionTokenStoring {
    private struct RefreshTokenEntry: Codable, Sendable, Equatable {
        let sessionID: UUID
        let token: String
    }

    private struct StorePayload: Codable, Sendable {
        var refreshTokens: [String: RefreshTokenEntry] = [:]
        var rememberedDevices: [String: String] = [:]
    }

    private static let hkdfInfo = Data("OpenVault.LocalSessionTokens.v1".utf8)
    private static let aad = Data("OpenVault.LocalSessionTokens.AAD.v1".utf8)

    private let fileURL: URL
    private let keyBuffer: ErasableBuffer

    public init(fileURL: URL, masterSecret: Data) throws {
        guard !masterSecret.isEmpty else {
            throw SecurityBridgeError.invalidUserKey
        }
        let derived = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: masterSecret),
            salt: Data(),
            info: Self.hkdfInfo,
            outputByteCount: 32
        )
        let derivedBuffer: ErasableBuffer = derived.withUnsafeBytes { raw in
            let buffer = ErasableBuffer(count: raw.count)
            buffer.withUnsafeMutableBytes { $0.copyMemory(from: raw) }
            return buffer
        }
        self.fileURL = fileURL
        self.keyBuffer = derivedBuffer
    }

    deinit {
        keyBuffer.erase()
    }

    public func setRefreshToken(_ token: String, accountID: String, sessionID: UUID) async throws {
        guard !accountID.isEmpty, !token.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        var payload = try loadPayload()
        payload.refreshTokens[accountID] = RefreshTokenEntry(sessionID: sessionID, token: token)
        try savePayload(payload)
    }

    public func refreshToken(accountID: String, sessionID: UUID) async throws -> String? {
        guard !accountID.isEmpty else { return nil }
        let payload = try loadPayload()
        guard let entry = payload.refreshTokens[accountID],
              entry.sessionID == sessionID,
              !entry.token.isEmpty else {
            return nil
        }
        return entry.token
    }

    public func rotateRefreshToken(
        _ newToken: String,
        accountID: String,
        sessionID: UUID,
        expectedToken: String
    ) async throws -> Bool {
        guard !accountID.isEmpty, !newToken.isEmpty else { return false }
        var payload = try loadPayload()
        guard let existing = payload.refreshTokens[accountID],
              existing.sessionID == sessionID,
              existing.token == expectedToken else {
            return false
        }
        payload.refreshTokens[accountID] = RefreshTokenEntry(sessionID: sessionID, token: newToken)
        try savePayload(payload)
        return true
    }

    public func removeRefreshToken(accountID: String) async throws {
        guard !accountID.isEmpty else { return }
        var payload = try loadPayload()
        if payload.refreshTokens.removeValue(forKey: accountID) != nil {
            try savePayload(payload)
        }
    }

    public func setRememberedDevice(_ token: String?, accountID: String) async throws {
        guard !accountID.isEmpty else { return }
        var payload = try loadPayload()
        if let token, !token.isEmpty {
            payload.rememberedDevices[accountID] = token
        } else {
            payload.rememberedDevices.removeValue(forKey: accountID)
        }
        try savePayload(payload)
    }

    public func rememberedDevice(accountID: String) async throws -> String? {
        guard !accountID.isEmpty else { return nil }
        let payload = try loadPayload()
        guard let token = payload.rememberedDevices[accountID], !token.isEmpty else {
            return nil
        }
        return token
    }

    public func clearAccount(accountID: String) async {
        guard !accountID.isEmpty else { return }
        guard var payload = try? loadPayload() else { return }
        let removedRT = payload.refreshTokens.removeValue(forKey: accountID) != nil
        let removedRD = payload.rememberedDevices.removeValue(forKey: accountID) != nil
        if removedRT || removedRD {
            try? savePayload(payload)
        }
    }

    // MARK: - Encrypted File Persistence

    private func loadPayload() throws -> StorePayload {
        var st = stat()
        if Darwin.lstat(fileURL.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFLNK {
            throw SecurityBridgeError.storageUnavailable
        }
        guard FileManager.default.fileExists(atPath: fileURL.path) else {
            return StorePayload()
        }
        let sealedBytes: Data
        do {
            sealedBytes = try Data(contentsOf: fileURL)
        } catch {
            throw SecurityBridgeError.storageUnavailable
        }
        guard !sealedBytes.isEmpty else {
            return StorePayload()
        }
        var plaintext: Data = try keyBuffer.withLiveBytes { keyBytes in
            guard !keyBytes.isEmpty else { throw SecurityBridgeError.invalidUserKey }
            let box = try AES.GCM.SealedBox(combined: sealedBytes)
            return try AES.GCM.open(box, using: SymmetricKey(data: keyBytes), authenticating: Self.aad)
        }
        defer { plaintext.withUnsafeMutableBytes(SecureBytes.erase) }
        guard let decoded = try? JSONDecoder().decode(StorePayload.self, from: plaintext) else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        return decoded
    }

    private func savePayload(_ payload: StorePayload) throws {
        var st = stat()
        if Darwin.lstat(fileURL.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFLNK {
            throw SecurityBridgeError.storageUnavailable
        }
        var plaintext = try JSONEncoder().encode(payload)
        defer { plaintext.withUnsafeMutableBytes(SecureBytes.erase) }

        let sealedBytes: Data = try keyBuffer.withLiveBytes { keyBytes in
            guard !keyBytes.isEmpty else { throw SecurityBridgeError.invalidUserKey }
            let sealed = try AES.GCM.seal(plaintext, using: SymmetricKey(data: keyBytes), authenticating: Self.aad)
            guard let combined = sealed.combined else {
                throw SecurityBridgeError.storageUnavailable
            }
            return combined
        }

        let directory = fileURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(
            at: directory,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: NSNumber(value: Int(0o700))]
        )
        let tempURL = directory.appendingPathComponent(".\(fileURL.lastPathComponent).\(UUID().uuidString.lowercased()).tmp")
        let fd = Darwin.open(tempURL.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else {
            throw SecurityBridgeError.storageUnavailable
        }
        do {
            try sealedBytes.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                var written = 0
                while written < raw.count {
                    let count = Darwin.write(fd, base.advanced(by: written), raw.count - written)
                    if count <= 0 {
                        throw SecurityBridgeError.storageUnavailable
                    }
                    written += count
                }
            }
            _ = Darwin.fsync(fd)
            _ = Darwin.close(fd)
        } catch {
            _ = Darwin.close(fd)
            _ = Darwin.unlink(tempURL.path)
            throw error
        }

        if Darwin.rename(tempURL.path, fileURL.path) != 0 {
            _ = Darwin.unlink(tempURL.path)
            throw SecurityBridgeError.storageUnavailable
        }
    }
}
