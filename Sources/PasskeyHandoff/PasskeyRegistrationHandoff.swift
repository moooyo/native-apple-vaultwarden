import AppShared
import CryptoCore
import Foundation
import KeychainBridge

/// The plaintext payload, used only in memory on either side of the handoff. Its account and
/// queue identifier are authenticated with the rest of the payload, not exposed in an index.
public struct StagedPasskeyRegistration: Codable, Sendable, Equatable {
    fileprivate static let currentVersion = 2
    fileprivate static let maximumBytes = 24_576

    private var version: Int
    public let id: String
    public let accountID: String
    public let cipherID: String?
    public let relyingPartyID: String
    public let userName: String
    public let userDisplayName: String?
    public let userHandle: Data
    public let credentialID: Data
    public let privateKeyPKCS8: Data
    public let creationDate: Date

    public init(
        id: String = UUID().uuidString.lowercased(),
        accountID: String,
        cipherID: String?,
        relyingPartyID: String,
        userName: String,
        userDisplayName: String? = nil,
        userHandle: Data,
        credentialID: Data,
        privateKeyPKCS8: Data,
        creationDate: Date = Date()
    ) {
        version = Self.currentVersion
        self.id = id
        self.accountID = accountID
        self.cipherID = cipherID
        self.relyingPartyID = relyingPartyID
        self.userName = userName
        self.userDisplayName = userDisplayName
        self.userHandle = userHandle
        self.credentialID = credentialID
        self.privateKeyPKCS8 = privateKeyPKCS8
        self.creationDate = creationDate
    }

    public func seal(using encrypt: @Sendable (Data) async throws -> EncString) async throws -> EncString {
        var bytes = try encoded()
        defer { bytes.withUnsafeMutableBytes(SecureBytes.erase) }
        return try await encrypt(bytes)
    }

    package func encoded() throws -> Data {
        guard isValid, version == Self.currentVersion else { throw PasskeyHandoffError.invalidRegistration }
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let bytes = try encoder.encode(self)
        guard bytes.count <= Self.maximumBytes else { throw PasskeyHandoffError.invalidRegistration }
        return bytes
    }

    fileprivate static func decode(
        _ bytes: Data, id: String, accountID: String
    ) throws -> Self {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        guard bytes.count <= maximumBytes,
              let value = try? decoder.decode(Self.self, from: bytes),
              value.version == currentVersion, value.id == id, value.accountID == accountID, value.isValid else {
            throw PasskeyHandoffError.invalidRegistration
        }
        return value
    }

    private var isValid: Bool {
        PasskeyRegistrationHandoff.isValidID(id) && !accountID.isEmpty && !relyingPartyID.isEmpty
            && !userName.isEmpty && !userHandle.isEmpty && !credentialID.isEmpty && !privateKeyPKCS8.isEmpty
    }
}

public enum PasskeyHandoffError: Error, Sendable, Equatable {
    case invalidRegistration
    case sessionChanged
    case keychainUnavailable
    case storageUnavailable
}

public struct SealedPasskeyRegistration: Sendable, Equatable {
    public let id: String
    fileprivate let envelope: EncString

    public func open(
        for accountID: String,
        using decrypt: @Sendable (EncString) async throws -> Data
    ) async throws -> StagedPasskeyRegistration {
        var bytes = try await decrypt(envelope)
        defer { bytes.withUnsafeMutableBytes(SecureBytes.erase) }
        return try StagedPasskeyRegistration.decode(bytes, id: id, accountID: accountID)
    }
}

public struct PendingPasskeyRegistrations: Sendable {
    public fileprivate(set) var registrations: [SealedPasskeyRegistration] = []
    public fileprivate(set) var hasUnreadableEntries = false
}

/// Cross-process durable queue used by the AutoFill extension and main app. A successful
/// stage writes an opaque marker, persists only authenticated ciphertext in the Keychain, then
/// atomically promotes the marker to ready. The ready marker is the registration commit point.
public actor PasskeyRegistrationHandoff {
    private struct Marker: Codable {
        let version: Int
        let id: String
    }

    private static let currentVersion = StagedPasskeyRegistration.currentVersion
    private static let maximumEnvelopeBytes = 2 * StagedPasskeyRegistration.maximumBytes

    private let directoryURL: URL
    private let keychain: KeychainBridge
    private let beforeReadyPromotion: @Sendable () async -> Void
    private let afterReadyPromotion: @Sendable () async -> Void

    public init(
        directoryURL: URL,
        keychain: KeychainBridge,
        beforeReadyPromotion: @escaping @Sendable () async -> Void = {},
        afterReadyPromotion: @escaping @Sendable () async -> Void = {}
    ) {
        self.directoryURL = directoryURL
        self.keychain = keychain
        self.beforeReadyPromotion = beforeReadyPromotion
        self.afterReadyPromotion = afterReadyPromotion
    }

    /// Accept only ciphertext sealed under the exact lease passed to `validate`.
    public func stage(
        id: String,
        envelope: EncString,
        sessionID: String,
        ownerGate: AutoFillAccessGate,
        validate: @Sendable () async throws -> Void
    ) async throws {
        try await stage(id: id, envelope: envelope, validate: validate, permitsCommit: {
            ownerGate.permits(sessionID: sessionID)
        })
    }

    package func stage(
        id: String,
        envelope: EncString,
        validate: @Sendable () async throws -> Void,
        permitsCommit: @Sendable () -> Bool
    ) async throws {
        guard Self.isValidID(id), Self.isSupportedEnvelope(envelope) else {
            throw PasskeyHandoffError.invalidRegistration
        }
        try await validate()
        try await persist(id: id, envelope: envelope, validate: validate, permitsCommit: permitsCommit)
        // The rename transferred ownership. A subsequent lock or task cancellation must
        // never roll back the only private key for a registration we can now complete.
        await afterReadyPromotion()
    }

    private func persist(
        id: String, envelope: EncString,
        validate: @Sendable () async throws -> Void, permitsCommit: @Sendable () -> Bool
    ) async throws {
        guard let files = try await HandoffQueueFiles.open(directoryURL, create: true) else {
            throw PasskeyHandoffError.storageUnavailable
        }
        defer { files.close() }
        let staging = Self.stagingName(id)
        let ready = Self.readyName(id)
        let account = Self.sealedAccount(id)
        guard try !files.exists(ready), try !files.exists(staging) else {
            throw PasskeyHandoffError.storageUnavailable
        }
        let marker = try JSONEncoder().encode(Marker(version: Self.currentVersion, id: id))
        try files.writeMarker(marker, named: staging)
        do {
            try await addEnvelope(envelope, account: account)
        } catch PasskeyHandoffError.storageUnavailable {
            // A Keychain duplicate means an earlier record already owns this identifier.
            // Preserve that existing secret and remove only this attempt's staging marker.
            try? files.remove(staging)
            throw PasskeyHandoffError.storageUnavailable
        } catch {
            // A throwing write might still have committed. Retain the staging cleanup marker
            // unless Keychain confirms removal.
            if (try? await removeSecret(account)) != nil { try? files.remove(staging) }
            throw error
        }
        do {
            await beforeReadyPromotion()
            try Task.checkCancellation()
            try await validate()
            try Task.checkCancellation()
            guard permitsCommit() else { throw PasskeyHandoffError.sessionChanged }
            try files.promote(staging, to: ready)
        } catch {
            if (try? await removeSecret(account)) != nil { try? files.remove(staging) }
            throw error
        }
    }

    public func pendingRegistrations() async throws -> PendingPasskeyRegistrations {
        var result = PendingPasskeyRegistrations()
        guard let files = try await HandoffQueueFiles.open(directoryURL, create: false) else { return result }
        defer { files.close() }
        for name in try files.names().sorted() {
            try Task.checkCancellation()
            let isStaging = name.hasSuffix(".staging")
            guard isStaging || name.hasSuffix(".pending") else { continue }
            let id = String(name.dropLast(8)) // .staging and .pending are both eight bytes.
            guard Self.isValidID(id) else { continue }
            do {
                guard try readMarker(name, id: id, files: files) != nil else { continue }
                if isStaging {
                    // A crash before the ready rename cannot have returned an attestation.
                    // In particular, never recover a rejected lease's failed rollback as ready.
                    try await removeSecret(Self.sealedAccount(id))
                    try files.remove(name)
                } else if let data = try await getSecret(Self.sealedAccount(id)) {
                    result.registrations.append(try Self.sealed(id: id, data: data))
                } else {
                    try files.remove(name)
                }
            } catch {
                // Keep potentially committed data and let healthy entries make progress.
                result.hasUnreadableEntries = true
            }
        }
        return result
    }

    /// Acknowledge only after durable import. Retain the marker if Keychain deletion fails
    /// so a later drain can finish cleaning up the envelope.
    public func acknowledge(id: String) async throws {
        guard Self.isValidID(id) else { throw PasskeyHandoffError.invalidRegistration }
        guard let files = try await HandoffQueueFiles.open(directoryURL, create: false) else { return }
        defer { files.close() }
        let name = Self.readyName(id)
        guard try readMarker(name, id: id, files: files) != nil else { return }
        try await removeSecret(Self.sealedAccount(id))
        try files.remove(name)
    }

    private func readMarker(_ name: String, id: String, files: HandoffQueueFiles) throws -> Marker? {
        guard let data = try files.read(name) else { return nil }
        guard let value = try? JSONDecoder().decode(Marker.self, from: data),
              value.id == id, value.version == Self.currentVersion else {
            throw PasskeyHandoffError.invalidRegistration
        }
        return value
    }

    private func getSecret(_ account: String) async throws -> Data? {
        do { return try await keychain.getSecret(account: account) }
        catch { throw PasskeyHandoffError.keychainUnavailable }
    }

    private func addEnvelope(_ envelope: EncString, account: String) async throws {
        let wire = Data(envelope.stringValue.utf8)
        do { try await keychain.addSecret(wire, account: account, biometryGated: false) }
        catch KeychainError.duplicate { throw PasskeyHandoffError.storageUnavailable }
        catch { throw PasskeyHandoffError.keychainUnavailable }
    }

    private func removeSecret(_ account: String) async throws {
        do { try await keychain.removeSecret(account: account) }
        catch { throw PasskeyHandoffError.keychainUnavailable }
    }

    private static func sealed(id: String, data: Data) throws -> SealedPasskeyRegistration {
        guard data.count <= maximumEnvelopeBytes,
              let wire = String(data: data, encoding: .utf8),
              let envelope = try? EncString(parsing: wire), isSupportedEnvelope(envelope) else {
            throw PasskeyHandoffError.invalidRegistration
        }
        return SealedPasskeyRegistration(id: id, envelope: envelope)
    }

    private static func isSupportedEnvelope(_ envelope: EncString) -> Bool {
        envelope.type == .aesCbc256_HmacSha256_B64 && envelope.iv?.count == 16 && envelope.mac?.count == 32
            && !envelope.ciphertext.isEmpty && envelope.ciphertext.count.isMultiple(of: 16)
            && envelope.ciphertext.count <= StagedPasskeyRegistration.maximumBytes + 16
    }

    private static func readyName(_ id: String) -> String { "\(id).pending" }
    private static func stagingName(_ id: String) -> String { "\(id).staging" }
    private static func sealedAccount(_ id: String) -> String { AppShared.KeychainAccount.passkeyRegistrationPrefix + "v2." + id }
    fileprivate static func isValidID(_ id: String) -> Bool { UUID(uuidString: id)?.uuidString.lowercased() == id }
}
