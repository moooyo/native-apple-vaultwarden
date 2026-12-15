import Foundation
import VaultPrimitives

struct ServerProfileID: RawRepresentable, Sendable, Hashable { let rawValue: String }
struct LocalAccountID: RawRepresentable, Sendable, Hashable { let rawValue: String }
struct RemoteUserID: RawRepresentable, Sendable, Hashable { let rawValue: String }

extension VaultDatabase {
    /// Resolves or creates the local account namespace scoped to `(server_profile, remote_id)`
    /// so identical user subjects on distinct servers never collide.
    func resolveAccount(environment: ServerEnvironment, subject: RemoteUserID) throws -> LocalAccountID {
        guard !subject.rawValue.isEmpty else { throw VaultStorageError.constraintViolation("Missing account subject") }
        return try transaction {
            let profile = try prepareWrite("""
                INSERT INTO server_profile(id, base_url, identity_url, api_url) VALUES (?, ?, ?, ?)
                ON CONFLICT(base_url, identity_url, api_url) DO UPDATE SET base_url = excluded.base_url
                RETURNING id;
                """)
            try profile.bind(UUID().uuidString.lowercased(), at: 1)
            try profile.bind(environment.baseURL.absoluteString, at: 2)
            try profile.bind(environment.identityBaseURL.absoluteString, at: 3)
            try profile.bind(environment.apiBaseURL.absoluteString, at: 4)
            guard try profile.step() == .row, let id = profile.text(at: 0) else {
                throw VaultStorageError.stepFailed("Could not resolve server profile")
            }
            let profileID = ServerProfileID(rawValue: id)
            try profile.stepDone()
            let binding = try prepareWrite("""
                INSERT INTO account_binding(local_id, profile_id, remote_id) VALUES (?, ?, ?)
                ON CONFLICT(profile_id, remote_id) DO UPDATE SET remote_id = excluded.remote_id
                RETURNING local_id;
                """)
            try binding.bind(UUID().uuidString.lowercased(), at: 1)
            try binding.bind(profileID.rawValue, at: 2)
            try binding.bind(subject.rawValue, at: 3)
            guard try binding.step() == .row, let local = binding.text(at: 0) else {
                throw VaultStorageError.stepFailed("Could not resolve account binding")
            }
            try binding.stepDone()
            return LocalAccountID(rawValue: local)
        }
    }

    static func fetchRemoteUserID(
        for accountID: String,
        prepare: (String) throws -> SQLiteStatement
    ) throws -> String {
        let stmt = try prepare("SELECT remote_id FROM account_binding WHERE local_id = ?;")
        try stmt.bind(accountID, at: 1)
        if try stmt.step() == .row, let subject = stmt.text(at: 0) { return subject }
        throw VaultStorageError.notFound
    }

    nonisolated func remoteUserID(for accountID: String) async throws -> String {
        try await performRead { prepare in
            try Self.fetchRemoteUserID(for: accountID, prepare: prepare)
        }
    }

    @_disfavoredOverload
    func remoteUserID(for accountID: String) throws -> String {
        try Self.fetchRemoteUserID(for: accountID, prepare: prepare)
    }
}
