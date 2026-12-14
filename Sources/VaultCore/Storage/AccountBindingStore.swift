import Foundation
import VaultPrimitives

struct ServerProfileID: RawRepresentable, Sendable, Hashable { let rawValue: String }
struct LocalAccountID: RawRepresentable, Sendable, Hashable { let rawValue: String }
struct RemoteUserID: RawRepresentable, Sendable, Hashable { let rawValue: String }

extension VaultDatabase {
    func activateWriter(_ lease: AccountSessionLease) throws {
        guard try session(accountID: lease.accountID)?.sessionID == lease.sessionID else {
            throw VaultStorageError.constraintViolation("Session is no longer available")
        }
        if activeWriterLeases[lease.accountID]?.matches(lease) != true {
            try transaction { try recoverRetiredWriter(accountID: lease.accountID) }
        }
        activeWriterLeases[lease.accountID] = lease
    }

    /// Called only by a transition owner with the old writer excluded. As at
    /// process restart, a create without its dispatch marker is still safe.
    func recoverRetiredWriter(accountID: String) throws {
        let recover = try prepareWrite("""
            UPDATE command_attempt SET state = CASE WHEN command_id IN (
                SELECT id FROM outbox WHERE account_id = ?1 AND op_type = 'create' AND issue IS NULL
            ) THEN 'retryScheduled' ELSE 'uncertain' END, next_attempt_at = NULL
            WHERE state = 'inFlight' AND command_id IN (SELECT id FROM outbox WHERE account_id = ?1);
            """)
        try recover.bind(accountID, at: 1)
        try recover.stepDone()
        let park = try prepareWrite("""
            UPDATE outbox SET issue = CASE WHEN op_type = 'delete' THEN 'deleteConflict' ELSE 'updateConflict' END
            WHERE account_id = ? AND op_type <> 'create' AND issue IS NULL AND id IN
                (SELECT command_id FROM command_attempt WHERE state = 'uncertain');
            """)
        try park.bind(accountID, at: 1)
        try park.stepDone()
        if try changes() > 0 { try bumpSourceRevisionInCurrentTransaction(accountID: accountID) }
    }

    func fenceWriter(accountID: String) { activeWriterLeases.removeValue(forKey: accountID) }
    func fenceAllWriters() { activeWriterLeases.removeAll() }

    func accepts(_ lease: AccountSessionLease) throws -> Bool {
        guard activeWriterLeases[lease.accountID]?.matches(lease) == true else { return false }
        return try session(accountID: lease.accountID)?.sessionID == lease.sessionID
    }

    /// Reserve the namespace before entering the account's serialized session transition.
    /// A reservation alone never creates a signed-in or unlockable account.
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

    func remoteUserID(for accountID: String) throws -> String {
        let stmt = try prepare("SELECT remote_id FROM account_binding WHERE local_id = ?;")
        try stmt.bind(accountID, at: 1)
        if try stmt.step() == .row, let subject = stmt.text(at: 0) { return subject }
        throw VaultStorageError.notFound
    }
}
