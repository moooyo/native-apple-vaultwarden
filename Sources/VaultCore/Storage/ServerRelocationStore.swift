import Foundation
import VaultCoreAPI
import VaultAutoFillEngine
import VaultPrimitives

struct ServerRoute: Sendable, Equatable {
    let base: String
    let identity: String
    let api: String

    init(_ environment: ServerEnvironment) {
        base = environment.baseURL.absoluteString
        identity = environment.identityBaseURL.absoluteString
        api = environment.apiBaseURL.absoluteString
    }
}

struct RelocationSource: Sendable, Equatable {
    let account: AccountRow
    let profileID: String
    let subject: String
    let siblings: Int
    let revision: UInt64
    let config: String?
    let changes: [PendingChangeSummary]
    let blocked: Int
    let uploads: Int
}

extension VaultDatabase {
    func clearRelocationCleanupMarker(accountID: String) throws {
        let stmt = try prepareWrite("DELETE FROM app_preference WHERE key = ?;")
        try stmt.bind(VaultContainer.relocationCleanupKey(accountID), at: 1)
        try stmt.stepDone()
    }

    private func profileID(for route: ServerRoute) throws -> String? {
        let stmt = try prepare("SELECT id FROM server_profile WHERE base_url = ? AND identity_url = ? AND api_url = ?;")
        try stmt.bind(route.base, at: 1)
        try stmt.bind(route.identity, at: 2)
        try stmt.bind(route.api, at: 3)
        return try stmt.step() == .row ? stmt.text(at: 0) : nil
    }

    /// A login can have reserved a binding before a concurrent move. Recheck it
    /// before installing either a password or a device-login session.
    func requireBinding(accountID: String, route: ServerRoute) throws {
        let check = try prepare("SELECT profile_id FROM account_binding WHERE local_id = ?;")
        try check.bind(accountID, at: 1)
        guard try check.step() == .row, let profile = check.text(at: 0),
              try profileID(for: route) == profile else {
            throw VaultCoreError.conflict("The server address changed. Sign in again.")
        }
    }

    func relocationSource(lease: AccountSessionLease, destination: ServerRoute, frozen: Bool = false) throws -> RelocationSource {
        let id = lease.accountID
        guard try activeSession()?.sessionID == lease.sessionID,
              try session(accountID: id)?.sessionID == lease.sessionID,
              let account = try account(id: id) else { throw VaultCoreError.notAuthenticated }
        if !frozen, try !accepts(lease) { throw VaultCoreError.locked }
        let binding = try prepare("""
            SELECT profile_id, remote_id, (SELECT count(*) FROM account_binding b JOIN account a ON a.id = b.local_id
                WHERE b.profile_id = source.profile_id AND b.local_id <> source.local_id)
            FROM account_binding source WHERE local_id = ?;
            """)
        try binding.bind(id, at: 1)
        guard try binding.step() == .row, let profile = binding.text(at: 0), let subject = binding.text(at: 1),
              let siblings = binding.int(at: 2) else { throw VaultStorageError.notFound }
        if let target = try profileID(for: destination) {
            guard profile != target else { throw VaultCoreError.invalidInput("Choose a different server address.") }
            let existing = try prepare("SELECT 1 FROM account_binding WHERE profile_id = ? AND remote_id = ?;")
            try existing.bind(target, at: 1)
            try existing.bind(subject, at: 2)
            guard try existing.step() == .done else {
                throw VaultCoreError.conflict("This account already exists at the new address. Accounts cannot be merged.")
            }
        }
        let pending = try pendingChangeSummaries(accountID: id)
        // Permit only personal creates known not to have reached the old server.
        // Updates, deletes, Sends, organization writes and ambiguous claims stay put.
        let safe = try prepare("""
            SELECT count(*) FROM outbox o LEFT JOIN command_attempt t ON t.command_id = o.id
            WHERE o.account_id = ? AND o.op_type = 'create' AND o.issue IS NULL
              AND (t.state IS NULL OR t.state = 'retryScheduled')
              AND ((o.entity_type = 'folder' AND EXISTS (
                     SELECT 1 FROM folder f WHERE f.account_id = o.account_id AND f.id = o.entity_id))
                OR (o.entity_type = 'cipher' AND EXISTS (
                     SELECT 1 FROM cipher c WHERE c.account_id = o.account_id AND c.id = o.entity_id AND c.organization_id IS NULL)));
            """)
        try safe.bind(id, at: 1)
        guard try safe.step() == .row, let count = safe.int(at: 0) else { throw VaultStorageError.notFound }
        return try RelocationSource(account: account, profileID: profile, subject: subject, siblings: siblings,
                                    revision: vaultRevisionState(accountID: id).revision,
                                    config: preferenceJSON(forKey: VaultContainer.homelabConfigPreferenceKey(for: id)),
                                    changes: pending, blocked: pending.count - count, uploads: uploadCount(accountID: id))
    }

    /// Verify coverage without applying the candidate pull. A restored but older
    /// server must not turn missing records into authoritative local deletions.
    func checkRelocationInventory(_ response: SyncResponse, source: RelocationSource) throws {
        let accountID = source.account.id
        let cipherIDs = Set(response.ciphers.map(\.id))
        let folderIDs = Set(response.folders.map(\.id))
        let sendIDs = Set(response.sends.map(\.id))
        let organizationIDs = Set(response.profile.organizations.map(\.id))
        let collectionIDs = Set(response.collections.map(\.id))
        let localCiphers = Set(source.changes.filter { $0.entityType == .cipher }.map(\.entityID))
        let localFolders = Set(source.changes.filter { $0.entityType == .folder }.map(\.entityID))
        guard response.profile.id == source.subject, SyncEngine.collectRawDecodeDrops(from: response).isEmpty,
              cipherIDs.count == response.cipherResults.count, folderIDs.count == response.folderResults.count,
              sendIDs.count == response.sendResults.count, collectionIDs.count == response.collectionResults.count,
              organizationIDs.count == response.profile.organizations.count,
              localCiphers.isDisjoint(with: cipherIDs), localFolders.isDisjoint(with: folderIDs) else {
            throw VaultCoreError.conflict("The new server returned an incomplete or ambiguous vault.")
        }
        let inventory = try prepare("""
            SELECT id, revision_date, organization_id FROM cipher WHERE account_id = ?;
            """)
        try inventory.bind(accountID, at: 1)
        let bindings = try incomingEntities(accountID: accountID)
        var remote: [String: CipherResponse] = [:]
        for record in response.ciphers {
            let local = try bindings.cipher(record)
            remote[local.id] = local
        }
        while try inventory.step() == .row {
            guard let id = inventory.text(at: 0) else { throw VaultStorageError.notFound }
            if localCiphers.contains(id) { continue }
            guard let item = remote[id], item.organizationId == inventory.text(at: 2),
                  let revision = inventory.text(at: 1).flatMap(BitwardenJSON.parseISO8601Date),
                  item.revisionDate.timeIntervalSince(revision) >= -0.001 else {
                throw VaultCoreError.conflict("The new server is missing items or has older revisions. Sync both servers first.")
            }
        }
        let missing = VaultCoreError.conflict("The new server is missing vault data or has older revisions.")
        let attachments = try prepare("SELECT cipher_id, id FROM attachment WHERE account_id = ?;")
        try attachments.bind(accountID, at: 1)
        while try attachments.step() == .row {
            guard let owner = attachments.text(at: 0), let id = attachments.text(at: 1),
                  remote[owner]?.attachments?.contains(where: { $0.id == id }) == true else { throw missing }
        }
        let folderDates = Dictionary(uniqueKeysWithValues: try response.folders.map { (try bindings.folder($0.id), $0.revisionDate) })
        for folder in try folders(accountID: accountID) where !localFolders.contains(folder.id) {
            guard let date = folderDates[folder.id], let revision = BitwardenJSON.parseISO8601Date(folder.revisionDate),
                  date.timeIntervalSince(revision) >= -0.001 else { throw missing }
        }
        let sendDates = Dictionary(uniqueKeysWithValues: try response.sends.map { (try localSendID($0.id, accountID: accountID), $0.revisionDate) })
        let decoder = BitwardenJSON.decoder()
        for send in try sendRows(accountID: accountID) {
            let cached = try decoder.decode(SendResponse.self, from: Data(send.encBlob.utf8))
            guard let date = sendDates[send.id], date.timeIntervalSince(cached.revisionDate) >= -0.001 else { throw missing }
        }
        let owners = Dictionary(uniqueKeysWithValues: response.collections.map { ($0.id, $0.organizationId) })
        guard try organizations(accountID: accountID).allSatisfy({ organizationIDs.contains($0.id) }),
              try collections(accountID: accountID).allSatisfy({ owners[$0.id] == $0.organizationID }) else { throw missing }
    }

    /// One writer turn closes admission between reviewing the last command and
    /// stopping the old runtime. No SQL transaction spans Keychain or network I/O.
    func freezeRelocation(_ ticket: RelocationTicket) throws {
        guard try relocationSource(lease: ticket.lease, destination: ticket.destination) == ticket.source else {
            throw VaultCoreError.conflict("The account changed. Review the move again.")
        }
        fenceWriter(accountID: ticket.lease.accountID)
    }

    /// Called inside the same transaction as account metadata and the fresh session.
    func activateRelocation(_ activation: RelocationActivation) throws {
        let ticket = activation.ticket
        let id = ticket.lease.accountID
        let route = ticket.destination
        guard try relocationSource(lease: ticket.lease, destination: route, frozen: true) == ticket.source,
              activeWriterLeases[id] == nil else { throw VaultCoreError.conflict("The move is no longer current.") }
        let old = ticket.source.profileID
        let existing = try profileID(for: route)
        let count = try prepare("SELECT count(*) FROM account_binding WHERE profile_id = ?;")
        try count.bind(old, at: 1)
        guard try count.step() == .row else { throw VaultStorageError.notFound }
        let exclusive = count.int(at: 0) == 1
        try count.reset()
        if exclusive && existing == nil {
            let update = try prepareWrite("UPDATE server_profile SET base_url = ?, identity_url = ?, api_url = ? WHERE id = ?;")
            try update.bind(route.base, at: 1)
            try update.bind(route.identity, at: 2)
            try update.bind(route.api, at: 3)
            try update.bind(old, at: 4)
            try update.stepDone()
        } else {
            // Shared profiles split one confirmed binding at a time. Other local
            // accounts, including retained signed-out accounts, keep the old route.
            let target = existing ?? UUID().uuidString.lowercased()
            if existing == nil {
                let insert = try prepareWrite("INSERT INTO server_profile(id, base_url, identity_url, api_url) VALUES (?, ?, ?, ?);")
                try insert.bind(target, at: 1)
                try insert.bind(route.base, at: 2)
                try insert.bind(route.identity, at: 3)
                try insert.bind(route.api, at: 4)
                try insert.stepDone()
            }
            let move = try prepareWrite("UPDATE account_binding SET profile_id = ? WHERE local_id = ? AND profile_id = ?;")
            try move.bind(target, at: 1)
            try move.bind(id, at: 2)
            try move.bind(old, at: 3)
            try move.stepDone()
            guard try changes() == 1 else { throw VaultStorageError.notFound }
        }
        let clear = try prepareWrite("UPDATE account SET identity_url = NULL, api_url = NULL, revision_date = NULL WHERE id = ?;")
        try clear.bind(id, at: 1)
        try clear.stepDone()
        let reset = try prepareWrite("DELETE FROM sync_state WHERE account_id = ?;")
        try reset.bind(id, at: 1)
        try reset.stepDone()
        try setPreferenceJSON(activation.configJSON, forKey: VaultContainer.homelabConfigPreferenceKey(for: id))
        let mode = String(decoding: try JSONEncoder().encode(AutoFillAccessMode.activeAppSession), as: UTF8.self)
        try setPreferenceJSON(mode, forKey: VaultContainer.autoFillAccessModePreferenceKey(for: id))
        try bumpVaultRevision(accountID: id, dirtyTargets: .all)
    }
}
