import Foundation
import VaultPrimitives

/// Pull completeness is a user-visible result, not an account-wide write
/// permission. Partial grants live only for this round and this command input.
enum DeliveryEvidence: Sendable {
    case unverified
    case direct
    case complete(SyncWritePermit, key: String?, commands: [Int64: OutboxRow])
    case partial(PartialInventory)

    var canReconcileSends: Bool {
        if case .unverified = self { return false }
        if case .partial(let inventory) = self { return inventory.sends != nil && inventory.protectedKey != nil }
        return true
    }
}

struct PartialInventory: Sendable {
    let permit: SyncWritePermit
    let commands: [Int64: OutboxRow]
    let parents: [Int64: String]
    let items: [String: CipherRow]?
    let folders: [String: FolderRow]?
    let sends: [String: SendResponse]?
    let protectedKey: String?
}

extension VaultDatabase {
    /// Unknown collection permissions are not writable. Check both the
    /// current and the requested collection sets against this same pull.
    func validateCollectionChange(_ command: OutboxRow, target: CipherResponse,
                                  memberships: [OrganizationRow], collections: [CollectionResponse]) throws -> Bool {
        guard target.edit == true, target.deletedDate == nil,
              let owner = target.organizationId,
              memberships.contains(where: { $0.id == owner && $0.enabled && $0.status == 2 && $0.encOrgKey != nil }),
              let local = try cipher(id: command.entityID, accountID: command.accountID),
              local.edit, local.organizationID == owner,
              SyncEngine.revisionDatesMatch(command.lastKnownRevisionDate, BitwardenJSON.formatISO8601Date(target.revisionDate)),
              let requested = try? OutboxCollectionsPayload.decode(from: command.payloadJSON),
              !requested.collectionIDs.isEmpty, let current = target.collectionIds else { return false }
        let writable = Set(collections.filter { $0.organizationId == owner && $0.readOnly == false }.map(\.id))
        return writable.isSuperset(of: current) && writable.isSuperset(of: requested.collectionIDs)
    }

    func hasSendEvidence(_ row: OutboxRow, sends: [String: SendResponse]) throws -> Bool {
        let id = row.accountID
        guard let local = try cachedSend(id: row.entityID, accountID: id) else { return false }
        if row.opType == .create { return local.type == .text && local.accessId.isEmpty }
        let wire = try resolveSendID(row.entityID, accountID: id)
        guard let target = sends[wire], target.type == local.type, target.key == local.key,
              target.accessId == local.accessId, !target.accessId.isEmpty else { return false }
        switch row.opType {
        case .delete, .removePassword, .update:
            let base = row.lastKnownRevisionDate ?? BitwardenJSON.formatISO8601Date(local.revisionDate)
            return SyncEngine.revisionDatesMatch(base, BitwardenJSON.formatISO8601Date(target.revisionDate))
        default: return false
        }
    }

    /// A whole-scope listing can turn a mismatch into actionable review. A
    /// partial listing can only defer that scope. Never compare successors
    /// against the pre-receipt state of their parent command.
    func checkMetadataHeads(_ commands: [OutboxRow], folders: [String: FolderRow],
                            sends: [String: SendResponse]) throws {
        var seenFolders = Set<String>(), seenSends = Set<String>()
        for row in commands {
            switch row.entityType {
            case .folder:
                guard seenFolders.insert(row.entityID).inserted, row.issue == nil, row.opType != .create else { continue }
                if let target = folders[row.entityID], SyncEngine.revisionDatesMatch(row.lastKnownRevisionDate, target.revisionDate) { continue }
            case .send:
                guard seenSends.insert(row.entityID).inserted, row.issue == nil, row.opType != .create else { continue }
                if try hasSendEvidence(row, sends: sends) { continue }
            case .cipher: continue
            }
            _ = try setOutboxIssue(expected: row, issue: row.opType == .delete ? .deleteConflict : .updateConflict)
        }
    }

    /// Called in the same writer transaction as the FIFO, deadline and attempt
    /// CAS. A newly queued or rebased command must obtain its own evidence.
    func permitsDelivery(_ row: OutboxRow, evidence: DeliveryEvidence, permit: SyncWritePermit) throws -> Bool {
        let id = row.accountID
        switch evidence {
        case .unverified: return false
        case .complete(let origin, let key, let commands):
            // Conflict checks and omission decisions were committed together
            // with this inventory. A new command must wait for its own plan.
            guard origin == permit, let original = commands[row.id],
                  original.entityID == row.entityID, original.entityType == row.entityType,
                  original.opType == row.opType, original.payloadJSON == row.payloadJSON,
                  try account(id: id)?.encUserKey == key else { return false }
            // A predecessor's receipt may have advanced the base in this round.
            // A changed body must instead acquire fresh evidence.
            return true
        case .direct:
            // A fast save cannot turn a prior incomplete pull into a full one.
            // A fresh account without a pull has no outstanding rescan marker.
            guard row.opType != .updateCollections else { return false }
            if let state = try syncState(accountID: id), state.lastRevisionDate == nil { return false }
            return true
        case .partial(let proof):
            guard proof.permit == permit, proof.commands[row.id] == row,
                  let key = proof.protectedKey, !key.isEmpty, try account(id: id)?.encUserKey == key else { return false }
            switch row.entityType {
            case .folder:
                guard let folders = proof.folders else { return false }
                if row.opType == .create { return try folder(id: row.entityID, accountID: id) != nil }
                guard row.opType == .update || row.opType == .delete,
                      let target = folders[row.entityID], let base = row.lastKnownRevisionDate else { return false }
                return SyncEngine.revisionDatesMatch(base, target.revisionDate)
            case .send:
                guard let sends = proof.sends else { return false }
                return try hasSendEvidence(row, sends: sends)
            case .cipher:
                guard let items = proof.items else { return false }
                // Never infer organization authority or an absent target from
                // a partial response. A complete pull still handles conflicts.
                if row.opType == .update || row.opType == .create {
                    guard let draft = try? OutboxCipherPayload.decode(from: row.payloadJSON),
                          draft.organizationId == nil, draft.payload.collectionIds?.isEmpty != false,
                          let local = try cipher(id: row.entityID, accountID: id), local.organizationID == nil,
                          local.edit else { return false }
                    let parent = try outboxFolderID(id: row.id, accountID: id)
                    guard parent == proof.parents[row.id] else { return false }
                    if let parent {
                        guard proof.folders?[parent] != nil, try folder(id: parent, accountID: id) != nil else { return false }
                    }
                    if row.opType == .create { return true }
                }
                guard let target = items[row.entityID], target.organizationID == nil, target.edit,
                      let base = row.lastKnownRevisionDate, SyncEngine.revisionDatesMatch(base, target.revisionDate) else { return false }
                if let parent = target.folderID, proof.folders?[parent] == nil { return false }
                switch row.opType {
                case .update:
                    guard let local = try cipher(id: row.entityID, accountID: id) else { return false }
                    return (local.deletedDate == nil) == (target.deletedDate == nil)
                        && (local.archivedDate == nil) == (target.archivedDate == nil)
                case .delete: return true
                case .trash: return target.deletedDate == nil
                case .restore: return target.deletedDate != nil
                case .archive: return target.archivedDate == nil
                case .unarchive: return target.archivedDate != nil
                default: return false
                }
            }
        }
    }
}
