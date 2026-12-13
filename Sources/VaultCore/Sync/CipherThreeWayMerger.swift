import Foundation
import VaultPrimitives

/// Outcome of a deterministic field-level 3-way merge between `(base, local, remote)` cipher states.
public enum CipherMergeResult: Sendable, Equatable {
    /// All non-conflicting field and collection edits merged cleanly into a single cipher.
    case merged(PlaintextCipher)
    /// One or more fields or structural invariants diverged incompatibly; caller MUST park
    /// the outbox row as `.updateConflict` for explicit user resolution.
    case conflict(fields: [String])
}

/// Deterministic, zero-data-loss field-level 3-way merger for offline Bitwarden/Vaultwarden
/// cipher update conflicts.
///
/// Merge semantics:
/// - **Scalars**: If `local == remote` (convergent edit), keep it; if only one side changed
///   relative to `base`, take that side; if both diverged to different values, record a conflict.
/// - **Collections (`collectionIDs`, `uris`, `passkeys`, `fields`)**: Keyed 3-way set merge
///   preserving disjoint additions and single-side removals from either device. For `passkeys`
///   sharing a `credentialID`, monotonic WebAuthn `counter` (`signCount`) advances automatically
///   resolve via `max(localCounter, remoteCounter)` when all other passkey fields match.
/// - **Password History (`passwordHistory`)**: Append-only deduplicated union sorted newest-first
///   (capped to 5 entries per Bitwarden convention), never causing spurious conflicts.
/// - **Structural guards**: Any cipher `type` change, `organizationID` change, or concurrent
///   trash/archive transition aborts to `.conflict`.
public enum CipherThreeWayMerger {
    private static let maximumPasswordHistoryEntries = 5

    public static func merge(
        base: PlaintextCipher,
        local: PlaintextCipher,
        remote: PlaintextCipher
    ) -> CipherMergeResult {
        var conflicts: [String] = []

        // Structural invariants that must never be silently merged.
        if base.type != local.type || base.type != remote.type {
            return .conflict(fields: ["type"])
        }
        if base.organizationID != local.organizationID || base.organizationID != remote.organizationID {
            return .conflict(fields: ["organizationID"])
        }
        if !remote.edit {
            return .conflict(fields: ["edit"])
        }
        if (remote.deletedDate != nil) != (base.deletedDate != nil)
            || (local.deletedDate != nil) != (base.deletedDate != nil)
            || (local.deletedDate != nil && remote.deletedDate == nil)
            || (local.deletedDate == nil && remote.deletedDate != nil) {
            return .conflict(fields: ["deletedDate"])
        }
        if (remote.archivedDate != nil) != (base.archivedDate != nil)
            || (local.archivedDate != nil) != (base.archivedDate != nil)
            || (local.archivedDate != nil && remote.archivedDate == nil)
            || (local.archivedDate == nil && remote.archivedDate != nil) {
            return .conflict(fields: ["archivedDate"])
        }

        // Top-level metadata.
        let name = mergeScalar(
            field: "name",
            base: base.name,
            local: local.name,
            remote: remote.name,
            conflicts: &conflicts
        )
        let notes = mergeScalar(
            field: "notes",
            base: base.notes,
            local: local.notes,
            remote: remote.notes,
            conflicts: &conflicts
        )
        let folderID = mergeScalar(
            field: "folderID",
            base: base.folderID,
            local: local.folderID,
            remote: remote.folderID,
            conflicts: &conflicts
        )
        let favorite = mergeScalar(
            field: "favorite",
            base: base.favorite,
            local: local.favorite,
            remote: remote.favorite,
            conflicts: &conflicts
        )
        let reprompt = mergeScalar(
            field: "reprompt",
            base: base.reprompt,
            local: local.reprompt,
            remote: remote.reprompt,
            conflicts: &conflicts
        )
        let collectionIDs = mergeOrderedSet(
            base: base.collectionIDs,
            local: local.collectionIDs,
            remote: remote.collectionIDs
        )

        // Sub-payloads by cipher type.
        let mergedLogin = mergeLogin(
            base: base.login,
            local: local.login,
            remote: remote.login,
            conflicts: &conflicts
        )
        let mergedCard = mergeCard(
            base: base.card,
            local: local.card,
            remote: remote.card,
            conflicts: &conflicts
        )
        let mergedIdentity = mergeIdentity(
            base: base.identity,
            local: local.identity,
            remote: remote.identity,
            conflicts: &conflicts
        )
        let mergedSecureNote = mergeSecureNote(
            base: base.secureNote,
            local: local.secureNote,
            remote: remote.secureNote,
            conflicts: &conflicts
        )
        let mergedSshKey = mergeSshKey(
            base: base.sshKey,
            local: local.sshKey,
            remote: remote.sshKey,
            conflicts: &conflicts
        )

        let mergedFields = mergeCustomFields(
            base: base.fields,
            local: local.fields,
            remote: remote.fields,
            conflicts: &conflicts
        )
        let mergedPasswordHistory = mergePasswordHistory(
            local: local.passwordHistory,
            remote: remote.passwordHistory
        )

        guard conflicts.isEmpty else {
            return .conflict(fields: conflicts)
        }

        // Server-authoritative permissions, attachments, key status, and lifecycle timestamps
        // come from `remote`.
        return .merged(
            PlaintextCipher(
                id: remote.id ?? local.id ?? base.id,
                type: base.type,
                name: name,
                notes: notes,
                folderID: folderID,
                organizationID: remote.organizationID,
                collectionIDs: collectionIDs,
                favorite: favorite,
                reprompt: reprompt,
                edit: remote.edit,
                viewPassword: remote.viewPassword,
                usesPerItemKey: remote.usesPerItemKey,
                login: mergedLogin,
                card: mergedCard,
                identity: mergedIdentity,
                secureNote: mergedSecureNote,
                sshKey: mergedSshKey,
                fields: mergedFields,
                attachments: remote.attachments,
                passwordHistory: mergedPasswordHistory,
                revisionDate: remote.revisionDate,
                creationDate: remote.creationDate ?? base.creationDate,
                deletedDate: remote.deletedDate,
                archivedDate: remote.archivedDate
            )
        )
    }

    // MARK: - Scalar & Set Primitives

    private static func mergeScalar<T: Equatable>(
        field: String,
        base: T,
        local: T,
        remote: T,
        conflicts: inout [String]
    ) -> T {
        if local == remote {
            return local
        }
        if local == base {
            return remote
        }
        if remote == base {
            return local
        }
        conflicts.append(field)
        return remote
    }

    /// 3-way merge of an ordered unique string list (e.g. `collectionIDs`).
    private static func mergeOrderedSet(
        base: [String],
        local: [String],
        remote: [String]
    ) -> [String] {
        let baseSet = Set(base)
        let localSet = Set(local)
        let remoteSet = Set(remote)

        let localDeleted = baseSet.subtracting(localSet)
        let remoteDeleted = baseSet.subtracting(remoteSet)
        let removed = localDeleted.union(remoteDeleted)

        var result: [String] = []
        var seen = Set<String>()

        for item in remote {
            if !removed.contains(item) || (localSet.contains(item) && !baseSet.contains(item)) {
                if seen.insert(item).inserted {
                    result.append(item)
                }
            }
        }
        for item in local where !baseSet.contains(item) {
            if seen.insert(item).inserted {
                result.append(item)
            }
        }
        return result
    }

    // MARK: - Login, URIs & Passkeys

    private static func mergeLogin(
        base: PlaintextLogin?,
        local: PlaintextLogin?,
        remote: PlaintextLogin?,
        conflicts: inout [String]
    ) -> PlaintextLogin? {
        if base == nil && local == nil && remote == nil {
            return nil
        }
        let b = base ?? PlaintextLogin()
        let l = local ?? PlaintextLogin()
        let r = remote ?? PlaintextLogin()

        let username = mergeScalar(
            field: "login.username",
            base: b.username,
            local: l.username,
            remote: r.username,
            conflicts: &conflicts
        )
        let password = mergeScalar(
            field: "login.password",
            base: b.password,
            local: l.password,
            remote: r.password,
            conflicts: &conflicts
        )
        let totp = mergeScalar(
            field: "login.totp",
            base: b.totp,
            local: l.totp,
            remote: r.totp,
            conflicts: &conflicts
        )
        let uris = mergeURIs(
            base: b.uris,
            local: l.uris,
            remote: r.uris,
            conflicts: &conflicts
        )
        let passkeys = mergePasskeys(
            base: b.passkeys,
            local: l.passkeys,
            remote: r.passkeys,
            conflicts: &conflicts
        )

        let passwordRevisionDate: Date?
        if l.password == r.password {
            switch (l.passwordRevisionDate, r.passwordRevisionDate) {
            case let (ld?, rd?):
                passwordRevisionDate = max(ld, rd)
            case let (ld?, nil):
                passwordRevisionDate = ld
            case let (nil, rd?):
                passwordRevisionDate = rd
            case (nil, nil):
                passwordRevisionDate = nil
            }
        } else if l.password != b.password && r.password == b.password {
            passwordRevisionDate = l.passwordRevisionDate
        } else {
            passwordRevisionDate = r.passwordRevisionDate
        }

        return PlaintextLogin(
            username: username,
            password: password,
            totp: totp,
            uris: uris,
            passkeys: passkeys,
            passwordRevisionDate: passwordRevisionDate
        )
    }

    private static func mergeURIs(
        base: [PlaintextUri],
        local: [PlaintextUri],
        remote: [PlaintextUri],
        conflicts: inout [String]
    ) -> [PlaintextUri] {
        if local == remote { return local }
        if local == base { return remote }
        if remote == base { return local }

        // Keyed 3-way merge by URI string when each side has unique URI strings.
        guard hasUniqueKeys(base, key: \.uri),
              hasUniqueKeys(local, key: \.uri),
              hasUniqueKeys(remote, key: \.uri) else {
            conflicts.append("login.uris")
            return remote
        }

        let baseMap = Dictionary(uniqueKeysWithValues: base.map { ($0.uri, $0) })
        let localMap = Dictionary(uniqueKeysWithValues: local.map { ($0.uri, $0) })
        let remoteMap = Dictionary(uniqueKeysWithValues: remote.map { ($0.uri, $0) })

        var orderedKeys: [String] = []
        var seen = Set<String>()
        for entry in remote where seen.insert(entry.uri).inserted {
            orderedKeys.append(entry.uri)
        }
        for entry in local where seen.insert(entry.uri).inserted {
            orderedKeys.append(entry.uri)
        }

        var merged: [PlaintextUri] = []
        merged.reserveCapacity(orderedKeys.count)

        for uriKey in orderedKeys {
            let b = baseMap[uriKey]
            let l = localMap[uriKey]
            let r = remoteMap[uriKey]

            switch (b, l, r) {
            case (_, let lVal?, let rVal?) where lVal == rVal:
                merged.append(lVal)
            case (let bVal?, let lVal?, let rVal?):
                if lVal == bVal {
                    merged.append(rVal)
                } else if rVal == bVal {
                    merged.append(lVal)
                } else {
                    conflicts.append("login.uris")
                    merged.append(rVal)
                }
            case (nil, let lVal?, let rVal?):
                // Both added the same URI with different match rules.
                conflicts.append("login.uris")
                merged.append(rVal)
                _ = lVal
            case (nil, let lVal?, nil):
                // Added locally.
                merged.append(lVal)
            case (nil, nil, let rVal?):
                // Added remotely.
                merged.append(rVal)
            case (let bVal?, let lVal?, nil):
                // Deleted remotely; honor delete only if untouched locally.
                if lVal != bVal {
                    conflicts.append("login.uris")
                    merged.append(lVal)
                }
            case (let bVal?, nil, let rVal?):
                // Deleted locally; honor delete only if untouched remotely.
                if rVal != bVal {
                    conflicts.append("login.uris")
                    merged.append(rVal)
                }
            case (_, nil, nil):
                break
            }
        }

        return merged
    }

    private static func mergePasskeys(
        base: [PlaintextPasskey],
        local: [PlaintextPasskey],
        remote: [PlaintextPasskey],
        conflicts: inout [String]
    ) -> [PlaintextPasskey] {
        if local == remote { return local }
        if local == base { return remote }
        if remote == base { return local }

        func credKey(_ pk: PlaintextPasskey) -> String? {
            guard let id = pk.credentialID, !id.isEmpty else { return nil }
            return id
        }

        guard let baseMap = uniqueKeyedMap(base, key: credKey),
              let localMap = uniqueKeyedMap(local, key: credKey),
              let remoteMap = uniqueKeyedMap(remote, key: credKey) else {
            conflicts.append("login.passkeys")
            return remote
        }

        var orderedKeys: [String] = []
        var seen = Set<String>()
        for pk in remote {
            if let key = credKey(pk), seen.insert(key).inserted {
                orderedKeys.append(key)
            }
        }
        for pk in local {
            if let key = credKey(pk), seen.insert(key).inserted {
                orderedKeys.append(key)
            }
        }

        var merged: [PlaintextPasskey] = []
        merged.reserveCapacity(orderedKeys.count)

        for key in orderedKeys {
            let b = baseMap[key]
            let l = localMap[key]
            let r = remoteMap[key]

            switch (b, l, r) {
            case (_, let lVal?, let rVal?) where lVal == rVal:
                merged.append(lVal)
            case (let bVal?, let lVal?, let rVal?):
                if lVal == bVal {
                    merged.append(rVal)
                } else if rVal == bVal {
                    merged.append(lVal)
                } else if let counterMerged = mergeMonotonicPasskeyCounter(local: lVal, remote: rVal) {
                    merged.append(counterMerged)
                } else {
                    conflicts.append("login.passkeys")
                    merged.append(rVal)
                }
            case (nil, let lVal?, let rVal?):
                if let counterMerged = mergeMonotonicPasskeyCounter(local: lVal, remote: rVal) {
                    merged.append(counterMerged)
                } else {
                    conflicts.append("login.passkeys")
                    merged.append(rVal)
                }
            case (nil, let lVal?, nil):
                merged.append(lVal)
            case (nil, nil, let rVal?):
                merged.append(rVal)
            case (let bVal?, let lVal?, nil):
                if lVal != bVal {
                    conflicts.append("login.passkeys")
                    merged.append(lVal)
                }
            case (let bVal?, nil, let rVal?):
                if rVal != bVal {
                    conflicts.append("login.passkeys")
                    merged.append(rVal)
                }
            case (_, nil, nil):
                break
            }
        }

        return merged
    }

    /// If `local` and `remote` passkeys differ ONLY in their numeric WebAuthn `counter` (`signCount`),
    /// resolves cleanly to the monotonic maximum counter.
    private static func mergeMonotonicPasskeyCounter(
        local: PlaintextPasskey,
        remote: PlaintextPasskey
    ) -> PlaintextPasskey? {
        var strippedLocal = local
        var strippedRemote = remote
        strippedLocal.counter = nil
        strippedRemote.counter = nil
        guard strippedLocal == strippedRemote else { return nil }

        guard let localCount = local.counter.flatMap({ UInt32($0.trimmingCharacters(in: .whitespacesAndNewlines)) }),
              let remoteCount = remote.counter.flatMap({ UInt32($0.trimmingCharacters(in: .whitespacesAndNewlines)) }) else {
            return nil
        }

        var result = remote
        result.counter = String(max(localCount, remoteCount))
        return result
    }

    // MARK: - Card, Identity, Secure Note & SSH Key

    private static func mergeCard(
        base: PlaintextCard?,
        local: PlaintextCard?,
        remote: PlaintextCard?,
        conflicts: inout [String]
    ) -> PlaintextCard? {
        if base == nil && local == nil && remote == nil {
            return nil
        }
        let b = base ?? PlaintextCard()
        let l = local ?? PlaintextCard()
        let r = remote ?? PlaintextCard()

        return PlaintextCard(
            cardholderName: mergeScalar(field: "card.cardholderName", base: b.cardholderName, local: l.cardholderName, remote: r.cardholderName, conflicts: &conflicts),
            brand: mergeScalar(field: "card.brand", base: b.brand, local: l.brand, remote: r.brand, conflicts: &conflicts),
            number: mergeScalar(field: "card.number", base: b.number, local: l.number, remote: r.number, conflicts: &conflicts),
            expMonth: mergeScalar(field: "card.expMonth", base: b.expMonth, local: l.expMonth, remote: r.expMonth, conflicts: &conflicts),
            expYear: mergeScalar(field: "card.expYear", base: b.expYear, local: l.expYear, remote: r.expYear, conflicts: &conflicts),
            code: mergeScalar(field: "card.code", base: b.code, local: l.code, remote: r.code, conflicts: &conflicts)
        )
    }

    private static func mergeIdentity(
        base: PlaintextIdentity?,
        local: PlaintextIdentity?,
        remote: PlaintextIdentity?,
        conflicts: inout [String]
    ) -> PlaintextIdentity? {
        if base == nil && local == nil && remote == nil {
            return nil
        }
        let b = base ?? PlaintextIdentity()
        let l = local ?? PlaintextIdentity()
        let r = remote ?? PlaintextIdentity()

        return PlaintextIdentity(
            title: mergeScalar(field: "identity.title", base: b.title, local: l.title, remote: r.title, conflicts: &conflicts),
            firstName: mergeScalar(field: "identity.firstName", base: b.firstName, local: l.firstName, remote: r.firstName, conflicts: &conflicts),
            middleName: mergeScalar(field: "identity.middleName", base: b.middleName, local: l.middleName, remote: r.middleName, conflicts: &conflicts),
            lastName: mergeScalar(field: "identity.lastName", base: b.lastName, local: l.lastName, remote: r.lastName, conflicts: &conflicts),
            address1: mergeScalar(field: "identity.address1", base: b.address1, local: l.address1, remote: r.address1, conflicts: &conflicts),
            address2: mergeScalar(field: "identity.address2", base: b.address2, local: l.address2, remote: r.address2, conflicts: &conflicts),
            address3: mergeScalar(field: "identity.address3", base: b.address3, local: l.address3, remote: r.address3, conflicts: &conflicts),
            city: mergeScalar(field: "identity.city", base: b.city, local: l.city, remote: r.city, conflicts: &conflicts),
            state: mergeScalar(field: "identity.state", base: b.state, local: l.state, remote: r.state, conflicts: &conflicts),
            postalCode: mergeScalar(field: "identity.postalCode", base: b.postalCode, local: l.postalCode, remote: r.postalCode, conflicts: &conflicts),
            country: mergeScalar(field: "identity.country", base: b.country, local: l.country, remote: r.country, conflicts: &conflicts),
            company: mergeScalar(field: "identity.company", base: b.company, local: l.company, remote: r.company, conflicts: &conflicts),
            email: mergeScalar(field: "identity.email", base: b.email, local: l.email, remote: r.email, conflicts: &conflicts),
            phone: mergeScalar(field: "identity.phone", base: b.phone, local: l.phone, remote: r.phone, conflicts: &conflicts),
            ssn: mergeScalar(field: "identity.ssn", base: b.ssn, local: l.ssn, remote: r.ssn, conflicts: &conflicts),
            username: mergeScalar(field: "identity.username", base: b.username, local: l.username, remote: r.username, conflicts: &conflicts),
            passportNumber: mergeScalar(field: "identity.passportNumber", base: b.passportNumber, local: l.passportNumber, remote: r.passportNumber, conflicts: &conflicts),
            licenseNumber: mergeScalar(field: "identity.licenseNumber", base: b.licenseNumber, local: l.licenseNumber, remote: r.licenseNumber, conflicts: &conflicts)
        )
    }

    private static func mergeSecureNote(
        base: PlaintextSecureNote?,
        local: PlaintextSecureNote?,
        remote: PlaintextSecureNote?,
        conflicts: inout [String]
    ) -> PlaintextSecureNote? {
        if base == nil && local == nil && remote == nil {
            return nil
        }
        let b = base ?? PlaintextSecureNote()
        let l = local ?? PlaintextSecureNote()
        let r = remote ?? PlaintextSecureNote()

        let mergedType = mergeScalar(
            field: "secureNote.type",
            base: b.type,
            local: l.type,
            remote: r.type,
            conflicts: &conflicts
        )
        return PlaintextSecureNote(type: mergedType)
    }

    private static func mergeSshKey(
        base: PlaintextSshKey?,
        local: PlaintextSshKey?,
        remote: PlaintextSshKey?,
        conflicts: inout [String]
    ) -> PlaintextSshKey? {
        if base == nil && local == nil && remote == nil {
            return nil
        }
        let b = base ?? PlaintextSshKey()
        let l = local ?? PlaintextSshKey()
        let r = remote ?? PlaintextSshKey()

        return PlaintextSshKey(
            privateKey: mergeScalar(field: "sshKey.privateKey", base: b.privateKey, local: l.privateKey, remote: r.privateKey, conflicts: &conflicts),
            publicKey: mergeScalar(field: "sshKey.publicKey", base: b.publicKey, local: l.publicKey, remote: r.publicKey, conflicts: &conflicts),
            keyFingerprint: mergeScalar(field: "sshKey.keyFingerprint", base: b.keyFingerprint, local: l.keyFingerprint, remote: r.keyFingerprint, conflicts: &conflicts)
        )
    }

    // MARK: - Custom Fields & Password History

    private struct CustomFieldKey: Hashable {
        let type: FieldType
        let name: String
        let linkedID: Int?
    }

    private static func mergeCustomFields(
        base: [PlaintextField],
        local: [PlaintextField],
        remote: [PlaintextField],
        conflicts: inout [String]
    ) -> [PlaintextField] {
        if local == remote { return local }
        if local == base { return remote }
        if remote == base { return local }

        func fieldKey(_ field: PlaintextField) -> CustomFieldKey? {
            guard let name = field.name else { return nil }
            return CustomFieldKey(type: field.type, name: name, linkedID: field.linkedID)
        }

        guard let baseMap = uniqueKeyedMap(base, key: fieldKey),
              let localMap = uniqueKeyedMap(local, key: fieldKey),
              let remoteMap = uniqueKeyedMap(remote, key: fieldKey) else {
            conflicts.append("fields")
            return remote
        }

        var orderedKeys: [CustomFieldKey] = []
        var seen = Set<CustomFieldKey>()
        for f in remote {
            if let key = fieldKey(f), seen.insert(key).inserted {
                orderedKeys.append(key)
            }
        }
        for f in local {
            if let key = fieldKey(f), seen.insert(key).inserted {
                orderedKeys.append(key)
            }
        }

        var merged: [PlaintextField] = []
        merged.reserveCapacity(orderedKeys.count)

        for key in orderedKeys {
            let b = baseMap[key]
            let l = localMap[key]
            let r = remoteMap[key]
            let label = key.name.isEmpty ? "fields" : "fields.\(key.name)"

            switch (b, l, r) {
            case (_, let lVal?, let rVal?) where lVal == rVal:
                merged.append(lVal)
            case (let bVal?, let lVal?, let rVal?):
                if lVal == bVal {
                    merged.append(rVal)
                } else if rVal == bVal {
                    merged.append(lVal)
                } else {
                    conflicts.append(label)
                    merged.append(rVal)
                }
            case (nil, .some, let rVal?):
                // Both added the same named field with different values.
                conflicts.append(label)
                merged.append(rVal)
            case (nil, let lVal?, nil):
                merged.append(lVal)
            case (nil, nil, let rVal?):
                merged.append(rVal)
            case (let bVal?, let lVal?, nil):
                if lVal != bVal {
                    conflicts.append(label)
                    merged.append(lVal)
                }
            case (let bVal?, nil, let rVal?):
                if rVal != bVal {
                    conflicts.append(label)
                    merged.append(rVal)
                }
            case (_, nil, nil):
                break
            }
        }

        return merged
    }

    private static func mergePasswordHistory(
        local: [PlaintextPasswordHistory],
        remote: [PlaintextPasswordHistory]
    ) -> [PlaintextPasswordHistory] {
        if local == remote { return local }
        var seen = Set<PlaintextPasswordHistory>()
        var combined: [PlaintextPasswordHistory] = []
        combined.reserveCapacity(remote.count + local.count)
        for entry in remote where seen.insert(entry).inserted {
            combined.append(entry)
        }
        for entry in local where seen.insert(entry).inserted {
            combined.append(entry)
        }
        combined.sort { lhs, rhs in
            if lhs.lastUsedDate != rhs.lastUsedDate {
                return lhs.lastUsedDate > rhs.lastUsedDate
            }
            return lhs.password < rhs.password
        }
        if combined.count > maximumPasswordHistoryEntries {
            return Array(combined.prefix(maximumPasswordHistoryEntries))
        }
        return combined
    }

    // MARK: - Keying Helpers

    private static func hasUniqueKeys<Element, Key: Hashable>(
        _ elements: [Element],
        key: (Element) -> Key
    ) -> Bool {
        var seen = Set<Key>()
        seen.reserveCapacity(elements.count)
        for element in elements {
            if !seen.insert(key(element)).inserted {
                return false
            }
        }
        return true
    }

    private static func uniqueKeyedMap<Element, Key: Hashable>(
        _ elements: [Element],
        key: (Element) -> Key?
    ) -> [Key: Element]? {
        var map: [Key: Element] = [:]
        map.reserveCapacity(elements.count)
        for element in elements {
            guard let k = key(element), map[k] == nil else {
                return nil
            }
            map[k] = element
        }
        return map
    }
}
