import Foundation
import VaultPrimitives

/// Platform-neutral projection of a credential identity stored in `ASCredentialIdentityStore`,
/// enabling background relying-party credential update routing without triggering biometrics.
public struct StoredCredentialIdentityDescriptor: Sendable, Equatable {
    public let kind: CredentialRecordIdentifier.Kind
    public let serviceIdentifier: String
    public let user: String
    public let recordIdentifier: String
    public let credentialID: Data?
    public let userHandle: Data?

    public init(
        kind: CredentialRecordIdentifier.Kind,
        serviceIdentifier: String,
        user: String,
        recordIdentifier: String,
        credentialID: Data? = nil,
        userHandle: Data? = nil
    ) {
        self.kind = kind
        self.serviceIdentifier = serviceIdentifier
        self.user = user
        self.recordIdentifier = recordIdentifier
        self.credentialID = credentialID
        self.userHandle = userHandle
    }
}

/// Resolves which active AutoFill lease(s) should receive a background relying-party
/// `report*` credential update event without leaking relying-party metadata across
/// unrelated signed-in accounts.
public enum CredentialUpdateTargetResolver {
    /// Returns the target lease(s) that should receive `event`.
    ///
    /// Resolution order:
    /// 1. Empty `activeLeases` -> returns `[]`.
    /// 2. Single active lease -> returns `[onlyLease]` without ambiguity.
    /// 3. Multiple active leases -> matches `event` against `storedIdentities` (projected from
    ///    `ASCredentialIdentityStore`) and cryptographically verifies each matched entry's v4
    ///    `CredentialRecordIdentifier` against `activeLeases`. Returns all matched owning leases
    ///    (deduplicated by `accountID`, preserving `activeLeases` priority order).
    /// 4. If no stored identity resolves to an active lease, falls back strictly to
    ///    `activeAccountLease` (when present in `activeLeases`) and NEVER fans out to unrelated
    ///    sibling accounts.
    public static func resolveTargetLeases(
        for event: AutoFillCredentialUpdateEvent,
        activeLeases: [AutoFillLeaseRecord],
        activeAccountLease: AutoFillLeaseRecord?,
        storedIdentities: [StoredCredentialIdentityDescriptor]
    ) -> [AutoFillLeaseRecord] {
        guard !activeLeases.isEmpty else { return [] }
        if activeLeases.count == 1 {
            return activeLeases
        }

        let matchingIdentities = storedIdentities.filter { identity in
            matches(identity: identity, event: event)
        }

        if !matchingIdentities.isEmpty {
            var matchedAccountIDs = Set<String>()
            for identity in matchingIdentities {
                for candidate in activeLeases {
                    if CredentialRecordIdentifier.decode(
                        identity.recordIdentifier,
                        expectedAccountID: candidate.accountID,
                        expectedKind: identity.kind,
                        expectedServiceIdentifier: identity.serviceIdentifier,
                        expectedUser: identity.user
                    ) != nil {
                        matchedAccountIDs.insert(candidate.accountID)
                        break
                    }
                }
            }

            if !matchedAccountIDs.isEmpty {
                var resolved: [AutoFillLeaseRecord] = []
                var seen = Set<String>()
                for lease in activeLeases where matchedAccountIDs.contains(lease.accountID) {
                    if seen.insert(lease.accountID).inserted {
                        resolved.append(lease)
                    }
                }
                if !resolved.isEmpty {
                    return resolved
                }
            }
        }

        if let activeAccountLease,
           activeLeases.contains(where: {
               $0.accountID == activeAccountLease.accountID
                   && $0.sessionID == activeAccountLease.sessionID
           }) {
            return [activeAccountLease]
        }

        return []
    }

    // MARK: - Private Matching Helpers

    private static func matches(
        identity: StoredCredentialIdentityDescriptor,
        event: AutoFillCredentialUpdateEvent
    ) -> Bool {
        switch event {
        case .passkeyUserNameUpdated(let rpID, let userHandle, _, _):
            guard identity.kind == .passkey,
                  rpIDMatches(identity.serviceIdentifier, rpID) else {
                return false
            }
            return identity.userHandle == userHandle

        case .unknownPasskey(let rpID, let credentialID, _):
            guard identity.kind == .passkey,
                  rpIDMatches(identity.serviceIdentifier, rpID) else {
                return false
            }
            return identity.credentialID == credentialID

        case .allAcceptedPasskeys(let rpID, let userHandle, let acceptedCredentialIDs, _):
            guard identity.kind == .passkey,
                  rpIDMatches(identity.serviceIdentifier, rpID) else {
                return false
            }
            if identity.userHandle == userHandle {
                return true
            }
            if let credentialID = identity.credentialID,
               acceptedCredentialIDs.contains(credentialID) {
                return true
            }
            return false

        case .unusedPassword(let domain, let userName, _):
            guard identity.kind == .password,
                  domainMatches(identity.serviceIdentifier, domain) else {
                return false
            }
            let identityUser = identity.user.trimmingCharacters(in: .whitespacesAndNewlines)
            let targetUser = userName.trimmingCharacters(in: .whitespacesAndNewlines)
            return !targetUser.isEmpty
                && identityUser.caseInsensitiveCompare(targetUser) == .orderedSame
        }
    }

    private static func rpIDMatches(_ candidate: String, _ target: String) -> Bool {
        if let normalizedCandidate = BlindIndex.normalizeRPID(candidate),
           let normalizedTarget = BlindIndex.normalizeRPID(target) {
            return normalizedCandidate == normalizedTarget
        }
        let lhs = candidate.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let rhs = target.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return !lhs.isEmpty && lhs == rhs
    }

    private static func domainMatches(_ candidate: String, _ target: String) -> Bool {
        if let candidateHost = BlindIndex.normalizeDomain(candidate)?.host,
           let targetHost = BlindIndex.normalizeDomain(target)?.host {
            return candidateHost == targetHost
        }
        let lhs = candidate.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let rhs = target.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return !lhs.isEmpty && lhs == rhs
    }
}
