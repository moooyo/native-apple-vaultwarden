import Foundation
import VaultPrimitives
import VaultAutoFillEngine

extension SyncEngine {
    // MARK: - AutoFill Identity Publishing

    /// Extracts active login credential identities for `accountID` using zero-secret
    /// `VaultKeyring.decryptIdentityProjections` (single actor hop, zero plaintext secret exposure)
    /// and commits them via the single-owner `MultiAccountIdentityCoordinator`.
    @discardableResult
    public func publishAllIdentities(
        accountID: String,
        lease: AccountSessionLease? = nil
    ) async -> Bool {
        guard await keyring.isUnlocked(accountID: accountID) else { return false }

        let capturedEpoch = await identityCoordinator.beginPublishEpoch(for: accountID)
        guard let activeCiphers = try? await database.ciphers(accountID: accountID, scope: .active) else {
            return false
        }

        var loginRecords: [CipherRecordInput] = []
        loginRecords.reserveCapacity(activeCiphers.count)
        for row in activeCiphers where row.type == CipherType.login.rawValue {
            guard row.deletedDate == nil,
                  row.archivedDate == nil,
                  let cipherType = CipherType(rawValue: row.type),
                  cipherType == .login,
                  let rawEncName = row.encName,
                  let encName = try? EncString(parsing: rawEncName) else {
                continue
            }

            let encCipherKey: EncString?
            if let rawKey = row.encCipherKey {
                guard let parsed = try? EncString(parsing: rawKey) else { continue }
                encCipherKey = parsed
            } else {
                encCipherKey = nil
            }

            // Strictly omit `encNotes` — zero-secret identity projection never touches notes.
            loginRecords.append(
                CipherRecordInput(
                    id: row.id,
                    accountID: row.accountID,
                    type: cipherType,
                    folderID: row.folderID,
                    organizationID: row.organizationID,
                    favorite: row.favorite,
                    reprompt: row.reprompt,
                    edit: row.edit,
                    viewPassword: row.viewPassword,
                    revisionDate: BitwardenJSON.parseISO8601Date(row.revisionDate) ?? Date(timeIntervalSince1970: 0),
                    creationDate: BitwardenJSON.parseISO8601Date(row.creationDate),
                    deletedDate: nil,
                    archivedDate: nil,
                    encName: encName,
                    encNotes: nil,
                    encBlob: row.encBlob,
                    encCipherKey: encCipherKey
                )
            )
        }

        let projections: [LoginIdentityProjection]
        if loginRecords.isEmpty {
            projections = []
        } else {
            do {
                projections = try await keyring.decryptIdentityProjections(
                    accountID: accountID,
                    records: loginRecords
                )
            } catch {
                return false
            }
        }

        var extracted = Set<PublishedCredentialIdentity>()
        for projection in projections {
            extracted.formUnion(Self.makeCredentialIdentities(accountID: accountID, from: projection))
        }

        let keyring = self.keyring
        return await identityCoordinator.publishAccount(
            accountID,
            identities: extracted,
            expectedEpoch: capturedEpoch,
            lease: lease,
            isStillAllowed: {
                await keyring.isUnlocked(accountID: accountID)
            }
        )
    }

    /// Removes all published AutoFill credential identities for `accountID` (e.g., on lock or sign-out).
    public func clearPublishedIdentities(accountID: String) async {
        await identityCoordinator.clearAccount(accountID)
    }

    /// Removes all published AutoFill credential identities across every account.
    public func removeAllPublishedIdentities() async {
        await identityCoordinator.removeAll()
    }

    // MARK: - Zero-Secret Credential Identity Extraction

    static func makeCredentialIdentities(
        accountID: String,
        from projection: LoginIdentityProjection
    ) -> Set<PublishedCredentialIdentity> {
        let rank = projection.favorite ? 10 : 0
        let fallbackUser: String = {
            if let username = projection.username?.trimmingCharacters(in: .whitespacesAndNewlines),
               !username.isEmpty {
                return username
            }
            return projection.name
        }()

        var identities = Set<PublishedCredentialIdentity>()

        // Collect unique service identifiers eligible for AutoFill (excluding `.never` match URIs).
        // Preserve full normalized URLs (`://`, yielding `.URL` in `ASCredentialIdentityStore`)
        // for `.exact`, `.startsWith`, and `.host` entries specifying an explicit non-default port.
        var serviceIdentifiers: [String] = []
        var seenIdentifiers = Set<String>()
        for uriEntry in projection.uris {
            guard let serviceID = Self.publishedServiceIdentifier(for: uriEntry) else { continue }
            if seenIdentifiers.insert(serviceID).inserted {
                serviceIdentifiers.append(serviceID)
            }
        }

        if projection.hasPassword {
            for serviceID in serviceIdentifiers {
                let recordID = CredentialRecordIdentifier.encode(
                    accountID: accountID,
                    cipherID: projection.cipherID,
                    kind: .password,
                    serviceIdentifier: serviceID,
                    user: fallbackUser
                )
                identities.insert(
                    PublishedCredentialIdentity(
                        recordIdentifier: recordID,
                        kind: .password,
                        serviceIdentifier: serviceID,
                        user: fallbackUser,
                        rank: rank
                    )
                )
            }
        }

        if projection.hasValidTOTP {
            for serviceID in serviceIdentifiers {
                let recordID = CredentialRecordIdentifier.encode(
                    accountID: accountID,
                    cipherID: projection.cipherID,
                    kind: .oneTimeCode,
                    serviceIdentifier: serviceID,
                    user: fallbackUser
                )
                identities.insert(
                    PublishedCredentialIdentity(
                        recordIdentifier: recordID,
                        kind: .oneTimeCode,
                        serviceIdentifier: serviceID,
                        user: fallbackUser,
                        rank: rank
                    )
                )
            }
        }

        // Publish discoverable FIDO2 passkey identities with valid private keys.
        for passkey in projection.passkeys {
            if passkey.discoverable?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "false" {
                continue
            }
            guard passkey.hasValidPrivateKey,
                  let rawRPID = passkey.rpID,
                  let normalizedRPID = BlindIndex.normalizeRPID(rawRPID),
                  let rawCredID = passkey.credentialID,
                  let credentialIDData = Self.decodeCredentialIDBytes(rawCredID),
                  !credentialIDData.isEmpty,
                  let rawUserHandle = passkey.userHandle,
                  let userHandleData = Self.decodeBinaryField(rawUserHandle) else {
                continue
            }

            let passkeyUser: String = {
                for candidate in [passkey.userName, passkey.userDisplayName, projection.username] {
                    if let trimmed = candidate?.trimmingCharacters(in: .whitespacesAndNewlines),
                       !trimmed.isEmpty {
                        return trimmed
                    }
                }
                return projection.name
            }()

            let recordID = CredentialRecordIdentifier.encode(
                accountID: accountID,
                cipherID: projection.cipherID,
                kind: .passkey,
                serviceIdentifier: normalizedRPID,
                user: passkeyUser
            )

            identities.insert(
                PublishedCredentialIdentity(
                    recordIdentifier: recordID,
                    kind: .passkey,
                    serviceIdentifier: normalizedRPID,
                    user: passkeyUser,
                    rpID: normalizedRPID,
                    credentialID: credentialIDData,
                    userHandle: userHandleData,
                    rank: rank
                )
            )
        }

        return identities
    }

    static func publishedServiceIdentifier(for uriEntry: PlaintextUri) -> String? {
        let matchType = uriEntry.match ?? .domain
        switch matchType {
        case .never:
            return nil
        case .exact, .startsWith:
            return normalizedFullURLString(from: uriEntry.uri)
        case .host:
            guard let normalized = BlindIndex.normalizeDomain(uriEntry.uri) else { return nil }
            // Whenever a `.host` URI specifies an explicit scheme (`http://` / `https://`) or
            // non-default port, publish a normalized origin URL so `ASCredentialIdentityStore`
            // registers it as `.URL` and strictly enforces scheme, exact host, and port.
            if let originURL = normalizedOriginURLForHostMatch(from: uriEntry.uri) {
                return originURL
            }
            return normalized.host
        case .domain:
            return BlindIndex.normalizeDomain(uriEntry.uri)?.host
        case .regex:
            // Do not blindly publish regex rules containing explicit scheme/path anchors as
            // `.domain` QuickType suggestions; manual AutoFill discovery evaluates the regex.
            let raw = uriEntry.uri.trimmingCharacters(in: .whitespacesAndNewlines)
            if raw.contains("://") || raw.contains("\\/") {
                return nil
            }
            return BlindIndex.normalizeDomain(raw)?.host
        }
    }

    private static func normalizedOriginURLForHostMatch(from rawURI: String) -> String? {
        let trimmed = rawURI.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let hasScheme = trimmed.contains("://")
        let candidate = hasScheme ? trimmed : "https://\(trimmed)"
        guard let components = URLComponents(string: candidate),
              var host = components.host,
              !host.isEmpty else {
            return nil
        }
        let scheme = (components.scheme ?? "https").lowercased()
        guard scheme == "http" || scheme == "https" else { return nil }

        let explicitNonDefaultPort: Int?
        if let port = components.port {
            if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
                explicitNonDefaultPort = nil
            } else {
                explicitNonDefaultPort = port
            }
        } else {
            explicitNonDefaultPort = nil
        }

        guard hasScheme || explicitNonDefaultPort != nil else {
            return nil
        }

        host = host.lowercased()
        while host.hasSuffix(".") {
            host.removeLast()
        }
        guard !host.isEmpty else { return nil }
        var origin = URLComponents()
        origin.scheme = scheme
        origin.host = host
        origin.port = explicitNonDefaultPort
        return origin.string
    }

    private static func normalizedFullURLString(from rawURI: String) -> String? {
        let trimmed = rawURI.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, BlindIndex.normalizeDomain(trimmed) != nil else { return nil }
        let candidate = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        guard var components = URLComponents(string: candidate),
              var host = components.host,
              !host.isEmpty else {
            return nil
        }
        let scheme = (components.scheme ?? "https").lowercased()
        components.scheme = scheme
        host = host.lowercased()
        while host.hasSuffix(".") {
            host.removeLast()
        }
        guard !host.isEmpty else { return nil }
        components.host = host
        if let port = components.port {
            if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
                components.port = nil
            }
        }
        return components.string
    }
}
