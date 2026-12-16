import AuthenticationServices
import Foundation
import os
import VaultAutoFillEngine
import VaultPrimitives

/// Value-type representation of a credential identity published to the system AutoFill store.
public struct PublishedCredentialIdentity: Sendable, Equatable, Hashable, Codable {
    public let recordIdentifier: String
    public let kind: CredentialRecordIdentifier.Kind
    public let serviceIdentifier: String
    public let user: String
    public let rpID: String?
    public let credentialID: Data?
    public let userHandle: Data?
    public let rank: Int

    public init(
        recordIdentifier: String,
        kind: CredentialRecordIdentifier.Kind,
        serviceIdentifier: String,
        user: String,
        rpID: String? = nil,
        credentialID: Data? = nil,
        userHandle: Data? = nil,
        rank: Int = 0
    ) {
        self.recordIdentifier = recordIdentifier
        self.kind = kind
        self.serviceIdentifier = serviceIdentifier
        self.user = user
        self.rpID = rpID
        self.credentialID = credentialID
        self.userHandle = userHandle
        self.rank = rank
    }
}

/// Minimal abstraction for full-replacement publishing to `ASCredentialIdentityStore`.
public protocol CredentialIdentityPublishing: Sendable {
    func replaceAll(_ identities: [PublishedCredentialIdentity]) async
    func removeAll() async
}

/// No-op publisher used by unsigned/local builds and unit tests.
public struct NoopCredentialIdentityPublisher: CredentialIdentityPublishing {
    public init() {}
    public func replaceAll(_ identities: [PublishedCredentialIdentity]) async {}
    public func removeAll() async {}
}

/// Production publisher targeting `ASCredentialIdentityStore.shared` using full atomic replacement.
public final class SystemCredentialIdentityPublisher: CredentialIdentityPublishing, Sendable {
    private let logger = Logger(subsystem: "dev.moooyo.openvault", category: "CredentialIdentityPublisher")

    public init() {}

    public func replaceAll(_ identities: [PublishedCredentialIdentity]) async {
        let store = ASCredentialIdentityStore.shared
        let state = await store.state()
        guard state.isEnabled else { return }

        let converted = identities.compactMap(Self.makeASIdentity)
        do {
            try await store.replaceCredentialIdentities(converted)
            logger.notice("Published \(converted.count) AutoFill credential identities.")
        } catch {
            logger.error("Failed to publish AutoFill identities: \(LogRedaction.redact(error.localizedDescription), privacy: .public)")
        }
    }

    public func removeAll() async {
        let store = ASCredentialIdentityStore.shared
        let state = await store.state()
        guard state.isEnabled else { return }
        do {
            try await store.removeAllCredentialIdentities()
            logger.notice("Cleared all AutoFill credential identities.")
        } catch {
            logger.error("Failed to clear AutoFill identities: \(LogRedaction.redact(error.localizedDescription), privacy: .public)")
        }
    }

    /// Builds deduplicated OS AutoFill credential identities for a single active account.
    public static func buildIdentities(
        accountID: String,
        projections: [LoginIdentityProjection],
        recentUse: [String: Date]
    ) -> [PublishedCredentialIdentity] {
        var result: [PublishedCredentialIdentity] = []
        var seen = Set<PublishedCredentialIdentity>()

        for projection in projections {
            let baseRank = (projection.favorite ? 100 : 0) + (recentUse[projection.cipherID] != nil ? 20 : 0)
            let domains = extractPublishableServices(from: projection.uris)
            let userLabel = (projection.username?.isEmpty == false) ? projection.username! : projection.name

            if projection.hasPassword {
                let recordID = CredentialRecordIdentifier.encode(
                    accountID: accountID,
                    cipherID: projection.cipherID,
                    kind: .password
                )
                for service in domains {
                    let item = PublishedCredentialIdentity(
                        recordIdentifier: recordID,
                        kind: .password,
                        serviceIdentifier: service,
                        user: userLabel,
                        rank: baseRank + 10
                    )
                    if seen.insert(item).inserted { result.append(item) }
                }
            }

            if projection.hasValidTOTP {
                let recordID = CredentialRecordIdentifier.encode(
                    accountID: accountID,
                    cipherID: projection.cipherID,
                    kind: .oneTimeCode
                )
                for service in domains {
                    let item = PublishedCredentialIdentity(
                        recordIdentifier: recordID,
                        kind: .oneTimeCode,
                        serviceIdentifier: service,
                        user: userLabel,
                        rank: baseRank + 5
                    )
                    if seen.insert(item).inserted { result.append(item) }
                }
            }

            for passkey in projection.passkeys where passkey.hasValidPrivateKey {
                guard let rpID = passkey.rpID?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
                      !rpID.isEmpty,
                      let rawCredID = passkey.credentialID,
                      let canonical = VaultKeyring.canonicalCredentialID(rawCredID),
                      let credBytes = Base64URL.decode(canonical),
                      !credBytes.isEmpty else {
                    continue
                }
                let userHandleBytes: Data
                if let rawHandle = passkey.userHandle,
                   let decoded = Data(base64Encoded: rawHandle) ?? Base64URL.decode(rawHandle) {
                    userHandleBytes = decoded
                } else {
                    userHandleBytes = Data()
                }
                let recordID = CredentialRecordIdentifier.encode(
                    accountID: accountID,
                    cipherID: projection.cipherID,
                    kind: .passkey
                )
                let pkUser = passkey.userName ?? passkey.userDisplayName ?? userLabel
                let item = PublishedCredentialIdentity(
                    recordIdentifier: recordID,
                    kind: .passkey,
                    serviceIdentifier: rpID,
                    user: pkUser,
                    rpID: rpID,
                    credentialID: credBytes,
                    userHandle: userHandleBytes,
                    rank: baseRank + 15
                )
                if seen.insert(item).inserted { result.append(item) }
            }
        }
        return result
    }

    private static func extractPublishableServices(from uris: [PlaintextUri]) -> [String] {
        var services: [String] = []
        var seen = Set<String>()
        for entry in uris {
            if entry.match == .never { continue }
            let trimmed = entry.uri.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            if let host = normalizedHost(from: trimmed), seen.insert(host).inserted {
                services.append(host)
            }
        }
        return services
    }

    private static func normalizedHost(from rawURI: String) -> String? {
        if let url = URL(string: rawURI), let host = url.host?.lowercased(), !host.isEmpty {
            return host
        }
        if !rawURI.contains("://"),
           let url = URL(string: "https://\(rawURI)"),
           let host = url.host?.lowercased(),
           !host.isEmpty {
            return host
        }
        return nil
    }

    private static func makeASIdentity(_ identity: PublishedCredentialIdentity) -> (any ASCredentialIdentity)? {
        switch identity.kind {
        case .password:
            let serviceType: ASCredentialServiceIdentifier.IdentifierType =
                identity.serviceIdentifier.contains("://") ? .URL : .domain
            let serviceID = ASCredentialServiceIdentifier(
                identifier: identity.serviceIdentifier,
                type: serviceType
            )
            let item = ASPasswordCredentialIdentity(
                serviceIdentifier: serviceID,
                user: identity.user,
                recordIdentifier: identity.recordIdentifier
            )
            item.rank = identity.rank
            return item

        case .oneTimeCode:
            let serviceType: ASCredentialServiceIdentifier.IdentifierType =
                identity.serviceIdentifier.contains("://") ? .URL : .domain
            let serviceID = ASCredentialServiceIdentifier(
                identifier: identity.serviceIdentifier,
                type: serviceType
            )
            let item = ASOneTimeCodeCredentialIdentity(
                serviceIdentifier: serviceID,
                label: identity.user,
                recordIdentifier: identity.recordIdentifier
            )
            item.rank = identity.rank
            return item

        case .passkey:
            guard let rpID = identity.rpID,
                  !rpID.isEmpty,
                  let credentialID = identity.credentialID,
                  !credentialID.isEmpty,
                  let userHandle = identity.userHandle else {
                return nil
            }
            let item = ASPasskeyCredentialIdentity(
                relyingPartyIdentifier: rpID,
                userName: identity.user,
                credentialID: credentialID,
                userHandle: userHandle,
                recordIdentifier: identity.recordIdentifier
            )
            item.rank = identity.rank
            return item
        }
    }
}
