import AuthenticationServices
import Foundation
import os
import VaultBase

/// Value-type representation of a credential identity published to `ASCredentialIdentityStore`.
public struct PublishedCredentialIdentity: Sendable, Equatable, Hashable {
    public let recordIdentifier: String
    public let kind: CredentialKind
    public let serviceIdentifier: String
    public let user: String
    public let rpID: String?
    public let credentialID: Data?
    public let userHandle: Data?
    public let rank: Int

    public init(
        recordIdentifier: String,
        kind: CredentialKind,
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

public protocol CredentialIdentityPublishing: Sendable {
    func replaceAll(_ identities: [PublishedCredentialIdentity]) async
    func removeAll() async
    /// Incrementally removes stale identities and saves new/updated identities.
    /// Returns `true` if applied incrementally, or `false` if the caller should fall back to `replaceAll`.
    func applyDelta(
        removing removed: [PublishedCredentialIdentity],
        saving added: [PublishedCredentialIdentity]
    ) async -> Bool
}

public extension CredentialIdentityPublishing {
    func applyDelta(
        removing removed: [PublishedCredentialIdentity],
        saving added: [PublishedCredentialIdentity]
    ) async -> Bool {
        false
    }
}

public struct NoopCredentialIdentityPublisher: CredentialIdentityPublishing {
    public init() {}
    public func replaceAll(_ identities: [PublishedCredentialIdentity]) async {}
    public func removeAll() async {}
    public func applyDelta(
        removing removed: [PublishedCredentialIdentity],
        saving added: [PublishedCredentialIdentity]
    ) async -> Bool {
        true
    }
}

public final class SystemCredentialIdentityPublisher: CredentialIdentityPublishing, Sendable {
    private let logger = Logger(subsystem: "dev.moooyo.openvault", category: "CredentialIdentityPublisher")

    public init() {}

    public func replaceAll(_ identities: [PublishedCredentialIdentity]) async {
        let store = ASCredentialIdentityStore.shared
        guard (await store.state()).isEnabled else { return }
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
        guard (await store.state()).isEnabled else { return }
        do {
            try await store.removeAllCredentialIdentities()
            logger.notice("Cleared all AutoFill credential identities.")
        } catch {
            logger.error("Failed to clear AutoFill identities: \(LogRedaction.redact(error.localizedDescription), privacy: .public)")
        }
    }

    public func applyDelta(
        removing removed: [PublishedCredentialIdentity],
        saving added: [PublishedCredentialIdentity]
    ) async -> Bool {
        guard !removed.isEmpty || !added.isEmpty else { return true }
        let store = ASCredentialIdentityStore.shared
        let state = await store.state()
        guard state.isEnabled else { return true }
        guard state.supportsIncrementalUpdates else { return false }

        do {
            if !removed.isEmpty {
                let convertedRemoved = removed.compactMap(Self.makeASIdentity)
                if !convertedRemoved.isEmpty {
                    try await store.removeCredentialIdentities(convertedRemoved)
                }
            }
            if !added.isEmpty {
                let convertedAdded = added.compactMap(Self.makeASIdentity)
                if !convertedAdded.isEmpty {
                    try await store.saveCredentialIdentities(convertedAdded)
                }
            }
            return true
        } catch {
            logger.error("Failed incremental AutoFill identity update: \(LogRedaction.redact(error.localizedDescription), privacy: .public)")
            return false
        }
    }

    public static func saveBestEffort(_ identities: [PublishedCredentialIdentity]) async {
        let store = ASCredentialIdentityStore.shared
        let state = await store.state()
        guard state.isEnabled, state.supportsIncrementalUpdates else { return }
        let converted = identities.compactMap(makeASIdentity)
        guard !converted.isEmpty else { return }
        try? await store.saveCredentialIdentities(converted)
    }

    public static func removeStaleBestEffort(_ identity: any ASCredentialIdentity) async {
        let store = ASCredentialIdentityStore.shared
        let state = await store.state()
        guard state.isEnabled, state.supportsIncrementalUpdates else { return }
        try? await store.removeCredentialIdentities([identity])
    }

    /// Builds deduplicated OS AutoFill identities using raw `cipherID` (`item.id`) as `recordIdentifier`.
    public static func buildIdentities(
        items: [VaultItemIndex],
        recentUse: [String: Date]
    ) -> [PublishedCredentialIdentity] {
        var result: [PublishedCredentialIdentity] = []
        var seen = Set<PublishedCredentialIdentity>()

        for item in items where item.isActive && item.type == .login && item.reprompt == 0 {
            let baseRank = (item.favorite ? 100 : 0) + (recentUse[item.id] != nil ? 20 : 0)
            let services = extractPublishableServices(from: item.uris)
            let userLabel = (item.username?.isEmpty == false) ? item.username! : item.name
            let recordID = item.id

            if item.hasPassword {
                for service in services {
                    let entry = PublishedCredentialIdentity(
                        recordIdentifier: recordID,
                        kind: .password,
                        serviceIdentifier: service,
                        user: userLabel,
                        rank: baseRank + 10
                    )
                    if seen.insert(entry).inserted { result.append(entry) }
                }
            }

            if item.hasValidTOTP {
                for service in services {
                    let entry = PublishedCredentialIdentity(
                        recordIdentifier: recordID,
                        kind: .oneTimeCode,
                        serviceIdentifier: service,
                        user: userLabel,
                        rank: baseRank + 5
                    )
                    if seen.insert(entry).inserted { result.append(entry) }
                }
            }

            for pk in item.passkeys where pk.hasValidPrivateKey && pk.isDiscoverable {
                let userHandleBytes: Data
                if let rawHandle = pk.userHandle,
                   let decoded = Data(base64Encoded: rawHandle) ?? Base64URL.decode(rawHandle) {
                    userHandleBytes = decoded
                } else {
                    userHandleBytes = Data()
                }
                let pkUser = pk.userName ?? pk.userDisplayName ?? userLabel
                let entry = PublishedCredentialIdentity(
                    recordIdentifier: recordID,
                    kind: .passkey,
                    serviceIdentifier: pk.rpID,
                    user: pkUser,
                    rpID: pk.rpID,
                    credentialID: pk.credentialID,
                    userHandle: userHandleBytes,
                    rank: baseRank + 15
                )
                if seen.insert(entry).inserted { result.append(entry) }
            }
        }
        return result
    }

    /// Publishes `.URL` identifiers for `https://`, `.host`, `.startsWith`, and `.exact` URIs
    /// (stripping path/query for `.domain`/`.host` and preserving path+query for `.startsWith`/`.exact`),
    /// `.domain` identifiers for bare/HTTP `.domain` URIs, and excludes `androidapp://` and other non-web schemes.
    private static func extractPublishableServices(from uris: [IndexedURI]) -> [String] {
        var services: [String] = []
        var seen = Set<String>()
        for entry in uris {
            let matchType = entry.matchType ?? .domain
            guard matchType != .never, matchType != .regex else { continue }

            let trimmed = entry.rawURI.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }

            let scheme = AutoFillURIMatcher.explicitScheme(of: trimmed)
            if let scheme, scheme != "https" && scheme != "http" {
                // Exclude `androidapp://`, `iosapp://`, and other non-web schemes from `.domain` / `.URL` publication.
                continue
            }

            let publishAsURL = (scheme == "https")
                || matchType == .host
                || matchType == .startsWith
                || matchType == .exact

            if publishAsURL {
                let candidate = scheme != nil ? trimmed : "https://\(trimmed)"
                guard var comps = URLComponents(string: candidate),
                      let rawScheme = comps.scheme?.lowercased(),
                      rawScheme == "https" || rawScheme == "http",
                      var rawHost = comps.host?.lowercased(), !rawHost.isEmpty else {
                    continue
                }
                while rawHost.hasSuffix(".") { rawHost.removeLast() }
                guard !rawHost.isEmpty else { continue }
                comps.scheme = rawScheme
                comps.host = rawHost
                comps.user = nil
                comps.password = nil
                comps.fragment = nil
                if (rawScheme == "https" && comps.port == 443) || (rawScheme == "http" && comps.port == 80) {
                    comps.port = nil
                }
                switch matchType {
                case .domain, .host:
                    comps.percentEncodedPath = ""
                    comps.percentEncodedQuery = nil
                case .startsWith, .exact:
                    if comps.percentEncodedPath == "/" {
                        comps.percentEncodedPath = ""
                    }
                case .never, .regex:
                    continue
                }
                if let urlString = comps.string, seen.insert(urlString).inserted {
                    services.append(urlString)
                }
            } else {
                guard let host = entry.host, !host.isEmpty else { continue }
                if seen.insert(host).inserted {
                    services.append(host)
                }
            }
        }
        return services
    }

    private static func makeASIdentity(_ identity: PublishedCredentialIdentity) -> (any ASCredentialIdentity)? {
        switch identity.kind {
        case .password:
            let serviceType: ASCredentialServiceIdentifier.IdentifierType =
                identity.serviceIdentifier.contains("://") ? .URL : .domain
            let item = ASPasswordCredentialIdentity(
                serviceIdentifier: ASCredentialServiceIdentifier(identifier: identity.serviceIdentifier, type: serviceType),
                user: identity.user,
                recordIdentifier: identity.recordIdentifier
            )
            item.rank = identity.rank
            return item

        case .oneTimeCode:
            let serviceType: ASCredentialServiceIdentifier.IdentifierType =
                identity.serviceIdentifier.contains("://") ? .URL : .domain
            let item = ASOneTimeCodeCredentialIdentity(
                serviceIdentifier: ASCredentialServiceIdentifier(identifier: identity.serviceIdentifier, type: serviceType),
                label: identity.user,
                recordIdentifier: identity.recordIdentifier
            )
            item.rank = identity.rank
            return item

        case .passkey:
            guard let rpID = identity.rpID, !rpID.isEmpty,
                  let credentialID = identity.credentialID, !credentialID.isEmpty,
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
