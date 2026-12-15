@preconcurrency import AuthenticationServices
import Foundation
import os
import VaultPrimitives
import VaultAutoFillEngine

/// Coordinates non-UI relying-party credential update reports (`SupportsCredentialUpdate`).
///
/// Routes each report strictly to the owning account(s) (never broadcasting cross-account
/// metadata across sibling signed-in accounts), binds every inbox write to the target lease
/// and `expectedSessionID`, and enforces a bounded 2500ms timeout around the OS activity token.
@MainActor
final class AutoFillCredentialUpdateCoordinator {
    private static let writeTimeout: Duration = .milliseconds(2500)

    private unowned let host: any AutoFillExtensionHost

    init(host: any AutoFillExtensionHost) {
        self.host = host
    }

    func reportPublicKeyCredentialUpdate(
        forRelyingParty relyingParty: String,
        userHandle: Data,
        newName: String
    ) {
        enqueueCredentialUpdateReport(
            .passkeyUserNameUpdated(
                rpID: relyingParty,
                userHandle: userHandle,
                newName: newName,
                reportedAt: Date()
            )
        )
    }

    func reportUnknownPublicKeyCredential(
        forRelyingParty relyingParty: String,
        credentialID: Data
    ) {
        enqueueCredentialUpdateReport(
            .unknownPasskey(
                rpID: relyingParty,
                credentialID: credentialID,
                reportedAt: Date()
            )
        )
    }

    func reportAllAcceptedPublicKeyCredentials(
        forRelyingParty relyingParty: String,
        userHandle: Data,
        acceptedCredentialIDs: [Data]
    ) {
        enqueueCredentialUpdateReport(
            .allAcceptedPasskeys(
                rpID: relyingParty,
                userHandle: userHandle,
                acceptedCredentialIDs: acceptedCredentialIDs,
                reportedAt: Date()
            )
        )
    }

    func reportUnusedPasswordCredential(
        forDomain domain: String,
        userName: String
    ) {
        enqueueCredentialUpdateReport(
            .unusedPassword(
                domain: domain,
                userName: userName,
                reportedAt: Date()
            )
        )
    }

    private func enqueueCredentialUpdateReport(_ event: AutoFillCredentialUpdateEvent) {
        // `report*` callbacks are synchronous void hooks with no `extensionContext.complete*`
        // counterpart, and the OS may deallocate the view controller immediately after return.
        // Run in a self-bounded detached task guarded strictly by the 2500ms deadline and
        // `ProcessInfo` activity token so VC deallocation does not abort the inbox write.
        let env = host.environment
        let timeout = Self.writeTimeout

        #if os(iOS)
        // On iOS extensions, `beginActivity` does not extend process suspension lifetime;
        // `performExpiringActivity(withReason:using:)` requests kernel background execution time
        // and notifies us with `expired == true` if iOS reclaims the extension.
        let taskHolder = OSAllocatedUnfairLock<Task<Void, Never>?>(initialState: nil)
        let semaphore = DispatchSemaphore(value: 0)
        ProcessInfo.processInfo.performExpiringActivity(
            withReason: "Enqueue OpenVault AutoFill credential update report"
        ) { expired in
            if expired {
                taskHolder.withLock { $0?.cancel() }
                semaphore.signal()
                return
            }

            let workTask = Task.detached(priority: .userInitiated) {
                defer { semaphore.signal() }
                await withTaskGroup(of: Void.self) { group in
                    group.addTask(priority: .userInitiated) {
                        await Self.writeCredentialUpdateReport(event: event, environment: env)
                    }
                    group.addTask(priority: .utility) {
                        try? await Task.sleep(for: timeout)
                    }
                    _ = await group.next()
                    group.cancelAll()
                }
            }
            taskHolder.withLock { $0 = workTask }
            _ = semaphore.wait(timeout: .now() + .milliseconds(2700))
            workTask.cancel()
        }
        #else
        Task.detached(priority: .userInitiated) {
            let token = ProcessInfo.processInfo.beginActivity(
                options: .userInitiated,
                reason: "Enqueue OpenVault AutoFill credential update report"
            )
            var activityEnded = false
            let endActivityOnce = {
                if !activityEnded {
                    activityEnded = true
                    ProcessInfo.processInfo.endActivity(token)
                }
            }
            defer { endActivityOnce() }

            await withTaskGroup(of: Void.self) { group in
                group.addTask(priority: .userInitiated) {
                    await Self.writeCredentialUpdateReport(event: event, environment: env)
                }
                group.addTask(priority: .utility) {
                    try? await Task.sleep(for: timeout)
                }
                _ = await group.next()
                group.cancelAll()
                // Release the OS activity token as soon as either the write completes or the
                // deadline fires so a stuck Keychain/IO call cannot hold the activity open.
                endActivityOnce()
            }
        }
        #endif
    }

    private nonisolated static func writeCredentialUpdateReport(
        event: AutoFillCredentialUpdateEvent,
        environment: AutoFillExtensionEnvironment
    ) async {
        guard !Task.isCancelled else { return }

        let lease = await environment.makeLease()
        guard let activeLeases = try? await lease.allActiveLeases(),
              !activeLeases.isEmpty,
              !Task.isCancelled else {
            return
        }

        let targetLeases: [AutoFillLeaseRecord]
        if activeLeases.count == 1 {
            targetLeases = activeLeases
        } else {
            let activeAccountLease = try? await lease.activeLease()
            guard !Task.isCancelled else { return }

            let storedIdentities = await fetchStoredIdentities(for: event)
            guard !Task.isCancelled else { return }

            targetLeases = CredentialUpdateTargetResolver.resolveTargetLeases(
                for: event,
                activeLeases: activeLeases,
                activeAccountLease: activeAccountLease,
                storedIdentities: storedIdentities
            )
        }

        guard !targetLeases.isEmpty,
              !Task.isCancelled,
              let inbox = try? await environment.makeEventInbox() else {
            return
        }

        for targetLease in targetLeases {
            guard !Task.isCancelled else { return }
            let staged = StagedCredentialUpdate(accountID: targetLease.accountID, event: event)
            try? await inbox.append(
                .credentialUpdated(staged),
                lease: lease,
                expectedSessionID: targetLease.sessionID
            )
        }
    }

    private nonisolated static func fetchStoredIdentities(
        for event: AutoFillCredentialUpdateEvent
    ) async -> [StoredCredentialIdentityDescriptor] {
        guard !Task.isCancelled else { return [] }
        let store = ASCredentialIdentityStore.shared
        let state = await store.state()
        guard state.isEnabled, !Task.isCancelled else { return [] }

        let types: ASCredentialIdentityStore.IdentityTypes
        let serviceIdentifier: ASCredentialServiceIdentifier?
        switch event {
        case .passkeyUserNameUpdated(let rpID, _, _, _),
             .unknownPasskey(let rpID, _, _),
             .allAcceptedPasskeys(let rpID, _, _, _):
            types = .passkey
            if let normalizedRPID = BlindIndex.normalizeRPID(rpID) {
                serviceIdentifier = ASCredentialServiceIdentifier(
                    identifier: normalizedRPID,
                    type: .domain
                )
            } else {
                serviceIdentifier = nil
            }

        case .unusedPassword(let domain, _, _):
            types = .password
            if let normalizedHost = BlindIndex.normalizeDomain(domain)?.host {
                serviceIdentifier = ASCredentialServiceIdentifier(
                    identifier: normalizedHost,
                    type: .domain
                )
            } else {
                serviceIdentifier = nil
            }
        }

        guard let serviceIdentifier else {
            return []
        }

        var rawIdentities = await store.credentialIdentities(
            forService: serviceIdentifier,
            credentialIdentityTypes: types
        )
        // Password identities with explicit schemes/ports may be registered under a `.URL`
        // service identifier rather than `.domain`; check the bounded HTTPS URL variant
        // instead of loading every credential in the OS store into extension RAM.
        if rawIdentities.isEmpty,
           types == .password,
           !Task.isCancelled {
            let urlServiceIdentifier = ASCredentialServiceIdentifier(
                identifier: "https://\(serviceIdentifier.identifier)",
                type: .URL
            )
            rawIdentities = await store.credentialIdentities(
                forService: urlServiceIdentifier,
                credentialIdentityTypes: types
            )
        }

        guard !Task.isCancelled else { return [] }
        return rawIdentities.compactMap(Self.descriptor(from:))
    }

    private nonisolated static func descriptor(
        from identity: any ASCredentialIdentity
    ) -> StoredCredentialIdentityDescriptor? {
        if let passkey = identity as? ASPasskeyCredentialIdentity,
           let recordID = passkey.recordIdentifier,
           !recordID.isEmpty {
            return StoredCredentialIdentityDescriptor(
                kind: .passkey,
                serviceIdentifier: passkey.relyingPartyIdentifier,
                user: passkey.userName,
                recordIdentifier: recordID,
                credentialID: passkey.credentialID,
                userHandle: passkey.userHandle
            )
        }
        if let password = identity as? ASPasswordCredentialIdentity,
           let recordID = password.recordIdentifier,
           !recordID.isEmpty {
            return StoredCredentialIdentityDescriptor(
                kind: .password,
                serviceIdentifier: password.serviceIdentifier.identifier,
                user: password.user,
                recordIdentifier: recordID
            )
        }
        return nil
    }
}
