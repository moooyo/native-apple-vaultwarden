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
        // Run against an isolated SQLite handle that is deterministically closed on finish OR
        // OS expiry so we neither disrupt an active interactive Picker nor trigger `0xdead10cc`.
        let env = host.environment
        let timeout = Self.writeTimeout

        #if os(iOS)
        let isolatedStoreHolder = OSAllocatedUnfairLock<VaultSQLiteStore?>(initialState: nil)
        let taskHolder = OSAllocatedUnfairLock<Task<Void, Never>?>(initialState: nil)
        let semaphore = DispatchSemaphore(value: 0)
        ProcessInfo.processInfo.performExpiringActivity(
            withReason: "Enqueue OpenVault AutoFill credential update report"
        ) { expired in
            if expired {
                taskHolder.withLock { $0?.cancel() }
                if let store = isolatedStoreHolder.withLock({ $0 }) {
                    let closeDone = DispatchSemaphore(value: 0)
                    Task.detached(priority: .userInitiated) {
                        await store.closeConnection()
                        closeDone.signal()
                    }
                    _ = closeDone.wait(timeout: .now() + .milliseconds(400))
                }
                semaphore.signal()
                return
            }

            let workTask = Task.detached(priority: .userInitiated) {
                defer { semaphore.signal() }
                await withTaskGroup(of: Void.self) { group in
                    group.addTask(priority: .userInitiated) {
                        await Self.writeCredentialUpdateReport(
                            event: event,
                            environment: env,
                            storeHolder: isolatedStoreHolder
                        )
                    }
                    group.addTask(priority: .utility) {
                        try? await Task.sleep(for: timeout)
                    }
                    _ = await group.next()
                    group.cancelAll()
                }
                if let store = isolatedStoreHolder.withLock({ $0 }) {
                    await store.closeConnection()
                }
            }
            taskHolder.withLock { $0 = workTask }
            _ = semaphore.wait(timeout: .now() + .milliseconds(2700))
            workTask.cancel()
        }
        #else
        let isolatedStoreHolder = OSAllocatedUnfairLock<VaultSQLiteStore?>(initialState: nil)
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
                    await Self.writeCredentialUpdateReport(
                        event: event,
                        environment: env,
                        storeHolder: isolatedStoreHolder
                    )
                }
                group.addTask(priority: .utility) {
                    try? await Task.sleep(for: timeout)
                }
                _ = await group.next()
                group.cancelAll()
                if let store = isolatedStoreHolder.withLock({ $0 }) {
                    await store.closeConnection()
                }
                endActivityOnce()
            }
        }
        #endif
    }

    private nonisolated static func writeCredentialUpdateReport(
        event: AutoFillCredentialUpdateEvent,
        environment: AutoFillExtensionEnvironment,
        storeHolder: OSAllocatedUnfairLock<VaultSQLiteStore?>
    ) async {
        guard !Task.isCancelled else { return }
        guard let (isolatedStore, eventStore) = try? await environment.makeIsolatedEventStore() else {
            return
        }
        storeHolder.withLock { $0 = isolatedStore }
        defer {
            Task.detached(priority: .userInitiated) {
                await isolatedStore.closeConnection()
            }
        }
        guard let activeAccountID = (try? await isolatedStore.activeAccountID()) ?? nil,
              !Task.isCancelled else {
            return
        }
        let staged = StagedCredentialUpdate(accountID: activeAccountID, event: event)
        try? await eventStore.append(.credentialUpdated(staged))
        await isolatedStore.closeConnection()
    }
}
