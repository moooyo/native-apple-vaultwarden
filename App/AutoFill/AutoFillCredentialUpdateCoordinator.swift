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
        let accessState = await environment.makeAccessState()
        guard let active = try? await accessState.requireFillAuthorized(),
              !Task.isCancelled else {
            return
        }
        guard let inbox = try? await environment.makeEventInbox() else { return }
        let staged = StagedCredentialUpdate(accountID: active.accountID, event: event)
        try? await inbox.append(.credentialUpdated(staged))
    }
}
