@preconcurrency import AuthenticationServices
import Foundation
import os
import VaultBase
import VaultCore

/// Coordinates headless Safari relying-party credential update reports (`SupportsCredentialUpdate`)
/// using an isolated GRDB handle + minimal write-only X25519 `HeadlessEventQueue`.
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
        enqueue(
            .userDetailsUpdated(
                rpID: relyingParty,
                userHandleBase64: userHandle.base64EncodedString(),
                userName: newName,
                displayName: newName
            )
        )
    }

    func reportUnknownPublicKeyCredential(
        forRelyingParty relyingParty: String,
        credentialID: Data
    ) {
        enqueue(
            .unknownCredential(
                rpID: relyingParty,
                credentialIDBase64URL: Base64URL.encode(credentialID)
            )
        )
    }

    func reportAllAcceptedPublicKeyCredentials(
        forRelyingParty relyingParty: String,
        userHandle: Data,
        acceptedCredentialIDs: [Data]
    ) {
        enqueue(
            .allAcceptedCredentials(
                rpID: relyingParty,
                userHandleBase64: userHandle.base64EncodedString(),
                acceptedCredentialIDsBase64URL: acceptedCredentialIDs.map(Base64URL.encode)
            )
        )
    }

    func reportUnusedPasswordCredential(
        forDomain _: String,
        userName _: String
    ) {
        // Unused password hints are intentionally non-destructive in OpenVault.
    }

    private func enqueue(_ report: HeadlessCredentialUpdate) {
        let env = host.environment
        let timeout = Self.writeTimeout

        #if os(iOS)
        let isolatedDBHolder = OSAllocatedUnfairLock<VaultDatabase?>(initialState: nil)
        let taskHolder = OSAllocatedUnfairLock<Task<Void, Never>?>(initialState: nil)
        let semaphore = DispatchSemaphore(value: 0)
        ProcessInfo.processInfo.performExpiringActivity(
            withReason: "Enqueue OpenVault AutoFill credential update report"
        ) { expired in
            if expired {
                taskHolder.withLock { $0?.cancel() }
                if let db = isolatedDBHolder.withLock({ $0 }) {
                    let closeDone = DispatchSemaphore(value: 0)
                    Task.detached(priority: .userInitiated) {
                        await db.closeConnection()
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
                        await Self.writeReport(report, environment: env, dbHolder: isolatedDBHolder)
                    }
                    group.addTask(priority: .utility) {
                        try? await Task.sleep(for: timeout)
                    }
                    _ = await group.next()
                    group.cancelAll()
                }
                if let db = isolatedDBHolder.withLock({ $0 }) {
                    await db.closeConnection()
                }
            }
            taskHolder.withLock { $0 = workTask }
            _ = semaphore.wait(timeout: .now() + .milliseconds(2700))
            workTask.cancel()
        }
        #else
        let isolatedDBHolder = OSAllocatedUnfairLock<VaultDatabase?>(initialState: nil)
        Task.detached(priority: .userInitiated) {
            let token = ProcessInfo.processInfo.beginActivity(
                options: .userInitiated,
                reason: "Enqueue OpenVault AutoFill credential update report"
            )
            defer { ProcessInfo.processInfo.endActivity(token) }

            await withTaskGroup(of: Void.self) { group in
                group.addTask(priority: .userInitiated) {
                    await Self.writeReport(report, environment: env, dbHolder: isolatedDBHolder)
                }
                group.addTask(priority: .utility) {
                    try? await Task.sleep(for: timeout)
                }
                _ = await group.next()
                group.cancelAll()
            }
            if let db = isolatedDBHolder.withLock({ $0 }) {
                await db.closeConnection()
            }
        }
        #endif
    }

    private nonisolated static func writeReport(
        _ report: HeadlessCredentialUpdate,
        environment: AutoFillExtensionEnvironment,
        dbHolder: OSAllocatedUnfairLock<VaultDatabase?>
    ) async {
        guard !Task.isCancelled else { return }
        guard let (isolatedDB, queue) = try? await environment.makeIsolatedHeadlessQueue() else {
            return
        }
        dbHolder.withLock { $0 = isolatedDB }
        _ = try? await queue.enqueue(.credentialUpdate(report))
        await isolatedDB.closeConnection()
    }
}
