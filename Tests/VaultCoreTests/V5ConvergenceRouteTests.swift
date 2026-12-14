import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore

@Suite("V5Convergence: host route and completion")
struct V5ConvergenceRouteTests {
    @Test func sameSessionNewConfiguration() async throws {
        let h = try VaultCoreTestHarness()
        defer { h.cleanup() }
        let f = try h.server.addAccount(email: "route@example.test", password: "test-only")
        let request = LoginRequest(serverURL: h.server.baseURLString, email: f.email, password: f.password)
        guard case .authenticated(let account) = try await h.container.signIn(request) else {
            throw VaultCoreError.notAuthenticated
        }
        let id = account.id
        let lease = try await h.container.activeLease(for: id)
        let previous = try await h.container.syncEngine(for: id)
        let permit = previous.writerPermit(lease)
        try await h.database.requireSyncPermit(permit)
        _ = try await previous.pull(accountID: id, lease: lease, forceFullSync: true)
        _ = try await h.container.updateHomelabNetworkConfig(accountID: id, patch: HomelabNetworkConfigPatch(customHeaders: ["X-Route-Test": "updated"]))
        #expect(try await h.database.accepts(lease))
        await #expect(throws: VaultCoreError.locked) {
            try await h.container.finishSync(SyncOutcome(accountKeyChanged: true), lease: lease, permit: permit)
        }
        await #expect(throws: VaultCoreError.locked) {
            _ = try await previous.syncIfNeeded(accountID: id, lease: lease, forceFullSync: true)
        }
        #expect(await h.container.isAccountUnlocked(accountID: id))
        let next = try await h.container.syncEngine(for: id)
        try await h.database.requireSyncPermit(next.writerPermit(lease))
        #expect(next.route != previous.route)
        _ = try await h.container.sync(accountID: id, forceFullSync: true)
        try await h.container.suspendForBackground()
        try await h.container.resumeFromBackground(passphrase: h.databasePassphrase)
        let resumed = try await h.container.activeLease(for: id)
        #expect(!resumed.matches(lease))
        #expect(try await !h.database.accepts(lease))
        #expect(try await h.database.accepts(resumed))
        _ = try await h.container.sync(accountID: id, forceFullSync: true)
        _ = await h.container.lock(accountID: id)
        await #expect(throws: VaultCoreError.locked) {
            try await h.container.finishSync(SyncOutcome(), lease: lease, permit: next.writerPermit(lease))
        }
        try await h.container.suspendForBackground()
    }
}
