import Foundation
import Testing
@testable import VaultAutoFillEngine

@Suite("LockFreeAutoFillLease")
struct LockFreeAutoFillLeaseTests {

    private static func makeLease(
        clock: TestClockState,
        itemStore: InMemoryKeychainItemStore = InMemoryKeychainItemStore()
    ) -> (LockFreeAutoFillLease, KeychainBridge, InMemoryKeychainItemStore) {
        let bridge = KeychainBridge(
            configuration: .dataProtection(accessGroup: "group.lease", service: "svc.lease"),
            itemStore: itemStore,
            secureEnclave: InMemorySecureEnclaveKeyStore()
        )
        let lease = LockFreeAutoFillLease(
            keychain: bridge,
            monotonicUptime: { clock.uptime },
            bootSessionID: { clock.bootSessionID }
        )
        return (lease, bridge, itemStore)
    }

    @Test("activeAppSession expires via monotonic uptime and is immune to wall-clock assumptions")
    func activeAppSessionMonotonicExpiry() async throws {
        let clock = TestClockState(uptime: 500, bootSessionID: "BOOT-1")
        let (lease, _, _) = Self.makeLease(clock: clock)
        let sessionID = UUID()

        let published = try await lease.publish(
            accountID: "acct-1",
            sessionID: sessionID,
            mode: .activeAppSession,
            lifetime: 300
        )

        #expect(published.accountID == "acct-1")
        #expect(published.sessionID == sessionID)
        #expect(published.bootSessionID == "BOOT-1")
        #expect(published.issuedAtMonotonicUptime == 500)
        #expect(published.expiresAtMonotonicUptime == 800)
        #expect(published.mode == .activeAppSession)

        // Valid right before expiry.
        clock.uptime = 799.9
        #expect(try await lease.validate(expectedAccountID: "acct-1", expectedSessionID: sessionID) == .valid(published))
        #expect(await lease.isPermitted(accountID: "acct-1", sessionID: sessionID) == true)

        // Expired exactly at expiresAtMonotonicUptime.
        clock.uptime = 800.0
        #expect(try await lease.validate(expectedAccountID: "acct-1", expectedSessionID: sessionID) == .expired)
        #expect(try await lease.activeLease(expectedAccountID: "acct-1") == nil)
        #expect(await lease.isPermitted(accountID: "acct-1", sessionID: sessionID) == false)

        // Clock anomaly before issuedAt is also rejected.
        clock.uptime = 499.0
        #expect(try await lease.validate(expectedAccountID: "acct-1") == .expired)
    }

    @Test("independentBiometric remains valid across long monotonic advances and app suspension/reboot")
    func independentBiometricPersistsAcrossUptimeAndReboot() async throws {
        let clock = TestClockState(uptime: 100, bootSessionID: "BOOT-1")
        let (lease, _, _) = Self.makeLease(clock: clock)
        let sessionID = UUID()

        let published = try await lease.publish(
            accountID: "acct-bio",
            sessionID: sessionID,
            mode: .independentBiometric,
            lifetime: nil
        )
        #expect(published.expiresAtMonotonicUptime == nil)

        // Advance monotonic uptime by 7 days.
        clock.advance(by: 7 * 24 * 3600)
        #expect(try await lease.validate(expectedAccountID: "acct-bio") == .valid(published))

        // Simulate device reboot: independentBiometric without TTL still allows SE biometric unlock.
        clock.simulateReboot(newBootSessionID: "BOOT-2", resetUptimeTo: 12)
        #expect(try await lease.validate(expectedAccountID: "acct-bio") == .valid(published))

        // Instant revocation on lock/signout still invalidates immediately.
        try await lease.revoke()
        #expect(try await lease.validate(expectedAccountID: "acct-bio") == .missing)
        #expect(await lease.isPermitted(accountID: "acct-bio") == false)
    }

    @Test("activeAppSession is immediately revoked on boot-session change even before TTL")
    func bootSessionChangeRevokesActiveAppSession() async throws {
        let clock = TestClockState(uptime: 10_000, bootSessionID: "BOOT-A")
        let (lease, _, _) = Self.makeLease(clock: clock)

        _ = try await lease.publish(
            accountID: "acct-1",
            mode: .activeAppSession,
            lifetime: 3_600
        )
        #expect(await lease.isPermitted(accountID: "acct-1") == true)

        // Reboot resets uptime and changes kern.bootsessionuuid.
        clock.simulateReboot(newBootSessionID: "BOOT-B", resetUptimeTo: 20)
        #expect(try await lease.validate(expectedAccountID: "acct-1") == .bootSessionChanged)
        #expect(await lease.isPermitted(accountID: "acct-1") == false)

        // Even an activeAppSession with no idle timeout (lifetime == nil) is revoked across reboot.
        _ = try await lease.publish(
            accountID: "acct-1",
            mode: .activeAppSession,
            lifetime: nil
        )
        #expect(await lease.isPermitted(accountID: "acct-1") == true)

        clock.simulateReboot(newBootSessionID: "BOOT-C", resetUptimeTo: 15)
        #expect(try await lease.validate(expectedAccountID: "acct-1") == .bootSessionChanged)
    }

    @Test("Instant lock revocation, revokeIfMatching ABA protection, and mismatch checks")
    func lockRevocationAndMismatchProtection() async throws {
        let clock = TestClockState(uptime: 200, bootSessionID: "BOOT-1")
        let (lease, bridge, _) = Self.makeLease(clock: clock)

        let session1 = UUID()
        let session2 = UUID()

        _ = try await lease.publish(
            accountID: "acct-1",
            sessionID: session1,
            mode: .activeAppSession,
            lifetime: 600
        )

        #expect(try await lease.validate(expectedAccountID: "acct-other") == .accountMismatch)
        #expect(try await lease.validate(expectedAccountID: "acct-1", expectedSessionID: session2) == .sessionMismatch)

        // Stale session revokeIfMatching must NOT clobber active session.
        try await lease.revokeIfMatching(accountID: "acct-1", sessionID: session2)
        #expect(await lease.isPermitted(accountID: "acct-1", sessionID: session1) == true)

        // Different account revokeIfMatching must NOT clobber active account.
        try await lease.revokeIfMatching(accountID: "acct-other")
        #expect(await lease.isPermitted(accountID: "acct-1", sessionID: session1) == true)

        // Matching revokeIfMatching immediately revokes.
        try await lease.revokeIfMatching(accountID: "acct-1", sessionID: session1)
        #expect(try await lease.validate(expectedAccountID: "acct-1") == .missing)

        // Corrupt JSON payload is reported as .invalid.
        try await bridge.setSecret(Data("not-json".utf8), account: LockFreeAutoFillLease.activeAccountKey)
        #expect(try await lease.validate() == .invalid)
    }

    @Test("SystemBootSession.currentID returns non-empty boot UUID on Darwin")
    func systemBootSessionCurrentID() {
        let bootID = SystemBootSession.currentID()
        #expect(!bootID.isEmpty)
        #expect(UUID(uuidString: bootID) != nil)
    }

    @Test("SystemMonotonicClock.continuousSeconds returns strictly positive non-decreasing timestamps")
    func systemMonotonicClockContinuousSeconds() {
        let t1 = SystemMonotonicClock.continuousSeconds()
        let t2 = SystemMonotonicClock.continuousSeconds()
        #expect(t1 > 0)
        #expect(t2 >= t1)
    }
}
