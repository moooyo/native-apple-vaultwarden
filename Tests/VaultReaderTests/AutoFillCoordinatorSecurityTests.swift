import Foundation
import Testing
import VaultPrimitives
@testable import VaultAutoFillEngine

@Suite("VaultReader Single-Flight Unlock Tests")
struct AutoFillCoordinatorSecurityTests {
    @Test("VaultReader.ensureUnlocked coalesces concurrent callers for the same targetAccountID onto one biometric prompt")
    func ensureUnlockedCoalescesSameTargetAccount() async throws {
        let fixture = try await VaultReaderTestFixture(accountID: "acct-coalesce-1")
        defer { Task { await fixture.cleanup() } }
        try await fixture.publishLease()

        fixture.seStore.setNextUnwrapHook {
            try? await Task.sleep(for: .milliseconds(80))
        }

        async let first = fixture.reader.ensureUnlocked(reason: "Prompt 1", targetAccountID: nil)
        async let second = fixture.reader.ensureUnlocked(reason: "Prompt 2", targetAccountID: nil)
        async let third = fixture.reader.ensureUnlocked(reason: "Prompt 3", targetAccountID: nil)

        let results = try await [first, second, third]
        #expect(results == [fixture.accountID, fixture.accountID, fixture.accountID])
        #expect(fixture.seStore.unwrapCount == 1)

        // Already-unlocked fast path should not prompt biometrics again.
        let fourth = try await fixture.reader.ensureUnlocked(
            reason: "Prompt 4",
            targetAccountID: fixture.accountID
        )
        #expect(fourth == fixture.accountID)
        #expect(fixture.seStore.unwrapCount == 1)
    }
}
