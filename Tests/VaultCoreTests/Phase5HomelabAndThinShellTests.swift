import Foundation
import Testing
import VaultAutoFillEngine
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore

@Suite("Architecture v4 Phase 5 — Homelab Per-Account Networking & Opt-In Privacy")
struct Phase5HomelabNetworkingTests {
    private func signInAccount(
        in harness: VaultCoreTestHarness,
        email: String,
        password: String,
        homelabConfig: HomelabNetworkConfigPatch? = nil
    ) async throws -> AccountInfo {
        let fixture = try harness.server.addAccount(
            email: email,
            password: password,
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        let outcome = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: fixture.email,
                password: fixture.password,
                homelabConfig: homelabConfig
            )
        )
        guard case .authenticated(let info) = outcome else {
            throw VaultCoreError.invalidInput("Expected authenticated signIn outcome")
        }
        return info
    }

    @Test("Homelab custom headers persist strictly in Core-private Keychain, redact values in UI config, and wipe on sign-out")
    func homelabLayeredPersistenceAndRedaction() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let initialPatch = HomelabNetworkConfigPatch(
            customHeaders: [
                "CF-Access-Client-Id": "cf-id-secret-value",
                "CF-Access-Client-Secret": "cf-super-secret-token",
            ]
        )

        let account = try await signInAccount(
            in: harness,
            email: "homelab@example.com",
            password: "HomelabPassword!2026",
            homelabConfig: initialPatch
        )

        // 1. UI-facing config is redacted: header names only.
        let redacted = try await harness.container.homelabNetworkConfig(accountID: account.id)
        #expect(redacted.customHeaderNames == ["CF-Access-Client-Id", "CF-Access-Client-Secret"])
        #expect(redacted.hasCustomConfiguration == true)

        // 2. Core-private SessionTokenStoring holds the actual header values.
        let storedSecrets = try await harness.container.sessionTokenStore.homelabSecrets(accountID: account.id)
        #expect(storedSecrets?.customHeaders["CF-Access-Client-Id"] == "cf-id-secret-value")
        #expect(storedSecrets?.customHeaders["CF-Access-Client-Secret"] == "cf-super-secret-token")

        // 3. ServerEnvironment assembled for this account carries custom headers end-to-end.
        let accountRow = try await harness.container.requireAccountRow(accountID: account.id)
        let env = try await harness.container.serverEnvironment(for: accountRow)
        #expect(env.customHeaders["CF-Access-Client-Id"] == "cf-id-secret-value")
        #expect(env.customHeaders["CF-Access-Client-Secret"] == "cf-super-secret-token")

        // 4. Sign-out wipes private-Keychain secrets.
        try await harness.container.signOut(accountID: account.id)
        let secretsAfterSignOut = try await harness.container.sessionTokenStore.homelabSecrets(accountID: account.id)
        #expect(secretsAfterSignOut == nil)
    }

    @Test("updateHomelabNetworkConfig rejects reserved headers without mutating state, recycles cached clients, and clears empty bundles")
    func homelabValidationAndClientInvalidation() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let account = try await signInAccount(
            in: harness,
            email: "homelab-validate@example.com",
            password: "HomelabValidate!2026"
        )

        // Prime cached APIClient on the account's engine.
        let initialClient = try await harness.container.apiClient(for: account.id)

        // Reserved HTTP header must fail before persisting anything.
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.updateHomelabNetworkConfig(
                accountID: account.id,
                patch: HomelabNetworkConfigPatch(
                    customHeaders: ["Authorization": "Bearer attacker"]
                )
            )
        }
        #expect(try await harness.container.sessionTokenStore.homelabSecrets(accountID: account.id) == nil)

        // Valid update succeeds and recycles cached APIClient so the new environment takes effect immediately.
        let updated = try await harness.container.updateHomelabNetworkConfig(
            accountID: account.id,
            patch: HomelabNetworkConfigPatch(
                customHeaders: ["X-Homelab-Gate": "token-42"]
            )
        )
        #expect(updated.customHeaderNames == ["X-Homelab-Gate"])
        #expect(updated.hasCustomConfiguration == true)

        let nextClient = try await harness.container.apiClient(for: account.id)
        #expect(nextClient !== initialClient)

        // Clearing custom headers removes the private Keychain item.
        let cleared = try await harness.container.updateHomelabNetworkConfig(
            accountID: account.id,
            patch: HomelabNetworkConfigPatch(customHeaders: [:])
        )
        #expect(cleared.customHeaderNames.isEmpty)
        #expect(cleared.hasCustomConfiguration == false)
        #expect(try await harness.container.sessionTokenStore.homelabSecrets(accountID: account.id) == nil)
    }
}
