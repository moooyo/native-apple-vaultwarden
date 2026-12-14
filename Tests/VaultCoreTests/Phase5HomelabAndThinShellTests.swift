import CryptoKit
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

    @Test("Homelab config layers non-secret endpoints/pins/CAs in SQLCipher and secrets strictly in Core-private Keychain")
    func homelabLayeredPersistenceAndRedaction() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let samplePin = Data(SHA256.hash(data: Data("homelab-spki-pin-1".utf8))).base64EncodedString()
        let sampleCA = Data([0x30, 0x82, 0x01, 0x0A, 0x02, 0x01, 0x01])
        let sampleP12 = Data([0x30, 0x82, 0x00, 0x20, 0xDE, 0xAD, 0xBE, 0xEF])

        let initialPatch = HomelabNetworkConfigPatch(
            notificationsURL: .some("https://notifications.homelab.example"),
            iconsURL: .some("https://icons.homelab.example"),
            pinnedSPKISHA256: [samplePin],
            customRootCADER: [sampleCA],
            customHeaders: [
                "CF-Access-Client-Id": "cf-id-secret-value",
                "CF-Access-Client-Secret": "cf-super-secret-token",
            ],
            clientCertificatePKCS12: .some(sampleP12),
            clientCertificatePassword: .some("p12-passphrase-123")
        )

        let account = try await signInAccount(
            in: harness,
            email: "homelab@example.com",
            password: "HomelabPassword!2026",
            homelabConfig: initialPatch
        )

        // 1. UI-facing config is redacted: header names and cert presence only.
        let redacted = try await harness.container.homelabNetworkConfig(accountID: account.id)
        #expect(redacted.notificationsURL == "https://notifications.homelab.example")
        #expect(redacted.iconsURL == "https://icons.homelab.example")
        #expect(redacted.pinnedSPKISHA256 == [samplePin])
        #expect(redacted.customRootCADER == [sampleCA])
        #expect(redacted.customHeaderNames == ["CF-Access-Client-Id", "CF-Access-Client-Secret"])
        #expect(redacted.hasClientCertificate == true)
        #expect(redacted.hasCustomConfiguration == true)

        // 2. SQLCipher preference JSON must NEVER contain custom header values, PKCS#12 bytes, or password.
        let prefKey = VaultContainer.homelabConfigPreferenceKey(for: account.id)
        let rawPrefJSON = try await harness.database.preferenceJSON(forKey: prefKey)
        #expect(rawPrefJSON != nil)
        #expect(rawPrefJSON?.contains("cf-id-secret-value") == false)
        #expect(rawPrefJSON?.contains("cf-super-secret-token") == false)
        #expect(rawPrefJSON?.contains("p12-passphrase-123") == false)
        #expect(rawPrefJSON?.contains(sampleP12.base64EncodedString()) == false)

        // 3. Core-private SessionTokenStoring holds the actual secrets.
        let storedSecrets = try await harness.container.sessionTokenStore.homelabSecrets(accountID: account.id)
        #expect(storedSecrets?.customHeaders["CF-Access-Client-Id"] == "cf-id-secret-value")
        #expect(storedSecrets?.customHeaders["CF-Access-Client-Secret"] == "cf-super-secret-token")
        #expect(storedSecrets?.clientCertificatePKCS12 == sampleP12)
        #expect(storedSecrets?.clientCertificatePassword == "p12-passphrase-123")

        // 4. ServerEnvironment assembled for this account carries every Homelab field end-to-end.
        let accountRow = try await harness.container.requireAccountRow(accountID: account.id)
        let env = try await harness.container.serverEnvironment(for: accountRow)
        #expect(env.notificationsBaseURL.absoluteString == "https://notifications.homelab.example")
        #expect(env.iconsBaseURL.absoluteString == "https://icons.homelab.example")
        #expect(env.pinnedSPKISHA256.contains(Data(base64Encoded: samplePin)!))
        #expect(env.customRootCADER == [sampleCA])
        #expect(env.customHeaders["CF-Access-Client-Id"] == "cf-id-secret-value")
        #expect(env.clientCertificatePKCS12 == sampleP12)
        #expect(env.clientCertificatePassword == "p12-passphrase-123")

        // 5. Sign-out wipes BOTH private-Keychain secrets AND SQLCipher public config.
        try await harness.container.signOut(accountID: account.id)
        let secretsAfterSignOut = try await harness.container.sessionTokenStore.homelabSecrets(accountID: account.id)
        #expect(secretsAfterSignOut == nil)
        let rawPrefAfterSignOut = try await harness.database.preferenceJSON(forKey: prefKey)
        #expect(rawPrefAfterSignOut?.contains("notifications.homelab.example") == false)
        #expect(rawPrefAfterSignOut?.contains(samplePin) == false)
    }

    @Test("updateHomelabNetworkConfig rejects reserved headers and invalid SPKI pins without mutating state, and recycles cached clients on valid update")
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

        // Invalid SPKI pin must fail before persisting anything.
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.updateHomelabNetworkConfig(
                accountID: account.id,
                patch: HomelabNetworkConfigPatch(
                    pinnedSPKISHA256: ["not-a-valid-pin"]
                )
            )
        }

        // Valid update succeeds and recycles cached APIClient so the new environment takes effect immediately.
        let updated = try await harness.container.updateHomelabNetworkConfig(
            accountID: account.id,
            patch: HomelabNetworkConfigPatch(
                iconsURL: .some("https://icons2.homelab.example"),
                customHeaders: ["X-Homelab-Gate": "token-42"]
            )
        )
        #expect(updated.iconsURL == "https://icons2.homelab.example")
        #expect(updated.customHeaderNames == ["X-Homelab-Gate"])

        let nextClient = try await harness.container.apiClient(for: account.id)
        #expect(nextClient !== initialClient)
    }

    @Test("Only the activated settings version is used and a missing or mismatched slot never falls back")
    func networkProfileActivation() async throws {
        let h = try VaultCoreTestHarness()
        defer { h.cleanup() }
        let account = try await signInAccount(in: h, email: "profile@example.test", password: "test-only",
                                             homelabConfig: HomelabNetworkConfigPatch(customHeaders: ["X-Test": "one"]))
        let id = account.id
        let store = await h.container.sessionTokenStore
        let old = try #require(try await store.homelabSecrets(accountID: id))
        let inactive = id + ":network-alt"
        try await store.setHomelabSecrets(HomelabSecretBundle(version: UUID(), customHeaders: ["X-Staged": "two"]),
                                          accountID: inactive)
        #expect(try await h.container.homelabNetworkConfig(accountID: id).customHeaderNames == ["X-Test"])
        _ = try await h.container.updateHomelabNetworkConfig(accountID: id,
                                                            patch: HomelabNetworkConfigPatch(customHeaders: ["X-New": "three"]))
        #expect(try await store.homelabSecrets(accountID: id) == nil)
        #expect(try await h.container.homelabNetworkConfig(accountID: id).customHeaderNames == ["X-New"])
        try await store.setHomelabSecrets(old, accountID: inactive)
        await #expect(throws: VaultCoreError.self) { _ = try await h.container.apiClient(for: id) }
        try await store.setHomelabSecrets(nil, accountID: inactive)
        await #expect(throws: VaultCoreError.self) { _ = try await h.container.homelabNetworkConfig(accountID: id) }
        try await h.container.signOut(accountID: id)
    }
}
