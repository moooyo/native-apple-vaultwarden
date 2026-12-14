import Foundation
import Testing
@testable import VaultCore
import VaultCoreAPI
import VaultPrimitives

@Suite("In-App Two-Factor Management End-to-End")
struct TwoFactorManagementEndToEndTests {
    @Test("Enroll TOTP Authenticator, view recovery code, reject bad password/code, and disable 2FA")
    func authenticatorEnrollRecoveryAndDisableFlow() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let fixture = try harness.server.addAccount(
            email: "twofa-mgmt@example.com",
            password: "TwoFactorStrongPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )

        guard case .authenticated(let account) = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: fixture.email,
                password: fixture.password
            )
        ) else {
            Issue.record("Sign-in failed")
            return
        }

        // 1. Initial provider list shows Authenticator disabled.
        let initialStatuses = try await harness.container.twoFactorProviderStatuses(accountID: account.id)
        #expect(initialStatuses.first(where: { $0.provider == .authenticator })?.enabled == false)

        // 2. Wrong master password fails locally before server round-trip.
        await #expect(throws: VaultCoreError.invalidCredentials) {
            _ = try await harness.container.beginAuthenticatorTwoFactorSetup(
                accountID: account.id,
                masterPassword: "WrongMasterPassword!"
            )
        }

        // 3. Begin Authenticator setup with valid master password.
        let setup = try await harness.container.beginAuthenticatorTwoFactorSetup(
            accountID: account.id,
            masterPassword: fixture.password
        )
        #expect(!setup.enabled)
        #expect(!setup.secretKey.isEmpty)
        #expect(setup.otpauthURI.hasPrefix("otpauth://totp/"))
        let parsedConfig = try TOTP.parse(setup.otpauthURI)
        #expect(parsedConfig.digits == 6)

        // 4. Reject non-6-digit code.
        await #expect(throws: VaultCoreError.self) {
            try await harness.container.enableAuthenticatorTwoFactor(
                accountID: account.id,
                masterPassword: fixture.password,
                secretKey: setup.secretKey,
                verificationCode: "12345"
            )
        }

        // 5. Generate live RFC 6238 6-digit code and enable Authenticator 2FA.
        let liveCode = TOTP.code(for: parsedConfig, at: Date())
        try await harness.container.enableAuthenticatorTwoFactor(
            accountID: account.id,
            masterPassword: fixture.password,
            secretKey: setup.secretKey,
            verificationCode: liveCode
        )

        let enabledStatuses = try await harness.container.twoFactorProviderStatuses(accountID: account.id)
        #expect(enabledStatuses.first(where: { $0.provider == .authenticator })?.enabled == true)

        // 6. Retrieve recovery code with verified master password.
        let recovery = try await harness.container.twoFactorRecoveryCode(
            accountID: account.id,
            masterPassword: fixture.password
        )
        #expect(recovery.code == "RECOVER-2FA-CODE-9988")

        // 7. Disable Authenticator 2FA and verify status flips back to disabled.
        try await harness.container.disableTwoFactorProvider(
            accountID: account.id,
            provider: .authenticator,
            masterPassword: fixture.password
        )
        let disabledStatuses = try await harness.container.twoFactorProviderStatuses(accountID: account.id)
        #expect(disabledStatuses.first(where: { $0.provider == .authenticator })?.enabled == false)

        // 8. Locking the vault revokes any cached AutoFill lease and rejects subsequent lease acquisition.
        _ = await harness.container.lock(accountID: account.id)
        await #expect(throws: VaultCoreError.locked) {
            _ = try await harness.container.twoFactorProviderStatuses(accountID: account.id)
        }
        await #expect(throws: VaultCoreError.locked) {
            _ = try await harness.container.enableAuthenticatorTwoFactor(
                accountID: account.id,
                masterPassword: fixture.password,
                secretKey: setup.secretKey,
                verificationCode: liveCode
            )
        }
    }
}
