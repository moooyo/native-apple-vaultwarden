import CryptoKit
import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
import VaultUI

/// Lightweight proxy around `MockVaultCoreService` that also captures the `homelabConfig`
/// parameter passed to `requestDeviceLogin`, `sendTwoFactorEmailCode`, and `requestPasswordHint`.
/// Intentionally does not conform to `ServerRelocationServicing`.
actor HomelabRecordingCoreProxy: VaultCoreServicing {
    struct DeviceLoginCall: Sendable, Equatable {
        let serverURL: String
        let identityURL: String?
        let apiURL: String?
        let email: String
        let homelabConfig: HomelabNetworkConfigPatch?
    }

    struct EmailCodeCall: Sendable, Equatable {
        let serverURL: String
        let identityURL: String?
        let apiURL: String?
        let email: String
        let password: String
        let homelabConfig: HomelabNetworkConfigPatch?
    }

    struct PasswordHintCall: Sendable, Equatable {
        let serverURL: String
        let identityURL: String?
        let apiURL: String?
        let email: String
        let homelabConfig: HomelabNetworkConfigPatch?
    }

    let base: MockVaultCoreService
    var deviceLoginCalls: [DeviceLoginCall] = []
    var emailCodeCalls: [EmailCodeCall] = []
    var passwordHintCalls: [PasswordHintCall] = []

    init(base: MockVaultCoreService = MockVaultCoreService()) {
        self.base = base
    }

    // MARK: - VaultSessionServicing

    func events() async -> AsyncStream<VaultSessionEvent> {
        await base.events()
    }

    func accounts() async throws -> [AccountInfo] {
        try await base.accounts()
    }

    func activeAccount() async throws -> AccountInfo? {
        try await base.activeAccount()
    }

    func switchActiveAccount(accountID: String) async throws -> AccountInfo {
        try await base.switchActiveAccount(accountID: accountID)
    }

    func signIn(_ request: LoginRequest) async throws -> LoginOutcome {
        try await base.signIn(request)
    }

    func requestDeviceLogin(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String,
        homelabConfig: HomelabNetworkConfigPatch?
    ) async throws -> PendingDeviceLoginRequest {
        deviceLoginCalls.append(
            DeviceLoginCall(
                serverURL: serverURL,
                identityURL: identityURL,
                apiURL: apiURL,
                email: email,
                homelabConfig: homelabConfig
            )
        )
        return try await base.requestDeviceLogin(
            serverURL: serverURL,
            identityURL: identityURL,
            apiURL: apiURL,
            email: email,
            homelabConfig: homelabConfig
        )
    }

    func pollDeviceLogin(
        requestID: String,
        twoFactorProvider: TwoFactorProvider?,
        twoFactorToken: String?,
        rememberTwoFactor: Bool
    ) async throws -> DeviceLoginPollOutcome {
        try await base.pollDeviceLogin(
            requestID: requestID,
            twoFactorProvider: twoFactorProvider,
            twoFactorToken: twoFactorToken,
            rememberTwoFactor: rememberTwoFactor
        )
    }

    func cancelDeviceLogin(requestID: String) async {
        await base.cancelDeviceLogin(requestID: requestID)
    }

    func pendingDeviceApprovals(accountID: String) async throws -> [PendingDeviceApproval] {
        try await base.pendingDeviceApprovals(accountID: accountID)
    }

    func respondToDeviceApproval(
        accountID: String,
        requestID: String,
        approve: Bool,
        expectedFingerprintPhrase: String?
    ) async throws {
        try await base.respondToDeviceApproval(
            accountID: accountID,
            requestID: requestID,
            approve: approve,
            expectedFingerprintPhrase: expectedFingerprintPhrase
        )
    }

    func sendTwoFactorEmailCode(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String,
        password: String,
        homelabConfig: HomelabNetworkConfigPatch?
    ) async throws {
        emailCodeCalls.append(
            EmailCodeCall(
                serverURL: serverURL,
                identityURL: identityURL,
                apiURL: apiURL,
                email: email,
                password: password,
                homelabConfig: homelabConfig
            )
        )
        try await base.sendTwoFactorEmailCode(
            serverURL: serverURL,
            identityURL: identityURL,
            apiURL: apiURL,
            email: email,
            password: password,
            homelabConfig: homelabConfig
        )
    }

    func requestPasswordHint(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String,
        homelabConfig: HomelabNetworkConfigPatch?
    ) async throws {
        passwordHintCalls.append(
            PasswordHintCall(
                serverURL: serverURL,
                identityURL: identityURL,
                apiURL: apiURL,
                email: email,
                homelabConfig: homelabConfig
            )
        )
        try await base.requestPasswordHint(
            serverURL: serverURL,
            identityURL: identityURL,
            apiURL: apiURL,
            email: email,
            homelabConfig: homelabConfig
        )
    }

    func unlockWithMasterPassword(accountID: String, password: String) async throws -> AccountInfo {
        try await base.unlockWithMasterPassword(accountID: accountID, password: password)
    }

    func unlockWithBiometrics(accountID: String, reason: String) async throws -> AccountInfo {
        try await base.unlockWithBiometrics(accountID: accountID, reason: reason)
    }

    func enableBiometricUnlock(accountID: String) async throws {
        try await base.enableBiometricUnlock(accountID: accountID)
    }

    func disableBiometricUnlock(accountID: String) async throws {
        try await base.disableBiometricUnlock(accountID: accountID)
    }

    @discardableResult
    func lock(accountID: String) async -> LockResult {
        await base.lock(accountID: accountID)
    }

    @discardableResult
    func lockAll() async -> LockResult {
        await base.lockAll()
    }

    func signOut(accountID: String) async throws {
        try await base.signOut(accountID: accountID)
    }

    // MARK: - VaultItemServicing

    func vaultOverview(accountID: String) async throws -> VaultOverview {
        try await base.vaultOverview(accountID: accountID)
    }

    func querySummaries(accountID: String, request: SummaryQueryRequest) async throws -> SummaryPageResponse {
        try await base.querySummaries(accountID: accountID, request: request)
    }

    func cipherDetail(accountID: String, cipherID: String) async throws -> CipherDetailView {
        try await base.cipherDetail(accountID: accountID, cipherID: cipherID)
    }

    func cipherEditDraft(accountID: String, cipherID: String, repromptPassword: String?) async throws -> CipherEditDraft {
        try await base.cipherEditDraft(accountID: accountID, cipherID: cipherID, repromptPassword: repromptPassword)
    }

    func revealSecret(accountID: String, cipherID: String, field: SecretFieldKind, repromptPassword: String?) async throws -> String {
        try await base.revealSecret(accountID: accountID, cipherID: cipherID, field: field, repromptPassword: repromptPassword)
    }

    func totpCode(accountID: String, cipherID: String, at: Date) async throws -> TOTPCodeSnapshot {
        try await base.totpCode(accountID: accountID, cipherID: cipherID, at: at)
    }

    func activeTOTPCodes(accountID: String, at: Date) async throws -> [TOTPCodeSnapshot] {
        try await base.activeTOTPCodes(accountID: accountID, at: at)
    }

    func createCipher(accountID: String, draft: CipherCreateInput) async throws -> CipherSummary {
        try await base.createCipher(accountID: accountID, draft: draft)
    }

    func patchCipher(accountID: String, patch: CipherPatch) async throws -> CipherSummary {
        try await base.patchCipher(accountID: accountID, patch: patch)
    }

    func trashCipher(accountID: String, cipherID: String) async throws {
        try await base.trashCipher(accountID: accountID, cipherID: cipherID)
    }

    func restoreCipher(accountID: String, cipherID: String) async throws {
        try await base.restoreCipher(accountID: accountID, cipherID: cipherID)
    }

    func archiveCipher(accountID: String, cipherID: String) async throws {
        try await base.archiveCipher(accountID: accountID, cipherID: cipherID)
    }

    func unarchiveCipher(accountID: String, cipherID: String) async throws {
        try await base.unarchiveCipher(accountID: accountID, cipherID: cipherID)
    }

    func permanentlyDeleteCipher(accountID: String, cipherID: String) async throws {
        try await base.permanentlyDeleteCipher(accountID: accountID, cipherID: cipherID)
    }

    func emptyTrash(accountID: String) async throws -> Int {
        try await base.emptyTrash(accountID: accountID)
    }

    func recordUse(accountID: String, cipherID: String, context: String) async throws {
        try await base.recordUse(accountID: accountID, cipherID: cipherID, context: context)
    }

    func uploadAttachment(accountID: String, cipherID: String, fileURL: URL, fileName: String?, repromptPassword: String?) async throws -> CipherDetailView {
        try await base.uploadAttachment(accountID: accountID, cipherID: cipherID, fileURL: fileURL, fileName: fileName, repromptPassword: repromptPassword)
    }

    func downloadAttachment(accountID: String, cipherID: String, attachmentID: String, repromptPassword: String?) async throws -> DownloadedAttachment {
        try await base.downloadAttachment(accountID: accountID, cipherID: cipherID, attachmentID: attachmentID, repromptPassword: repromptPassword)
    }

    func deleteAttachment(accountID: String, cipherID: String, attachmentID: String, repromptPassword: String?) async throws -> CipherDetailView {
        try await base.deleteAttachment(accountID: accountID, cipherID: cipherID, attachmentID: attachmentID, repromptPassword: repromptPassword)
    }

    func createFolder(accountID: String, name: String) async throws -> FolderSummary {
        try await base.createFolder(accountID: accountID, name: name)
    }

    func updateCipherCollections(accountID: String, cipherID: String, collectionIDs: [String], repromptPassword: String?) async throws -> CipherSummary {
        try await base.updateCipherCollections(accountID: accountID, cipherID: cipherID, collectionIDs: collectionIDs, repromptPassword: repromptPassword)
    }
    func cloneCipher(accountID: String, cipherID: String, repromptPassword: String?) async throws -> CipherSummary {
        try await base.cloneCipher(accountID: accountID, cipherID: cipherID, repromptPassword: repromptPassword)
    }
    func deletePasskey(accountID: String, cipherID: String, credentialID: String, repromptPassword: String?) async throws -> CipherDetailView {
        try await base.deletePasskey(accountID: accountID, cipherID: cipherID, credentialID: credentialID, repromptPassword: repromptPassword)
    }

    func renameFolder(accountID: String, folderID: String, name: String) async throws -> FolderSummary {
        try await base.renameFolder(accountID: accountID, folderID: folderID, name: name)
    }

    func deleteFolder(accountID: String, folderID: String) async throws {
        try await base.deleteFolder(accountID: accountID, folderID: folderID)
    }

    // MARK: - VaultSyncServicing

    func sync(accountID: String, forceFullSync: Bool) async throws -> SyncOutcome {
        try await base.sync(accountID: accountID, forceFullSync: forceFullSync)
    }

    func drainPasskeyHandoffs(accountID: String) async throws -> Int {
        try await base.drainPasskeyHandoffs(accountID: accountID)
    }

    // MARK: - VaultSendServicing

    func listSendSummaries(accountID: String) async throws -> [SendSummary] {
        try await base.listSendSummaries(accountID: accountID)
    }

    func sendDetail(accountID: String, sendID: String) async throws -> SendDetailView {
        try await base.sendDetail(accountID: accountID, sendID: sendID)
    }

    func revealSendSecret(
        accountID: String,
        sendID: String,
        field: SendSecretFieldKind
    ) async throws -> String {
        try await base.revealSendSecret(accountID: accountID, sendID: sendID, field: field)
    }

    func sendEditDraft(accountID: String, sendID: String) async throws -> SendEditDraft {
        try await base.sendEditDraft(accountID: accountID, sendID: sendID)
    }

    func createSend(accountID: String, draft: SendDraftInput, fileURL: URL?) async throws -> SendSummary {
        try await base.createSend(accountID: accountID, draft: draft, fileURL: fileURL)
    }

    func updateSend(accountID: String, sendID: String, draft: SendDraftInput) async throws -> SendSummary {
        try await base.updateSend(accountID: accountID, sendID: sendID, draft: draft)
    }

    func removeSendPassword(accountID: String, sendID: String) async throws -> SendSummary {
        try await base.removeSendPassword(accountID: accountID, sendID: sendID)
    }

    func deleteSend(accountID: String, sendID: String) async throws {
        try await base.deleteSend(accountID: accountID, sendID: sendID)
    }

    // MARK: - VaultToolsServicing

    func previewImport(accountID: String, data: Data, format: TransferImportFormat, password: String?, destinationFolderID: String?) async throws -> TransferImportPreview {
        try await base.previewImport(accountID: accountID, data: data, format: format, password: password, destinationFolderID: destinationFolderID)
    }

    func importVault(accountID: String, data: Data, format: TransferImportFormat, password: String?, destinationFolderID: String?) async throws -> TransferImportSummary {
        try await base.importVault(accountID: accountID, data: data, format: format, password: password, destinationFolderID: destinationFolderID)
    }

    func exportVaultToFile(accountID: String, masterPassword: String, format: TransferExportFormat, exportPassword: String?) async throws -> TransferExportFile {
        try await base.exportVaultToFile(accountID: accountID, masterPassword: masterPassword, format: format, exportPassword: exportPassword)
    }

    func generatorHistory(accountID: String) async throws -> [GeneratorHistoryItem] {
        try await base.generatorHistory(accountID: accountID)
    }

    func recordGeneratedSecret(accountID: String, value: String) async throws {
        try await base.recordGeneratedSecret(accountID: accountID, value: value)
    }

    func clearGeneratorHistory(accountID: String) async throws {
        try await base.clearGeneratorHistory(accountID: accountID)
    }

    func setAutoFillIndependentBiometric(_ enabled: Bool, accountID: String?) async throws {
        try await base.setAutoFillIndependentBiometric(enabled, accountID: accountID)
    }

    func corePolicyPreferences() async throws -> CorePolicySnapshot {
        try await base.corePolicyPreferences()
    }

    func updateCorePolicyPreferences(_ patch: CorePolicyPatch) async throws -> CorePolicySnapshot {
        try await base.updateCorePolicyPreferences(patch)
    }

    func homelabNetworkConfig(accountID: String) async throws -> HomelabNetworkConfig { try await base.homelabNetworkConfig(accountID: accountID) }
    func updateHomelabNetworkConfig(accountID: String, patch: HomelabNetworkConfigPatch) async throws -> HomelabNetworkConfig { try await base.updateHomelabNetworkConfig(accountID: accountID, patch: patch) }
    func twoFactorProviderStatuses(accountID: String) async throws -> [TwoFactorProviderStatus] { try await base.twoFactorProviderStatuses(accountID: accountID) }
    func beginAuthenticatorTwoFactorSetup(accountID: String, masterPassword: String) async throws -> AuthenticatorTwoFactorSetup { try await base.beginAuthenticatorTwoFactorSetup(accountID: accountID, masterPassword: masterPassword) }
    func enableAuthenticatorTwoFactor(accountID: String, masterPassword: String, secretKey: String, verificationCode: String) async throws { try await base.enableAuthenticatorTwoFactor(accountID: accountID, masterPassword: masterPassword, secretKey: secretKey, verificationCode: verificationCode) }
    func disableTwoFactorProvider(accountID: String, provider: TwoFactorProvider, masterPassword: String) async throws { try await base.disableTwoFactorProvider(accountID: accountID, provider: provider, masterPassword: masterPassword) }
    func twoFactorRecoveryCode(accountID: String, masterPassword: String) async throws -> TwoFactorRecoveryCode { try await base.twoFactorRecoveryCode(accountID: accountID, masterPassword: masterPassword) }
    func changeMasterPassword(accountID: String, currentPassword: String, newPassword: String, hint: String?) async throws -> AccountCredentialChangeResult { try await base.changeMasterPassword(accountID: accountID, currentPassword: currentPassword, newPassword: newPassword, hint: hint) }
    func changeKDF(accountID: String, masterPassword: String, newParameters: KdfParameters) async throws -> AccountCredentialChangeResult { try await base.changeKDF(accountID: accountID, masterPassword: masterPassword, newParameters: newParameters) }

    // MARK: - VaultSSHAgentServicing

    func sshAgentStatus() async -> SSHAgentStatus {
        await base.sshAgentStatus()
    }

    func setSSHAgentEnabled(_ enabled: Bool, useBitwardenCompatPath: Bool) async throws -> SSHAgentStatus {
        try await base.setSSHAgentEnabled(enabled, useBitwardenCompatPath: useBitwardenCompatPath)
    }
}

@Suite("Phase 8 — First-Login Homelab Network Configuration Tests")
@MainActor
struct LoginHomelabNetworkViewModelTests {
    private func ephemeralDefaults() -> UserDefaults {
        let suite = "openvault.tests.phase8.homelab.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defaults.removePersistentDomain(forName: suite)
        return defaults
    }

    private func samplePin(_ seed: String) -> String {
        Data(SHA256.hash(data: Data(seed.utf8))).base64EncodedString()
    }

    @Test("Full pre-login Homelab config (split endpoints, CA, mTLS, headers, pins) forwards to LoginRequest and wipes staged secrets on sign-in")
    func fullPreLoginHomelabConfigPassthroughAndSecretWipe() async throws {
        let mock = MockVaultCoreService()
        let vm = LoginViewModel(core: mock, defaults: ephemeralDefaults())

        let pin1 = samplePin("pin-1")
        let pin2 = samplePin("pin-2")
        let ca1 = Data([0x30, 0x82, 0x01, 0x01])
        let ca2 = Data([0x30, 0x82, 0x01, 0x02])
        let p12 = Data([0x30, 0x82, 0x00, 0x20, 0xCA, 0xFE, 0xBA, 0xBE])

        #expect(vm.hasCustomNetworkConfiguration == false)
        #expect(vm.homelabNetworkConfig.hasCustomConfiguration == false)

        vm.serverURL = "https://vault.homelab.example"
        vm.applyHomelabNetworkConfiguration(
            identityURL: " https://id.homelab.example ",
            apiURL: " https://api.homelab.example ",
            patch: HomelabNetworkConfigPatch(
                pinnedSPKISHA256: [pin1, pin2],
                customRootCADER: [ca1, ca2],
                customHeaders: [
                    "CF-Access-Client-Id": "id-secret-value",
                    "CF-Access-Client-Secret": "tok-secret-value",
                ],
                clientCertificatePKCS12: .some(p12),
                clientCertificatePassword: .some("mtls-passphrase")
            )
        )

        // Observable state is strictly redacted: header names and cert presence only, never secret values.
        #expect(vm.hasCustomNetworkConfiguration == true)
        #expect(vm.customHeadersText.isEmpty)
        #expect(vm.configuredCustomHeaderNames == ["CF-Access-Client-Id", "CF-Access-Client-Secret"])
        #expect(vm.hasClientCertificate == true)
        #expect(vm.homelabNetworkConfig.customRootCADER == [ca1, ca2])
        #expect(vm.homelabNetworkConfig.pinnedSPKISHA256 == [pin1, pin2])

        vm.email = "alice@homelab.example"
        vm.password = "MasterPass!2026"
        let outcome = await vm.submit()
        guard case .authenticated = outcome else {
            Issue.record("Expected .authenticated outcome")
            return
        }

        let requests = await mock.signInRequests
        #expect(requests.count == 1)
        let req = try #require(requests.first)
        #expect(req.serverURL == "https://vault.homelab.example")
        #expect(req.identityURL == "https://id.homelab.example")
        #expect(req.apiURL == "https://api.homelab.example")
        #expect(req.homelabConfig?.pinnedSPKISHA256 == [pin1, pin2])
        #expect(req.homelabConfig?.customRootCADER == [ca1, ca2])
        #expect(req.homelabConfig?.customHeaders?["CF-Access-Client-Id"] == "id-secret-value")
        #expect(req.homelabConfig?.customHeaders?["CF-Access-Client-Secret"] == "tok-secret-value")
        #expect(req.homelabConfig?.clientCertificatePKCS12 == .some(p12))
        #expect(req.homelabConfig?.clientCertificatePassword == .some("mtls-passphrase"))

        // After authentication, staged sensitive credentials MUST be wiped.
        #expect(vm.password.isEmpty)
        #expect(vm.customHeadersText.isEmpty)
        #expect(vm.configuredCustomHeaderNames.isEmpty)
        #expect(vm.hasClientCertificate == false)

        // A subsequent sign-in must NOT receive the previous account's headers or mTLS credentials.
        vm.password = "SecondAccountPass!"
        _ = await vm.submit()
        let secondReq = try #require(await mock.signInRequests.last)
        #expect(secondReq.homelabConfig?.customHeaders == nil)
        #expect(secondReq.homelabConfig?.clientCertificatePKCS12 == nil)
        #expect(secondReq.homelabConfig?.clientCertificatePassword == nil)
    }

    @Test("Partial Homelab sheet edits preserve existing staged secrets and support explicit removal")
    func partialSheetEditsPreserveSecretsAndSupportRemoval() async throws {
        let mock = MockVaultCoreService()
        let vm = LoginViewModel(core: mock, defaults: ephemeralDefaults())
        vm.serverURL = "https://vault.homelab.example"
        vm.email = "alice@homelab.example"

        let p12 = Data([0x30, 0x82, 0x00, 0x10, 0xAA, 0xBB])
        let ca = Data([0x30, 0x82, 0x01, 0x0A])

        // 1. Stage sensitive headers and mTLS certificate with password.
        vm.applyHomelabNetworkConfiguration(
            patch: HomelabNetworkConfigPatch(
                customHeaders: ["X-Proxy-Token": "secret-token"],
                clientCertificatePKCS12: .some(p12),
                clientCertificatePassword: .some("p12-pass")
            )
        )
        #expect(vm.configuredCustomHeaderNames == ["X-Proxy-Token"])
        #expect(vm.hasClientCertificate == true)

        // 2. Re-open sheet and edit only Root CA (omitting headers & mTLS).
        vm.applyHomelabNetworkConfiguration(
            patch: HomelabNetworkConfigPatch(
                customRootCADER: [ca]
            )
        )
        #expect(vm.configuredCustomHeaderNames == ["X-Proxy-Token"])
        #expect(vm.hasClientCertificate == true)

        // 3. Replace mTLS with a passwordless PKCS#12 and verify explicit `.some(nil)` password.
        let p12NoPass = Data([0x30, 0x82, 0x00, 0x10, 0xCC, 0xDD])
        vm.applyHomelabNetworkConfiguration(
            patch: HomelabNetworkConfigPatch(
                clientCertificatePKCS12: .some(p12NoPass),
                clientCertificatePassword: .some(nil)
            )
        )

        vm.password = "Secret!1"
        _ = await vm.submit()
        let req1 = try #require(await mock.signInRequests.last)
        #expect(req1.homelabConfig?.customRootCADER == [ca])
        #expect(req1.homelabConfig?.customHeaders == ["X-Proxy-Token": "secret-token"])
        #expect(req1.homelabConfig?.clientCertificatePKCS12 == .some(p12NoPass))
        #expect(req1.homelabConfig?.clientCertificatePassword == .some(nil))

        // 4. Explicit removal of headers, mTLS, and CA clears all overrides.
        vm.applyHomelabNetworkConfiguration(
            patch: HomelabNetworkConfigPatch(
                customHeaders: ["X-Temp": "val"],
                clientCertificatePKCS12: .some(p12),
                clientCertificatePassword: .some("pw")
            )
        )
        vm.applyHomelabNetworkConfiguration(
            identityURL: "",
            apiURL: "",
            patch: HomelabNetworkConfigPatch(
                pinnedSPKISHA256: [],
                customRootCADER: [],
                customHeaders: [:],
                clientCertificatePKCS12: .some(nil),
                clientCertificatePassword: .some(nil)
            )
        )
        #expect(vm.hasCustomNetworkConfiguration == false)
        #expect(vm.configuredCustomHeaderNames.isEmpty)
        #expect(vm.hasClientCertificate == false)
        #expect(vm.customRootCADER.isEmpty)

        vm.password = "Secret!2"
        _ = await vm.submit()
        let req2 = try #require(await mock.signInRequests.last)
        #expect(req2.homelabConfig == nil)
    }

    @Test("Two-factor flow preserves full Homelab config across Step 1, email resend, wrong-code retry, endpoint edit, and completion")
    func twoFactorPreservesFullHomelabConfigAndEndpointEdits() async throws {
        let baseMock = MockVaultCoreService()
        let proxy = HomelabRecordingCoreProxy(base: baseMock)
        await baseMock.setSignInHandler { request in
            if request.twoFactorToken == nil {
                return .twoFactorRequired(
                    providers: [.email, .authenticator],
                    details: ["Email": "a***@homelab.example"]
                )
            }
            if request.twoFactorToken == "654321" {
                return .authenticated(
                    MockFixtures.account(
                        id: "acct-homelab-2fa",
                        email: request.email,
                        serverURL: request.serverURL,
                        isUnlocked: true
                    )
                )
            }
            throw VaultCoreError.invalidCredentials
        }

        let pin = samplePin("homelab-2fa-pin")
        let ca = Data([0x30, 0x82, 0x01, 0x11])
        let p12 = Data([0x30, 0x82, 0x00, 0x14, 0x11, 0x22, 0x33])

        let vm = LoginViewModel(core: proxy, defaults: ephemeralDefaults())
        vm.serverURL = "https://vault.homelab.example"
        vm.email = "alice@homelab.example"
        vm.password = "MasterPass!2FA"
        vm.applyHomelabNetworkConfiguration(
            identityURL: "https://id.homelab.example",
            apiURL: "https://api.homelab.example",
            patch: HomelabNetworkConfigPatch(
                pinnedSPKISHA256: [pin],
                customRootCADER: [ca],
                customHeaders: ["CF-Access-Client-Id": "cf-id", "CF-Access-Client-Secret": "cf-sec"],
                clientCertificatePKCS12: .some(p12),
                clientCertificatePassword: .some("cert-pass")
            )
        )

        // Step 1: triggers 2FA.
        let step1 = await vm.submit()
        guard case .twoFactorRequired = step1 else {
            Issue.record("Expected .twoFactorRequired")
            return
        }
        #expect(vm.password.isEmpty)

        // Request email verification code during 2FA: MUST forward full homelabConfig + split endpoints.
        vm.twoFactorProvider = .email
        await vm.requestEmailCode()
        let emailCalls = await proxy.emailCodeCalls
        #expect(emailCalls.count == 1)
        #expect(emailCalls[0].identityURL == "https://id.homelab.example")
        #expect(emailCalls[0].apiURL == "https://api.homelab.example")
        #expect(emailCalls[0].homelabConfig?.customRootCADER == [ca])
        #expect(emailCalls[0].homelabConfig?.pinnedSPKISHA256 == [pin])
        #expect(emailCalls[0].homelabConfig?.customHeaders?["CF-Access-Client-Secret"] == "cf-sec")
        #expect(emailCalls[0].homelabConfig?.clientCertificatePKCS12 == .some(p12))
        #expect(emailCalls[0].homelabConfig?.clientCertificatePassword == .some("cert-pass"))

        // Step 2: wrong 2FA code fails without losing 2FA or Homelab state.
        vm.twoFactorCode = "000000"
        let failedStep = await vm.submit()
        #expect(failedStep == nil)
        #expect(vm.errorMessage != nil)
        #expect(vm.twoFactorChallenge != nil)

        // Edit API endpoint before retrying Step 2: updated endpoint scope must take effect.
        vm.apiURL = "https://api-v2.homelab.example"

        // Step 3: correct 2FA code succeeds with updated endpoints + preserved CA/mTLS/headers/pins.
        vm.twoFactorCode = "654321"
        vm.rememberTwoFactor = true
        let finalOutcome = await vm.submit()
        guard case .authenticated(let account) = finalOutcome else {
            Issue.record("Expected .authenticated after valid 2FA retry")
            return
        }
        #expect(account.id == "acct-homelab-2fa")

        let requests = await baseMock.signInRequests
        #expect(requests.count == 3)
        for req in requests {
            #expect(req.identityURL == "https://id.homelab.example")
            #expect(req.homelabConfig?.pinnedSPKISHA256 == [pin])
            #expect(req.homelabConfig?.customRootCADER == [ca])
            #expect(req.homelabConfig?.customHeaders == ["CF-Access-Client-Id": "cf-id", "CF-Access-Client-Secret": "cf-sec"])
            #expect(req.homelabConfig?.clientCertificatePKCS12 == .some(p12))
            #expect(req.homelabConfig?.clientCertificatePassword == .some("cert-pass"))
        }
        #expect(requests[0].apiURL == "https://api.homelab.example")
        #expect(requests[2].apiURL == "https://api-v2.homelab.example")
        #expect(requests[2].twoFactorProvider == .email)
        #expect(requests[2].twoFactorToken == "654321")
        #expect(requests[2].rememberTwoFactor == true)

        // Staged secrets wiped after authentication.
        #expect(vm.configuredCustomHeaderNames.isEmpty)
        #expect(vm.hasClientCertificate == false)
    }

    @Test("Inline customHeadersText combined with SPKI pin is preserved across 2FA continuation and email resend")
    func inlineHeadersWithOtherHomelabFieldsPreservedAcrossTwoFactor() async throws {
        let baseMock = MockVaultCoreService()
        let proxy = HomelabRecordingCoreProxy(base: baseMock)
        await baseMock.setSignInHandler { request in
            if request.twoFactorToken == nil {
                return .twoFactorRequired(providers: [.email], details: ["Email": "b***@homelab.example"])
            }
            return .authenticated(
                MockFixtures.account(id: "acct-inline", email: request.email, serverURL: request.serverURL, isUnlocked: true)
            )
        }

        let pin = samplePin("inline-pin")
        let vm = LoginViewModel(core: proxy, defaults: ephemeralDefaults())
        vm.serverURL = "https://vault.homelab.example"
        vm.email = "bob@homelab.example"
        vm.password = "BobPass!123"
        vm.pinnedSPKISHA256Text = pin
        vm.customHeadersText = "X-Access-Token: secret-inline-value"

        let step1 = await vm.submit()
        guard case .twoFactorRequired = step1 else {
            Issue.record("Expected .twoFactorRequired")
            return
        }
        // Observable inline header text was cleared immediately before suspension.
        #expect(vm.customHeadersText.isEmpty)

        // Email resend must still carry BOTH pin and the retained inline header.
        await vm.requestEmailCode()
        let emailCall = try #require(await proxy.emailCodeCalls.last)
        #expect(emailCall.homelabConfig?.pinnedSPKISHA256 == [pin])
        #expect(emailCall.homelabConfig?.customHeaders?["X-Access-Token"] == "secret-inline-value")

        // Step 2 sign-in must also carry BOTH pin and the retained inline header.
        vm.twoFactorCode = "123456"
        let step2 = await vm.submit()
        guard case .authenticated = step2 else {
            Issue.record("Expected .authenticated")
            return
        }
        let step2Req = try #require(await baseMock.signInRequests.last)
        #expect(step2Req.homelabConfig?.pinnedSPKISHA256 == [pin])
        #expect(step2Req.homelabConfig?.customHeaders?["X-Access-Token"] == "secret-inline-value")
    }

    @Test("WebAuthn 2FA preserves full Homelab configuration and wipes staged secrets on completion")
    func webAuthnTwoFactorPreservesHomelabConfig() async throws {
        let mock = MockVaultCoreService()
        let challengeJSON = """
        {"challenge":"\(Base64URL.encode(Data([1,2,3,4])))","rpId":"vault.homelab.example","allowCredentials":[{"id":"\(Base64URL.encode(Data([5,6,7,8])))","transports":["usb"]}],"userVerification":"preferred"}
        """
        await mock.setSignInHandler { req in
            if req.twoFactorProvider == .webAuthn, let token = req.twoFactorToken, !token.isEmpty {
                return .authenticated(
                    MockFixtures.account(id: "acct-fido", email: req.email, serverURL: req.serverURL, isUnlocked: true)
                )
            }
            return .twoFactorRequired(
                providers: [.webAuthn],
                details: [WebAuthnTwoFactorChallenge.rawPayloadDetailKey: challengeJSON]
            )
        }

        let ca = Data([0x30, 0x82, 0x01, 0x22])
        let p12 = Data([0x30, 0x82, 0x00, 0x18, 0x77, 0x88])
        let vm = LoginViewModel(core: mock, defaults: ephemeralDefaults())
        vm.serverURL = "https://vault.homelab.example"
        vm.email = "alice@homelab.example"
        vm.password = "WebAuthnPass!42"
        vm.applyHomelabNetworkConfiguration(
            identityURL: "https://id.homelab.example",
            apiURL: "https://api.homelab.example",
            patch: HomelabNetworkConfigPatch(
                customRootCADER: [ca],
                customHeaders: ["X-Edge": "edge-tok"],
                clientCertificatePKCS12: .some(p12),
                clientCertificatePassword: .some("p12-pw")
            )
        )

        let first = await vm.submit()
        guard case .twoFactorRequired = first else {
            Issue.record("Expected .twoFactorRequired")
            return
        }

        let token = try WebAuthnTwoFactorAssertion(
            credentialID: Data([5, 6, 7, 8]),
            authenticatorData: Data([0xAA]),
            clientDataJSON: Data("{\"type\":\"webauthn.get\"}".utf8),
            signature: Data([0xBB])
        ).encodedBitwardenToken()

        let final = await vm.submitWebAuthnAssertion(token)
        guard case .authenticated(let acct) = final else {
            Issue.record("Expected .authenticated")
            return
        }
        #expect(acct.id == "acct-fido")
        let lastReq = try #require(await mock.signInRequests.last)
        #expect(lastReq.identityURL == "https://id.homelab.example")
        #expect(lastReq.apiURL == "https://api.homelab.example")
        #expect(lastReq.homelabConfig?.customRootCADER == [ca])
        #expect(lastReq.homelabConfig?.customHeaders == ["X-Edge": "edge-tok"])
        #expect(lastReq.homelabConfig?.clientCertificatePKCS12 == .some(p12))
        #expect(lastReq.homelabConfig?.clientCertificatePassword == .some("p12-pw"))
        #expect(vm.configuredCustomHeaderNames.isEmpty)
        #expect(vm.hasClientCertificate == false)
    }

    @Test("startDeviceLogin and requestPasswordHint forward staged Homelab config and split endpoints")
    func deviceLoginAndPasswordHintForwardHomelabConfig() async throws {
        let baseMock = MockVaultCoreService()
        let proxy = HomelabRecordingCoreProxy(base: baseMock)
        let pin = samplePin("dev-hint-pin")
        let ca = Data([0x30, 0x82, 0x01, 0x33])
        let p12 = Data([0x30, 0x82, 0x00, 0x12, 0x44, 0x55])

        let vm = LoginViewModel(core: proxy, defaults: ephemeralDefaults())
        vm.serverURL = "https://vault.homelab.example"
        vm.email = "alice@homelab.example"
        vm.applyHomelabNetworkConfiguration(
            identityURL: "https://id.homelab.example",
            apiURL: "https://api.homelab.example",
            patch: HomelabNetworkConfigPatch(
                pinnedSPKISHA256: [pin],
                customRootCADER: [ca],
                customHeaders: ["CF-Access-Client-Id": "id-dev"],
                clientCertificatePKCS12: .some(p12),
                clientCertificatePassword: .some("pw-dev")
            )
        )

        let hintOK = await vm.requestPasswordHint()
        #expect(hintOK == true)
        let hintCall = try #require(await proxy.passwordHintCalls.last)
        #expect(hintCall.serverURL == "https://vault.homelab.example")
        #expect(hintCall.identityURL == "https://id.homelab.example")
        #expect(hintCall.apiURL == "https://api.homelab.example")
        #expect(hintCall.homelabConfig?.customRootCADER == [ca])
        #expect(hintCall.homelabConfig?.pinnedSPKISHA256 == [pin])
        #expect(hintCall.homelabConfig?.customHeaders == ["CF-Access-Client-Id": "id-dev"])
        #expect(hintCall.homelabConfig?.clientCertificatePKCS12 == .some(p12))
        #expect(hintCall.homelabConfig?.clientCertificatePassword == .some("pw-dev"))

        // Sheet-staged Homelab config remains ready for device login immediately afterward.
        let pending = await vm.startDeviceLogin()
        #expect(pending != nil)
        let devCall = try #require(await proxy.deviceLoginCalls.last)
        #expect(devCall.serverURL == "https://vault.homelab.example")
        #expect(devCall.identityURL == "https://id.homelab.example")
        #expect(devCall.apiURL == "https://api.homelab.example")
        #expect(devCall.homelabConfig?.pinnedSPKISHA256 == [pin])
        #expect(devCall.homelabConfig?.customRootCADER == [ca])
        #expect(devCall.homelabConfig?.customHeaders == ["CF-Access-Client-Id": "id-dev"])
        #expect(devCall.homelabConfig?.clientCertificatePKCS12 == .some(p12))
        #expect(devCall.homelabConfig?.clientCertificatePassword == .some("pw-dev"))
    }

    @Test("Step 1 error preserves sheet-staged config for retry, while switching servers or reset wipes it")
    func retryPreservesConfigWhileServerSwitchAndResetWipeIt() async throws {
        let mock = MockVaultCoreService()
        await mock.setSignInHandler { req in
            if req.password == "wrong" {
                throw VaultCoreError.invalidCredentials
            }
            return .authenticated(
                MockFixtures.account(id: "acct-ok", email: req.email, serverURL: req.serverURL, isUnlocked: true)
            )
        }

        let ca = Data([0x30, 0x82, 0x01, 0x44])
        let p12 = Data([0x30, 0x82, 0x00, 0x10, 0x99])
        let vm = LoginViewModel(core: mock, defaults: ephemeralDefaults())
        vm.serverURL = "https://server-a.example"
        vm.email = "alice@example.com"
        vm.applyHomelabNetworkConfiguration(
            identityURL: "https://id-a.example",
            apiURL: "https://api-a.example",
            patch: HomelabNetworkConfigPatch(
                customRootCADER: [ca],
                customHeaders: ["X-Server-A": "secret-a"],
                clientCertificatePKCS12: .some(p12),
                clientCertificatePassword: .some("pw-a")
            )
        )

        // Failed password attempt clears password but keeps sheet-staged Homelab overrides for retry.
        vm.password = "wrong"
        let failed = await vm.submit()
        #expect(failed == nil)
        #expect(vm.password.isEmpty)
        #expect(vm.hasCustomNetworkConfiguration == true)
        #expect(vm.configuredCustomHeaderNames == ["X-Server-A"])
        #expect(vm.hasClientCertificate == true)

        // Selecting the same server (case-insensitive) preserves staged overrides.
        vm.selectRecentServer("https://SERVER-A.example")
        #expect(vm.hasCustomNetworkConfiguration == true)
        #expect(vm.configuredCustomHeaderNames == ["X-Server-A"])

        // Switching to a different server clears all overrides so Server A credentials never leak to Server B.
        vm.selectRecentServer("https://server-b.example")
        #expect(vm.serverURL == "https://server-b.example")
        #expect(vm.hasCustomNetworkConfiguration == false)
        #expect(vm.identityURL.isEmpty)
        #expect(vm.apiURL.isEmpty)
        #expect(vm.customRootCADER.isEmpty)
        #expect(vm.configuredCustomHeaderNames.isEmpty)
        #expect(vm.hasClientCertificate == false)

        // Re-stage and verify reset() wipes everything.
        vm.applyHomelabNetworkConfiguration(
            identityURL: "https://id-b.example",
            patch: HomelabNetworkConfigPatch(
                customRootCADER: [ca],
                customHeaders: ["X-Server-B": "secret-b"],
                clientCertificatePKCS12: .some(p12)
            )
        )
        #expect(vm.hasCustomNetworkConfiguration == true)
        vm.reset()
        #expect(vm.hasCustomNetworkConfiguration == false)
        #expect(vm.identityURL.isEmpty)
        #expect(vm.customRootCADER.isEmpty)
        #expect(vm.configuredCustomHeaderNames.isEmpty)
        #expect(vm.hasClientCertificate == false)
    }

    @Test("HomelabNetworkValidation validates endpoints, SPKI pins, and custom HTTP headers")
    func validationRulesMatchCoreContract() throws {
        // Endpoint URLs
        #expect(HomelabNetworkValidation.isValidOptionalEndpointURL(""))
        #expect(HomelabNetworkValidation.isValidOptionalEndpointURL("   "))
        #expect(HomelabNetworkValidation.isValidOptionalEndpointURL("https://id.homelab.example"))
        #expect(HomelabNetworkValidation.isValidOptionalEndpointURL("https://id.homelab.example:8443/custom"))
        #expect(HomelabNetworkValidation.isValidOptionalEndpointURL("http://127.0.0.1:8080"))
        #expect(HomelabNetworkValidation.isValidOptionalEndpointURL("http://localhost:8000"))
        #expect(!HomelabNetworkValidation.isValidOptionalEndpointURL("http://remote.homelab.example"))
        #expect(!HomelabNetworkValidation.isValidOptionalEndpointURL("http://localhost"))
        #expect(!HomelabNetworkValidation.isValidOptionalEndpointURL("https://user:pass@id.homelab.example"))
        #expect(!HomelabNetworkValidation.isValidOptionalEndpointURL("https://id.homelab.example?foo=1"))
        #expect(!HomelabNetworkValidation.isValidOptionalEndpointURL("not-a-url"))

        // SPKI SHA-256 pins
        let rawDigest = Data(SHA256.hash(data: Data("test-spki".utf8)))
        let base64Pin = rawDigest.base64EncodedString()
        let prefixedPin = "sha256/\(base64Pin)"
        let hexPin = rawDigest.map { String(format: "%02x", $0) }.joined()
        let colonHexPin = rawDigest.map { String(format: "%02X", $0) }.joined(separator: ":")

        try HomelabNetworkValidation.validateSPKIPins([base64Pin, prefixedPin, hexPin, colonHexPin])
        #expect(throws: HomelabNetworkValidationError.invalidSPKIPins) {
            try HomelabNetworkValidation.validateSPKIPins(["not-a-valid-pin"])
        }
        #expect(throws: HomelabNetworkValidationError.invalidSPKIPins) {
            try HomelabNetworkValidation.validateSPKIPins([Data(repeating: 0x01, count: 16).base64EncodedString()])
        }

        // Custom HTTP headers
        let headers = try HomelabNetworkValidation.validateCustomHeadersText(
            """
            CF-Access-Client-Id: id-123
            CF-Access-Client-Secret: sec:with:colons
            """
        )
        #expect(headers == [
            "CF-Access-Client-Id": "id-123",
            "CF-Access-Client-Secret": "sec:with:colons",
        ])

        #expect(throws: HomelabNetworkValidationError.invalidHeaderFormat) {
            _ = try HomelabNetworkValidation.validateCustomHeadersText("MissingColonLine")
        }
        #expect(throws: HomelabNetworkValidationError.invalidHeaderFormat) {
            _ = try HomelabNetworkValidation.validateCustomHeadersText("Bad Name: value")
        }
        #expect(throws: HomelabNetworkValidationError.reservedHeader("Authorization")) {
            _ = try HomelabNetworkValidation.validateCustomHeadersText("Authorization: Bearer spoof")
        }
        #expect(throws: HomelabNetworkValidationError.reservedHeader("Content-Type")) {
            _ = try HomelabNetworkValidation.validateCustomHeadersText("Content-Type: text/plain")
        }
        #expect(throws: HomelabNetworkValidationError.reservedHeader("Host")) {
            _ = try HomelabNetworkValidation.validateCustomHeadersText("Host: evil.example")
        }
    }

    @Test("HomelabCertificateImport parses DER and multi-cert PEM Root CAs and rejects invalid or oversized files")
    func certificateImportParsesDERAndPEMBundles() throws {
        let caKey1 = P256.Signing.PrivateKey()
        let caKey2 = P256.Signing.PrivateKey()
        let ca1DER = try Self.makeSyntheticRootCADER(commonName: "Homelab Root CA 1", signingKey: caKey1)
        let ca2DER = try Self.makeSyntheticRootCADER(commonName: "Homelab Root CA 2", signingKey: caKey2)

        // Valid single DER
        let parsedDER = try HomelabCertificateImport.parseRootCACertificates(from: ca1DER)
        #expect(parsedDER == [ca1DER])

        // Valid multi-certificate PEM bundle (with CRLF + comment preamble)
        let pemBundle = """
        # Homelab CA Bundle\r
        -----BEGIN CERTIFICATE-----\r
        \(ca1DER.base64EncodedString())\r
        -----END CERTIFICATE-----\r
        -----BEGIN CERTIFICATE-----\r
        \(ca2DER.base64EncodedString())\r
        -----END CERTIFICATE-----\r
        """
        let parsedPEM = try HomelabCertificateImport.parseRootCACertificates(from: Data(pemBundle.utf8))
        #expect(parsedPEM == [ca1DER, ca2DER])

        // Rejects empty and oversized files
        #expect(throws: HomelabNetworkValidationError.invalidCertificateFileSize) {
            _ = try HomelabCertificateImport.parseRootCACertificates(from: Data())
        }
        #expect(throws: HomelabNetworkValidationError.invalidCertificateFileSize) {
            _ = try HomelabCertificateImport.parseRootCACertificates(
                from: Data(repeating: 0x30, count: HomelabCertificateImport.maxFileSizeBytes + 1)
            )
        }
        #expect(throws: HomelabNetworkValidationError.invalidCertificateFileSize) {
            _ = try HomelabCertificateImport.validatePKCS12Archive(Data())
        }
        #expect(throws: HomelabNetworkValidationError.invalidCertificateFileSize) {
            _ = try HomelabCertificateImport.validatePKCS12Archive(
                Data(repeating: 0x30, count: HomelabCertificateImport.maxFileSizeBytes + 1)
            )
        }

        // Rejects PEM private keys and non-X.509 garbage
        let pemKey = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
        #expect(throws: HomelabNetworkValidationError.invalidCertificateFormat) {
            _ = try HomelabCertificateImport.parseRootCACertificates(from: Data(pemKey.utf8))
        }
        #expect(throws: HomelabNetworkValidationError.invalidCertificateFormat) {
            _ = try HomelabCertificateImport.parseRootCACertificates(from: Data("not-a-certificate".utf8))
        }
    }

    @Test("HomelabNetworkSummary produces localized English and Simplified Chinese redacted summaries")
    func localizedRedactedSummaryText() {
        let emptyConfig = HomelabNetworkConfig()
        let enDefault = HomelabNetworkSummary.summaryText(config: emptyConfig, locale: Locale(identifier: "en"))
        let zhDefault = HomelabNetworkSummary.summaryText(config: emptyConfig, locale: Locale(identifier: "zh-Hans"))
        #expect(enDefault == "Default TLS & endpoints")
        #expect(zhDefault == "默认 TLS 与端点")

        let configured = HomelabNetworkConfig(
            pinnedSPKISHA256: [samplePin("p1")],
            customRootCADER: [Data([0x30, 0x01])],
            customHeaderNames: ["CF-Access-Client-Id"],
            hasClientCertificate: true
        )
        let enSummary = HomelabNetworkSummary.summaryText(
            identityURL: "https://id.homelab.example",
            apiURL: "https://api.homelab.example",
            config: configured,
            locale: Locale(identifier: "en")
        )
        #expect(enSummary.contains("Identity: id.homelab.example"))
        #expect(enSummary.contains("API: api.homelab.example"))
        #expect(enSummary.contains("1 SPKI pin(s)"))
        #expect(enSummary.contains("1 Root CA(s)"))
        #expect(enSummary.contains("Headers: CF-Access-Client-Id"))
        #expect(enSummary.contains("mTLS client cert"))

        let zhSummary = HomelabNetworkSummary.summaryText(
            identityURL: "https://id.homelab.example",
            apiURL: "https://api.homelab.example",
            config: configured,
            locale: Locale(identifier: "zh-Hans")
        )
        #expect(zhSummary.contains("身份认证：id.homelab.example"))
        #expect(zhSummary.contains("API：api.homelab.example"))
        #expect(zhSummary.contains("1 个 SPKI 固定指纹"))
        #expect(zhSummary.contains("1 个根 CA"))
        #expect(zhSummary.contains("请求头：CF-Access-Client-Id"))
        #expect(zhSummary.contains("mTLS 客户端证书"))
    }

    // MARK: - Synthetic Self-Signed X.509 DER Helper

    private static func makeSyntheticRootCADER(
        commonName: String,
        signingKey: P256.Signing.PrivateKey
    ) throws -> Data {
        let version = derTLV(tag: 0xA0, content: derTLV(tag: 0x02, content: Data([0x02])))
        var serialBytes = (0..<8).map { _ in UInt8.random(in: 0...255) }
        serialBytes[0] = (serialBytes[0] & 0x7F) | 0x01
        let serial = derTLV(tag: 0x02, content: Data(serialBytes))
        let sigAlg = derTLV(tag: 0x30, content: derOID([1, 2, 840, 10045, 4, 3, 2]))
        let name = derName(commonName: commonName)
        let validity = derTLV(
            tag: 0x30,
            content: derTLV(tag: 0x17, content: Data("200101000000Z".utf8))
                + derTLV(tag: 0x17, content: Data("350101000000Z".utf8))
        )
        let spkiPrefix = Data([
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86,
            0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A,
            0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03,
            0x42, 0x00,
        ])
        let spki = spkiPrefix + signingKey.publicKey.x963Representation
        let tbs = derTLV(tag: 0x30, content: version + serial + sigAlg + name + validity + name + spki)
        let signature = try signingKey.signature(for: tbs).derRepresentation
        let bitString = derTLV(tag: 0x03, content: Data([0x00]) + signature)
        return derTLV(tag: 0x30, content: tbs + sigAlg + bitString)
    }

    private static func derLength(_ length: Int) -> Data {
        if length < 0x80 { return Data([UInt8(length)]) }
        var bytes: [UInt8] = []
        var rem = length
        while rem > 0 {
            bytes.insert(UInt8(rem & 0xFF), at: 0)
            rem >>= 8
        }
        return Data([0x80 | UInt8(bytes.count)] + bytes)
    }

    private static func derTLV(tag: UInt8, content: Data) -> Data {
        var out = Data([tag])
        out.append(derLength(content.count))
        out.append(content)
        return out
    }

    private static func derOID(_ arcs: [UInt64]) -> Data {
        var body = Data([UInt8(arcs[0] * 40 + arcs[1])])
        for arc in arcs.dropFirst(2) {
            if arc < 0x80 {
                body.append(UInt8(arc))
            } else {
                var encoded: [UInt8] = [UInt8(arc & 0x7F)]
                var remaining = arc >> 7
                while remaining > 0 {
                    encoded.insert(UInt8((remaining & 0x7F) | 0x80), at: 0)
                    remaining >>= 7
                }
                body.append(contentsOf: encoded)
            }
        }
        return derTLV(tag: 0x06, content: body)
    }

    private static func derName(commonName: String) -> Data {
        let atv = derTLV(tag: 0x30, content: derOID([2, 5, 4, 3]) + derTLV(tag: 0x0C, content: Data(commonName.utf8)))
        return derTLV(tag: 0x30, content: derTLV(tag: 0x31, content: atv))
    }
}
