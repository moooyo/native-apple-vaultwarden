import CoreGraphics
import CoreImage
import Foundation
import ImageIO
import SwiftUI
import Testing
import UniformTypeIdentifiers
import VaultCoreAPI
import VaultPrimitives
@testable import VaultUI

// MARK: - Deterministic Test Helpers

private final class DeterministicRandomSource: RandomSource, @unchecked Sendable {
    private let lock = NSLock()
    private var state: UInt64

    init(seed: UInt64 = 0x51A7_E209_C34B_8D11) {
        self.state = seed
    }

    func bytes(count: Int) throws -> Data {
        guard count >= 0 else {
            throw RandomSourceError.invalidCount(count)
        }
        lock.lock()
        defer { lock.unlock() }

        var data = Data(count: count)
        for index in 0..<count {
            state &+= 0x9E37_79B9_7F4A_7C15
            var z = state
            z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
            z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
            z = z ^ (z >> 31)
            data[index] = UInt8(truncatingIfNeeded: z)
        }
        return data
    }
}

/// Minimal in-memory `VaultCoreServicing` stub for `VaultUITests`.
private actor UIStubCoreService: VaultCoreServicing {
    var historyItems: [GeneratorHistoryItem] = []
    var recordedSecrets: [String] = []
    var clearedHistoryAccountIDs: [String] = []

    var healthReportResult: VaultHealthReport?
    var healthReportSequence: [VaultHealthReport] = []
    var healthReportError: Error?
    var upgradeSummary = CipherKeyUpgradeSummary(upgradedCount: 3, skippedCount: 1, stoppedEarly: false)
    var upgradeError: Error?

    var importSummary = TransferImportSummary(
        importedFolderCount: 2,
        importedCipherCount: 14,
        skippedCount: 0,
        warnings: []
    )
    var importCalls: [(accountID: String, format: TransferImportFormat, password: String?, destinationFolderID: String?)] = []
    var exportPayload = TransferExportPayload(
        data: Data("{\"items\":[]}".utf8),
        suggestedFileExtension: "json",
        isEncrypted: false,
        excludedAttachmentsCount: 0,
        excludedTrashCount: 1
    )
    var exportCalls: [(accountID: String, masterPassword: String, format: TransferExportFormat, exportPassword: String?)] = []

    var createdDrafts: [CipherCreateInput] = []
    var patchedDeltas: [CipherPatch] = []
    var lastSavedSummary = CipherSummary(
        id: "cipher-ui-1",
        accountID: "acct-ui-1",
        type: .login,
        name: "Saved Item",
        revisionDate: Date(timeIntervalSince1970: 1_760_000_000)
    )

    func setHealthReports(_ reports: [VaultHealthReport]) {
        healthReportSequence = reports
    }

    func setHealthReport(_ report: VaultHealthReport?, error: Error? = nil) {
        healthReportResult = report
        healthReportError = error
    }

    func setUpgradeResult(_ summary: CipherKeyUpgradeSummary, error: Error? = nil) {
        upgradeSummary = summary
        upgradeError = error
    }

    // MARK: VaultSessionServicing

    func events() async -> AsyncStream<VaultSessionEvent> {
        AsyncStream { $0.finish() }
    }

    func accounts() async throws -> [AccountInfo] { [] }
    func activeAccount() async throws -> AccountInfo? { nil }
    func switchActiveAccount(accountID: String) async throws -> AccountInfo { throw VaultCoreError.accountNotFound }
    func signIn(_ request: LoginRequest) async throws -> LoginOutcome { throw VaultCoreError.invalidCredentials }
    func requestDeviceLogin(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String,
        homelabConfig: HomelabNetworkConfigPatch? = nil
    ) async throws -> PendingDeviceLoginRequest {
        throw VaultCoreError.invalidCredentials
    }
    func pollDeviceLogin(
        requestID: String,
        twoFactorProvider: TwoFactorProvider?,
        twoFactorToken: String?,
        rememberTwoFactor: Bool
    ) async throws -> DeviceLoginPollOutcome { .expired }
    func cancelDeviceLogin(requestID: String) async {}
    func pendingDeviceApprovals(accountID: String) async throws -> [PendingDeviceApproval] { [] }
    func respondToDeviceApproval(
        accountID: String,
        requestID: String,
        approve: Bool,
        expectedFingerprintPhrase: String?
    ) async throws {}
    func sendTwoFactorEmailCode(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String,
        password: String,
        homelabConfig: HomelabNetworkConfigPatch? = nil
    ) async throws {}
    func requestPasswordHint(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String,
        homelabConfig: HomelabNetworkConfigPatch? = nil
    ) async throws {}
    func unlockWithMasterPassword(accountID: String, password: String) async throws -> AccountInfo {
        throw VaultCoreError.invalidCredentials
    }
    func unlockWithBiometrics(accountID: String, reason: String) async throws -> AccountInfo {
        throw VaultCoreError.biometricUnavailable
    }
    func enableBiometricUnlock(accountID: String) async throws {}
    func disableBiometricUnlock(accountID: String) async throws {}
    func lock(accountID: String) async -> LockResult { LockResult() }
    func lockAll() async -> LockResult { LockResult() }
    func signOut(accountID: String) async throws {}

    // MARK: VaultItemServicing

    func vaultOverview(accountID: String) async throws -> VaultOverview {
        VaultOverview(accountID: accountID)
    }

    func querySummaries(
        accountID: String,
        request: SummaryQueryRequest
    ) async throws -> SummaryPageResponse {
        SummaryPageResponse(items: [], nextCursor: nil, totalMatchedCount: 0, isSearchResult: false)
    }

    func cipherDetail(accountID: String, cipherID: String) async throws -> CipherDetailView {
        throw VaultCoreError.storage("Not implemented in UIStubCoreService")
    }

    func cipherEditDraft(
        accountID: String,
        cipherID: String,
        repromptPassword: String?
    ) async throws -> CipherEditDraft {
        throw VaultCoreError.storage("Not implemented in UIStubCoreService")
    }

    func revealSecret(
        accountID: String,
        cipherID: String,
        field: SecretFieldKind,
        repromptPassword: String?
    ) async throws -> String {
        throw VaultCoreError.locked
    }

    func totpCode(accountID: String, cipherID: String, at: Date) async throws -> TOTPCodeSnapshot {
        TOTPCodeSnapshot(cipherID: cipherID, code: "123456", secondsRemaining: 15, period: 30)
    }

    func activeTOTPCodes(accountID: String, at: Date) async throws -> [TOTPCodeSnapshot] { [] }

    func createCipher(accountID: String, draft: CipherCreateInput) async throws -> CipherSummary {
        createdDrafts.append(draft)
        return CipherSummary(
            id: "created-\(createdDrafts.count)",
            accountID: accountID,
            type: draft.type,
            name: draft.name,
            folderID: draft.folderID,
            favorite: draft.favorite,
            reprompt: draft.reprompt,
            revisionDate: Date(timeIntervalSince1970: 1_760_000_000)
        )
    }

    func patchCipher(accountID: String, patch: CipherPatch) async throws -> CipherSummary {
        patchedDeltas.append(patch)
        return CipherSummary(
            id: patch.cipherID,
            accountID: accountID,
            type: lastSavedSummary.type,
            name: patch.name ?? lastSavedSummary.name,
            favorite: patch.favorite ?? lastSavedSummary.favorite,
            reprompt: patch.reprompt ?? lastSavedSummary.reprompt,
            revisionDate: Date(timeIntervalSince1970: 1_760_000_100)
        )
    }

    func trashCipher(accountID: String, cipherID: String) async throws {}
    func restoreCipher(accountID: String, cipherID: String) async throws {}
    func archiveCipher(accountID: String, cipherID: String) async throws {}
    func unarchiveCipher(accountID: String, cipherID: String) async throws {}
    func permanentlyDeleteCipher(accountID: String, cipherID: String) async throws {}
    func emptyTrash(accountID: String) async throws -> Int { 0 }
    func recordUse(accountID: String, cipherID: String, context: String) async throws {}

    func uploadAttachment(
        accountID: String,
        cipherID: String,
        fileURL: URL,
        fileName: String?,
        repromptPassword: String?
    ) async throws -> CipherDetailView {
        throw VaultCoreError.storage("Not implemented in UIStubCoreService")
    }

    func downloadAttachment(
        accountID: String,
        cipherID: String,
        attachmentID: String,
        repromptPassword: String?
    ) async throws -> DownloadedAttachment {
        throw VaultCoreError.storage("Not implemented in UIStubCoreService")
    }

    func deleteAttachment(
        accountID: String,
        cipherID: String,
        attachmentID: String,
        repromptPassword: String?
    ) async throws -> CipherDetailView {
        throw VaultCoreError.storage("Not implemented in UIStubCoreService")
    }
    func createFolder(accountID: String, name: String) async throws -> FolderSummary {
        FolderSummary(id: "folder-1", accountID: accountID, name: name)
    }
    func renameFolder(accountID: String, folderID: String, name: String) async throws -> FolderSummary {
        FolderSummary(id: folderID, accountID: accountID, name: name)
    }
    func deleteFolder(accountID: String, folderID: String) async throws {}

    // MARK: VaultSyncServicing

    func sync(accountID: String, forceFullSync: Bool) async throws -> SyncOutcome {
        SyncOutcome(syncedCiphers: 0, syncedFolders: 0)
    }
    func pendingChanges(accountID: String) async throws -> [PendingChangeSummary] { [] }
    func resolveOutboxIssue(accountID: String, outboxID: Int64, action: OutboxResolutionAction) async throws {}
    func drainPasskeyHandoffs(accountID: String) async throws -> Int { 0 }

    // MARK: VaultSendServicing

    func listSends(accountID: String) async throws -> [PlaintextSend] { [] }
    func createSend(accountID: String, draft: SendDraftInput, fileURL: URL?) async throws -> PlaintextSend {
        throw VaultCoreError.storage("Not implemented in UIStubCoreService")
    }
    func updateSend(accountID: String, sendID: String, draft: SendDraftInput) async throws -> PlaintextSend {
        throw VaultCoreError.storage("Not implemented in UIStubCoreService")
    }
    func removeSendPassword(accountID: String, sendID: String) async throws -> PlaintextSend {
        throw VaultCoreError.storage("Not implemented in UIStubCoreService")
    }
    func deleteSend(accountID: String, sendID: String) async throws {}

    // MARK: VaultToolsServicing

    func importVault(
        accountID: String,
        data: Data,
        format: TransferImportFormat,
        password: String?,
        destinationFolderID: String?
    ) async throws -> TransferImportSummary {
        importCalls.append((accountID, format, password, destinationFolderID))
        return importSummary
    }

    func exportVault(
        accountID: String,
        masterPassword: String,
        format: TransferExportFormat,
        exportPassword: String?
    ) async throws -> TransferExportPayload {
        exportCalls.append((accountID, masterPassword, format, exportPassword))
        return exportPayload
    }

    func healthReport(accountID: String) async throws -> VaultHealthReport {
        if let healthReportError {
            throw healthReportError
        }
        if !healthReportSequence.isEmpty {
            return healthReportSequence.removeFirst()
        }
        return healthReportResult ?? VaultHealthReport(
            accountID: accountID,
            scannedLoginCount: 10,
            weakFindings: [],
            reusedGroups: [],
            insecureURLFindings: [],
            legacyUserKeyedCount: 0,
            generatedAt: Date(timeIntervalSince1970: 1_760_000_000)
        )
    }

    func upgradeLegacyCipherKeys(accountID: String) async throws -> CipherKeyUpgradeSummary {
        if let upgradeError {
            throw upgradeError
        }
        return upgradeSummary
    }

    func generatorHistory(accountID: String) async throws -> [GeneratorHistoryItem] {
        historyItems
    }

    func recordGeneratedSecret(accountID: String, value: String) async throws {
        recordedSecrets.append(value)
        historyItems.insert(GeneratorHistoryItem(value: value), at: 0)
    }

    func clearGeneratorHistory(accountID: String) async throws {
        clearedHistoryAccountIDs.append(accountID)
        historyItems.removeAll()
    }

    func setAutoFillIndependentBiometric(_ enabled: Bool, accountID: String?) async throws {}
    func corePolicyPreferences() async throws -> CorePolicySnapshot { CorePolicySnapshot() }
    func updateCorePolicyPreferences(_ patch: CorePolicyPatch) async throws -> CorePolicySnapshot { CorePolicySnapshot() }

    // MARK: VaultSSHAgentServicing

    func sshAgentStatus() async -> SSHAgentStatus {
        SSHAgentStatus(
            isEnabled: false,
            isRunning: false,
            socketPath: "/tmp/openvault-ui-tests.sock",
            useBitwardenCompatPath: false,
            indexedKeyCount: 0
        )
    }

    func setSSHAgentEnabled(_ enabled: Bool, useBitwardenCompatPath: Bool) async throws -> SSHAgentStatus {
        SSHAgentStatus(
            isEnabled: enabled,
            isRunning: enabled,
            socketPath: "/tmp/openvault-ui-tests.sock",
            useBitwardenCompatPath: useBitwardenCompatPath,
            indexedKeyCount: 0
        )
    }
}

// MARK: - Phase 4 VaultUI Tests

@Suite("Phase 4 — Unified VaultUI Target")
struct Phase4VaultUITests {
    // MARK: - Unified Resource Bundle & Localization

    @Test("OpenVault_VaultUI bundle resolves merged VaultDesignSystem and VaultSharedUI keys in en and zh-Hans")
    func unifiedVaultUIBundleLocalization() {
        let bundle = VaultTokens.resourceBundle
        #expect(bundle.bundleURL.lastPathComponent.contains("VaultUI"))

        let en = Locale(identifier: "en")
        let zhHans = Locale(identifier: "zh-Hans")

        // Keys originally hosted in VaultDesignSystem
        let designSystemKeys: [(key: String, en: String, zhHans: String)] = [
            (VaultDesignStrings.copiedKey, "Copied", "已拷贝"),
            (VaultDesignStrings.copyKey, "Copy", "拷贝"),
            (VaultDesignStrings.revealSecretKey, "Reveal secret", "显示私密内容"),
            (VaultDesignStrings.hideSecretKey, "Hide secret", "隐藏私密内容"),
            (VaultDesignStrings.verificationCodeKey, "Verification code", "验证码"),
            (VaultDesignStrings.timeRemainingKey, "Time remaining", "剩余时间"),
            ("Weak", "Weak", "弱"),
            ("Strong", "Strong", "强"),
        ]

        for entry in designSystemKeys {
            #expect(VaultDesignStrings.localized(entry.key, locale: en) == entry.en)
            #expect(VaultDesignStrings.localized(entry.key, locale: zhHans) == entry.zhHans)
        }

        // Keys originally hosted in VaultSharedUI (now merged into OpenVault_VaultUI)
        let sharedUIKeys: [(key: String, en: String, zhHans: String)] = [
            ("Login", "Login", "登录"),
            ("Secure Note", "Secure Note", "安全笔记"),
            ("Card", "Card", "银行卡"),
            ("Identity", "Identity", "身份信息"),
            ("SSH Key", "SSH Key", "SSH 密钥"),
            ("Authenticator App", "Authenticator App", "身份验证器应用"),
            ("Unlock Vault", "Unlock Vault", "解锁保险库"),
            ("Generator", "Generator", "生成器"),
            ("Settings", "Settings", "设置"),
        ]

        for entry in sharedUIKeys {
            #expect(VaultSharedStrings.localized(entry.key, locale: en) == entry.en)
            #expect(VaultSharedStrings.localized(entry.key, locale: zhHans) == entry.zhHans)
            // Both helpers read from the single merged VaultUI resource bundle.
            #expect(VaultDesignStrings.localized(entry.key, locale: zhHans) == entry.zhHans)
        }
    }

    // MARK: - GlassResolution

    @Test("GlassResolution enforces increasedContrast > reduceTransparency > glass priority")
    func glassResolutionAccessibilityPriority() {
        #expect(GlassResolution.resolve(reduceTransparency: false, increasedContrast: false) == .glass)
        #expect(GlassResolution.resolve(reduceTransparency: true, increasedContrast: false) == .opaqueMaterial)
        #expect(GlassResolution.resolve(reduceTransparency: false, increasedContrast: true) == .highContrastOpaque)
        #expect(GlassResolution.resolve(reduceTransparency: true, increasedContrast: true) == .highContrastOpaque)

        #expect(
            GlassResolution.resolve(reduceTransparency: true, colorSchemeContrast: .increased) == .highContrastOpaque
        )
        #expect(
            GlassResolution.resolve(reduceTransparency: true, colorSchemeContrast: .standard) == .opaqueMaterial
        )
        #expect(
            GlassResolution.resolve(reduceTransparency: false, colorSchemeContrast: .standard) == .glass
        )
    }

    // MARK: - OTPRingMath

    @Test("OTPRingMath calculates progress, expiration, and quantization across period boundaries")
    func otpRingMathAcrossPeriodBoundaries() {
        // 30-second and 60-second standard TOTP periods
        #expect(OTPRingMath.fraction(secondsRemaining: 30, period: 30) == 1.0)
        #expect(OTPRingMath.fraction(secondsRemaining: 29.99, period: 30) < 1.0)
        #expect(OTPRingMath.fraction(secondsRemaining: 15, period: 60) == 0.25)
        #expect(OTPRingMath.fraction(secondsRemaining: 0.001, period: 30) > 0.0)
        #expect(OTPRingMath.fraction(secondsRemaining: 0, period: 30) == 0.0)
        #expect(OTPRingMath.fraction(secondsRemaining: -0.1, period: 30) == 0.0)
        #expect(OTPRingMath.fraction(secondsRemaining: 61, period: 60) == 1.0)

        // Expiring threshold boundary at 5.0 seconds
        #expect(OTPRingMath.isExpiring(secondsRemaining: 5.0))
        #expect(OTPRingMath.isExpiring(secondsRemaining: 0.0))
        #expect(!OTPRingMath.isExpiring(secondsRemaining: 5.001))

        // Reduce-motion whole-second quantization across boundary ticks
        #expect(OTPRingMath.effectiveSecondsRemaining(5.01, reduceMotion: true) == 6.0)
        #expect(OTPRingMath.effectiveSecondsRemaining(5.0, reduceMotion: true) == 5.0)
        #expect(OTPRingMath.effectiveSecondsRemaining(0.01, reduceMotion: true) == 1.0)
        #expect(OTPRingMath.effectiveSecondsRemaining(0.0, reduceMotion: true) == 0.0)
        #expect(OTPRingMath.effectiveSecondsRemaining(14.25, reduceMotion: false) == 14.25)

        // Formatting
        #expect(OTPRingMath.formattedCode("019283") == "019 283")
        #expect(OTPRingMath.formattedCode("01928374") == "019 283 74")
    }

    // MARK: - PasswordStrengthTier Visual Mapping

    @Test("PasswordStrengthTier covers all visual tiers with consistent colors, segments, and localized labels")
    func passwordStrengthTierVisualMapping() {
        let en = Locale(identifier: "en")
        let zhHans = Locale(identifier: "zh-Hans")

        let expected: [(score: Int, tier: PasswordStrengthTier, color: Color, segments: Int, enLabel: String, zhLabel: String)] = [
            (-1, .weak, VaultTokens.Colors.weak, 1, "Weak", "弱"),
            (0, .weak, VaultTokens.Colors.weak, 1, "Weak", "弱"),
            (1, .weak, VaultTokens.Colors.weak, 1, "Weak", "弱"),
            (2, .fair, VaultTokens.Colors.fair, 2, "Fair", "一般"),
            (3, .good, VaultTokens.Colors.good, 3, "Good", "良好"),
            (4, .strong, VaultTokens.Colors.strong, 4, "Strong", "强"),
            (7, .strong, VaultTokens.Colors.strong, 4, "Strong", "强"),
        ]

        for entry in expected {
            let style = PasswordStrengthStyle.resolve(score: entry.score)
            #expect(style.level == entry.tier)
            #expect(style.color == entry.color)
            #expect(style.segmentCount == entry.segments)
            #expect(style.localizedLabel(locale: en) == entry.enLabel)
            #expect(style.localizedLabel(locale: zhHans) == entry.zhLabel)
        }
    }

    // MARK: - WebsiteIconCache Hardening

    @Test("WebsiteIconCache rejects non-HTTP URI schemes and clears activeAccountID on clear()")
    @MainActor
    func websiteIconCacheSchemeFilteringAndClear() {
        #expect(WebsiteIconCache.normalizedKey(for: "https://GitHub.com/login") == "github.com")
        #expect(WebsiteIconCache.normalizedKey(for: "http://example.org:8080/app") == "example.org")
        #expect(WebsiteIconCache.normalizedKey(for: "example.com/path") == "example.com")
        #expect(WebsiteIconCache.normalizedKey(for: "androidapp://com.bank.secret") == nil)
        #expect(WebsiteIconCache.normalizedKey(for: "ssh://prod.internal.example") == nil)
        #expect(WebsiteIconCache.normalizedKey(for: "javascript://alert(1)") == nil)

        let cache = WebsiteIconCache(core: UIStubCoreService(), isEnabled: true)
        cache.configure(accountID: "acct-1", enabled: true)
        #expect(cache.activeAccountID == "acct-1")
        cache.clear()
        #expect(cache.activeAccountID == nil)
    }

    // MARK: - TOTP QR Code Decoding

    private static func makeQRPNGData(for payload: String) throws -> Data {
        let filter = try #require(CIFilter(name: "CIQRCodeGenerator"))
        filter.setValue(Data(payload.utf8), forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        let ciImage = try #require(filter.outputImage)
        let scaled = ciImage.transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        let context = CIContext()
        let cgImage = try #require(context.createCGImage(scaled, from: scaled.extent))

        // Composite onto a white quiet zone so CIDetector reliably detects the QR code.
        let pad = 24
        let width = cgImage.width + pad * 2
        let height = cgImage.height + pad * 2
        let colorSpace = CGColorSpaceCreateDeviceRGB()
        let bitmap = try #require(CGContext(
            data: nil,
            width: width,
            height: height,
            bitsPerComponent: 8,
            bytesPerRow: width * 4,
            space: colorSpace,
            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        ))
        bitmap.setFillColor(red: 1, green: 1, blue: 1, alpha: 1)
        bitmap.fill(CGRect(x: 0, y: 0, width: width, height: height))
        bitmap.interpolationQuality = .none
        bitmap.draw(cgImage, in: CGRect(x: pad, y: pad, width: cgImage.width, height: cgImage.height))
        let paddedCG = try #require(bitmap.makeImage())

        let data = NSMutableData()
        let dest = try #require(CGImageDestinationCreateWithData(data, UTType.png.identifier as CFString, 1, nil))
        CGImageDestinationAddImage(dest, paddedCG, nil)
        #expect(CGImageDestinationFinalize(dest))
        return data as Data
    }

    @Test("TOTPQRCodeDecoder decodes valid otpauth:// and steam:// QR PNGs and rejects phishing/non-QR images")
    func totpQRCodeDecoderEndToEnd() throws {
        let otpURI = "otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=6&period=30"
        let otpPNG = try Self.makeQRPNGData(for: otpURI)
        #expect(try TOTPQRCodeDecoder.decodeOTPURI(from: otpPNG) == otpURI)

        let steamURI = "steam://JBSWY3DPEHPK3PXP"
        let steamPNG = try Self.makeQRPNGData(for: steamURI)
        #expect(try TOTPQRCodeDecoder.decodeOTPURI(from: steamPNG) == steamURI)

        // Non-OTP QR code (e.g., phishing URL) MUST be rejected.
        let phishingPNG = try Self.makeQRPNGData(for: "https://evil.example/login")
        #expect(throws: TOTPQRCodeError.unsupportedQRPayload) {
            _ = try TOTPQRCodeDecoder.decodeOTPURI(from: phishingPNG)
        }

        // Invalid Base32 secret inside otpauth:// MUST fail validation.
        let badSecretPNG = try Self.makeQRPNGData(for: "otpauth://totp/Bad:user?secret=NOT!BASE32!!")
        #expect(throws: TOTPQRCodeError.self) {
            _ = try TOTPQRCodeDecoder.decodeOTPURI(from: badSecretPNG)
        }

        // Corrupt image bytes MUST fail with invalidImage.
        #expect(throws: TOTPQRCodeError.invalidImage) {
            _ = try TOTPQRCodeDecoder.decodeOTPURI(from: Data("not-an-image".utf8))
        }

        // Solid white PNG with no QR code MUST fail with noQRCodeFound.
        let colorSpace = CGColorSpaceCreateDeviceRGB()
        let ctx = try #require(CGContext(
            data: nil, width: 64, height: 64, bitsPerComponent: 8, bytesPerRow: 256,
            space: colorSpace, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        ))
        ctx.setFillColor(red: 1, green: 1, blue: 1, alpha: 1)
        ctx.fill(CGRect(x: 0, y: 0, width: 64, height: 64))
        let blankCG = try #require(ctx.makeImage())
        #expect(throws: TOTPQRCodeError.noQRCodeFound) {
            _ = try TOTPQRCodeDecoder.decodeOTPURI(from: blankCG)
        }
    }

    // MARK: - GeneratorViewModel

    @Test("GeneratorViewModel generates password, passphrase, and username modes and persists history")
    @MainActor
    func generatorViewModelModesAndHistory() async {
        let core = UIStubCoreService()
        let vm = GeneratorViewModel(core: core, random: DeterministicRandomSource())

        vm.mode = .password
        vm.passwordOptions = PasswordOptions(
            length: 20,
            includeLowercase: true,
            includeUppercase: true,
            includeDigits: true,
            includeSymbols: true,
            minDigits: 2,
            minSymbols: 2
        )
        let password = vm.generate()
        #expect(password.count == 20)
        #expect(vm.generatedValue == password)
        #expect(vm.entropyBits > 80)
        #expect(vm.strengthLevel >= .strong)

        await vm.recordCurrentSecret(accountID: "acct-ui-1")
        #expect(vm.history.count == 1)
        #expect(vm.history.first?.value == password)

        vm.mode = .passphrase
        vm.passphraseOptions = PassphraseOptions(wordCount: 5, separator: ".", capitalize: true, includeNumber: true)
        let passphrase = vm.generate()
        #expect(passphrase.split(separator: ".").count == 5)
        #expect(vm.entropyBits > 50)

        vm.mode = .username
        vm.usernameStrategy = .plusAddressedEmail
        vm.usernameBaseEmail = "alice@example.com"
        let username = vm.generate()
        #expect(username.hasPrefix("alice+"))
        #expect(username.hasSuffix("@example.com"))

        // Updating base email preserves the generated random plus-tag.
        let originalTag = username.split(separator: "+").last?.split(separator: "@").first.map(String.init)
        vm.usernameBaseEmail = "bob@homelab.internal"
        vm.refreshUsernamePreservingRandomPart()
        #expect(vm.generatedValue == "bob+\(originalTag ?? "")@homelab.internal")

        await vm.clearHistory(accountID: "acct-ui-1")
        #expect(vm.history.isEmpty)
        #expect(await core.clearedHistoryAccountIDs == ["acct-ui-1"])
    }

    // MARK: - AuditViewModel

    @Test("AuditViewModel loads health report, upgrades legacy cipher keys, and refreshes report")
    @MainActor
    func auditViewModelRunAndUpgrade() async throws {
        let core = UIStubCoreService()
        let initialReport = VaultHealthReport(
            accountID: "acct-ui-1",
            scannedLoginCount: 12,
            weakFindings: [
                WeakPasswordFinding(
                    cipherID: "c-weak",
                    cipherName: "Legacy Router",
                    username: "admin",
                    score: 1,
                    reasons: [.tooShort, .commonPattern]
                )
            ],
            reusedGroups: [],
            insecureURLFindings: [],
            legacyUserKeyedCount: 3,
            generatedAt: Date(timeIntervalSince1970: 1_760_000_000)
        )
        let refreshedReport = VaultHealthReport(
            accountID: "acct-ui-1",
            scannedLoginCount: 12,
            weakFindings: initialReport.weakFindings,
            reusedGroups: [],
            insecureURLFindings: [],
            legacyUserKeyedCount: 0,
            generatedAt: Date(timeIntervalSince1970: 1_760_000_060)
        )
        await core.setHealthReports([initialReport, refreshedReport])

        let vm = AuditViewModel(core: core)
        let loaded = await vm.runAudit(accountID: "acct-ui-1")
        #expect(loaded == initialReport)
        #expect(vm.auditedAccountID == "acct-ui-1")
        #expect(vm.report?.legacyUserKeyedCount == 3)
        #expect(!vm.isAnalyzing)

        let summary = try await vm.upgradeLegacyCipherKeys(accountID: "acct-ui-1")
        #expect(summary.upgradedCount == 3)
        #expect(vm.lastUpgradeSummary == summary)
        #expect(vm.report?.legacyUserKeyedCount == 0)
        #expect(!vm.isUpgradingKeys)

        vm.clear()
        #expect(vm.report == nil)
        #expect(vm.auditedAccountID == nil)
        #expect(vm.lastUpgradeSummary == nil)
    }

    // MARK: - TransferViewModel

    @Test("TransferViewModel enforces encrypted transfer passwords and scrubs secrets before suspension")
    @MainActor
    func transferViewModelValidationAndSecretScrubbing() async throws {
        let core = UIStubCoreService()
        let vm = TransferViewModel(core: core)

        // Encrypted import without password must fail closed.
        vm.selectedImportFormat = .bitwardenEncryptedJSON
        vm.importPassword = ""
        await #expect(throws: VaultCoreError.self) {
            _ = try await vm.importVault(accountID: "acct-ui-1", data: Data("{}".utf8))
        }
        #expect(vm.errorMessage != nil)

        // Valid encrypted import scrubs `importPassword` and records the summary.
        vm.importPassword = "export-passphrase-123"
        vm.destinationFolderID = "folder-imported"
        let importResult = try await vm.importVault(accountID: "acct-ui-1", data: Data("{\"encrypted\":true}".utf8))
        #expect(importResult.importedCipherCount == 14)
        #expect(vm.importPassword.isEmpty)
        #expect(vm.lastImportResult == importResult)
        let importCalls = await core.importCalls
        #expect(importCalls.count == 1)
        #expect(importCalls.first?.password == "export-passphrase-123")
        #expect(importCalls.first?.destinationFolderID == "folder-imported")

        // Export requires master password; encrypted export also requires export password.
        vm.selectedExportFormat = .bitwardenEncryptedJSON
        vm.exportMasterPassword = ""
        vm.exportEncryptionPassword = "enc"
        await #expect(throws: VaultCoreError.self) {
            _ = try await vm.exportVault(accountID: "acct-ui-1")
        }
        #expect(vm.exportEncryptionPassword.isEmpty)

        vm.exportMasterPassword = "master-password"
        vm.exportEncryptionPassword = ""
        await #expect(throws: VaultCoreError.self) {
            _ = try await vm.exportVault(accountID: "acct-ui-1")
        }
        #expect(vm.exportMasterPassword.isEmpty)

        vm.exportMasterPassword = "master-password"
        vm.exportEncryptionPassword = "file-password"
        let payload = try await vm.exportVault(accountID: "acct-ui-1")
        #expect(payload.suggestedFileExtension == "json")
        #expect(vm.exportMasterPassword.isEmpty)
        #expect(vm.exportEncryptionPassword.isEmpty)
        #expect(vm.lastExportPayload == payload)

        vm.clearExportPayload()
        #expect(vm.lastExportPayload == nil)
    }

    // MARK: - ItemEditViewModel Validation & CipherPatch Construction

    @Test("ItemEditViewModel validates required fields and builds redacted CipherPatch with custom fields, URI match types, and reprompt")
    @MainActor
    func itemEditViewModelValidationAndCipherPatch() async throws {
        let core = UIStubCoreService()

        // 1. Creation validation rules (empty name, invalid TOTP, incomplete SSH key)
        let newLogin = ItemEditViewModel(core: core, type: .login)
        #expect(newLogin.validationError == .emptyName)

        newLogin.name = "Homelab Proxmox"
        newLogin.loginTOTP = "not-valid-base32!!!"
        if case .invalidTOTPSeed = newLogin.validationError {
            // expected
        } else {
            Issue.record("Expected invalidTOTPSeed validation error")
        }

        newLogin.loginTOTP = "JBSWY3DPEHPK3PXP"
        #expect(newLogin.isValid)

        let newSSH = ItemEditViewModel(core: core, type: .sshKey)
        newSSH.name = "Prod Bastion Key"
        newSSH.sshPublicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest"
        #expect(newSSH.validationError == .incompleteSSHKey)

        // 2. Editing existing cipher with redacted secret, custom fields, URI match types, and reprompt
        let existing = CipherEditDraft(
            cipherID: "cipher-42",
            type: .login,
            name: "Internal Admin",
            folderID: "folder-ops",
            favorite: false,
            reprompt: 0,
            edit: true,
            viewPassword: false,
            notes: .value("Original note"),
            login: LoginEditDraft(
                username: "ops@example.internal",
                password: .redacted,
                totp: .redacted,
                uris: [
                    PlaintextUri(uri: "https://admin.example.internal:8443/login", match: .host)
                ]
            ),
            fields: [
                FieldEditDraft(originalIndex: 0, type: .hidden, name: "API Secret", value: .redacted),
                FieldEditDraft(originalIndex: 1, type: .text, name: "Region", value: .value("us-west")),
            ]
        )

        let editor = ItemEditViewModel(core: core, existing: existing)
        #expect(!editor.canViewPassword)
        #expect(editor.isPasswordRedacted)
        #expect(editor.isTOTPRedacted)
        #expect(!editor.reprompt)

        // Mutate metadata, reprompt, URI match types, and custom fields
        editor.name = "Internal Admin (Prod)"
        editor.favorite = true
        editor.reprompt = true
        editor.loginURIs[0].match = .startsWith
        editor.addURI(uri: "https://^admin-[0-9]+\\.example\\.internal$", match: .regex)
        editor.addURI(uri: "   ", match: .exact) // Blank URI should be stripped

        // Attempt to remove redacted custom field must be ignored
        let redactedFieldID = editor.fields[0].id
        editor.removeCustomField(id: redactedFieldID)
        #expect(editor.fields.count == 2)

        // Update plain custom field and append a new boolean custom field
        editor.fields[1].value = "eu-central"
        editor.addCustomField(type: .boolean)
        editor.fields[2].name = "Production"
        editor.fields[2].value = "true"

        let patch = try editor.buildPatch()
        #expect(patch.cipherID == "cipher-42")
        #expect(patch.name == "Internal Admin (Prod)")
        #expect(patch.favorite == true)
        #expect(patch.reprompt == 1)
        #expect(patch.folderID == .replace("folder-ops"))
        #expect(patch.notes == .replace("Original note"))

        // Redacted login secrets MUST remain `.unchanged`
        let loginPatch = try #require(patch.login)
        #expect(loginPatch.username == .replace("ops@example.internal"))
        #expect(loginPatch.password == .unchanged)
        #expect(loginPatch.totp == .unchanged)
        #expect(loginPatch.uris == [
            PlaintextUri(uri: "https://admin.example.internal:8443/login", match: .startsWith),
            PlaintextUri(uri: "https://^admin-[0-9]+\\.example\\.internal$", match: .regex),
        ])

        // Custom field patches preserve redacted hidden field as `.unchanged` while emitting edits/additions
        let fieldPatches = try #require(patch.fields)
        #expect(fieldPatches.count == 3)
        #expect(fieldPatches[0] == FieldPatch(
            originalIndex: 0,
            type: .hidden,
            name: "API Secret",
            value: .unchanged,
            linkedID: nil
        ))
        #expect(fieldPatches[1] == FieldPatch(
            originalIndex: 1,
            type: .text,
            name: "Region",
            value: .replace("eu-central"),
            linkedID: nil
        ))
        #expect(fieldPatches[2] == FieldPatch(
            originalIndex: nil,
            type: .boolean,
            name: "Production",
            value: .replace("true"),
            linkedID: nil
        ))

        // Persist through `save(accountID:)`
        let saved = try await editor.save(accountID: "acct-ui-1")
        #expect(saved.id == "cipher-42")
        #expect(saved.reprompt == 1)
        let recordedPatches = await core.patchedDeltas
        #expect(recordedPatches == [patch])
    }
}
