import Foundation
#if os(macOS)
import LocalAuthentication
#endif
import SwiftUI
import Testing
@testable import VaultDesignSystem

@Suite("VaultDesignSystem")
struct VaultDesignSystemTests {
    // MARK: - GlassResolution

    @Test("GlassResolution covers all accessibility flag combinations")
    func glassResolutionCombinations() {
        let standard = GlassResolution.resolve(reduceTransparency: false, increasedContrast: false)
        #expect(standard == .glass)
        #expect(standard.isTranslucent)
        #expect(!standard.requiresContrastBorder)

        let reducedTransparency = GlassResolution.resolve(reduceTransparency: true, increasedContrast: false)
        #expect(reducedTransparency == .opaqueMaterial)
        #expect(!reducedTransparency.isTranslucent)
        #expect(!reducedTransparency.requiresContrastBorder)

        let increasedContrast = GlassResolution.resolve(reduceTransparency: false, increasedContrast: true)
        #expect(increasedContrast == .highContrastOpaque)
        #expect(!increasedContrast.isTranslucent)
        #expect(increasedContrast.requiresContrastBorder)

        let bothEnabled = GlassResolution.resolve(reduceTransparency: true, increasedContrast: true)
        #expect(bothEnabled == .highContrastOpaque)
        #expect(!bothEnabled.isTranslucent)
        #expect(bothEnabled.requiresContrastBorder)
    }

    @Test("GlassResolution bridges ColorSchemeContrast accurately")
    func glassResolutionColorSchemeContrastBridge() {
        #expect(
            GlassResolution.resolve(reduceTransparency: false, colorSchemeContrast: .standard) == .glass
        )
        #expect(
            GlassResolution.resolve(reduceTransparency: true, colorSchemeContrast: .standard) == .opaqueMaterial
        )
        #expect(
            GlassResolution.resolve(reduceTransparency: false, colorSchemeContrast: .increased) == .highContrastOpaque
        )
        #expect(
            GlassResolution.resolve(reduceTransparency: true, colorSchemeContrast: .increased) == .highContrastOpaque
        )
    }

    // MARK: - OTPRingMath

    @Test("OTPRingMath fraction clamps boundaries and handles invalid periods")
    func otpRingMathFractionClamping() {
        #expect(OTPRingMath.fraction(secondsRemaining: 15, period: 30) == 0.5)
        #expect(OTPRingMath.fraction(secondsRemaining: 30, period: 30) == 1.0)
        #expect(OTPRingMath.fraction(secondsRemaining: 45, period: 30) == 1.0)
        #expect(OTPRingMath.fraction(secondsRemaining: 0, period: 30) == 0.0)
        #expect(OTPRingMath.fraction(secondsRemaining: -5, period: 30) == 0.0)
        #expect(OTPRingMath.fraction(secondsRemaining: 10, period: 0) == 0.0)
        #expect(OTPRingMath.fraction(secondsRemaining: 10, period: -30) == 0.0)
        #expect(OTPRingMath.fraction(secondsRemaining: .nan, period: 30) == 0.0)
        #expect(OTPRingMath.fraction(secondsRemaining: 10, period: .nan) == 0.0)
        #expect(OTPRingMath.fraction(secondsRemaining: .infinity, period: 30) == 0.0)
        #expect(OTPRingMath.fraction(secondsRemaining: 10, period: .infinity) == 0.0)
    }

    @Test("OTPRingMath expiring threshold triggers at or below 5 seconds")
    func otpRingMathExpiringThreshold() {
        #expect(OTPRingMath.expiringThreshold == 5)
        #expect(OTPRingMath.isExpiring(secondsRemaining: -1))
        #expect(OTPRingMath.isExpiring(secondsRemaining: 0))
        #expect(OTPRingMath.isExpiring(secondsRemaining: 4.9))
        #expect(OTPRingMath.isExpiring(secondsRemaining: 5.0))
        #expect(!OTPRingMath.isExpiring(secondsRemaining: 5.01))
        #expect(!OTPRingMath.isExpiring(secondsRemaining: 30))
        #expect(!OTPRingMath.isExpiring(secondsRemaining: .nan))
        #expect(!OTPRingMath.isExpiring(secondsRemaining: .infinity))
    }

    @Test("OTPRingMath quantizes countdown under Reduce Motion and formats codes in threes")
    func otpRingMathReduceMotionAndFormatting() {
        #expect(OTPRingMath.effectiveSecondsRemaining(12.3, reduceMotion: false) == 12.3)
        #expect(OTPRingMath.effectiveSecondsRemaining(12.3, reduceMotion: true) == 13.0)
        #expect(OTPRingMath.effectiveSecondsRemaining(0, reduceMotion: true) == 0)
        #expect(OTPRingMath.effectiveSecondsRemaining(-2, reduceMotion: true) == 0)

        #expect(OTPRingMath.formattedCode("123456") == "123 456")
        #expect(OTPRingMath.formattedCode("123 456") == "123 456")
        #expect(OTPRingMath.formattedCode("12345678") == "123 456 78")
        #expect(OTPRingMath.formattedCode("123") == "123")
        #expect(OTPRingMath.formattedCode("") == "")
    }

    // MARK: - PasswordStrengthStyle

    @Test("PasswordStrengthStyle maps scores 0...4 and clamps out-of-range inputs")
    func passwordStrengthMapping() {
        #expect(PasswordStrengthStyle.totalSegments == 4)

        let score0 = PasswordStrengthStyle.resolve(score: 0)
        #expect(score0.score == 0)
        #expect(score0.level == .weak)
        #expect(score0.color == VaultTokens.Colors.weak)
        #expect(score0.labelKey == "Weak")
        #expect(score0.accessibilityLabelKey == "Password strength: Weak")
        #expect(score0.segmentCount == 1)

        let score1 = PasswordStrengthStyle.resolve(score: 1)
        #expect(score1.score == 1)
        #expect(score1.level == .weak)
        #expect(score1.color == VaultTokens.Colors.weak)
        #expect(score1.segmentCount == 1)

        let score2 = PasswordStrengthStyle.resolve(score: 2)
        #expect(score2.score == 2)
        #expect(score2.level == .fair)
        #expect(score2.color == VaultTokens.Colors.fair)
        #expect(score2.labelKey == "Fair")
        #expect(score2.accessibilityLabelKey == "Password strength: Fair")
        #expect(score2.segmentCount == 2)

        let score3 = PasswordStrengthStyle.resolve(score: 3)
        #expect(score3.score == 3)
        #expect(score3.level == .good)
        #expect(score3.color == VaultTokens.Colors.good)
        #expect(score3.labelKey == "Good")
        #expect(score3.accessibilityLabelKey == "Password strength: Good")
        #expect(score3.segmentCount == 3)

        let score4 = PasswordStrengthStyle.resolve(score: 4)
        #expect(score4.score == 4)
        #expect(score4.level == .strong)
        #expect(score4.color == VaultTokens.Colors.strong)
        #expect(score4.labelKey == "Strong")
        #expect(score4.accessibilityLabelKey == "Password strength: Strong")
        #expect(score4.segmentCount == 4)

        // Clamping checks
        let negative = PasswordStrengthStyle(score: -10)
        #expect(negative.score == 0)
        #expect(negative.level == .weak)
        #expect(negative.segmentCount == 1)

        let overflow = PasswordStrengthStyle(score: 99)
        #expect(overflow.score == 4)
        #expect(overflow.level == .strong)
        #expect(overflow.segmentCount == 4)
    }

    // MARK: - VaultMotion & Tokens & Component Helpers

    @Test("VaultMotion adapts to Reduce Motion and exposes standard timing constants")
    func vaultMotionReducedMotionBehavior() {
        #expect(VaultMotion.mode(reduceMotion: false) == .standard)
        #expect(VaultMotion.mode(reduceMotion: true) == .reducedOpacity)
        #expect(VaultMotion.countdownStep(reduceMotion: false) != nil)
        #expect(VaultMotion.countdownStep(reduceMotion: true) == nil)
        #expect(VaultMotion.copyBadgeDuration == .milliseconds(1600))
        #expect(VaultMotion.undoToastDuration == .milliseconds(4000))
        #expect(VaultMotion.resultToastDuration == .milliseconds(2400))
        #expect(VaultMotion.unlockExitDelay == .milliseconds(140))
        #expect(VaultMotion.unlockExitDuration == 0.30)
        #expect(VaultMotion.reducedFadeDuration == 0.20)
        #expect(VaultMotion.largeTypeHoverDelay == .milliseconds(450))
        #expect(VaultMotion.macColumnStaggerStep == 0.04)

        _ = VaultMotion.receiptTransition(reduceMotion: false)
        _ = VaultMotion.receiptTransition(reduceMotion: true)
    }

    @Test("OpenVaultLockBadgeIcon retains size, unlock state, and unlockTrigger")
    @MainActor
    func lockBadgeIconProperties() {
        let badge = OpenVaultLockBadgeIcon(size: 84, isUnlocked: true, unlockTrigger: 2)
        #expect(badge.size == 84)
        #expect(badge.isUnlocked == true)
        #expect(badge.unlockTrigger == 2)
    }

    @Test("High-contrast accent foreground and AccountInitialsAvatar initials")
    func highContrastAndAccountInitials() {
        #expect(VaultTokens.Colors.onAccentForeground(colorScheme: .light, contrast: .standard) == .white)
        #expect(VaultTokens.Colors.onAccentForeground(colorScheme: .dark, contrast: .standard) == .white)
        #expect(VaultTokens.Colors.onAccentForeground(colorScheme: .light, contrast: .increased) == .white)
        #expect(VaultTokens.Colors.onAccentForeground(colorScheme: .dark, contrast: .increased) == .black)

        #expect(AccountInitialsAvatar.initials(from: "lin.chen@example.com") == "LC")
        #expect(AccountInitialsAvatar.initials(from: "alice_smith@example.com") == "AS")
        #expect(AccountInitialsAvatar.initials(from: "alex@example.test") == "AL")
        #expect(AccountInitialsAvatar.initials(from: "") == "OV")
    }

    @Test("Tokens radii, secret classification, and monogram normalization")
    func tokensAndPureComponentHelpers() {
        #if os(macOS)
        #expect(VaultTokens.cardCornerRadius == 12)
        #else
        #expect(VaultTokens.cardCornerRadius == 26)
        #endif
        #expect(VaultTokens.tileCornerRadius == 10)
        #expect(VaultTokens.compactRadius == 8)
        #expect(VaultTokens.concentricRadius(outer: 26, inset: 10) == 16)
        #expect(VaultTokens.concentricRadius(outer: 12, inset: 10) == 8)
        #expect(OTPCountdownBar.barHeight == 3)
        #expect(OpenVaultMark.assetName == "OpenVaultMark")

        #expect(ColoredSecretText.classify("a") == .letter)
        #expect(ColoredSecretText.classify("Z") == .letter)
        #expect(ColoredSecretText.classify(" ") == .letter)
        #expect(ColoredSecretText.classify("7") == .digit)
        #expect(ColoredSecretText.classify("!") == .symbol)
        #expect(ColoredSecretText.classify("@") == .symbol)

        let attributed = ColoredSecretText.attributedSecret("a7!")
        let runs = Array(attributed.runs)
        #expect(runs.count == 3)
        #expect(runs[0].foregroundColor == VaultTokens.Colors.secretLetter)
        #expect(runs[1].foregroundColor == VaultTokens.Colors.secretDigit)
        #expect(runs[2].foregroundColor == VaultTokens.Colors.secretSymbol)

        // Consecutive characters of the same class coalesce into single runs.
        let coalesced = ColoredSecretText.attributedSecret("abc123!!!xyz")
        let coalescedRuns = Array(coalesced.runs)
        #expect(coalescedRuns.count == 4)
        #expect(String(coalesced.characters) == "abc123!!!xyz")
        #expect(coalescedRuns[0].foregroundColor == VaultTokens.Colors.secretLetter)
        #expect(coalescedRuns[1].foregroundColor == VaultTokens.Colors.secretDigit)
        #expect(coalescedRuns[2].foregroundColor == VaultTokens.Colors.secretSymbol)
        #expect(coalescedRuns[3].foregroundColor == VaultTokens.Colors.secretLetter)

        #expect(ItemTileBadge.normalizedMonogram("  ab cd ") == "AB")
        #expect(ItemTileBadge.normalizedMonogram("x") == "X")
        #expect(ItemTileBadge.normalizedMonogram("   ") == nil)
        #expect(ItemTileBadge.normalizedMonogram(nil) == nil)
    }

    // MARK: - Bundle.module Localization

    @Test("Bundle.module resolves English and Simplified Chinese strings accurately")
    func bundleLocalizationLookup() {
        let en = Locale(identifier: "en")
        let zhHans = Locale(identifier: "zh-Hans")

        let expectedPairs: [(key: String, en: String, zhHans: String)] = [
            ("Copied", "Copied", "已拷贝"),
            ("Copy", "Copy", "拷贝"),
            ("Undo", "Undo", "撤销"),
            ("Dismiss", "Dismiss", "关闭"),
            ("Reveal secret", "Reveal secret", "显示私密内容"),
            ("Hide secret", "Hide secret", "隐藏私密内容"),
            ("Verification code", "Verification code", "验证码"),
            ("Time remaining", "Time remaining", "剩余时间"),
            ("Weak", "Weak", "弱"),
            ("Fair", "Fair", "一般"),
            ("Good", "Good", "良好"),
            ("Strong", "Strong", "强"),
            ("Password strength: Weak", "Password strength: Weak", "密码强度：弱"),
            ("Password strength: Fair", "Password strength: Fair", "密码强度：一般"),
            ("Password strength: Good", "Password strength: Good", "密码强度：良好"),
            ("Password strength: Strong", "Password strength: Strong", "密码强度：强"),
        ]

        for entry in expectedPairs {
            #expect(VaultDesignStrings.localized(entry.key, locale: en) == entry.en)
            #expect(VaultDesignStrings.localized(entry.key, locale: zhHans) == entry.zhHans)
        }

        #expect(VaultDesignStrings.secondsRemaining(5, locale: en) == "5 seconds remaining")
        #expect(VaultDesignStrings.secondsRemaining(5, locale: zhHans) == "剩余 5 秒")

        let strong = PasswordStrengthStyle.resolve(score: 4)
        #expect(strong.localizedLabel(locale: en) == "Strong")
        #expect(strong.localizedLabel(locale: zhHans) == "强")
        #expect(strong.localizedAccessibilityLabel(locale: en) == "Password strength: Strong")
        #expect(strong.localizedAccessibilityLabel(locale: zhHans) == "密码强度：强")
    }

    // MARK: - VaultToastCoordinator

    @Test("VaultToastCoordinator enforces single active toast and id-scoped dismissal")
    @MainActor
    func toastCoordinatorSingleActiveToast() {
        let coordinator = VaultToastCoordinator()
        var dismissedFirst = false
        var dismissedSecond = false
        let firstID = UUID()
        let secondID = UUID()

        coordinator.show(
            message: "Copied password",
            id: firstID,
            duration: .seconds(60),
            onDismiss: { dismissedFirst = true }
        )
        #expect(coordinator.activeToast?.id == firstID)
        #expect(coordinator.activeToast?.message == "Copied password")

        // Replacing prevents glass-on-glass stacking across workspace, tab, and detail hosts.
        coordinator.show(
            message: "Moved item to Trash",
            id: secondID,
            undoTitle: "Undo",
            duration: .seconds(60),
            onUndo: {},
            onDismiss: { dismissedSecond = true }
        )
        #expect(coordinator.activeToast?.id == secondID)
        #expect(coordinator.activeToast?.undoTitle == "Undo")

        // Dismissing a stale ID must not dismiss the newer active toast.
        coordinator.dismiss(id: firstID)
        #expect(coordinator.activeToast?.id == secondID)
        #expect(!dismissedSecond)

        coordinator.dismiss(id: secondID)
        #expect(coordinator.activeToast == nil)
        #expect(dismissedSecond)
        #expect(!dismissedFirst)
    }
}
