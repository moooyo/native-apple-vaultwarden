#if os(macOS)
import AppKit
import SwiftUI
import VaultBase
import VaultCore

/// Website context detected for the macOS menu bar popover (from browser Automation or recent AutoFill).
public struct MacMenuBarSiteContext: Sendable, Equatable {
    public enum Source: Sendable, Equatable {
        case browser(name: String)
        case recentAutoFill
    }

    public struct PermissionPrompt: Sendable, Equatable {
        public let browserBundleID: String
        public let browserName: String

        public init(browserBundleID: String, browserName: String) {
            self.browserBundleID = browserBundleID
            self.browserName = browserName
        }
    }

    public let rawURL: String
    public let displayHost: String
    public let source: Source

    public init(rawURL: String, displayHost: String, source: Source) {
        self.rawURL = rawURL
        self.displayHost = displayHost
        self.source = source
    }
}

/// Reusable macOS Menu Bar popover UI focused on logins and live verification codes.
///
/// Default view shows only active Login items matching the detected current website (if any)
/// followed by Login items with valid TOTP codes. Searching queries all active Login items.
/// Primary row click copies the verification code when available, falling back to password.
public struct MacMenuBarPopoverContent: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.controlActiveState) private var controlActiveState

    private let store: VaultStore
    private let autoPromptBiometrics: Bool
    private let siteContext: MacMenuBarSiteContext?
    private let browserPermissionPrompt: MacMenuBarSiteContext.PermissionPrompt?
    private let onAuthorizeBrowser: ((String) -> Void)?
    private let onDismissBrowserPrompt: ((String) -> Void)?
    private let onNavigateToCipher: (String) -> Void
    private let onGenerateAndCopyPassword: () -> Bool
    private let onOpenMainWindow: () -> Void

    internal enum InlineRepromptAction: Sendable, Equatable {
        case copyPassword
        case copyTOTP

        var reasonKey: LocalizedStringKey {
            switch self {
            case .copyPassword: "Confirm master password to copy password"
            case .copyTOTP: "Confirm master password to copy verification code"
            }
        }

        var copiedBadgeSuffix: String {
            switch self {
            case .copyPassword: "p"
            case .copyTOTP: "c"
            }
        }
    }

    internal enum PrimaryRowAction: Equatable {
        case copyTOTP
        case copyPassword
        case copyUsername(String)
        case openInApp
    }

    internal struct QuickListSections: Equatable {
        let isSearching: Bool
        let matchedSiteItems: [VaultItemIndex]
        let verificationCodeItems: [VaultItemIndex]
        let searchResultItems: [VaultItemIndex]

        var orderedItems: [VaultItemIndex] {
            isSearching ? searchResultItems : (matchedSiteItems + verificationCodeItems)
        }
    }

    private struct InlineRepromptRequest {
        let id = UUID()
        let item: VaultItemIndex
        let action: InlineRepromptAction
    }

    private struct TOTPReloadKey: Hashable {
        let isVisible: Bool
        let isUnlocked: Bool
        let vaultRevision: UInt64
    }

    private struct SiteMatchKey: Hashable {
        let isVisible: Bool
        let isUnlocked: Bool
        let vaultRevision: UInt64
        let rawURL: String?
    }

    @State private var quickQuery = ""
    @State private var selectedRowID: String?
    @State private var keyboardScrollTrigger = 0
    @State private var searchFocusTrigger = 0
    @State private var copiedKey: String?
    @State private var copiedResetTask: Task<Void, Never>?
    @State private var totpSnapshotsByID: [String: TOTPCodeSnapshot] = [:]
    @State private var expiringCipherIDs: Set<String> = []
    @State private var recentUseDates: [String: Date] = [:]
    @State private var matchedSiteItems: [VaultItemIndex] = []
    @State private var isPopoverVisible = false
    @State private var unlockError: String?
    @State private var biometrics = MacEmbeddedBiometricController()
    @State private var shakeTrigger = 0
    @State private var hostWindow: NSWindow?
    @State private var hostWindowIsKey: Bool?
    @State private var pendingReprompt: InlineRepromptRequest?
    @State private var repromptPassword = ""
    @State private var isVerifyingReprompt = false
    @State private var repromptError: String?
    @State private var repromptShakeTrigger = 0
    @State private var repromptFocusTrigger = 0
    @State private var repromptTask: Task<Void, Never>?

    public init(
        store: VaultStore,
        autoPromptBiometrics: Bool = true,
        siteContext: MacMenuBarSiteContext? = nil,
        browserPermissionPrompt: MacMenuBarSiteContext.PermissionPrompt? = nil,
        onAuthorizeBrowser: ((String) -> Void)? = nil,
        onDismissBrowserPrompt: ((String) -> Void)? = nil,
        onNavigateToCipher: @escaping (String) -> Void,
        onGenerateAndCopyPassword: @escaping () -> Bool,
        onOpenMainWindow: @escaping () -> Void
    ) {
        self.store = store
        self.autoPromptBiometrics = autoPromptBiometrics
        self.siteContext = siteContext
        self.browserPermissionPrompt = browserPermissionPrompt
        self.onAuthorizeBrowser = onAuthorizeBrowser
        self.onDismissBrowserPrompt = onDismissBrowserPrompt
        self.onNavigateToCipher = onNavigateToCipher
        self.onGenerateAndCopyPassword = onGenerateAndCopyPassword
        self.onOpenMainWindow = onOpenMainWindow
    }

    // MARK: - Pure Filtering & Ranking Helpers

    internal static func resolvedLoginUsername(for item: VaultItemIndex) -> String? {
        guard item.type == .login else { return nil }
        if let username = item.username?.trimmingCharacters(in: .whitespacesAndNewlines), !username.isEmpty {
            return username
        }
        if let subtitle = item.subtitle?.trimmingCharacters(in: .whitespacesAndNewlines), !subtitle.isEmpty {
            return subtitle
        }
        return nil
    }

    internal static func primaryRowAction(for item: VaultItemIndex) -> PrimaryRowAction {
        if item.hasValidTOTP {
            return .copyTOTP
        }
        if item.hasPassword {
            return .copyPassword
        }
        if let username = resolvedLoginUsername(for: item) {
            return .copyUsername(username)
        }
        return .openInApp
    }

    internal static func buildQuickListSections(
        allItems: [VaultItemIndex],
        matchedSiteItems: [VaultItemIndex],
        recentUseDates: [String: Date],
        query: String,
        searchLimit: Int = 25
    ) -> QuickListSections {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let activeSiteMatches = matchedSiteItems.filter { $0.isActive && $0.type == .login }
        let siteIDs = Set(activeSiteMatches.map(\.id))

        if trimmed.isEmpty {
            let totpItems = allItems
                .filter { $0.isActive && $0.type == .login && $0.hasValidTOTP && !siteIDs.contains($0.id) }
                .sorted { lhs, rhs in
                    if lhs.favorite != rhs.favorite { return lhs.favorite }
                    let lt = recentUseDates[lhs.id] ?? .distantPast
                    let rt = recentUseDates[rhs.id] ?? .distantPast
                    if lt != rt { return lt > rt }
                    let ord = lhs.name.localizedCaseInsensitiveCompare(rhs.name)
                    if ord != .orderedSame { return ord == .orderedAscending }
                    return lhs.id < rhs.id
                }
            return QuickListSections(
                isSearching: false,
                matchedSiteItems: activeSiteMatches,
                verificationCodeItems: totpItems,
                searchResultItems: []
            )
        }

        let tokens = VaultStore.searchTokens(from: trimmed)
        let matched = allItems
            .filter { $0.isActive && $0.type == .login && VaultStore.matchesSearch($0, tokens: tokens) }
            .sorted { lhs, rhs in
                let lhsSite = siteIDs.contains(lhs.id)
                let rhsSite = siteIDs.contains(rhs.id)
                if lhsSite != rhsSite { return lhsSite }
                if lhs.hasValidTOTP != rhs.hasValidTOTP { return lhs.hasValidTOTP }
                if lhs.favorite != rhs.favorite { return lhs.favorite }
                let lt = recentUseDates[lhs.id] ?? .distantPast
                let rt = recentUseDates[rhs.id] ?? .distantPast
                if lt != rt { return lt > rt }
                let ord = lhs.name.localizedCaseInsensitiveCompare(rhs.name)
                if ord != .orderedSame { return ord == .orderedAscending }
                return lhs.id < rhs.id
            }

        return QuickListSections(
            isSearching: true,
            matchedSiteItems: [],
            verificationCodeItems: [],
            searchResultItems: Array(matched.prefix(max(1, searchLimit)))
        )
    }

    private var quickSections: QuickListSections {
        Self.buildQuickListSections(
            allItems: store.allItems,
            matchedSiteItems: matchedSiteItems,
            recentUseDates: recentUseDates,
            query: quickQuery
        )
    }

    private var isLiveTicking: Bool {
        isPopoverVisible && store.isUnlocked && pendingReprompt == nil && !totpSnapshotsByID.isEmpty
    }

    private var nextExpirationDate: Date? {
        totpSnapshotsByID.values.map(\.expirationDate).min()
    }

    private var expirationTaskID: TimeInterval? {
        guard isLiveTicking, let next = nextExpirationDate else { return nil }
        return next.timeIntervalSinceReferenceDate
    }

    private var nextExpiringTransitionDate: Date? {
        totpSnapshotsByID.values
            .filter { $0.reprompt == 0 && !expiringCipherIDs.contains($0.cipherID) }
            .map { $0.expirationDate.addingTimeInterval(-OTPRingMath.expiringThreshold) }
            .min()
    }

    private var expiringTaskID: TimeInterval? {
        guard isLiveTicking, let next = nextExpiringTransitionDate else { return nil }
        return next.timeIntervalSinceReferenceDate
    }

    private var totpReloadKey: TOTPReloadKey {
        TOTPReloadKey(
            isVisible: isPopoverVisible,
            isUnlocked: store.isUnlocked,
            vaultRevision: store.vaultRevision
        )
    }

    private var siteMatchKey: SiteMatchKey {
        SiteMatchKey(
            isVisible: isPopoverVisible,
            isUnlocked: store.isUnlocked,
            vaultRevision: store.vaultRevision,
            rawURL: siteContext?.rawURL
        )
    }

    private func standard30SecondSnapshot(for displayedItems: [VaultItemIndex]) -> TOTPCodeSnapshot? {
        for item in displayedItems where item.hasValidTOTP && item.reprompt == 0 {
            if let snap = totpSnapshotsByID[item.id], snap.period == 30 {
                return snap
            }
        }
        return nil
    }

    // MARK: - Body

    public var body: some View {
        let sections = store.isUnlocked ? quickSections : QuickListSections(
            isSearching: false,
            matchedSiteItems: [],
            verificationCodeItems: [],
            searchResultItems: []
        )
        let displayedItems = sections.orderedItems

        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: VaultTokens.Spacing.sm) {
                OpenVaultAppIconTile(size: 24)
                Text("OpenVault", bundle: .module)
                    .font(.system(size: 13, weight: .bold))
                Spacer()
                if !store.isUnlocked {
                    Text(store.phase == .signedOut ? "Signed Out" : "Locked", bundle: .module)
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(.secondary)
                } else if pendingReprompt != nil {
                    Text("Master Password Required", bundle: .module)
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(.secondary)
                } else if let standardSnap = standard30SecondSnapshot(for: displayedItems) {
                    headerCountdownRing(snapshot: standardSnap)
                }
            }
            .padding(.horizontal, 14)
            .padding(.top, 14)
            .padding(.bottom, 10)

            switch store.phase {
            case .unlocked:
                if let pendingReprompt {
                    inlineRepromptContent(for: pendingReprompt)
                } else {
                    unlockedMenuContent(sections: sections)
                }

            case .locked(let account):
                lockedMenuContent(account: account)

            case .signedOut:
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                    Text("Sign in to access your vault from the menu bar.", bundle: .module)
                        .font(VaultTokens.Typography.macSubheadline)
                        .foregroundStyle(.secondary)
                    Button(action: onOpenMainWindow) {
                        Text("Open OpenVault", bundle: .module).frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .buttonBorderShape(.capsule)
                    .controlSize(.large)
                }
                .padding(.horizontal, 14)
                .padding(.bottom, 14)
            }
        }
        .frame(width: 380)
        .background(VaultTokens.Colors.groupedBackground)
        .onAppear {
            isPopoverVisible = true
            biometrics.resetFallback()
            biometrics.resetRetries()
            armBiometricsIfForeground()
        }
        .onDisappear {
            isPopoverVisible = false
            biometrics.cancel(onlyIfEmbedded: true)
            resetTransientState()
        }
        .macWindowKeyFocusObserver(window: $hostWindow, isKey: $hostWindowIsKey)
        .task(id: totpReloadKey) {
            guard isPopoverVisible, store.isUnlocked else {
                clearLiveTOTPState()
                return
            }
            await loadLiveTOTPsAndRecents(at: Date())
        }
        .task(id: expirationTaskID) {
            guard isLiveTicking, let next = nextExpirationDate else { return }
            let delay = next.timeIntervalSinceNow + 0.05
            if delay > 0 {
                try? await Task.sleep(for: .seconds(delay))
            }
            guard !Task.isCancelled, isLiveTicking else { return }
            await loadLiveTOTPsAndRecents(at: Date())
        }
        .task(id: expiringTaskID) {
            guard isLiveTicking, let nextTransition = nextExpiringTransitionDate else { return }
            let delay = nextTransition.timeIntervalSinceNow + 0.05
            if delay > 0 {
                try? await Task.sleep(for: .seconds(delay))
            }
            guard !Task.isCancelled, isLiveTicking else { return }
            expiringCipherIDs = computeExpiringCipherIDs(at: Date())
        }
        .task(id: siteMatchKey) {
            guard isPopoverVisible, store.isUnlocked, let rawURL = siteContext?.rawURL else {
                matchedSiteItems = []
                return
            }
            let matches = await store.engine.matchingLoginItems(forURL: rawURL)
            guard !Task.isCancelled, isPopoverVisible, store.isUnlocked else { return }
            matchedSiteItems = matches
        }
        .onChange(of: isWindowForeground) { _, isForeground in
            if isForeground {
                if store.isUnlocked && pendingReprompt == nil {
                    searchFocusTrigger &+= 1
                }
                if !biometrics.fallbackActive {
                    biometrics.resetRetries()
                    armBiometricsIfForeground()
                }
            } else {
                repromptPassword = ""
                if !biometrics.fallbackActive {
                    biometrics.cancel(onlyIfEmbedded: true)
                }
            }
        }
        .onChange(of: store.phase) { _, newPhase in
            switch newPhase {
            case .unlocked:
                biometrics.cancel()
                if isPopoverVisible && isWindowForeground {
                    searchFocusTrigger &+= 1
                }
            case .signedOut:
                biometrics.cancel()
                clearLiveTOTPState()
                matchedSiteItems = []
            case .locked:
                clearLiveTOTPState()
                matchedSiteItems = []
                biometrics.resetRetries()
                armBiometricsIfForeground()
            }
        }
        .onChange(of: store.contentGeneration) { _, _ in
            resetTransientState()
        }
    }

    private var isWindowForeground: Bool {
        hostWindowIsKey ?? (controlActiveState == .key)
    }

    private func isShowingEmbeddedTouchID(for account: AccountInfo) -> Bool {
        isPopoverVisible
            && isWindowForeground
            && account.biometricUnlockEnabled
            && store.biometricAvailable
            && !biometrics.fallbackActive
            && biometrics.contextBox != nil
    }

    private func clearLiveTOTPState() {
        totpSnapshotsByID = [:]
        expiringCipherIDs = []
        recentUseDates = [:]
    }

    private func resetTransientState() {
        copiedResetTask?.cancel()
        copiedResetTask = nil
        copiedKey = nil
        quickQuery = ""
        selectedRowID = nil
        clearLiveTOTPState()
        matchedSiteItems = []
        unlockError = nil
        cancelReprompt()
    }

    private func loadLiveTOTPsAndRecents(at now: Date) async {
        let startGeneration = store.contentGeneration
        async let recentSnapshot = store.engine.recentUseDates()
        let codes = (try? await store.engine.totpCodes(at: now)) ?? []
        let recents = await recentSnapshot
        guard !Task.isCancelled,
              isPopoverVisible,
              store.isUnlocked,
              store.contentGeneration == startGeneration else {
            return
        }
        recentUseDates = recents
        totpSnapshotsByID = Dictionary(uniqueKeysWithValues: codes.map { ($0.cipherID, $0) })
        expiringCipherIDs = computeExpiringCipherIDs(at: Date())
    }

    private func computeExpiringCipherIDs(at now: Date) -> Set<String> {
        Set(totpSnapshotsByID.values.compactMap { snap in
            guard snap.reprompt == 0 else { return nil }
            let remaining = TOTPRemainingTime.secondsRemaining(for: snap, at: now)
            return OTPRingMath.isExpiring(secondsRemaining: remaining) ? snap.cipherID : nil
        })
    }

    @ViewBuilder
    private func headerCountdownRing(snapshot: TOTPCodeSnapshot) -> some View {
        if isLiveTicking {
            TimelineView(.periodic(from: TOTPRemainingTime.wholeSecondAnchor(), by: 1.0)) { context in
                headerCountdownRingContent(snapshot: snapshot, at: context.date)
            }
        } else {
            headerCountdownRingContent(snapshot: snapshot, at: Date())
        }
    }

    private func headerCountdownRingContent(snapshot: TOTPCodeSnapshot, at now: Date) -> some View {
        let remaining = TOTPRemainingTime.secondsRemaining(for: snapshot, at: now)
        let wholeSeconds = TOTPRemainingTime.wholeSecondsRemaining(for: snapshot, at: now)
        return OTPRingCountdown(
            secondsRemaining: remaining,
            period: 30,
            size: 22,
            lineWidth: 1.8,
            showsLabel: true,
            primaryLabelColor: true,
            scalesWithDynamicType: false
        )
        .help(Text("All 30-second codes refresh in \(wholeSeconds) seconds", bundle: .module))
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text("All 30-second codes refresh in \(wholeSeconds) seconds", bundle: .module))
        .accessibilityAddTraits(.updatesFrequently)
    }

    // MARK: - Biometrics & Locked State

    private func armBiometricsIfForeground() {
        guard autoPromptBiometrics,
              isPopoverVisible,
              isWindowForeground,
              !biometrics.fallbackActive,
              !biometrics.isRunning,
              case .locked(let account) = store.phase,
              account.biometricUnlockEnabled && store.biometricAvailable else {
            return
        }
        startBiometricUnlock(for: account, automatic: true)
    }

    private func startBiometricUnlock(for account: AccountInfo, automatic: Bool) {
        guard account.biometricUnlockEnabled && store.biometricAvailable, !biometrics.isRunning else { return }
        unlockError = nil
        let useEmbedded = isPopoverVisible && isWindowForeground
        biometrics.start(
            automatic: automatic,
            useEmbedded: useEmbedded,
            allowAutomaticSystemFallback: false,
            canRearm: {
                if case .locked = store.phase {
                    return isPopoverVisible && isWindowForeground
                }
                return false
            },
            evaluate: { box in
                do {
                    try await store.unlockWithBiometrics(
                        reason: String(localized: "Unlock OpenVault for \(account.email)", bundle: .module),
                        context: box
                    )
                    return .succeeded
                } catch let error as VaultCoreError {
                    switch error {
                    case .securityBridge(.embeddedPresentationUnavailable): return .embeddedUnavailable
                    case .securityBridge(.userFallback): return .userFallback
                    case .cancelled, .securityBridge(.userCancelled): return .cancelled
                    case .securityBridge(.authenticationFailed): return .authFailed(nil)
                    default: return .otherError(error.localizedDescription)
                    }
                } catch {
                    return .otherError(VaultCoreError.map(error).localizedDescription)
                }
            },
            onOutcome: { outcome, _ in
                switch outcome {
                case .succeeded, .cancelled, .embeddedUnavailable:
                    break
                case .userFallback:
                    biometrics.cancel()
                    onOpenMainWindow()
                case .authFailed:
                    unlockError = String(localized: "Touch ID not recognized", bundle: .module)
                    shakeTrigger &+= 1
                case .otherError(let message):
                    unlockError = message
                }
            }
        )
    }

    private func lockedMenuContent(account: AccountInfo) -> some View {
        VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
            Text(account.email)
                .font(VaultTokens.Typography.macSubheadline)
                .foregroundStyle(.secondary)
            if let error = unlockError { ErrorBannerView(message: error) }

            if account.biometricUnlockEnabled && store.biometricAvailable {
                Group {
                    if isShowingEmbeddedTouchID(for: account), let box = biometrics.contextBox {
                        VStack(spacing: 8) {
                            MacEmbeddedTouchIDView(context: box.context, controlSize: .regular)
                                .id(ObjectIdentifier(box.context))
                                .frame(width: 64, height: 64)
                                .transaction { $0.animation = nil }
                                .accessibilityLabel(Text("Unlock with Touch ID", bundle: .module))

                            Text("Unlock with Touch ID", bundle: .module)
                                .font(.system(size: 13, weight: .medium))
                                .foregroundStyle(.primary)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 4)
                    } else {
                        Button {
                            biometrics.resetRetries()
                            if !isWindowForeground, let window = hostWindow {
                                window.orderFrontRegardless()
                                window.makeKey()
                                if biometrics.fallbackActive || !autoPromptBiometrics {
                                    startBiometricUnlock(for: account, automatic: false)
                                }
                            } else {
                                startBiometricUnlock(for: account, automatic: false)
                            }
                        } label: {
                            HStack(spacing: VaultTokens.Spacing.sm) {
                                if biometrics.isRunning {
                                    ProgressView().controlSize(.small)
                                } else {
                                    Image(systemName: "touchid")
                                }
                                Text("Unlock with Touch ID", bundle: .module)
                            }
                            .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .buttonBorderShape(.capsule)
                        .controlSize(.large)
                        .disabled(biometrics.isRunning)
                    }
                }
                .vaultShake(trigger: shakeTrigger)

                Button {
                    biometrics.cancel()
                    onOpenMainWindow()
                } label: {
                    Text("Open OpenVault", bundle: .module).frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .buttonBorderShape(.capsule)
                .controlSize(.large)
            } else {
                Button(action: onOpenMainWindow) {
                    Text("Open OpenVault", bundle: .module).frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .buttonBorderShape(.capsule)
                .controlSize(.large)
            }
        }
        .padding(.horizontal, 14)
        .padding(.bottom, 14)
    }

    // MARK: - Unlocked Content

    @ViewBuilder
    private func unlockedMenuContent(sections: QuickListSections) -> some View {
        let items = sections.orderedItems
        let isSearching = sections.isSearching
        let activeRowID = resolvedActiveRowID(in: items)
        let activeItem = items.first { $0.id == activeRowID }
        let activeUsername = activeItem.flatMap(Self.resolvedLoginUsername(for:))
        let useGlobalLockHint = store.policy.globalLockHotKeyEnabled && !store.globalLockHotKeyConflict

        HStack(spacing: 6) {
            Image(systemName: "magnifyingglass")
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)

            MenuBarVaultSearchField(
                query: $quickQuery,
                focusTrigger: searchFocusTrigger,
                onMoveSelection: moveSelection,
                onSubmit: copyActiveRowPrimarySecret,
                onCancel: {
                    if !quickQuery.isEmpty {
                        quickQuery = ""
                        searchFocusTrigger &+= 1
                    } else {
                        hostWindow?.close()
                    }
                }
            )
            .frame(maxWidth: .infinity)
            .frame(height: 20)
            .macPlaceholder(when: quickQuery.isEmpty) {
                Text("Search Logins", bundle: .module)
                    .font(.system(size: 13))
            }

            if !quickQuery.isEmpty {
                Button {
                    quickQuery = ""
                    searchFocusTrigger &+= 1
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .accessibilityLabel(Text("Clear search", bundle: .module))
            }
        }
        .padding(.horizontal, 12)
        .frame(height: 32)
        .background(VaultTokens.Colors.subtleFill, in: Capsule())
        .padding(.horizontal, 14)
        .onChange(of: quickQuery) { _, _ in
            selectedRowID = nil
        }

        let showBrowserPrompt = !isSearching && browserPermissionPrompt != nil

        if let prompt = browserPermissionPrompt, showBrowserPrompt {
            browserAuthorizationBanner(prompt: prompt)
        }

        if !isSearching && items.isEmpty {
            VStack(spacing: 6) {
                Image(systemName: "clock.badge.checkmark")
                    .font(.system(size: 24, weight: .regular))
                    .foregroundStyle(.tertiary)
                    .accessibilityHidden(true)
                Text("No Verification Codes", bundle: .module)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(.secondary)
                Text("Search to find any login item", bundle: .module)
                    .font(.system(size: 11.5))
                    .foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity)
            .frame(height: 160)
        } else {
            ScrollViewReader { proxy in
                ScrollView {
                    VStack(alignment: .leading, spacing: 2) {
                        if isSearching {
                            sectionHeader(title: Text("Logins", bundle: .module), topPadding: 10)
                            if sections.searchResultItems.isEmpty {
                                Text("No matching logins", bundle: .module)
                                    .font(.system(size: 13))
                                    .foregroundStyle(.secondary)
                                    .frame(maxWidth: .infinity)
                                    .padding(.vertical, 24)
                            } else {
                                ForEach(sections.searchResultItems) { item in
                                    quickItemRow(item: item, isActive: item.id == activeRowID)
                                        .id("search:\(item.id)")
                                }
                            }
                        } else {
                            if !sections.matchedSiteItems.isEmpty, let siteContext {
                                siteSectionHeader(context: siteContext)
                                ForEach(sections.matchedSiteItems) { item in
                                    quickItemRow(item: item, isActive: item.id == activeRowID)
                                        .id("site:\(item.id)")
                                }
                            }

                            if !sections.verificationCodeItems.isEmpty {
                                sectionHeader(
                                    title: Text("Verification Codes", bundle: .module),
                                    topPadding: sections.matchedSiteItems.isEmpty ? 10 : 12
                                )
                                ForEach(sections.verificationCodeItems) { item in
                                    quickItemRow(item: item, isActive: item.id == activeRowID)
                                        .id("totp:\(item.id)")
                                }
                            }
                        }
                    }
                    .padding(.horizontal, 8)
                    .padding(.bottom, 4)
                }
                .frame(height: showBrowserPrompt ? 298 : 338)
                .scrollEdgeEffectStyle(.soft, for: .vertical)
                .onChange(of: keyboardScrollTrigger) { _, _ in
                    if let id = selectedRowID, let target = scrollTargetID(for: id, in: sections) {
                        proxy.scrollTo(target)
                    }
                }
            }
        }

        Divider().padding(.top, 4)

        VStack(spacing: 1) {
            MenuBarFooterButton(
                title: copiedKey == "gen" ? "Copied New Password" : "Generate & Copy Password",
                systemImage: "sparkles",
                shortcutHint: "⌥⌘G"
            ) {
                if onGenerateAndCopyPassword() {
                    flashCopied("gen")
                }
            }
            .keyboardShortcut("g", modifiers: [.option, .command])

            MenuBarFooterButton(title: "Open OpenVault", systemImage: "macwindow", shortcutHint: nil, action: onOpenMainWindow)

            MenuBarFooterButton(
                title: "Lock Vault",
                systemImage: "lock.fill",
                shortcutHint: useGlobalLockHint ? "⇧⌘L" : "⌘L"
            ) {
                Task { await store.lock() }
            }
            .keyboardShortcut("l", modifiers: .command)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 6)
        .background {
            Group {
                Button("") {
                    if let item = activeItem, let username = activeUsername {
                        copyQuickUsername(username, cipherID: item.id)
                    }
                }
                .keyboardShortcut("u", modifiers: [.shift, .command])
                .disabled(activeItem == nil || activeUsername == nil)

                Button("") {
                    if let item = activeItem, item.hasPassword {
                        copyQuickPassword(item: item)
                    }
                }
                .keyboardShortcut("c", modifiers: [.shift, .command])
                .disabled(activeItem?.hasPassword != true)

                Button("") {
                    if let item = activeItem, item.hasValidTOTP {
                        copyQuickTOTP(item: item)
                    }
                }
                .keyboardShortcut("c", modifiers: [.option, .command])
                .disabled(activeItem?.hasValidTOTP != true)
            }
            .opacity(0)
            .frame(width: 0, height: 0)
            .allowsHitTesting(false)
            .accessibilityHidden(true)
        }
    }

    private func scrollTargetID(for cipherID: String, in sections: QuickListSections) -> String? {
        if sections.isSearching {
            return sections.searchResultItems.contains(where: { $0.id == cipherID }) ? "search:\(cipherID)" : nil
        }
        if sections.matchedSiteItems.contains(where: { $0.id == cipherID }) {
            return "site:\(cipherID)"
        }
        if sections.verificationCodeItems.contains(where: { $0.id == cipherID }) {
            return "totp:\(cipherID)"
        }
        return nil
    }

    private func browserAuthorizationBanner(prompt: MacMenuBarSiteContext.PermissionPrompt) -> some View {
        let shape = RoundedRectangle(cornerRadius: 9, style: .continuous)
        return HStack(spacing: 8) {
            Image(systemName: "globe")
                .font(.system(size: 11.5, weight: .semibold))
                .foregroundStyle(Color(nsColor: .linkColor))
                .accessibilityHidden(true)

            Text("Detect website in \(prompt.browserName)", bundle: .module)
                .font(.system(size: 11.5, weight: .medium))
                .foregroundStyle(.primary)
                .lineLimit(1)
                .truncationMode(.tail)

            Spacer(minLength: 4)

            if let onAuthorizeBrowser {
                Button {
                    onAuthorizeBrowser(prompt.browserBundleID)
                } label: {
                    Text("Allow", bundle: .module)
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(VaultTokens.Colors.onFill(colorScheme: colorScheme, contrast: contrast))
                        .padding(.horizontal, 10)
                        .padding(.vertical, 4)
                        .background(Color.accentColor, in: Capsule())
                }
                .buttonStyle(.plain)
            }

            if let onDismissBrowserPrompt {
                Button {
                    onDismissBrowserPrompt(prompt.browserBundleID)
                } label: {
                    Image(systemName: "xmark")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(.secondary)
                        .frame(width: 18, height: 18)
                }
                .buttonStyle(.plain)
                .accessibilityLabel(Text("Dismiss", bundle: .module))
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(Color.accentColor.opacity(colorScheme == .dark ? 0.16 : 0.10), in: shape)
        .padding(.horizontal, 14)
        .padding(.top, 8)
    }

    private func sectionHeader(title: Text, topPadding: CGFloat) -> some View {
        title
            .font(.system(size: 11, weight: .semibold))
            .foregroundStyle(.secondary)
            .padding(.horizontal, 8)
            .padding(.top, topPadding)
            .padding(.bottom, 4)
            .accessibilityAddTraits(.isHeader)
    }

    private func siteSectionHeader(context: MacMenuBarSiteContext) -> some View {
        HStack(spacing: 5) {
            switch context.source {
            case .browser:
                Image(systemName: "globe")
                    .font(.system(size: 10.5, weight: .semibold))
                    .foregroundStyle(Color(nsColor: .linkColor))
                    .accessibilityHidden(true)
                Text("Current Website · \(context.displayHost)", bundle: .module)
                    .foregroundStyle(Color(nsColor: .linkColor))
            case .recentAutoFill:
                Image(systemName: "bolt.fill")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
                Text("Recent AutoFill · \(context.displayHost)", bundle: .module)
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
        }
        .font(.system(size: 11, weight: .semibold))
        .lineLimit(1)
        .truncationMode(.middle)
        .padding(.horizontal, 8)
        .padding(.top, 10)
        .padding(.bottom, 4)
        .accessibilityAddTraits(.isHeader)
    }

    private func resolvedActiveRowID(in items: [VaultItemIndex]) -> String? {
        if let selectedRowID, items.contains(where: { $0.id == selectedRowID }) { return selectedRowID }
        return items.first?.id
    }

    private func quickItemRow(item: VaultItemIndex, isActive: Bool) -> some View {
        let username = Self.resolvedLoginUsername(for: item)
        let showUsernameButton = username != nil && (isActive || copiedKey == "\(item.id)-u")
        let showPasswordButton = item.hasPassword && (isActive || copiedKey == "\(item.id)-p")

        return HStack(spacing: 6) {
            Button {
                selectedRowID = item.id
                copyPrimarySecret(for: item)
            } label: {
                HStack(spacing: 10) {
                    item.tileBadge(size: 28, showWebsiteIcons: store.policy.showWebsiteIcons)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(item.name)
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                        if store.policy.showUsernamesInList, let username {
                            Text(username)
                                .font(.system(size: 12))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                    }
                    Spacer(minLength: 4)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityAddTraits(isActive ? .isSelected : [])
            .accessibilityActions {
                if item.hasValidTOTP {
                    Button { copyQuickTOTP(item: item) } label: { Text("Copy Verification Code", bundle: .module) }
                }
                if let username {
                    Button { copyQuickUsername(username, cipherID: item.id) } label: { Text("Copy Username", bundle: .module) }
                }
                if item.hasPassword {
                    Button { copyQuickPassword(item: item) } label: { Text("Copy Password", bundle: .module) }
                }
                Button {
                    onNavigateToCipher(item.id)
                    onOpenMainWindow()
                } label: {
                    Text("Open in OpenVault", bundle: .module)
                }
            }

            HStack(spacing: 4) {
                if showUsernameButton, let username {
                    quickActionButton(
                        symbol: copiedKey == "\(item.id)-u" ? "checkmark" : "person",
                        help: "Copy Username"
                    ) {
                        selectedRowID = item.id
                        copyQuickUsername(username, cipherID: item.id)
                    }
                }

                if showPasswordButton {
                    quickActionButton(
                        symbol: copiedKey == "\(item.id)-p" ? "checkmark" : "key.fill",
                        help: "Copy Password"
                    ) {
                        selectedRowID = item.id
                        copyQuickPassword(item: item)
                    }
                }

                if item.hasValidTOTP {
                    quickTOTPPill(item: item)
                }
            }
        }
        .padding(.horizontal, 8)
        .frame(minHeight: 46)
        .background(
            isActive ? VaultTokens.Colors.subtleFill : Color.clear,
            in: RoundedRectangle(cornerRadius: 10, style: .continuous)
        )
        .onHover { if $0 { selectedRowID = item.id } }
        .contextMenu {
            if item.hasValidTOTP {
                Button { copyQuickTOTP(item: item) } label: {
                    Label { Text("Copy Verification Code", bundle: .module) } icon: { Image(systemName: "clock") }
                }
            }
            if let username {
                Button { copyQuickUsername(username, cipherID: item.id) } label: {
                    Label { Text("Copy Username", bundle: .module) } icon: { Image(systemName: "person") }
                }
            }
            if item.hasPassword {
                Button { copyQuickPassword(item: item) } label: {
                    Label { Text("Copy Password", bundle: .module) } icon: { Image(systemName: "key.fill") }
                }
            }
            Divider()
            Button {
                onNavigateToCipher(item.id)
                onOpenMainWindow()
            } label: {
                Label { Text("Open in OpenVault", bundle: .module) } icon: { Image(systemName: "arrow.up.forward.square") }
            }
        }
    }

    private func quickActionButton(symbol: String, help: LocalizedStringKey, action: @escaping () -> Void) -> some View {
        let shape = RoundedRectangle(cornerRadius: 7, style: .continuous)
        return Button(action: action) {
            Image(systemName: symbol)
                .font(.system(size: 11.5, weight: .medium))
                .foregroundStyle(symbol == "checkmark" ? VaultTokens.Colors.accessibleGreen(colorScheme: colorScheme) : .primary)
                .frame(width: 26, height: 26)
                .background(VaultTokens.Colors.cardBackground, in: shape)
                .overlay(shape.strokeBorder(VaultTokens.Colors.separator, lineWidth: contrast == .increased ? 1 : 0.5))
        }
        .buttonStyle(.plain)
        .help(Text(help, bundle: .module))
        .accessibilityLabel(Text(help, bundle: .module))
    }

    private func quickTOTPPill(item: VaultItemIndex) -> some View {
        let shape = RoundedRectangle(cornerRadius: 7, style: .continuous)
        let isCopied = copiedKey == "\(item.id)-c"
        let isLocked = item.reprompt != 0
        let snapshot = isLocked ? nil : totpSnapshotsByID[item.id]
        let formattedCode = snapshot?.code.map(OTPRingMath.formattedCode)
        let isExpiring = !isLocked && expiringCipherIDs.contains(item.id)
        let borderColor: Color = if isCopied {
            VaultTokens.Colors.accessibleGreen(colorScheme: colorScheme).opacity(0.75)
        } else if isExpiring {
            VaultTokens.Colors.accessibleOrange(colorScheme: colorScheme).opacity(0.55)
        } else {
            VaultTokens.Colors.separator
        }

        return Button {
            selectedRowID = item.id
            copyQuickTOTP(item: item)
        } label: {
            HStack(spacing: 4) {
                if isCopied {
                    Text("Copied", bundle: .module)
                        .foregroundStyle(VaultTokens.Colors.accessibleGreen(colorScheme: colorScheme))
                } else if isLocked {
                    Image(systemName: "lock.fill")
                        .font(.system(size: 10.5, weight: .semibold))
                        .foregroundStyle(.secondary)
                    Text("••• •••")
                        .foregroundStyle(.secondary)
                } else if let formattedCode {
                    if let snapshot, snapshot.period != 30 {
                        nonStandardPeriodRing(snapshot: snapshot)
                    }
                    Text(formattedCode)
                        .foregroundStyle(
                            isExpiring
                                ? VaultTokens.Colors.accessibleOrange(colorScheme: colorScheme)
                                : .primary
                        )
                        .contentTransition(reduceMotion ? .identity : .numericText())
                        .environment(\.layoutDirection, .leftToRight)
                        .privacySensitive()
                } else {
                    Text("••• •••")
                        .foregroundStyle(.secondary)
                }
            }
            .font(.system(size: 12, weight: .semibold, design: isCopied ? .default : .monospaced))
            .monospacedDigit()
            .lineLimit(1)
            .padding(.horizontal, 8)
            .frame(minWidth: 68, minHeight: 26, maxHeight: 26)
            .background(VaultTokens.Colors.cardBackground, in: shape)
            .overlay(shape.strokeBorder(borderColor, lineWidth: (isCopied || contrast == .increased) ? 1 : 0.5))
        }
        .buttonStyle(.plain)
        .help(Text("Copy Verification Code", bundle: .module))
        .accessibilityLabel(Text("Copy Verification Code", bundle: .module))
        .accessibilityValue(
            isLocked
                ? Text("Master password required", bundle: .module)
                : (formattedCode.map(Text.init) ?? Text("Code", bundle: .module))
        )
    }

    @ViewBuilder
    private func nonStandardPeriodRing(snapshot: TOTPCodeSnapshot) -> some View {
        if isLiveTicking {
            TimelineView(.periodic(from: TOTPRemainingTime.wholeSecondAnchor(), by: 1.0)) { context in
                OTPRingCountdown(
                    secondsRemaining: TOTPRemainingTime.secondsRemaining(for: snapshot, at: context.date),
                    period: TimeInterval(max(1, snapshot.period)),
                    size: 14,
                    lineWidth: 1.5,
                    showsLabel: false,
                    scalesWithDynamicType: false
                )
            }
        } else {
            OTPRingCountdown(
                secondsRemaining: TOTPRemainingTime.secondsRemaining(for: snapshot, at: Date()),
                period: TimeInterval(max(1, snapshot.period)),
                size: 14,
                lineWidth: 1.5,
                showsLabel: false,
                scalesWithDynamicType: false
            )
        }
    }

    // MARK: - Selection & Copy Actions

    private func moveSelection(delta: Int) {
        let items = quickSections.orderedItems
        guard !items.isEmpty else { return }
        let idx = items.firstIndex { $0.id == resolvedActiveRowID(in: items) } ?? 0
        selectedRowID = items[max(0, min(items.count - 1, idx + delta))].id
        keyboardScrollTrigger &+= 1
    }

    private func copyActiveRowPrimarySecret() {
        let items = quickSections.orderedItems
        guard let target = items.first(where: { $0.id == resolvedActiveRowID(in: items) }) else { return }
        copyPrimarySecret(for: target)
    }

    private func copyPrimarySecret(for item: VaultItemIndex) {
        switch Self.primaryRowAction(for: item) {
        case .copyTOTP:
            copyQuickTOTP(item: item)
        case .copyPassword:
            copyQuickPassword(item: item)
        case .copyUsername(let username):
            copyQuickUsername(username, cipherID: item.id)
        case .openInApp:
            onNavigateToCipher(item.id)
            onOpenMainWindow()
        }
    }

    private func copyQuickUsername(_ username: String, cipherID: String) {
        store.copyPlaintext(
            username,
            label: String(localized: "Username", bundle: .module),
            cipherID: cipherID,
            isSensitive: false,
            showToast: false
        )
        flashCopied("\(cipherID)-u")
    }

    private func copyQuickPassword(item: VaultItemIndex) {
        if item.reprompt != 0 {
            beginInlineReprompt(for: item, action: .copyPassword)
            return
        }
        let startGeneration = store.contentGeneration
        Task {
            guard let detail = try? await store.engine.cipherDetail(id: item.id),
                  store.isUnlocked,
                  store.contentGeneration == startGeneration,
                  let value = detail.login?.password, !value.isEmpty else { return }
            store.copyPlaintext(
                value,
                label: String(localized: "Password", bundle: .module),
                cipherID: item.id,
                isSensitive: true,
                showToast: false
            )
            flashCopied("\(item.id)-p")
        }
    }

    private func copyQuickTOTP(item: VaultItemIndex) {
        if item.reprompt != 0 {
            beginInlineReprompt(for: item, action: .copyTOTP)
            return
        }
        let now = Date()
        if let snapshot = totpSnapshotsByID[item.id],
           now < snapshot.expirationDate,
           let code = snapshot.code, !code.isEmpty {
            store.copyPlaintext(
                code,
                label: String(localized: "Verification Code", bundle: .module),
                cipherID: item.id,
                isSensitive: true,
                showToast: false
            )
            flashCopied("\(item.id)-c")
            return
        }
        let startGeneration = store.contentGeneration
        Task {
            guard let snapshot = try? await store.engine.totpCode(cipherID: item.id, at: Date()),
                  store.isUnlocked,
                  store.contentGeneration == startGeneration,
                  let code = snapshot.code, !code.isEmpty else { return }
            totpSnapshotsByID[item.id] = snapshot
            store.copyPlaintext(
                code,
                label: String(localized: "Verification Code", bundle: .module),
                cipherID: item.id,
                isSensitive: true,
                showToast: false
            )
            flashCopied("\(item.id)-c")
        }
    }

    // MARK: - Inline Reprompt

    private func inlineRepromptContent(for pending: InlineRepromptRequest) -> some View {
        let cardShape = RoundedRectangle(cornerRadius: 12, style: .continuous)

        return VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                pending.item.tileBadge(size: 32, showWebsiteIcons: store.policy.showWebsiteIcons)
                VStack(alignment: .leading, spacing: 2) {
                    Text(pending.item.name)
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Text(pending.action.reasonKey, bundle: .module)
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 0)
            }
            .padding(10)
            .background(VaultTokens.Colors.cardBackground, in: cardShape)
            .overlay(
                cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: contrast == .increased ? 1 : 0.5)
            )

            if let repromptError {
                ErrorBannerView(message: repromptError, isInline: true)
            }

            HStack(spacing: 8) {
                MacSecurePasswordField(
                    text: $repromptPassword,
                    focusTrigger: repromptFocusTrigger,
                    autoFocus: true,
                    isDisabled: isVerifyingReprompt,
                    accessibilityLabel: String(localized: "Master Password", bundle: .module),
                    onSubmit: { submitReprompt() },
                    onCancel: {
                        guard !isVerifyingReprompt else { return true }
                        cancelReprompt()
                        return true
                    }
                )
                .macPlaceholder(when: repromptPassword.isEmpty) {
                    Text("Enter master password", bundle: .module)
                        .font(.system(size: 14))
                }
                .privacySensitive()
            }
            .padding(.horizontal, 12)
            .frame(height: 36)
            .background(VaultTokens.Colors.cardBackground, in: cardShape)
            .overlay(
                cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: contrast == .increased ? 1 : 0.5)
            )
            .vaultShake(trigger: repromptShakeTrigger)

            HStack(spacing: 8) {
                Spacer()
                Button(role: .cancel) {
                    cancelReprompt()
                } label: {
                    Text("Cancel", bundle: .module)
                }
                .buttonStyle(.bordered)
                .buttonBorderShape(.capsule)
                .controlSize(.regular)
                .disabled(isVerifyingReprompt)
                .keyboardShortcut(.cancelAction)

                Button {
                    submitReprompt()
                } label: {
                    if isVerifyingReprompt {
                        ProgressView()
                            .controlSize(.small)
                            .accessibilityLabel(Text("Verifying…", bundle: .module))
                    } else {
                        Text("Verify", bundle: .module)
                    }
                }
                .buttonStyle(.borderedProminent)
                .buttonBorderShape(.capsule)
                .controlSize(.regular)
                .disabled(repromptPassword.isEmpty || isVerifyingReprompt)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(.horizontal, 14)
        .padding(.bottom, 14)
    }

    private func beginInlineReprompt(for item: VaultItemIndex, action: InlineRepromptAction) {
        repromptTask?.cancel()
        repromptTask = nil
        selectedRowID = item.id
        repromptPassword = ""
        repromptError = nil
        isVerifyingReprompt = false
        pendingReprompt = InlineRepromptRequest(item: item, action: action)
        repromptFocusTrigger &+= 1
    }

    private func cancelReprompt() {
        let wasPending = pendingReprompt != nil
        repromptTask?.cancel()
        repromptTask = nil
        pendingReprompt = nil
        repromptPassword = ""
        isVerifyingReprompt = false
        repromptError = nil
        if wasPending && isPopoverVisible && isWindowForeground {
            searchFocusTrigger &+= 1
        }
    }

    private func submitReprompt() {
        guard let pending = pendingReprompt, !isVerifyingReprompt else { return }
        let candidate = repromptPassword
        guard !candidate.isEmpty else { return }
        repromptPassword = ""
        repromptError = nil
        isVerifyingReprompt = true
        let startGeneration = store.contentGeneration
        repromptTask?.cancel()
        repromptTask = Task {
            defer {
                if pendingReprompt?.id == pending.id {
                    isVerifyingReprompt = false
                    repromptTask = nil
                }
            }
            do {
                let didCopy = try await Self.executeInlineRepromptCopy(
                    item: pending.item,
                    action: pending.action,
                    password: candidate,
                    store: store,
                    expectedContentGeneration: startGeneration
                )
                guard !Task.isCancelled,
                      store.isUnlocked,
                      store.contentGeneration == startGeneration,
                      pendingReprompt?.id == pending.id else { return }
                pendingReprompt = nil
                isVerifyingReprompt = false
                repromptTask = nil
                repromptError = nil
                if didCopy {
                    flashCopied("\(pending.item.id)-\(pending.action.copiedBadgeSuffix)")
                }
                searchFocusTrigger &+= 1
            } catch {
                guard !Task.isCancelled,
                      store.contentGeneration == startGeneration,
                      pendingReprompt?.id == pending.id else { return }
                isVerifyingReprompt = false
                let mapped = VaultCoreError.map(error)
                repromptError = mapped == .invalidCredentials
                    ? String(localized: "Incorrect master password.", bundle: .module)
                    : mapped.localizedDescription
                repromptShakeTrigger &+= 1
                repromptFocusTrigger &+= 1
            }
        }
    }

    @MainActor
    internal static func executeInlineRepromptCopy(
        item: VaultItemIndex,
        action: InlineRepromptAction,
        password: String,
        store: VaultStore,
        expectedContentGeneration: UInt64? = nil,
        copySecret: (@MainActor (_ value: String, _ label: String, _ cipherID: String) -> Void)? = nil
    ) async throws -> Bool {
        let generation = expectedContentGeneration ?? store.contentGeneration
        let deliverCopy: @MainActor (String, String, String) -> Void = copySecret ?? { value, label, cipherID in
            store.copyPlaintext(
                value,
                label: label,
                cipherID: cipherID,
                isSensitive: true,
                showToast: false
            )
        }
        switch action {
        case .copyPassword:
            let detail = try await store.engine.cipherDetail(id: item.id, repromptPassword: password)
            guard !Task.isCancelled,
                  store.isUnlocked,
                  store.contentGeneration == generation,
                  let value = detail.login?.password,
                  !value.isEmpty else { return false }
            deliverCopy(value, String(localized: "Password", bundle: .module), item.id)
            return true

        case .copyTOTP:
            let snapshot = try await store.engine.totpCode(cipherID: item.id, at: Date(), repromptPassword: password)
            guard !Task.isCancelled,
                  store.isUnlocked,
                  store.contentGeneration == generation,
                  let code = snapshot?.code,
                  !code.isEmpty else { return false }
            deliverCopy(code, String(localized: "Verification Code", bundle: .module), item.id)
            return true
        }
    }

    private func flashCopied(_ key: String) {
        copiedResetTask?.cancel()
        copiedKey = key
        copiedResetTask = Task {
            try? await Task.sleep(for: VaultMotion.copyBadgeDuration)
            guard !Task.isCancelled else { return }
            if copiedKey == key { copiedKey = nil }
        }
    }
}

private struct MenuBarFooterButton: View {
    let title: LocalizedStringKey
    let systemImage: String
    let shortcutHint: String?
    let action: () -> Void

    @State private var isHovering = false

    var body: some View {
        Button(action: action) {
            HStack(spacing: 8) {
                Image(systemName: systemImage)
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(Color.accentColor)
                    .frame(width: 16)
                    .accessibilityHidden(true)
                Text(title, bundle: .module)
                    .font(.system(size: 13))
                    .foregroundStyle(.primary)
                Spacer()
                if let shortcutHint {
                    Text(shortcutHint)
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                        .environment(\.layoutDirection, .leftToRight)
                        .accessibilityHidden(true)
                }
            }
            .padding(.horizontal, 8)
            .frame(minHeight: 30)
            .background(
                isHovering ? Color.primary.opacity(0.06) : Color.clear,
                in: RoundedRectangle(cornerRadius: 8, style: .continuous)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { isHovering = $0 }
    }
}

/// Borderless AppKit text field inside the Menu Bar capsule search bar for auto-focus
/// and Up/Down/Return/Escape keyboard selection without `NSSearchFieldCell` icon/text overlap.
private struct MenuBarVaultSearchField: NSViewRepresentable {
    @Binding var query: String
    var focusTrigger: Int = 0
    let onMoveSelection: (Int) -> Void
    let onSubmit: () -> Void
    let onCancel: () -> Void

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeNSView(context: Context) -> AutoFocusTextField {
        let field = AutoFocusTextField()
        field.isBordered = false
        field.drawsBackground = false
        field.focusRingType = .none
        field.font = .systemFont(ofSize: 13)
        field.textColor = .labelColor
        field.usesSingleLineMode = true
        field.lineBreakMode = .byTruncatingTail
        field.cell?.isScrollable = true
        field.delegate = context.coordinator
        field.setAccessibilityLabel(Self.localizedPrompt(for: context.environment.locale))
        context.coordinator.lastFocusTrigger = focusTrigger
        return field
    }

    @MainActor
    private static var localizedPromptCache: [String: String] = [:]

    func updateNSView(_ field: AutoFocusTextField, context: Context) {
        context.coordinator.parent = self
        let prompt = Self.localizedPrompt(for: context.environment.locale)
        if field.accessibilityLabel() != prompt {
            field.setAccessibilityLabel(prompt)
        }
        if field.stringValue != query { field.stringValue = query }
        if context.coordinator.lastFocusTrigger != focusTrigger {
            context.coordinator.lastFocusTrigger = focusTrigger
            field.focusWithRetry()
        }
    }

    @MainActor
    private static func localizedPrompt(for locale: Locale) -> String {
        let key = locale.identifier
        if let cached = localizedPromptCache[key] {
            return cached
        }
        let identifier = key.replacingOccurrences(of: "_", with: "-")
        let candidates = [identifier, locale.language.languageCode?.identifier].compactMap { $0 }
        let resolved: String
        if let found = candidates.lazy.compactMap({ code -> String? in
            guard let path = Bundle.module.path(forResource: code, ofType: "lproj"),
                  let lproj = Bundle(path: path) else { return nil }
            return lproj.localizedString(forKey: "Search Logins", value: "Search Logins", table: nil)
        }).first {
            resolved = found
        } else {
            resolved = String(localized: "Search Logins", bundle: .module)
        }
        localizedPromptCache[key] = resolved
        return resolved
    }

    final class AutoFocusTextField: NSTextField {
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            focusWithRetry()
        }

        func focusWithRetry() {
            guard let window else { return }
            if window.firstResponder !== currentEditor() {
                window.makeFirstResponder(self)
            }
            if window.firstResponder !== currentEditor() {
                DispatchQueue.main.async { [weak self] in
                    guard let self, let window = self.window else { return }
                    if window.firstResponder !== self.currentEditor() {
                        window.makeFirstResponder(self)
                    }
                }
            }
        }
    }

    @MainActor
    final class Coordinator: NSObject, NSTextFieldDelegate {
        var parent: MenuBarVaultSearchField
        var lastFocusTrigger = 0

        init(_ parent: MenuBarVaultSearchField) { self.parent = parent }

        func controlTextDidChange(_ obj: Notification) {
            guard let field = obj.object as? NSTextField else { return }
            parent.query = field.stringValue
        }

        func control(_ control: NSControl, textView: NSTextView, doCommandBy commandSelector: Selector) -> Bool {
            switch commandSelector {
            case #selector(NSResponder.moveDown(_:)): parent.onMoveSelection(1)
            case #selector(NSResponder.moveUp(_:)): parent.onMoveSelection(-1)
            case #selector(NSResponder.insertNewline(_:)): parent.onSubmit()
            case #selector(NSResponder.cancelOperation(_:)): parent.onCancel()
            default: return false
            }
            return true
        }
    }
}
#endif
