import SwiftUI
import VaultBase
import VaultCore

/// Live TOTP entry pairing its `VaultItemIndex` with its current `TOTPCodeSnapshot`.
public struct TOTPEntry: Identifiable, Sendable, Equatable, Hashable {
    public var id: String { item.id }
    public let item: VaultItemIndex
    public let snapshot: TOTPCodeSnapshot

    public init(item: VaultItemIndex, snapshot: TOTPCodeSnapshot) {
        self.item = item
        self.snapshot = snapshot
    }
}

/// Sort order for the verification codes card wall.
public enum CodesSortOrder: String, CaseIterable, Identifiable, Sendable {
    case name
    case recentlyUsed

    public var id: String { rawValue }

    var titleKey: LocalizedStringKey {
        switch self {
        case .name: "Name"
        case .recentlyUsed: "Recently Used"
        }
    }
}

/// Store-first live RFC 6238 TOTP verification codes card wall unified across iPhone, iPad, and Mac.
///
/// Enforces master-password reprompt for `reprompt != 0` items and clears live codes (including `nextCode`)
/// whenever the app moves to the background.
public struct CodesScreen: View {
    private enum CardSection: Hashable {
        case pinned
        case all
    }

    private struct CardFocusID: Hashable {
        let section: CardSection
        let cipherID: String
    }

    private enum CopyCodeMode {
        case primary
        case current
        case next
    }

    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    #if !os(macOS)
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    #endif

    private let store: VaultStore
    private let isActive: Bool
    private let onAddCodeLogin: (() -> Void)?
    private let onOpenLoginItem: ((String) -> Void)?
    private let onEditLoginItem: ((PlaintextCipher, String?) -> Void)?

    @State private var searchQuery = ""
    @State private var sortOrder: CodesSortOrder = .name
    @State private var entries: [TOTPEntry] = []
    @State private var loadedVaultRevision: UInt64?
    @State private var expiringCipherIDs: Set<String> = []
    @State private var isLoading = false
    @State private var errorMessage: String?
    @State private var copiedCipherID: String?
    @State private var copyBadgeTask: Task<Void, Never>?
    @State private var copyTrigger = 0
    #if os(macOS)
    @State private var macGridWidth: CGFloat = 0
    @FocusState private var focusedCard: CardFocusID?
    #endif

    public init(
        store: VaultStore,
        isActive: Bool = true,
        onAddCodeLogin: (() -> Void)? = nil,
        onOpenLoginItem: ((String) -> Void)? = nil,
        onEditLoginItem: ((PlaintextCipher, String?) -> Void)? = nil
    ) {
        self.store = store
        self.isActive = isActive
        self.onAddCodeLogin = onAddCodeLogin
        self.onOpenLoginItem = onOpenLoginItem
        self.onEditLoginItem = onEditLoginItem
    }

    private var isCompactPhone: Bool {
        #if os(macOS)
        return false
        #else
        return horizontalSizeClass != .regular
        #endif
    }

    private var isSceneVisible: Bool {
        #if os(macOS)
        scenePhase != .background
        #else
        scenePhase == .active
        #endif
    }

    private var isLiveTicking: Bool {
        isActive && isSceneVisible && !entries.isEmpty
    }

    private var nextExpirationDate: Date? {
        entries.map(\.snapshot.expirationDate).min()
    }

    private var expirationTaskID: TimeInterval? {
        guard isLiveTicking, let next = nextExpirationDate else { return nil }
        return next.timeIntervalSinceReferenceDate
    }

    private var nextExpiringTransitionDate: Date? {
        entries
            .filter { $0.snapshot.reprompt == 0 && !expiringCipherIDs.contains($0.id) }
            .map { $0.snapshot.expirationDate.addingTimeInterval(-OTPRingMath.expiringThreshold) }
            .min()
    }

    private var expiringTaskID: TimeInterval? {
        guard isLiveTicking, let next = nextExpiringTransitionDate else { return nil }
        return next.timeIntervalSinceReferenceDate
    }

    private var standard30SecondEntry: TOTPEntry? {
        entries.first(where: { $0.snapshot.period == 30 })
    }

    private var displayedEntries: [TOTPEntry] {
        let tokens = VaultStore.searchTokens(from: searchQuery)
        if tokens.isEmpty {
            return entries
        }
        return entries.filter { VaultStore.matchesSearch($0.item, tokens: tokens) }
    }

    private func sortedEntries(_ list: [TOTPEntry]) -> [TOTPEntry] {
        switch sortOrder {
        case .name:
            return list.sorted {
                $0.item.name.localizedCaseInsensitiveCompare($1.item.name) == .orderedAscending
            }
        case .recentlyUsed:
            return list.sorted { lhs, rhs in
                let lt = lhs.snapshot.lastUsedDate ?? .distantPast
                let rt = rhs.snapshot.lastUsedDate ?? .distantPast
                if lt != rt { return lt > rt }
                return lhs.item.name.localizedCaseInsensitiveCompare(rhs.item.name) == .orderedAscending
            }
        }
    }

    public var body: some View {
        let displayed = displayedEntries
        let trimmedQuery = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)

        Group {
            if isLoading && entries.isEmpty {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let error = errorMessage, displayed.isEmpty {
                ErrorBannerView(message: error) { Task { await loadCodes(at: Date()) } }
                    .frame(maxWidth: 440)
                    .padding(VaultTokens.Spacing.lg)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if displayed.isEmpty && trimmedQuery.isEmpty {
                ContentUnavailableView {
                    Label { Text("No Verification Codes", bundle: .module) } icon: { Image(systemName: "clock.fill") }
                } description: {
                    Text("Add an authenticator key to any Login item to see live 6-digit codes here.", bundle: .module)
                } actions: {
                    if let onAddCodeLogin {
                        Button(action: onAddCodeLogin) {
                            Label { Text("New Login", bundle: .module) } icon: { Image(systemName: "plus") }
                        }
                        .buttonStyle(.borderedProminent)
                        .buttonBorderShape(.capsule)
                    }
                }
            } else if displayed.isEmpty {
                ContentUnavailableView.search(text: trimmedQuery)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                codesWall(displayed: displayed)
            }
        }
        .navigationTitle(Text("Codes", bundle: .module))
        #if os(macOS)
        .navigationSubtitle(
            trimmedQuery.isEmpty
                ? Text("\(displayed.count) accounts", bundle: .module)
                : Text("\(displayed.count) results", bundle: .module)
        )
        .searchable(
            text: $searchQuery,
            placement: .toolbar,
            prompt: Text("Search name, account, or website", bundle: .module)
        )
        #else
        .navigationBarTitleDisplayMode(isCompactPhone ? .large : .inline)
        .searchable(
            text: $searchQuery,
            prompt: Text("Search name, account, or website", bundle: .module)
        )
        #endif
        .background(VaultTokens.Colors.codeWallCanvasBackground(colorScheme: colorScheme))
        .toolbar {
            #if os(macOS)
            ToolbarSpacer(.flexible, placement: .primaryAction)
            if let standardEntry = standard30SecondEntry {
                ToolbarItem(placement: .primaryAction) {
                    unifiedCountdownCapsule(entry: standardEntry, compact: false, inToolbar: true)
                }
                ToolbarSpacer(.fixed, placement: .primaryAction)
            }
            ToolbarItemGroup(placement: .primaryAction) {
                sortMenuButton
                if let onAddCodeLogin {
                    addCodeButton(action: onAddCodeLogin)
                }
            }
            #else
            if !isCompactPhone, let standardEntry = standard30SecondEntry {
                ToolbarItem(placement: .topBarTrailing) {
                    unifiedCountdownCapsule(entry: standardEntry, compact: false, inToolbar: true)
                }
                ToolbarSpacer(.fixed, placement: .topBarTrailing)
            }
            ToolbarItemGroup(placement: .topBarTrailing) {
                sortMenuButton
                if let onAddCodeLogin {
                    addCodeButton(action: onAddCodeLogin)
                }
            }
            #endif
        }
        .onChange(of: sortOrder) { _, _ in
            entries = sortedEntries(entries)
        }
        .sensoryFeedback(.impact(weight: .light), trigger: copyTrigger)
        .task(id: store.vaultRevision) {
            guard isActive, isSceneVisible else { return }
            await loadCodes(at: Date())
        }
        .task(id: expirationTaskID) {
            guard isLiveTicking, let next = nextExpirationDate else { return }
            let delay = next.timeIntervalSinceNow + 0.05
            if delay > 0 {
                try? await Task.sleep(for: .seconds(delay))
            }
            guard !Task.isCancelled, isLiveTicking else { return }
            await loadCodes(at: Date())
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
        .onAppear {
            guard isActive, isSceneVisible else { return }
            let now = Date()
            if needsReload(at: now) {
                Task { await loadCodes(at: now) }
            }
        }
        .onChange(of: isActive) { _, active in
            if !active {
                clearPlaintextEntries()
                return
            }
            guard isSceneVisible else { return }
            let now = Date()
            if needsReload(at: now) {
                Task { await loadCodes(at: now) }
            }
        }
        .onChange(of: scenePhase) { _, phase in
            #if os(macOS)
            let shouldClear = (phase == .background)
            #else
            let shouldClear = (phase != .active)
            #endif
            if shouldClear {
                clearPlaintextEntries()
            } else if isActive {
                let now = Date()
                if needsReload(at: now) {
                    Task { await loadCodes(at: now) }
                }
            }
        }
        .onDisappear {
            clearPlaintextEntries()
        }
    }

    // MARK: - Toolbar Controls

    private var sortMenuButton: some View {
        Menu {
            Picker(selection: $sortOrder) {
                ForEach(CodesSortOrder.allCases) { order in
                    Text(order.titleKey, bundle: .module).tag(order)
                }
            } label: {
                Text("Sort By", bundle: .module)
            }
        } label: {
            Label { Text("Sort By", bundle: .module) } icon: { Image(systemName: "arrow.up.arrow.down") }
        }
        #if os(macOS)
        .menuIndicator(.hidden)
        #endif
        .help(Text("Sort By", bundle: .module))
    }

    private func addCodeButton(action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: "plus")
        }
        .accessibilityLabel(Text("Add login with verification code", bundle: .module))
        .help(Text("Add login with verification code", bundle: .module))
    }

    // MARK: - Unified 30s Countdown Capsule

    @ViewBuilder
    private func unifiedCountdownCapsule(
        entry: TOTPEntry,
        compact: Bool,
        inToolbar: Bool = false
    ) -> some View {
        if isLiveTicking {
            TimelineView(.periodic(from: TOTPRemainingTime.wholeSecondAnchor(), by: 1.0)) { context in
                unifiedCountdownCapsuleContent(entry: entry, at: context.date, compact: compact, inToolbar: inToolbar)
            }
        } else {
            unifiedCountdownCapsuleContent(entry: entry, at: Date(), compact: compact, inToolbar: inToolbar)
        }
    }

    @ViewBuilder
    private func unifiedCountdownCapsuleContent(
        entry: TOTPEntry,
        at now: Date,
        compact: Bool,
        inToolbar: Bool
    ) -> some View {
        let remaining = TOTPRemainingTime.secondsRemaining(for: entry.snapshot, at: now)
        let wholeSeconds = TOTPRemainingTime.wholeSecondsRemaining(for: entry.snapshot, at: now)
        let expiring = OTPRingMath.isExpiring(secondsRemaining: remaining)

        let content = HStack(spacing: 6) {
            OTPRingCountdown(
                secondsRemaining: remaining,
                period: 30,
                size: 15,
                lineWidth: 1.8,
                showsLabel: false
            )

            Group {
                if compact {
                    Text("\(wholeSeconds)s", bundle: .module)
                        .font(.system(size: 13, weight: expiring ? .semibold : .medium))
                } else {
                    Text("Refreshes in \(wholeSeconds)s", bundle: .module)
                        .font(.system(size: 12, weight: expiring ? .semibold : .medium))
                }
            }
            .monospacedDigit()
            .foregroundStyle(expiring ? AnyShapeStyle(VaultTokens.Colors.expiring) : AnyShapeStyle(.primary))
            .fixedSize()
        }
        .padding(.leading, compact ? 8 : (inToolbar ? 6 : 9))
        .padding(.trailing, compact ? 11 : (inToolbar ? 9 : 12))
        .frame(height: compact ? 28 : (inToolbar ? 26 : 30))

        Group {
            if inToolbar {
                content
                    .background(
                        expiring ? Color.orange.opacity(0.15) : Color.clear,
                        in: Capsule()
                    )
            } else {
                content
                    .glassEffect(
                        expiring ? .regular.tint(.orange.opacity(0.15)) : .regular,
                        in: Capsule()
                    )
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text("All 30-second codes refresh in \(wholeSeconds) seconds", bundle: .module))
        .accessibilityAddTraits(.updatesFrequently)
    }

    // MARK: - Unified Card Wall (`HANDOFF.md §3`)

    @ViewBuilder
    private func codesWall(displayed: [TOTPEntry]) -> some View {
        let pinned = displayed.filter { $0.item.favorite }
        let unpinned = displayed.filter { !$0.item.favorite }
        let cardStyle: CodeCardStyle = isCompactPhone ? .compact : .regular
        let gridSpacing: CGFloat = isCompactPhone ? 9 : 11
        let horizontalPadding: CGFloat = isCompactPhone ? 14 : 24

        let columns: [GridItem] = {
            if isCompactPhone {
                if dynamicTypeSize.isAccessibilitySize {
                    return [GridItem(.flexible())]
                }
                return [
                    GridItem(.flexible(), spacing: gridSpacing),
                    GridItem(.flexible()),
                ]
            }
            return [GridItem(.adaptive(minimum: 168, maximum: 215), spacing: gridSpacing)]
        }()

        let wallScroll = ScrollView {
            LazyVStack(alignment: .leading, spacing: 9) {
                #if !os(macOS)
                if isCompactPhone {
                    phoneSubheader(count: displayed.count)
                        .padding(.bottom, 4)
                }
                #endif

                if !pinned.isEmpty {
                    sectionHeader(Text("Pinned", bundle: .module))
                    LazyVGrid(columns: columns, spacing: gridSpacing) {
                        ForEach(pinned) { entry in
                            cardItem(entry: entry, section: .pinned, style: cardStyle)
                        }
                    }
                }

                if !unpinned.isEmpty {
                    sectionHeader(Text("All · \(unpinned.count)", bundle: .module))
                        .padding(.top, pinned.isEmpty ? 0 : (isCompactPhone ? 12 : 18))

                    LazyVGrid(columns: columns, spacing: gridSpacing) {
                        ForEach(unpinned) { entry in
                            cardItem(entry: entry, section: .all, style: cardStyle)
                        }
                    }
                }
            }
            .padding(.horizontal, horizontalPadding)
            .padding(.top, isCompactPhone ? 4 : 12)
            .padding(.bottom, 28)
        }
        .background(VaultTokens.Colors.codeWallCanvasBackground(colorScheme: colorScheme))

        #if os(macOS)
        wallScroll
            .onGeometryChange(for: CGFloat.self) { proxy in
                max(0, proxy.size.width - horizontalPadding * 2)
            } action: { newWidth in
                macGridWidth = newWidth
            }
            .onKeyPress { keyPress in
                handleMacKeyPress(keyPress, pinned: pinned, all: unpinned)
            }
        #else
        wallScroll
        #endif
    }

    #if !os(macOS)
    private func phoneSubheader(count: Int) -> some View {
        let trimmed = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        return HStack(alignment: .center) {
            Group {
                if trimmed.isEmpty {
                    Text("\(count) accounts", bundle: .module)
                } else {
                    Text("\(count) results", bundle: .module)
                }
            }
            .font(.system(size: 14))
            .foregroundStyle(.secondary)

            Spacer(minLength: 8)

            if let standardEntry = standard30SecondEntry {
                unifiedCountdownCapsule(entry: standardEntry, compact: true)
            }
        }
    }
    #endif

    private func sectionHeader(_ title: Text) -> some View {
        title
            .font(.system(size: 13, weight: .semibold))
            .foregroundStyle(.secondary)
            .padding(.leading, 4)
    }

    @ViewBuilder
    private func cardItem(
        entry: TOTPEntry,
        section: CardSection,
        style: CodeCardStyle
    ) -> some View {
        let card = CodeCardView(
            entry: entry,
            style: style,
            now: nil,
            isExpiring: expiringCipherIDs.contains(entry.id),
            isLiveTicking: isLiveTicking,
            isCopied: copiedCipherID == entry.id,
            showWebsiteIcons: store.policy.showWebsiteIcons,
            onCopyPrimary: {
                // During the final 5 seconds of a time step, copy the upcoming code so the user
                // does not paste an already-expired token. Most RFC 6238 servers accept ±1 step;
                // strict current-step-only servers may require waiting for the step rollover.
                copyEntry(entry, mode: .primary)
            },
            onCopyCurrent: {
                copyEntry(entry, mode: .current)
            },
            onCopyNext: {
                copyEntry(entry, mode: .next)
            },
            onOpenLoginItem: onOpenLoginItem.map { open in { open(entry.item.id) } },
            onTogglePin: {
                Task { await store.toggleFavorite(id: entry.item.id) }
            },
            onEditLoginItem: onEditLoginItem != nil ? { editEntry(entry) } : nil
        )

        #if os(macOS)
        card
            .focused($focusedCard, equals: CardFocusID(section: section, cipherID: entry.id))
        #else
        card
        #endif
    }

    #if os(macOS)
    private var macEstimatedColumnCount: Int {
        guard macGridWidth > 0 else { return 1 }
        // Matches GridItem(.adaptive(minimum: 168, maximum: 215), spacing: 11)
        return max(1, Int((macGridWidth + 11) / (168 + 11)))
    }

    private func handleMacKeyPress(
        _ keyPress: KeyPress,
        pinned: [TOTPEntry],
        all: [TOTPEntry]
    ) -> KeyPress.Result {
        let ordered: [(focus: CardFocusID, entry: TOTPEntry)] =
            pinned.map { (CardFocusID(section: .pinned, cipherID: $0.id), $0) }
            + all.map { (CardFocusID(section: .all, cipherID: $0.id), $0) }
        guard !ordered.isEmpty else { return .ignored }

        if keyPress.modifiers == .command, keyPress.characters.lowercased() == "c" {
            if let active = focusedCard, let match = ordered.first(where: { $0.focus == active }) {
                copyEntry(match.entry, mode: .primary)
                return .handled
            }
            return .ignored
        }

        let delta: Int?
        switch keyPress.key {
        case .leftArrow: delta = -1
        case .rightArrow: delta = 1
        case .upArrow: delta = -macEstimatedColumnCount
        case .downArrow: delta = macEstimatedColumnCount
        default: delta = nil
        }

        guard let delta else { return .ignored }
        if let current = focusedCard, let idx = ordered.firstIndex(where: { $0.focus == current }) {
            let nextIdx = min(max(idx + delta, 0), ordered.count - 1)
            focusedCard = ordered[nextIdx].focus
        } else {
            focusedCard = ordered.first?.focus
        }
        return .handled
    }
    #endif

    // MARK: - Helpers & Actions

    private func needsReload(at now: Date) -> Bool {
        loadedVaultRevision != store.vaultRevision
            || entries.isEmpty
            || entries.contains(where: { now >= $0.snapshot.expirationDate })
    }

    private func clearPlaintextEntries() {
        copyBadgeTask?.cancel()
        copyBadgeTask = nil
        entries = []
        loadedVaultRevision = nil
        expiringCipherIDs = []
        copiedCipherID = nil
    }

    private func computeExpiringCipherIDs(at now: Date) -> Set<String> {
        Set(entries.compactMap { entry in
            guard entry.snapshot.reprompt == 0 else { return nil }
            let remaining = TOTPRemainingTime.secondsRemaining(for: entry.snapshot, at: now)
            return OTPRingMath.isExpiring(secondsRemaining: remaining) ? entry.id : nil
        })
    }

    private func loadCodes(at date: Date) async {
        let targetRevision = store.vaultRevision
        isLoading = true
        defer { isLoading = false }
        errorMessage = nil
        do {
            let snapshots = try await store.engine.totpCodes(at: date)
            guard !Task.isCancelled, isActive, isSceneVisible else { return }
            let loaded = sortedEntries(snapshots.compactMap { snap in
                guard let item = store.item(for: snap.cipherID) else { return nil }
                return TOTPEntry(item: item, snapshot: snap)
            })
            entries = loaded
            loadedVaultRevision = targetRevision
            expiringCipherIDs = computeExpiringCipherIDs(at: Date())
        } catch {
            guard !Task.isCancelled else { return }
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }

    private func copyEntry(_ entry: TOTPEntry, mode: CopyCodeMode) {
        if entry.snapshot.reprompt == 0 {
            let now = Date()
            let preferNext: Bool = switch mode {
            case .primary:
                OTPRingMath.isExpiring(secondsRemaining: TOTPRemainingTime.secondsRemaining(for: entry.snapshot, at: now))
            case .current:
                false
            case .next:
                true
            }
            let value = preferNext ? (entry.snapshot.nextCode ?? entry.snapshot.code) : entry.snapshot.code
            guard let code = value else { return }
            store.copyPlaintext(
                code,
                label: String(localized: "Verification Code", bundle: .module),
                cipherID: entry.item.id,
                isSensitive: true,
                showToast: false
            )
            markEntryUsed(id: entry.id, at: now)
            flashInlineCopied(for: entry.id)
            return
        }
        store.runWithRepromptIfNeeded(
            reprompt: entry.snapshot.reprompt,
            reason: String(localized: "Confirm master password to copy verification code", bundle: .module)
        ) { pw in
            let now = Date()
            guard let snap = try await store.engine.totpCode(cipherID: entry.item.id, at: now, repromptPassword: pw) else { return }
            let preferNext: Bool = switch mode {
            case .primary:
                OTPRingMath.isExpiring(secondsRemaining: TOTPRemainingTime.secondsRemaining(for: snap, at: now))
            case .current:
                false
            case .next:
                true
            }
            guard let code = (preferNext ? (snap.nextCode ?? snap.code) : snap.code) else { return }
            store.copyPlaintext(
                code,
                label: String(localized: "Verification Code", bundle: .module),
                cipherID: entry.item.id,
                isSensitive: true,
                showToast: false
            )
            markEntryUsed(id: entry.id, at: now)
            flashInlineCopied(for: entry.id)
        }
    }

    private func markEntryUsed(id: String, at usedDate: Date) {
        guard let idx = entries.firstIndex(where: { $0.id == id }) else { return }
        let existing = entries[idx]
        let snap = existing.snapshot
        let updatedSnapshot = TOTPCodeSnapshot(
            cipherID: snap.cipherID,
            name: snap.name,
            subtitle: snap.subtitle,
            primaryWebsiteHost: snap.primaryWebsiteHost,
            primaryWebsiteURL: snap.primaryWebsiteURL,
            reprompt: snap.reprompt,
            code: snap.code,
            nextCode: snap.nextCode,
            period: snap.period,
            remainingSeconds: snap.remainingSeconds,
            expirationDate: snap.expirationDate,
            lastUsedDate: usedDate
        )
        entries[idx] = TOTPEntry(item: existing.item, snapshot: updatedSnapshot)
        if sortOrder == .recentlyUsed {
            entries = sortedEntries(entries)
        }
    }

    private func editEntry(_ entry: TOTPEntry) {
        guard let onEditLoginItem else { return }
        store.runWithRepromptIfNeeded(
            reprompt: entry.item.reprompt,
            reason: String(localized: "Confirm master password to edit this item", bundle: .module)
        ) { pw in
            let cipher = try await store.engine.cipherDetail(id: entry.item.id, repromptPassword: pw)
            onEditLoginItem(cipher, pw)
        }
    }

    private func flashInlineCopied(for id: String) {
        copyBadgeTask?.cancel()
        copyTrigger &+= 1
        copiedCipherID = id
        copyBadgeTask = Task {
            try? await Task.sleep(for: .seconds(1.5))
            guard !Task.isCancelled else { return }
            if copiedCipherID == id { copiedCipherID = nil }
        }
    }
}
