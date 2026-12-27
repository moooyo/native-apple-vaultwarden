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

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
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
    @State private var copiedCodeWasNext = false
    @State private var hasPendingRecentlyUsedSort = false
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
        isActive && isSceneVisible && store.isForegroundReady && !entries.isEmpty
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
                .frame(maxWidth: .infinity, maxHeight: .infinity)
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
                : (displayed.count == 1
                    ? Text("1 result", bundle: .module)
                    : Text("\(displayed.count) results", bundle: .module))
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
                    unifiedCountdownRing(entry: standardEntry, inToolbar: true)
                }
                .sharedBackgroundVisibility(.hidden)
                ToolbarSpacer(.fixed, placement: .primaryAction)
            }
            ToolbarItem(placement: .primaryAction) {
                sortMenuButton
            }
            if let onAddCodeLogin {
                ToolbarItem(placement: .primaryAction) {
                    addCodeButton(action: onAddCodeLogin)
                }
            }
            #else
            if !isCompactPhone, let standardEntry = standard30SecondEntry {
                ToolbarItem(placement: .topBarTrailing) {
                    unifiedCountdownRing(entry: standardEntry, inToolbar: true)
                }
                .sharedBackgroundVisibility(.hidden)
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
            hasPendingRecentlyUsedSort = false
            entries = sortedEntries(entries)
        }
        .sensoryFeedback(.impact(weight: .light), trigger: copyTrigger)
        .task(id: store.vaultRevision) {
            guard isActive, isSceneVisible, store.isForegroundReady else { return }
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
            guard isActive, isSceneVisible, store.isForegroundReady else { return }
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
            guard isSceneVisible, store.isForegroundReady else { return }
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
            } else if isActive, store.isForegroundReady {
                let now = Date()
                if needsReload(at: now) {
                    Task { await loadCodes(at: now) }
                }
            }
        }
        .onChange(of: store.isForegroundReady) { _, ready in
            guard ready, isActive, isSceneVisible else { return }
            let now = Date()
            if needsReload(at: now) {
                Task { await loadCodes(at: now) }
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

    // MARK: - Unified 30s Countdown Ring

    @ViewBuilder
    private func unifiedCountdownRing(
        entry: TOTPEntry,
        inToolbar: Bool = false
    ) -> some View {
        if isLiveTicking {
            TimelineView(.periodic(from: TOTPRemainingTime.wholeSecondAnchor(), by: 1.0)) { context in
                unifiedCountdownRingContent(entry: entry, at: context.date, inToolbar: inToolbar)
            }
        } else {
            unifiedCountdownRingContent(entry: entry, at: Date(), inToolbar: inToolbar)
        }
    }

    @ViewBuilder
    private func unifiedCountdownRingContent(
        entry: TOTPEntry,
        at now: Date,
        inToolbar: Bool
    ) -> some View {
        let remaining = TOTPRemainingTime.secondsRemaining(for: entry.snapshot, at: now)
        let wholeSeconds = TOTPRemainingTime.wholeSecondsRemaining(for: entry.snapshot, at: now)

        #if os(macOS)
        let ringSize: CGFloat = 26
        let ringLineWidth: CGFloat = 2.0
        #else
        let ringSize: CGFloat = inToolbar ? 26 : 28
        let ringLineWidth: CGFloat = inToolbar ? 2.0 : 2.2
        #endif

        OTPRingCountdown(
            secondsRemaining: remaining,
            period: 30,
            size: ringSize,
            lineWidth: ringLineWidth,
            showsLabel: true,
            primaryLabelColor: true,
            scalesWithDynamicType: !inToolbar
        )
        .frame(width: inToolbar ? ringSize + 4 : nil, height: inToolbar ? ringSize + 4 : nil)
        #if os(macOS)
        .help(Text("All 30-second codes refresh in \(wholeSeconds) seconds", bundle: .module))
        #endif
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
                } else if count == 1 {
                    Text("1 result", bundle: .module)
                } else {
                    Text("\(count) results", bundle: .module)
                }
            }
            .font(.system(size: 14))
            .foregroundStyle(.secondary)

            Spacer(minLength: 8)

            if let standardEntry = standard30SecondEntry {
                unifiedCountdownRing(entry: standardEntry)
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
        let focusID = CardFocusID(section: section, cipherID: entry.id)
        #if os(macOS)
        let isFocused = focusedCard == focusID
        #else
        let isFocused = false
        #endif
        let card = CodeCardView(
            entry: entry,
            style: style,
            now: nil,
            isExpiring: expiringCipherIDs.contains(entry.id),
            isLiveTicking: isLiveTicking,
            isCopied: copiedCipherID == entry.id,
            copiedNext: copiedCipherID == entry.id && copiedCodeWasNext,
            isFocused: isFocused,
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
            .focusable()
            .focused($focusedCard, equals: focusID)
            .focusEffectDisabled()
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

        if keyPress.modifiers.isEmpty && (keyPress.key == .return || keyPress.key == .space) {
            if let active = focusedCard, let match = ordered.first(where: { $0.focus == active }) {
                copyEntry(match.entry, mode: .primary)
                return .handled
            }
            return .ignored
        }

        switch keyPress.key {
        case .leftArrow, .rightArrow:
            let step = keyPress.key == .leftArrow ? -1 : 1
            if let current = focusedCard, let idx = ordered.firstIndex(where: { $0.focus == current }) {
                let nextIdx = min(max(idx + step, 0), ordered.count - 1)
                focusedCard = ordered[nextIdx].focus
            } else {
                focusedCard = ordered.first?.focus
            }
            return .handled

        case .upArrow, .downArrow:
            let cols = max(1, macEstimatedColumnCount)
            var rows: [[CardFocusID]] = []
            if !pinned.isEmpty {
                let pinnedIDs = pinned.map { CardFocusID(section: .pinned, cipherID: $0.id) }
                for start in stride(from: 0, to: pinnedIDs.count, by: cols) {
                    rows.append(Array(pinnedIDs[start..<min(start + cols, pinnedIDs.count)]))
                }
            }
            if !all.isEmpty {
                let allIDs = all.map { CardFocusID(section: .all, cipherID: $0.id) }
                for start in stride(from: 0, to: allIDs.count, by: cols) {
                    rows.append(Array(allIDs[start..<min(start + cols, allIDs.count)]))
                }
            }
            guard let current = focusedCard else {
                focusedCard = ordered.first?.focus
                return .handled
            }
            var currentPos: (row: Int, col: Int)?
            for (r, row) in rows.enumerated() {
                if let c = row.firstIndex(of: current) {
                    currentPos = (r, c)
                    break
                }
            }
            guard let pos = currentPos else {
                focusedCard = ordered.first?.focus
                return .handled
            }
            let targetRowIndex = keyPress.key == .upArrow ? pos.row - 1 : pos.row + 1
            if rows.indices.contains(targetRowIndex) {
                let targetRow = rows[targetRowIndex]
                focusedCard = targetRow[min(pos.col, targetRow.count - 1)]
            }
            return .handled

        default:
            return .ignored
        }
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
        copiedCodeWasNext = false
        hasPendingRecentlyUsedSort = false
    }

    private func computeExpiringCipherIDs(at now: Date) -> Set<String> {
        Set(entries.compactMap { entry in
            guard entry.snapshot.reprompt == 0 else { return nil }
            let remaining = TOTPRemainingTime.secondsRemaining(for: entry.snapshot, at: now)
            return OTPRingMath.isExpiring(secondsRemaining: remaining) ? entry.id : nil
        })
    }

    private func loadCodes(at date: Date) async {
        guard store.isForegroundReady else { return }
        let targetRevision = store.vaultRevision
        isLoading = true
        defer { isLoading = false }
        errorMessage = nil
        do {
            let snapshots = try await store.engine.totpCodes(at: date)
            guard !Task.isCancelled, isActive, isSceneVisible, store.isForegroundReady else { return }
            let loaded = sortedEntries(snapshots.compactMap { snap in
                guard let item = store.item(for: snap.cipherID) else { return nil }
                return TOTPEntry(item: item, snapshot: snap)
            })
            hasPendingRecentlyUsedSort = false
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
            let didUseNext = preferNext && entry.snapshot.nextCode != nil
            let value = didUseNext ? entry.snapshot.nextCode : entry.snapshot.code
            guard let code = value else { return }
            let label = didUseNext
                ? String(localized: "Next Verification Code", bundle: .module)
                : String(localized: "Verification Code", bundle: .module)
            store.copyPlaintext(
                code,
                label: label,
                cipherID: entry.item.id,
                isSensitive: true,
                showToast: false
            )
            markEntryUsed(id: entry.id, at: now)
            flashInlineCopied(for: entry.id, copiedNext: didUseNext)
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
            let didUseNext = preferNext && snap.nextCode != nil
            guard let code = (didUseNext ? snap.nextCode : snap.code) else { return }
            let label = didUseNext
                ? String(localized: "Next Verification Code", bundle: .module)
                : String(localized: "Verification Code", bundle: .module)
            store.copyPlaintext(
                code,
                label: label,
                cipherID: entry.item.id,
                isSensitive: true,
                showToast: false
            )
            markEntryUsed(id: entry.id, at: now)
            flashInlineCopied(for: entry.id, copiedNext: didUseNext)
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
            hasPendingRecentlyUsedSort = true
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

    private func flashInlineCopied(for id: String, copiedNext: Bool) {
        copyBadgeTask?.cancel()
        copyTrigger &+= 1
        copiedCipherID = id
        copiedCodeWasNext = copiedNext
        copyBadgeTask = Task {
            try? await Task.sleep(for: VaultMotion.copyBadgeDuration)
            guard !Task.isCancelled else { return }
            if copiedCipherID == id {
                copiedCipherID = nil
                copiedCodeWasNext = false
            }
            if hasPendingRecentlyUsedSort, sortOrder == .recentlyUsed {
                hasPendingRecentlyUsedSort = false
                withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion)) {
                    entries = sortedEntries(entries)
                }
            }
        }
    }
}
