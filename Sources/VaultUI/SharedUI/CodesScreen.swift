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

    private var isLiveTicking: Bool {
        isActive && scenePhase == .active && !entries.isEmpty
    }

    private var nextExpirationDate: Date? {
        entries.map(\.snapshot.expirationDate).min()
    }

    private var expirationTaskID: TimeInterval? {
        guard isLiveTicking, let next = nextExpirationDate else { return nil }
        return next.timeIntervalSinceReferenceDate
    }

    private var standard30SecondEntry: TOTPEntry? {
        entries.first(where: { $0.snapshot.period == 30 })
    }

    private var displayedEntries: [TOTPEntry] {
        let tokens = VaultStore.searchTokens(from: searchQuery)
        let filtered: [TOTPEntry]
        if tokens.isEmpty {
            filtered = entries
        } else {
            filtered = entries.filter { VaultStore.matchesSearch($0.item, tokens: tokens) }
        }
        return sortedEntries(filtered)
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
                TimelineView(.animation(minimumInterval: 1.0, paused: !isLiveTicking)) { context in
                    codesWall(displayed: displayed, at: context.date)
                }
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
                    TimelineView(.animation(minimumInterval: 1.0, paused: !isLiveTicking)) { context in
                        unifiedCountdownCapsule(entry: standardEntry, at: context.date, compact: false, inToolbar: true)
                    }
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
                    TimelineView(.animation(minimumInterval: 1.0, paused: !isLiveTicking)) { context in
                        unifiedCountdownCapsule(entry: standardEntry, at: context.date, compact: false, inToolbar: true)
                    }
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
        .sensoryFeedback(.impact(weight: .light), trigger: copyTrigger)
        .task(id: store.vaultRevision) {
            guard isActive else { return }
            #if !os(macOS)
            guard scenePhase == .active else { return }
            #endif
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
        .onAppear {
            guard isActive else { return }
            #if !os(macOS)
            guard scenePhase == .active else { return }
            #endif
            let now = Date()
            if entries.isEmpty || entries.contains(where: { now >= $0.snapshot.expirationDate }) {
                Task { await loadCodes(at: now) }
            }
        }
        .onChange(of: isActive) { _, active in
            guard active else { return }
            #if !os(macOS)
            guard scenePhase == .active else { return }
            #endif
            let now = Date()
            if entries.isEmpty || entries.contains(where: { now >= $0.snapshot.expirationDate }) {
                Task { await loadCodes(at: now) }
            }
        }
        .onChange(of: scenePhase) { _, phase in
            #if os(macOS)
            if phase == .background {
                entries = []
                copiedCipherID = nil
            } else if phase == .active, isActive {
                let now = Date()
                if entries.isEmpty || entries.contains(where: { now >= $0.snapshot.expirationDate }) {
                    Task { await loadCodes(at: now) }
                }
            }
            #else
            if phase != .active {
                entries = []
                copiedCipherID = nil
            } else if isActive {
                Task { await loadCodes(at: Date()) }
            }
            #endif
        }
        .onDisappear {
            copyBadgeTask?.cancel()
            copyBadgeTask = nil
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

    // MARK: - Unified 30s Countdown Capsule (`HANDOFF.md §4`)

    @ViewBuilder
    private func unifiedCountdownCapsule(
        entry: TOTPEntry,
        at now: Date,
        compact: Bool,
        inToolbar: Bool = false
    ) -> some View {
        let remaining = liveRemaining(for: entry, at: now)
        let wholeSeconds = max(0, Int(ceil(remaining)))
        let expiring = OTPRingMath.isExpiring(secondsRemaining: remaining)

        let content = HStack(spacing: compact ? 6 : 6) {
            OTPRingCountdown(
                secondsRemaining: remaining,
                period: 30,
                size: compact ? 16 : 16,
                lineWidth: 2.0,
                showsLabel: false
            )

            Group {
                if compact {
                    Text("\(wholeSeconds)s", bundle: .module)
                        .font(.system(size: 13.5, weight: expiring ? .semibold : .medium))
                } else {
                    Text("Refreshes in \(wholeSeconds)s", bundle: .module)
                        .font(.system(size: 12.5, weight: expiring ? .semibold : .medium))
                }
            }
            .monospacedDigit()
            .foregroundStyle(expiring ? AnyShapeStyle(VaultTokens.Colors.expiring) : AnyShapeStyle(.primary))
            .fixedSize()
        }
        .padding(.leading, compact ? 8 : (inToolbar ? 6 : 9))
        .padding(.trailing, compact ? 11 : (inToolbar ? 9 : 13))
        .frame(height: compact ? 30 : (inToolbar ? 26 : 32))

        Group {
            if inToolbar {
                // System toolbar applies Liquid Glass automatically; only add subtle orange tint during <=5s.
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
    private func codesWall(displayed: [TOTPEntry], at now: Date) -> some View {
        let pinned = displayed.filter { $0.item.favorite }
        let unpinned = displayed.filter { !$0.item.favorite }
        let cardStyle: CodeCardStyle = isCompactPhone ? .compact : .regular
        let gridSpacing: CGFloat = isCompactPhone ? 10 : 14
        let horizontalPadding: CGFloat = isCompactPhone ? 16 : 28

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
            return [GridItem(.adaptive(minimum: 200, maximum: 260), spacing: gridSpacing)]
        }()

        let wallScroll = ScrollView {
            LazyVStack(alignment: .leading, spacing: 10) {
                #if !os(macOS)
                if isCompactPhone {
                    phoneSubheader(count: displayed.count, at: now)
                        .padding(.bottom, 6)
                }
                #endif

                if !pinned.isEmpty {
                    sectionHeader(Text("Pinned", bundle: .module))
                    LazyVGrid(columns: columns, spacing: gridSpacing) {
                        ForEach(pinned) { entry in
                            cardItem(entry: entry, section: .pinned, style: cardStyle, at: now)
                        }
                    }
                }

                if !unpinned.isEmpty {
                    sectionHeader(Text("All · \(unpinned.count)", bundle: .module))
                        .padding(.top, pinned.isEmpty ? 0 : (isCompactPhone ? 12 : 18))

                    LazyVGrid(columns: columns, spacing: gridSpacing) {
                        ForEach(unpinned) { entry in
                            cardItem(entry: entry, section: .all, style: cardStyle, at: now)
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
                handleMacKeyPress(keyPress, pinned: pinned, all: unpinned, at: now)
            }
        #else
        wallScroll
        #endif
    }

    #if !os(macOS)
    private func phoneSubheader(count: Int, at now: Date) -> some View {
        let trimmed = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        return HStack(alignment: .center) {
            Group {
                if trimmed.isEmpty {
                    Text("\(count) accounts", bundle: .module)
                } else {
                    Text("\(count) results", bundle: .module)
                }
            }
            .font(.system(size: 15))
            .foregroundStyle(.secondary)

            Spacer(minLength: 8)

            if let standardEntry = standard30SecondEntry {
                unifiedCountdownCapsule(entry: standardEntry, at: now, compact: true)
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
        style: CodeCardStyle,
        at now: Date
    ) -> some View {
        let remaining = liveRemaining(for: entry, at: now)
        let isExpiring = OTPRingMath.isExpiring(secondsRemaining: remaining)

        let card = CodeCardView(
            entry: entry,
            style: style,
            now: now,
            isCopied: copiedCipherID == entry.id,
            showWebsiteIcons: store.policy.showWebsiteIcons,
            onCopyPrimary: {
                // During the final 5 seconds of a time step, copy the upcoming code so the user
                // does not paste an already-expired token. Most RFC 6238 servers accept ±1 step;
                // strict current-step-only servers may require waiting for the step rollover.
                copyEntry(entry, preferNext: isExpiring)
            },
            onCopyCurrent: {
                copyEntry(entry, preferNext: false)
            },
            onCopyNext: {
                copyEntry(entry, preferNext: true)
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
        // Matches GridItem(.adaptive(minimum: 200, maximum: 260), spacing: 14)
        return max(1, Int((macGridWidth + 14) / (200 + 14)))
    }

    private func handleMacKeyPress(
        _ keyPress: KeyPress,
        pinned: [TOTPEntry],
        all: [TOTPEntry],
        at now: Date
    ) -> KeyPress.Result {
        let ordered: [(focus: CardFocusID, entry: TOTPEntry)] =
            pinned.map { (CardFocusID(section: .pinned, cipherID: $0.id), $0) }
            + all.map { (CardFocusID(section: .all, cipherID: $0.id), $0) }
        guard !ordered.isEmpty else { return .ignored }

        if keyPress.modifiers == .command, keyPress.characters.lowercased() == "c" {
            if let active = focusedCard, let match = ordered.first(where: { $0.focus == active }) {
                let isExpiring = OTPRingMath.isExpiring(secondsRemaining: liveRemaining(for: match.entry, at: now))
                copyEntry(match.entry, preferNext: isExpiring)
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

    private func liveRemaining(for entry: TOTPEntry, at now: Date) -> TimeInterval {
        let period = Double(max(1, entry.snapshot.period))
        let rem = entry.snapshot.expirationDate.timeIntervalSince(now)
        if rem > 0 && rem <= period { return rem }
        let elapsed = now.timeIntervalSince1970.truncatingRemainder(dividingBy: period)
        return max(0.01, period - (elapsed >= 0 ? elapsed : elapsed + period))
    }

    private func loadCodes(at date: Date) async {
        isLoading = true
        defer { isLoading = false }
        errorMessage = nil
        do {
            let snapshots = try await store.engine.totpCodes(at: date)
            entries = snapshots.compactMap { snap in
                guard let item = store.item(for: snap.cipherID) else { return nil }
                return TOTPEntry(item: item, snapshot: snap)
            }
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }

    private func copyEntry(_ entry: TOTPEntry, preferNext: Bool) {
        if entry.snapshot.reprompt == 0 {
            let value = preferNext ? (entry.snapshot.nextCode ?? entry.snapshot.code) : entry.snapshot.code
            guard let code = value else { return }
            store.copyPlaintext(
                code,
                label: String(localized: "Verification Code", bundle: .module),
                cipherID: entry.item.id,
                isSensitive: true,
                showToast: false
            )
            flashInlineCopied(for: entry.id)
            return
        }
        store.runWithRepromptIfNeeded(
            reprompt: entry.snapshot.reprompt,
            reason: String(localized: "Confirm master password to copy verification code", bundle: .module)
        ) { pw in
            guard let snap = try await store.engine.totpCode(cipherID: entry.item.id, repromptPassword: pw),
                  let code = (preferNext ? (snap.nextCode ?? snap.code) : snap.code) else { return }
            store.copyPlaintext(
                code,
                label: String(localized: "Verification Code", bundle: .module),
                cipherID: entry.item.id,
                isSensitive: true,
                showToast: false
            )
            flashInlineCopied(for: entry.id)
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
