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

/// Store-first live RFC 6238 TOTP authenticator codes workspace.
///
/// Enforces master-password reprompt for `reprompt != 0` items (never displays or copies
/// plaintext codes without verification) and clears live codes on backgrounding.
public struct CodesScreen: View {
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.scenePhase) private var scenePhase
    #if !os(macOS)
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    #endif

    private let store: VaultStore
    private let onAddCodeLogin: (() -> Void)?

    @State private var searchQuery = ""
    @State private var entries: [TOTPEntry] = []
    @State private var isLoading = false
    @State private var errorMessage: String?
    @State private var copiedCipherID: String?
    @State private var copyTrigger = 0
    @State private var selectedEntryID: String?

    public init(store: VaultStore, onAddCodeLogin: (() -> Void)? = nil) {
        self.store = store
        self.onAddCodeLogin = onAddCodeLogin
    }

    private var filteredEntries: [TOTPEntry] {
        let trimmed = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty else { return entries }
        return entries.filter { entry in
            entry.item.searchTerms.contains { $0.contains(trimmed) }
        }
    }

    public var body: some View {
        let displayed = filteredEntries

        Group {
            if isLoading && entries.isEmpty {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let error = errorMessage, displayed.isEmpty {
                ErrorBannerView(message: error) { Task { await loadCodes(at: Date()) } }
                    .frame(maxWidth: 440)
                    .padding(VaultTokens.Spacing.lg)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if displayed.isEmpty {
                ContentUnavailableView {
                    Label { Text("No Verification Codes", bundle: .module) } icon: { Image(systemName: "clock.badge.checkmark") }
                } description: {
                    Text("Add an authenticator key to any Login item to see live 6-digit codes here.", bundle: .module)
                } actions: {
                    if let onAddCodeLogin {
                        Button(action: onAddCodeLogin) {
                            Text("New Login with Code", bundle: .module)
                        }
                        .buttonStyle(.borderedProminent)
                    }
                }
            } else {
                #if os(macOS)
                macLayout(entries: displayed)
                #else
                if horizontalSizeClass == .regular {
                    regularGrid(entries: displayed)
                } else {
                    compactList(entries: displayed)
                }
                #endif
            }
        }
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
        #if os(macOS)
        .searchable(text: $searchQuery, prompt: Text("Search verification codes", bundle: .module))
        #endif
        .navigationTitle(Text("Codes", bundle: .module))
        .toolbar {
            if let onAddCodeLogin {
                ToolbarItem(placement: .primaryAction) {
                    Button(action: onAddCodeLogin) {
                        Label { Text("New Login with Code", bundle: .module) } icon: { Image(systemName: "plus") }
                    }
                }
            }
        }
        .vaultHaptic(.lightImpact, trigger: copyTrigger)
        .onChange(of: scenePhase) { _, phase in
            if phase != .active {
                entries = []
            } else {
                Task { await loadCodes(at: Date()) }
            }
        }
        .task(id: "\(store.contentGeneration):\(store.vaultRevision)") {
            await loadCodes(at: Date())
            if selectedEntryID == nil || !entries.contains(where: { $0.id == selectedEntryID }) {
                selectedEntryID = entries.first?.id
            }
            while !Task.isCancelled {
                let now = Date()
                let next = Self.nextBoundaryDate(for: entries, after: now)
                try? await Task.sleep(for: .seconds(max(0.05, next.timeIntervalSince(now) + 0.05)))
                guard !Task.isCancelled else { break }
                if scenePhase == .active && !entries.isEmpty {
                    await tickCodes(at: Date())
                }
            }
        }
    }

    private func loadCodes(at date: Date) async {
        isLoading = true
        defer { isLoading = false }
        do {
            let byID = Dictionary(uniqueKeysWithValues: store.allItems.map { ($0.id, $0) })
            let snapshots = try await store.engine.totpCodes(at: date)
            entries = snapshots.compactMap { snap in
                guard let item = byID[snap.cipherID] else { return nil }
                return TOTPEntry(item: item, snapshot: snap)
            }
            errorMessage = nil
        } catch {
            errorMessage = VaultFeedbackFormatter.message(for: error)
        }
    }

    private func tickCodes(at date: Date) async {
        guard !entries.isEmpty else { return }
        if let snapshots = try? await store.engine.totpCodes(at: date) {
            let byID = Dictionary(uniqueKeysWithValues: store.allItems.map { ($0.id, $0) })
            entries = snapshots.compactMap { snap in
                guard let item = byID[snap.cipherID] else { return nil }
                return TOTPEntry(item: item, snapshot: snap)
            }
        }
    }

    private static func nextBoundaryDate(for entries: [TOTPEntry], after date: Date) -> Date {
        let period = max(1, entries.map(\.snapshot.period).min() ?? 30)
        let epoch = Int(date.timeIntervalSince1970)
        let nextEpoch = ((epoch / period) + 1) * period
        return Date(timeIntervalSince1970: TimeInterval(nextEpoch))
    }

    #if os(macOS)
    private func macLayout(entries: [TOTPEntry]) -> some View {
        let selected = entries.first(where: { $0.id == selectedEntryID }) ?? entries.first
        return TimelineView(.periodic(from: .now, by: reduceMotion ? 1.0 : 0.5)) { ctx in
            HStack(spacing: 0) {
                List(entries, selection: $selectedEntryID) { entry in
                    codeRow(entry: entry, compact: true, now: ctx.date)
                        .tag(entry.id)
                }
                .listStyle(.inset)
                .frame(minWidth: 260, idealWidth: 310, maxWidth: 360)

                Divider()

                if let selected {
                    let remaining = Self.synchronizedRemaining(for: selected.snapshot, at: ctx.date)
                    let isCopied = copiedCipherID == selected.id
                    VStack(spacing: VaultTokens.Spacing.lg) {
                        ItemTileBadge(
                            symbolName: selected.item.type.symbolName,
                            monogram: String(selected.item.name.prefix(2)),
                            accentColor: selected.item.type.accentColor,
                            size: 56
                        )
                        VStack(spacing: 4) {
                            Text(selected.item.name).font(.title2.weight(.bold))
                            if let sub = selected.item.subtitle, !sub.isEmpty {
                                Text(sub).font(VaultTokens.Typography.subheadline).foregroundStyle(.secondary)
                            }
                        }

                        ConcentricRectangleCard {
                            VStack(spacing: VaultTokens.Spacing.md) {
                                HStack(spacing: VaultTokens.Spacing.md) {
                                    if let code = selected.snapshot.code {
                                        Text(OTPRingMath.formattedCode(code))
                                            .font(.system(size: 36, weight: .bold, design: .monospaced))
                                            .monospacedDigit()
                                            .privacySensitive()
                                            .foregroundStyle(OTPRingMath.isExpiring(secondsRemaining: remaining) ? .orange : .primary)
                                    } else {
                                        Label("••• •••", systemImage: "lock.fill")
                                            .font(.system(size: 30, weight: .bold, design: .monospaced))
                                            .foregroundStyle(.secondary)
                                    }
                                    OTPRingCountdown(secondsRemaining: remaining, period: TimeInterval(selected.snapshot.period), size: 32)
                                }
                                OTPCountdownBar(secondsRemaining: remaining, period: TimeInterval(selected.snapshot.period))
                                HStack {
                                    Text("\(Int(ceil(remaining)))s", bundle: .module)
                                        .font(VaultTokens.Typography.caption)
                                        .foregroundStyle(OTPRingMath.isExpiring(secondsRemaining: remaining) ? .orange : .secondary)
                                        .monospacedDigit()
                                    Spacer()
                                    Button { copy(selected) } label: {
                                        Label {
                                            Text(isCopied ? "Copied" : (selected.snapshot.code == nil ? "Verify & Copy" : "Copy Code"), bundle: .module)
                                        } icon: {
                                            Image(systemName: isCopied ? "checkmark" : (selected.snapshot.code == nil ? "lock.fill" : "doc.on.doc"))
                                        }
                                    }
                                    .buttonStyle(.borderedProminent)
                                }
                            }
                        }
                        .frame(maxWidth: 380)
                    }
                    .padding(VaultTokens.Spacing.xl)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
        }
    }
    #else
    private func compactList(entries: [TOTPEntry]) -> some View {
        TimelineView(.periodic(from: .now, by: reduceMotion ? 1.0 : 0.5)) { ctx in
            List(entries) { entry in
                Button { copy(entry) } label: {
                    codeRow(entry: entry, compact: false, now: ctx.date)
                }
                .buttonStyle(.plain)
            }
            .listStyle(.insetGrouped)
        }
    }

    private func regularGrid(entries: [TOTPEntry]) -> some View {
        TimelineView(.periodic(from: .now, by: reduceMotion ? 1.0 : 0.5)) { ctx in
            ScrollView {
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 260, maximum: 340), spacing: VaultTokens.Spacing.md)], spacing: VaultTokens.Spacing.md) {
                    ForEach(entries) { entry in
                        Button { copy(entry) } label: {
                            ConcentricRectangleCard {
                                codeRow(entry: entry, compact: false, now: ctx.date)
                            }
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(VaultTokens.Spacing.lg)
            }
        }
    }
    #endif

    private func codeRow(entry: TOTPEntry, compact: Bool, now: Date) -> some View {
        let remaining = Self.synchronizedRemaining(for: entry.snapshot, at: now)
        let expiring = OTPRingMath.isExpiring(secondsRemaining: remaining)
        let isCopied = copiedCipherID == entry.id

        return HStack(spacing: VaultTokens.Spacing.md) {
            ItemTileBadge(
                symbolName: entry.item.type.symbolName,
                monogram: String(entry.item.name.prefix(2)),
                accentColor: entry.item.type.accentColor,
                size: compact ? 32 : 40
            )
            VStack(alignment: .leading, spacing: 2) {
                Text(entry.item.name)
                    .font(VaultTokens.Typography.headline)
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                if let sub = entry.item.subtitle, !sub.isEmpty {
                    Text(sub)
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }
            Spacer(minLength: 8)
            VStack(alignment: .trailing, spacing: 2) {
                if let code = entry.snapshot.code {
                    Text(OTPRingMath.formattedCode(code))
                        .font(.system(compact ? Font.TextStyle.body : Font.TextStyle.title3, design: .monospaced).weight(.semibold))
                        .monospacedDigit()
                        .privacySensitive()
                        .foregroundStyle(expiring ? .orange : .primary)
                } else {
                    Label("••• •••", systemImage: "lock.fill")
                        .font(.system(compact ? Font.TextStyle.body : Font.TextStyle.title3, design: .monospaced).weight(.semibold))
                        .foregroundStyle(.secondary)
                }
                if isCopied {
                    Text("Copied", bundle: .module)
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(VaultTokens.Colors.strong)
                }
            }
            OTPRingCountdown(
                secondsRemaining: remaining,
                period: TimeInterval(entry.snapshot.period),
                size: compact ? 22 : 28
            )
        }
        .contentShape(Rectangle())
    }

    private func copy(_ entry: TOTPEntry) {
        if let code = entry.snapshot.code, entry.item.reprompt == 0 {
            store.copyPlaintext(
                code,
                label: String(localized: "Verification Code"),
                cipherID: entry.item.id,
                isSensitive: true,
                platform: platformBridge
            )
            copiedCipherID = entry.id
            copyTrigger &+= 1
            let targetID = entry.id
            Task {
                try? await Task.sleep(for: VaultMotion.copyBadgeDuration)
                if copiedCipherID == targetID { copiedCipherID = nil }
            }
        } else {
            // Enforces master-password reprompt via the single unified VaultStore pipeline!
            store.copyTOTP(for: entry.item, platform: platformBridge)
        }
    }

    private static func synchronizedRemaining(for snapshot: TOTPCodeSnapshot, at date: Date) -> TimeInterval {
        let period = Double(max(1, snapshot.period))
        let elapsed = date.timeIntervalSince1970.truncatingRemainder(dividingBy: period)
        let norm = elapsed < 0 ? elapsed + period : elapsed
        return max(0, min(period, period - norm))
    }
}
