import SwiftUI
import VaultCore
import VaultPrimitives

/// Live TOTP entry pairing its `CipherSummary` with its current generated `TOTPCodeSnapshot`.
public struct TOTPEntry: Identifiable, Sendable, Equatable, Hashable {
    public var id: String { summary.id }
    public let summary: CipherSummary
    public let snapshot: TOTPCodeSnapshot

    public init(summary: CipherSummary, snapshot: TOTPCodeSnapshot) {
        self.summary = summary
        self.snapshot = snapshot
    }
}

/// Store-first live RFC 6238 TOTP authenticator codes workspace.
public struct CodesScreen: View {
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    #if !os(macOS)
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    #endif

    private let store: VaultStore
    private let accountID: String
    private let clipboardLifetime: TimeInterval?
    private let onAddCodeLogin: (() -> Void)?

    @State private var searchQuery = ""
    @State private var entries: [TOTPEntry] = []
    @State private var isLoading = false
    @State private var errorMessage: String?
    @State private var copiedCipherID: String?
    @State private var copyTrigger = 0
    @State private var selectedEntryID: String?

    public init(
        store: VaultStore,
        accountID: String,
        clipboardLifetime: TimeInterval?,
        onAddCodeLogin: (() -> Void)? = nil
    ) {
        self.store = store
        self.accountID = accountID
        self.clipboardLifetime = clipboardLifetime
        self.onAddCodeLogin = onAddCodeLogin
    }

    private var filteredEntries: [TOTPEntry] {
        let trimmed = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty else { return entries }
        return entries.filter { entry in
            entry.summary.name.lowercased().contains(trimmed)
                || (entry.summary.subtitle?.lowercased().contains(trimmed) ?? false)
                || entry.summary.domains.contains { $0.lowercased().contains(trimmed) }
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
        .task(id: "\(accountID):\(store.vaultRevision)") {
            await loadCodes(at: Date())
            if selectedEntryID == nil || !entries.contains(where: { $0.id == selectedEntryID }) {
                selectedEntryID = entries.first?.id
            }
            while !Task.isCancelled {
                let now = Date()
                let next = Self.nextBoundaryDate(for: entries, after: now)
                try? await Task.sleep(for: .seconds(max(0.05, next.timeIntervalSince(now) + 0.05)))
                guard !Task.isCancelled else { break }
                if !entries.isEmpty { await tickCodes(at: Date()) }
            }
        }
    }

    private func loadCodes(at date: Date) async {
        isLoading = true
        defer { isLoading = false }
        do {
            let byID = Dictionary(uniqueKeysWithValues: store.allSummaries.map { ($0.id, $0) })
            let snapshots = try await store.session.totpCodes(at: date)
            entries = snapshots.compactMap { snap in
                guard let summary = byID[snap.cipherID] else { return nil }
                return TOTPEntry(summary: summary, snapshot: snap)
            }
            errorMessage = nil
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }

    private func tickCodes(at date: Date) async {
        guard !entries.isEmpty else { return }
        if let snapshots = try? await store.session.totpCodes(at: date) {
            let byID = Dictionary(uniqueKeysWithValues: store.allSummaries.map { ($0.id, $0) })
            entries = snapshots.compactMap { snap in
                guard let summary = byID[snap.cipherID] else { return nil }
                return TOTPEntry(summary: summary, snapshot: snap)
            }
        }
    }

    private static func nextBoundaryDate(for entries: [TOTPEntry], after date: Date) -> Date {
        let minPeriod = entries.map(\.snapshot.period).min() ?? 30
        let period = max(1, minPeriod)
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
                TimelineView(.periodic(from: .now, by: reduceMotion ? 1.0 : 0.25)) { ctx in
                    let remaining = Self.synchronizedRemaining(for: selected.snapshot, at: ctx.date)
                    let isCopied = copiedCipherID == selected.id
                    VStack(spacing: VaultTokens.Spacing.lg) {
                        ItemTileBadge(
                            symbolName: selected.summary.type.symbolName,
                            monogram: String(selected.summary.name.prefix(2)),
                            accentColor: selected.summary.type.accentColor,
                            size: 56
                        )
                        VStack(spacing: 4) {
                            Text(selected.summary.name).font(.title2.weight(.bold))
                            if let sub = selected.summary.subtitle, !sub.isEmpty {
                                Text(sub).font(VaultTokens.Typography.subheadline).foregroundStyle(.secondary)
                            }
                        }

                        ConcentricRectangleCard {
                            VStack(spacing: VaultTokens.Spacing.md) {
                                HStack(spacing: VaultTokens.Spacing.md) {
                                    Text(OTPRingMath.formattedCode(selected.snapshot.code))
                                        .font(.system(size: 36, weight: .bold, design: .monospaced))
                                        .monospacedDigit()
                                        .foregroundStyle(OTPRingMath.isExpiring(secondsRemaining: remaining) ? .orange : .primary)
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
                                            Text(isCopied ? "Copied" : "Copy Code", bundle: .module)
                                        } icon: {
                                            Image(systemName: isCopied ? "checkmark" : "doc.on.doc")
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
                symbolName: entry.summary.type.symbolName,
                monogram: String(entry.summary.name.prefix(2)),
                accentColor: entry.summary.type.accentColor,
                size: compact ? 32 : 40
            )
            VStack(alignment: .leading, spacing: 2) {
                Text(entry.summary.name)
                    .font(VaultTokens.Typography.headline)
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                if let sub = entry.summary.subtitle, !sub.isEmpty {
                    Text(sub)
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }
            Spacer(minLength: 8)
            VStack(alignment: .trailing, spacing: 2) {
                Text(OTPRingMath.formattedCode(entry.snapshot.code))
                    .font(.system(compact ? Font.TextStyle.body : Font.TextStyle.title3, design: .monospaced).weight(.semibold))
                    .monospacedDigit()
                    .foregroundStyle(expiring ? .orange : .primary)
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
        platformBridge.copySecret(entry.snapshot.code, lifetime: clipboardLifetime)
        copiedCipherID = entry.id
        copyTrigger &+= 1
        let targetID = entry.id
        Task {
            try? await Task.sleep(for: VaultMotion.copyBadgeDuration)
            if copiedCipherID == targetID { copiedCipherID = nil }
        }
    }

    private static func synchronizedRemaining(for snapshot: TOTPCodeSnapshot, at date: Date) -> TimeInterval {
        let period = Double(max(1, snapshot.period))
        let elapsed = date.timeIntervalSince1970.truncatingRemainder(dividingBy: period)
        let norm = elapsed < 0 ? elapsed + period : elapsed
        return max(0, min(period, period - norm))
    }
}
