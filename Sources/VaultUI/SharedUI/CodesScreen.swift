import SwiftUI
import VaultCore
import VaultPrimitives

/// Live RFC 6238 TOTP authenticator codes workspace.
public struct CodesScreen: View {
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    #if !os(macOS)
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    #endif

    private let viewModel: CodesViewModel
    private let accountID: String
    private let clipboardLifetime: TimeInterval?
    private let onAddCodeLogin: (() -> Void)?

    @State private var copiedCipherID: String?
    @State private var copyTrigger = 0
    @State private var selectedEntryID: String?

    public init(
        viewModel: CodesViewModel,
        accountID: String,
        clipboardLifetime: TimeInterval?,
        onAddCodeLogin: (() -> Void)? = nil
    ) {
        self.viewModel = viewModel
        self.accountID = accountID
        self.clipboardLifetime = clipboardLifetime
        self.onAddCodeLogin = onAddCodeLogin
    }

    public var body: some View {
        @Bindable var viewModel = viewModel
        let entries = viewModel.filteredEntries

        Group {
            if viewModel.isLoading && viewModel.entries.isEmpty {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let error = viewModel.errorMessage, entries.isEmpty {
                ErrorBannerView(message: error) { Task { await viewModel.load(at: Date()) } }
                    .frame(maxWidth: 440)
                    .padding(VaultTokens.Spacing.lg)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if entries.isEmpty {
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
                macLayout(entries: entries)
                #else
                if horizontalSizeClass == .regular {
                    regularGrid(entries: entries)
                } else {
                    compactList(entries: entries)
                }
                #endif
            }
        }
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
        #if os(macOS)
        .searchable(text: $viewModel.searchQuery, prompt: Text("Search verification codes", bundle: .module))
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
        .task(id: accountID) {
            await viewModel.load(at: Date())
            if selectedEntryID == nil { selectedEntryID = viewModel.entries.first?.id }
            while !Task.isCancelled {
                let now = Date()
                let next = viewModel.nextBoundaryDate(after: now)
                try? await Task.sleep(for: .seconds(max(0.05, next.timeIntervalSince(now) + 0.05)))
                guard !Task.isCancelled else { break }
                if !viewModel.entries.isEmpty { await viewModel.tick(at: Date()) }
            }
        }
    }

    #if os(macOS)
    private func macLayout(entries: [TOTPEntry]) -> some View {
        let selected = entries.first(where: { $0.id == selectedEntryID }) ?? entries.first
        return HStack(spacing: 0) {
            List(entries, selection: $selectedEntryID) { entry in
                codeRow(entry: entry, compact: true)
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
    #else
    private func compactList(entries: [TOTPEntry]) -> some View {
        List(entries) { entry in
            Button { copy(entry) } label: {
                codeRow(entry: entry, compact: false)
            }
            .buttonStyle(.plain)
        }
        .listStyle(.insetGrouped)
    }

    private func regularGrid(entries: [TOTPEntry]) -> some View {
        ScrollView {
            LazyVGrid(columns: [GridItem(.adaptive(minimum: 260, maximum: 340), spacing: VaultTokens.Spacing.md)], spacing: VaultTokens.Spacing.md) {
                ForEach(entries) { entry in
                    Button { copy(entry) } label: {
                        ConcentricRectangleCard {
                            codeRow(entry: entry, compact: false)
                        }
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(VaultTokens.Spacing.lg)
        }
    }
    #endif

    private func codeRow(entry: TOTPEntry, compact: Bool) -> some View {
        TimelineView(.periodic(from: .now, by: reduceMotion ? 1.0 : 0.5)) { ctx in
            let remaining = Self.synchronizedRemaining(for: entry.snapshot, at: ctx.date)
            let expiring = OTPRingMath.isExpiring(secondsRemaining: remaining)
            let isCopied = copiedCipherID == entry.id

            HStack(spacing: VaultTokens.Spacing.md) {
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
