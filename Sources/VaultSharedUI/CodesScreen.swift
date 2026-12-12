import SwiftUI
import VaultCoreAPI
import VaultDesignSystem
import VaultProtocol
import VaultViewModels

/// Live authenticator verification codes screen aligned with the 2026-12-09 handoff (§5.8, §6.4, §7.6):
/// - All 30-second codes refresh synchronously on the RFC 6238 clock boundary.
/// - Alphabetically sorted; last 5 seconds turn orange alongside explicit remaining seconds.
/// - iPhone: clean grouped list with circular `OTPRingCountdown`, tap row to copy.
/// - iPad: adaptive card grid.
/// - macOS: searchable list + large selected code inspector.
public struct CodesScreen: View {
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.openURL) private var openURL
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
    @State private var copiedDetailCode = false
    @State private var detailCopyTrigger = 0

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

        TimelineView(.periodic(from: Date(timeIntervalSince1970: 0), by: 1)) { context in
            let tickSecond = Int(context.date.timeIntervalSince1970)
            let entries = viewModel.filteredEntries

            Group {
                if viewModel.isLoading && viewModel.entries.isEmpty {
                    ProgressView()
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else if entries.isEmpty {
                    emptyStateView
                } else {
                    #if os(macOS)
                    macCodesWorkspace(entries: entries, at: context.date)
                    #else
                    if horizontalSizeClass == .compact {
                        compactPhoneList(entries: entries, at: context.date)
                    } else {
                        regularGrid(entries: entries, at: context.date)
                    }
                    #endif
                }
            }
            .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
            #if os(macOS)
            .searchable(
                text: $viewModel.searchQuery,
                prompt: Text("Search verification codes", bundle: .module)
            )
            #endif
            .navigationTitle(Text("Codes", bundle: .module))
            .toolbar {
                if let onAddCodeLogin {
                    ToolbarItem(placement: .primaryAction) {
                        Button(action: onAddCodeLogin) {
                            Label {
                                Text("New Login with Code", bundle: .module)
                            } icon: {
                                Image(systemName: "plus")
                            }
                        }
                        .accessibilityLabel(Text("New Login with Code", bundle: .module))
                    }
                }
            }
            .vaultHaptic(.lightImpact, trigger: copyTrigger)
            .task(id: accountID) {
                await viewModel.load(accountID: accountID, at: Date())
                if selectedEntryID == nil {
                    selectedEntryID = viewModel.entries.first?.id
                }
            }
            .task(id: tickSecond) {
                guard !viewModel.entries.isEmpty else { return }
                await viewModel.tick(accountID: accountID, at: context.date)
            }
        }
    }

    // MARK: - Clock-Synchronized Remaining Seconds

    private func synchronizedRemaining(for snapshot: TOTPCodeSnapshot, at date: Date) -> TimeInterval {
        let period = max(1, snapshot.period)
        let elapsed = date.timeIntervalSince1970.truncatingRemainder(dividingBy: Double(period))
        let remaining = Double(period) - elapsed
        return max(0, min(Double(period), remaining))
    }

    // MARK: - iPhone List (§5.8)

    #if !os(macOS)
    private func compactPhoneList(entries: [TOTPEntry], at date: Date) -> some View {
        List {
            if let error = viewModel.errorMessage {
                Section {
                    ErrorBannerView(message: error) {
                        Task { await viewModel.load(accountID: accountID, at: date) }
                    }
                }
            }

            Section {
                ForEach(entries) { entry in
                    let remaining = synchronizedRemaining(for: entry.snapshot, at: date)
                    let expiring = OTPRingMath.isExpiring(secondsRemaining: remaining)
                    let formatted = OTPRingMath.formattedCode(entry.snapshot.code)
                    let wholeSeconds = max(0, Int(ceil(remaining)))

                    Button {
                        copyCode(entry)
                    } label: {
                        let isAccessibility = dynamicTypeSize.isAccessibilitySize
                        let codeCluster = HStack(spacing: 8) {
                            if copiedCipherID == entry.id {
                                InlineCopyBadge(
                                    isPresented: Binding(
                                        get: { copiedCipherID == entry.id },
                                        set: { presented in
                                            if !presented && copiedCipherID == entry.id {
                                                copiedCipherID = nil
                                            }
                                        }
                                    ),
                                    trigger: copyTrigger
                                )
                            } else {
                                Text(formatted)
                                    .font(VaultTokens.Typography.monospacedCode)
                                    .monospacedDigit()
                                    .lineLimit(1)
                                    .minimumScaleFactor(0.7)
                                    .foregroundStyle(expiring ? VaultTokens.Colors.expiring : .primary)
                                    .environment(\.layoutDirection, .leftToRight)
                                    .privacySensitive()
                            }

                            OTPRingCountdown(
                                secondsRemaining: remaining,
                                period: TimeInterval(entry.snapshot.period),
                                size: 26
                            )
                        }

                        Group {
                            if isAccessibility {
                                VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                                    HStack(alignment: .center, spacing: VaultTokens.Spacing.sm) {
                                        ItemTileBadge(
                                            symbolName: entry.summary.type.symbolName,
                                            monogram: entry.summary.name,
                                            accentColor: entry.summary.type.accentColor,
                                            size: 32
                                        )
                                        Text(entry.summary.name)
                                            .font(VaultTokens.Typography.headline)
                                            .foregroundStyle(.primary)
                                            .lineLimit(3)
                                            .fixedSize(horizontal: false, vertical: true)
                                    }
                                    if let subtitle = entry.summary.subtitle, !subtitle.isEmpty {
                                        Text(subtitle)
                                            .font(VaultTokens.Typography.caption)
                                            .foregroundStyle(.secondary)
                                            .lineLimit(3)
                                            .fixedSize(horizontal: false, vertical: true)
                                    }
                                    codeCluster
                                }
                            } else {
                                HStack(spacing: VaultTokens.Spacing.md) {
                                    ItemTileBadge(
                                        symbolName: entry.summary.type.symbolName,
                                        monogram: entry.summary.name,
                                        accentColor: entry.summary.type.accentColor,
                                        size: 36
                                    )

                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(entry.summary.name)
                                            .font(VaultTokens.Typography.headline)
                                            .foregroundStyle(.primary)
                                            .lineLimit(1)

                                        if let subtitle = entry.summary.subtitle, !subtitle.isEmpty {
                                            Text(subtitle)
                                                .font(VaultTokens.Typography.caption)
                                                .foregroundStyle(.secondary)
                                                .lineLimit(1)
                                        }
                                    }

                                    Spacer(minLength: VaultTokens.Spacing.sm)

                                    codeCluster
                                }
                            }
                        }
                        .padding(.vertical, 4)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(
                        entry.summary.subtitle.flatMap { $0.isEmpty ? nil : Text("\(entry.summary.name), \($0)") }
                            ?? Text(entry.summary.name)
                    )
                    .accessibilityValue(
                        Text("\(formatted), \(wholeSeconds)s", bundle: .module)
                    )
                    .accessibilityHint(Text("Tap to copy", bundle: .module))
                }
            }
        }
        .listStyle(.insetGrouped)
    }
    #endif

    // MARK: - iPad Adaptive Card Grid (§6.4)

    private func regularGrid(entries: [TOTPEntry], at date: Date) -> some View {
        let columns: [GridItem] = dynamicTypeSize.isAccessibilitySize
            ? [GridItem(.flexible())]
            : [GridItem(.adaptive(minimum: 280), spacing: VaultTokens.Spacing.md)]

        return ScrollView {
            VStack(spacing: VaultTokens.Spacing.md) {
                if let error = viewModel.errorMessage {
                    ErrorBannerView(message: error) {
                        Task { await viewModel.load(accountID: accountID, at: date) }
                    }
                }

                LazyVGrid(
                    columns: columns,
                    spacing: VaultTokens.Spacing.md
                ) {
                    ForEach(entries) { entry in
                        codeCard(for: entry, at: date)
                    }
                }
            }
            .padding(VaultTokens.Spacing.lg)
        }
    }

    // MARK: - macOS List + Large Selected Code Inspector (§7.6)

    #if os(macOS)
    private func macCodesWorkspace(entries: [TOTPEntry], at date: Date) -> some View {
        let activeEntry = entries.first(where: { $0.id == selectedEntryID }) ?? entries.first

        return HStack(spacing: 0) {
            List(selection: $selectedEntryID) {
                ForEach(entries) { entry in
                    let remaining = synchronizedRemaining(for: entry.snapshot, at: date)
                    let expiring = OTPRingMath.isExpiring(secondsRemaining: remaining)
                    let formatted = OTPRingMath.formattedCode(entry.snapshot.code)
                    let wholeSeconds = max(0, Int(ceil(remaining)))

                    HStack(spacing: 10) {
                        ItemTileBadge(
                            symbolName: entry.summary.type.symbolName,
                            monogram: entry.summary.name,
                            accentColor: entry.summary.type.accentColor,
                            size: 30
                        )

                        VStack(alignment: .leading, spacing: 2) {
                            Text(entry.summary.name)
                                .font(.system(size: 13, weight: .semibold))
                                .lineLimit(1)
                            if let subtitle = entry.summary.subtitle, !subtitle.isEmpty {
                                Text(subtitle)
                                    .font(.system(size: 11))
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                        }

                        Spacer(minLength: 6)

                        VStack(alignment: .trailing, spacing: 2) {
                            if copiedCipherID == entry.id {
                                InlineCopyBadge(
                                    isPresented: Binding(
                                        get: { copiedCipherID == entry.id },
                                        set: { presented in
                                            if !presented && copiedCipherID == entry.id {
                                                copiedCipherID = nil
                                            }
                                        }
                                    )
                                )
                            } else {
                                Text(formatted)
                                    .font(.system(size: 13, weight: .semibold, design: .monospaced))
                                    .monospacedDigit()
                                    .foregroundStyle(expiring ? VaultTokens.Colors.expiring : .primary)
                                    .environment(\.layoutDirection, .leftToRight)
                                    .privacySensitive()
                            }

                            Text("\(wholeSeconds)s", bundle: .module)
                                .font(.system(size: 11))
                                .monospacedDigit()
                                .foregroundStyle(expiring ? VaultTokens.Colors.expiring : .secondary)
                        }
                    }
                    .padding(.vertical, 4)
                    .contentShape(Rectangle())
                    .accessibilityElement(children: .combine)
                    .accessibilityAction(named: Text("Copy Verification Code", bundle: .module)) {
                        copyCode(entry)
                    }
                    .tag(entry.id)
                    .contextMenu {
                        Button {
                            copyCode(entry)
                        } label: {
                            Label {
                                Text("Copy Verification Code", bundle: .module)
                            } icon: {
                                Image(systemName: "doc.on.doc")
                            }
                        }
                    }
                    .onTapGesture(count: 2) {
                        copyCode(entry)
                    }
                }
            }
            .listStyle(.inset)
            .frame(minWidth: 280, idealWidth: 300, maxWidth: 360)

            Divider()

            if let entry = activeEntry {
                macSelectedCodeDetail(entry: entry, at: date)
            } else {
                ContentUnavailableView {
                    Label {
                        Text("Select a Verification Code", bundle: .module)
                    } icon: {
                        Image(systemName: "timer")
                    }
                } description: {
                    Text("Choose a code to view or copy it.", bundle: .module)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }

    private func macSelectedCodeDetail(entry: TOTPEntry, at date: Date) -> some View {
        let remaining = synchronizedRemaining(for: entry.snapshot, at: date)
        let expiring = OTPRingMath.isExpiring(secondsRemaining: remaining)
        let formatted = OTPRingMath.formattedCode(entry.snapshot.code)
        let wholeSeconds = max(0, Int(ceil(remaining)))

        return ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                HStack(spacing: 16) {
                    ItemTileBadge(
                        symbolName: entry.summary.type.symbolName,
                        monogram: entry.summary.name,
                        accentColor: entry.summary.type.accentColor,
                        size: 56
                    )

                    VStack(alignment: .leading, spacing: 4) {
                        Text(entry.summary.name)
                            .font(.system(size: 22, weight: .bold))
                            .accessibilityAddTraits(.isHeader)
                        Text(
                            "TOTP · \(entry.snapshot.code.count) digits · Refreshes every \(entry.snapshot.period)s",
                            bundle: .module
                        )
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                    }

                    Spacer()
                }

                ConcentricRectangleCard {
                    VStack(alignment: .leading, spacing: 14) {
                        HStack(alignment: .center) {
                            Text(formatted)
                                .font(.system(size: 34, weight: .bold, design: .monospaced))
                                .monospacedDigit()
                                .foregroundStyle(expiring ? VaultTokens.Colors.expiring : .primary)
                                .environment(\.layoutDirection, .leftToRight)
                                .privacySensitive()
                                .accessibilityLabel(Text("Verification code", bundle: .module))
                                .accessibilityValue(Text(formatted))

                            Spacer()

                            InlineCopyBadge(isPresented: $copiedDetailCode, trigger: detailCopyTrigger)

                            Button {
                                platformBridge.copySecret(entry.snapshot.code, lifetime: clipboardLifetime)
                                detailCopyTrigger &+= 1
                                copiedDetailCode = true
                            } label: {
                                Label {
                                    Text("Copy", bundle: .module)
                                } icon: {
                                    Image(systemName: "doc.on.doc")
                                }
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.regular)
                        }

                        HStack {
                            Text("Refreshes in \(wholeSeconds)s", bundle: .module)
                                .font(.system(size: 12, weight: .medium))
                                .monospacedDigit()
                                .foregroundStyle(expiring ? VaultTokens.Colors.expiring : .secondary)
                            Spacer()
                        }

                        OTPCountdownBar(
                            secondsRemaining: remaining,
                            period: TimeInterval(entry.snapshot.period)
                        )
                        .accessibilityHidden(true)
                    }
                }

                ConcentricRectangleCard {
                    VStack(alignment: .leading, spacing: 12) {
                        if let subtitle = entry.summary.subtitle, !subtitle.isEmpty {
                            LabeledContent {
                                Text(subtitle)
                            } label: {
                                Text("Account", bundle: .module)
                                    .foregroundStyle(.secondary)
                                    .frame(width: 88, alignment: .leading)
                            }
                            Divider()
                        }
                        if let domain = entry.summary.domains.first, !domain.isEmpty {
                            LabeledContent {
                                if let url = URL(string: domain.contains("://") ? domain : "https://\(domain)") {
                                    Button {
                                        openURL(url)
                                    } label: {
                                        HStack(spacing: 4) {
                                            Text(domain)
                                                .environment(\.layoutDirection, .leftToRight)
                                            Image(systemName: "arrow.up.forward")
                                                .font(.system(size: 10, weight: .semibold))
                                                .accessibilityHidden(true)
                                        }
                                        .foregroundStyle(Color.accentColor)
                                    }
                                    .buttonStyle(.plain)
                                } else {
                                    Text(domain)
                                        .environment(\.layoutDirection, .leftToRight)
                                }
                            } label: {
                                Text("Website", bundle: .module)
                                    .foregroundStyle(.secondary)
                                    .frame(width: 88, alignment: .leading)
                            }
                            Divider()
                        }
                        LabeledContent {
                            Text(entry.summary.name)
                        } label: {
                            Text("Login Item", bundle: .module)
                                .foregroundStyle(.secondary)
                                .frame(width: 88, alignment: .leading)
                        }
                    }
                    .font(.system(size: 13))
                }
            }
            .frame(maxWidth: 540, alignment: .leading)
            .frame(maxWidth: .infinity)
            .padding(.horizontal, 48)
            .padding(.top, 36)
        }
    }
    #endif

    // MARK: - Subviews & Actions

    private var emptyStateView: some View {
        Group {
            if !viewModel.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                ContentUnavailableView {
                    Label {
                        Text("No Matching Codes", bundle: .module)
                    } icon: {
                        Image(systemName: "magnifyingglass")
                    }
                } description: {
                    Text("No authenticator codes match your search.", bundle: .module)
                }
            } else {
                ContentUnavailableView {
                    Label {
                        Text("No Verification Codes", bundle: .module)
                    } icon: {
                        Image(systemName: "timer")
                    }
                } description: {
                    Text("Add an authenticator key to a login item to generate live verification codes.", bundle: .module)
                }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func codeCard(for entry: TOTPEntry, at date: Date) -> some View {
        let remaining = synchronizedRemaining(for: entry.snapshot, at: date)
        let isCopied = copiedCipherID == entry.id
        let isAccessibility = dynamicTypeSize.isAccessibilitySize

        return ConcentricRectangleCard {
            Button {
                copyCode(entry)
            } label: {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                    if isAccessibility {
                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                        HStack(alignment: .center, spacing: VaultTokens.Spacing.sm) {
                            ItemTileBadge(
                                symbolName: entry.summary.type.symbolName,
                                monogram: entry.summary.name,
                                accentColor: entry.summary.type.accentColor,
                                size: 32
                            )
                            Text(entry.summary.name)
                                .font(VaultTokens.Typography.headline)
                                .lineLimit(3)
                                .fixedSize(horizontal: false, vertical: true)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }

                        if let subtitle = entry.summary.subtitle, !subtitle.isEmpty {
                            Text(subtitle)
                                .font(VaultTokens.Typography.caption)
                                .foregroundStyle(.secondary)
                                .lineLimit(3)
                                .fixedSize(horizontal: false, vertical: true)
                        }

                        if isCopied {
                            InlineCopyBadge(
                                isPresented: Binding(
                                    get: { copiedCipherID == entry.id },
                                    set: { presented in
                                        if !presented && copiedCipherID == entry.id {
                                            copiedCipherID = nil
                                        }
                                    }
                                ),
                                trigger: copyTrigger
                            )
                        }
                    }
                } else {
                    HStack(spacing: VaultTokens.Spacing.md) {
                        ItemTileBadge(
                            symbolName: entry.summary.type.symbolName,
                            monogram: entry.summary.name,
                            accentColor: entry.summary.type.accentColor,
                            size: 36
                        )

                        VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
                            Text(entry.summary.name)
                                .font(VaultTokens.Typography.headline)
                                .lineLimit(1)

                            if let subtitle = entry.summary.subtitle, !subtitle.isEmpty {
                                Text(subtitle)
                                    .font(VaultTokens.Typography.caption)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                        }

                        Spacer()

                        if isCopied {
                            InlineCopyBadge(
                                isPresented: Binding(
                                    get: { copiedCipherID == entry.id },
                                    set: { presented in
                                        if !presented && copiedCipherID == entry.id {
                                            copiedCipherID = nil
                                        }
                                    }
                                ),
                                trigger: copyTrigger
                            )
                        }
                    }
                }

                VerificationCodeField(
                    code: entry.snapshot.code,
                    secondsRemaining: remaining,
                    period: TimeInterval(entry.snapshot.period),
                    font: VaultTokens.Typography.monospacedCode,
                    useCircularCountdown: true,
                    onCopy: nil
                )
            }
            .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel(
                entry.summary.subtitle.flatMap { $0.isEmpty ? nil : Text("\(entry.summary.name), \($0)") }
                    ?? Text(entry.summary.name)
            )
            .accessibilityValue(
                Text("\(OTPRingMath.formattedCode(entry.snapshot.code)), \(max(0, Int(ceil(remaining))))s", bundle: .module)
            )
            .accessibilityHint(Text("Tap to copy", bundle: .module))
        }
    }

    private func copyCode(_ entry: TOTPEntry) {
        platformBridge.copySecret(entry.snapshot.code, lifetime: clipboardLifetime)
        copyTrigger &+= 1
        copiedCipherID = entry.id
    }
}
