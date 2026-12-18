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

/// Store-first live RFC 6238 TOTP authenticator codes workspace aligned with `iPhone-Codes`, `iPad-Codes`, and `Mac-Codes`.
///
/// Enforces master-password reprompt for `reprompt != 0` items and clears live codes on backgrounding.
public struct CodesScreen: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.colorSchemeContrast) private var contrast
    #if !os(macOS)
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    #endif

    private let store: VaultStore
    private let isActive: Bool
    private let onAddCodeLogin: (() -> Void)?
    private let onOpenLoginItem: ((String) -> Void)?

    @State private var searchQuery = ""
    @State private var entries: [TOTPEntry] = []
    @State private var isLoading = false
    @State private var errorMessage: String?
    @State private var copiedCipherID: String?
    @State private var copyBadgeTask: Task<Void, Never>?
    @State private var copyTrigger = 0
    @State private var selectedEntryID: String?

    public init(
        store: VaultStore,
        isActive: Bool = true,
        onAddCodeLogin: (() -> Void)? = nil,
        onOpenLoginItem: ((String) -> Void)? = nil
    ) {
        self.store = store
        self.isActive = isActive
        self.onAddCodeLogin = onAddCodeLogin
        self.onOpenLoginItem = onOpenLoginItem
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

    private var filteredEntries: [TOTPEntry] {
        let tokens = VaultStore.searchTokens(from: searchQuery)
        guard !tokens.isEmpty else { return entries }
        return entries.filter { VaultStore.matchesSearch($0.item, tokens: tokens) }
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
            } else if displayed.isEmpty && searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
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
            } else {
                TimelineView(.animation(minimumInterval: 1.0, paused: !isLiveTicking)) { context in
                    codesContent(displayed: displayed, at: context.date)
                }
            }
        }
        .navigationTitle(Text("Codes", bundle: .module))
        .background(VaultTokens.Colors.groupedBackground)
        #if os(macOS)
        .searchable(
            text: $searchQuery,
            placement: .toolbar,
            prompt: Text("Filter verification codes", bundle: .module)
        )
        #endif
        .toolbar {
            if let onAddCodeLogin {
                #if os(macOS)
                ToolbarSpacer(.flexible, placement: .primaryAction)
                #endif
                ToolbarItem(placement: .primaryAction) {
                    Button(action: onAddCodeLogin) {
                        Image(systemName: "plus")
                    }
                    .accessibilityLabel(Text("Add login with verification code", bundle: .module))
                }
            }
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

    @ViewBuilder
    private func codesContent(displayed: [TOTPEntry], at now: Date) -> some View {
        #if os(macOS)
        macSplitView(displayed: displayed, at: now)
        #else
        if horizontalSizeClass == .regular {
            padCardGrid(displayed: displayed, at: now)
        } else {
            phoneList(displayed: displayed, at: now)
        }
        #endif
    }

    // MARK: - macOS (`Mac-Codes.dc.html` & `CHANGES-2026-12-18.md §2`)

    #if os(macOS)
    @ViewBuilder
    private func macSplitView(displayed: [TOTPEntry], at now: Date) -> some View {
        let activeEntry = displayed.first(where: { $0.id == selectedEntryID }) ?? displayed.first
        let trimmedQuery = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)

        HSplitView {
            // Middle list column: NO per-row countdown display; orange digits at <= 5s; click selects & copies
            VStack(alignment: .leading, spacing: 0) {
                Group {
                    if trimmedQuery.isEmpty {
                        Text("\(displayed.count) accounts", bundle: .module)
                    } else {
                        Text("\(displayed.count) results", bundle: .module)
                    }
                }
                .font(VaultTokens.Typography.macSubheadline)
                .foregroundStyle(.secondary)
                .padding(.horizontal, 18)
                .frame(height: 30, alignment: .leading)

                if displayed.isEmpty {
                    Text("No verification codes matching \"\(trimmedQuery)\"", bundle: .module)
                        .font(VaultTokens.Typography.macBody)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                        .padding(24)
                } else {
                    ScrollView {
                        LazyVStack(spacing: 2) {
                            ForEach(displayed) { entry in
                                macCodeListRow(entry: entry, isSelected: entry.id == activeEntry?.id, at: now)
                            }
                        }
                        .padding(.horizontal, 8)
                        .padding(.bottom, 16)
                    }
                }
            }
            .frame(minWidth: 260, idealWidth: 316, maxWidth: 380)

            // Right detail pane
            if let entry = activeEntry {
                macCodeDetailPane(entry: entry, at: now)
                    .frame(minWidth: 360, maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            } else {
                ContentUnavailableView {
                    Label { Text("Select a Code", bundle: .module) } icon: { Image(systemName: "clock") }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .onAppear {
            if selectedEntryID == nil { selectedEntryID = displayed.first?.id }
        }
    }

    private func macCodeListRow(entry: TOTPEntry, isSelected: Bool, at now: Date) -> some View {
        let remaining = max(0, entry.snapshot.expirationDate.timeIntervalSince(now))
        let wholeSeconds = max(0, Int(ceil(remaining)))
        let expiring = OTPRingMath.isExpiring(secondsRemaining: remaining)
        let codeStr = entry.snapshot.code.map(OTPRingMath.formattedCode) ?? "••• •••"

        return Button {
            selectedEntryID = entry.id
            copyEntry(entry)
        } label: {
            HStack(spacing: 10) {
                entry.item.tileBadge(size: 30, showWebsiteIcons: store.policy.showWebsiteIcons)
                VStack(alignment: .leading, spacing: 1) {
                    let onFill = VaultTokens.Colors.onFill(colorScheme: colorScheme, contrast: contrast)
                    Text(entry.item.name)
                        .font(VaultTokens.Typography.macBodySemibold)
                        .foregroundStyle(isSelected ? onFill : Color.primary)
                        .lineLimit(1)
                    Text(codeStr)
                        .font(.system(size: 15, weight: .semibold, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(
                            isSelected
                                ? onFill
                                : (expiring ? VaultTokens.Colors.expiring : Color.primary)
                        )
                        .privacySensitive()
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 10)
            .frame(height: 58)
            .background(
                isSelected ? VaultTokens.Colors.macSelectedContentBackground : Color.clear,
                in: RoundedRectangle(cornerRadius: 10, style: .continuous)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(
            Text("\(entry.item.name) verification code, \(wholeSeconds) seconds remaining", bundle: .module)
        )
    }

    private func macCodeDetailPane(entry: TOTPEntry, at now: Date) -> some View {
        let remaining = max(0, entry.snapshot.expirationDate.timeIntervalSince(now))
        let wholeSeconds = max(0, Int(ceil(remaining)))
        let cardShape = RoundedRectangle(cornerRadius: VaultTokens.detailCardCornerRadius, style: .continuous)
        let websiteHost = entry.snapshot.primaryWebsiteHost ?? entry.item.uris.first?.host ?? entry.item.domains.first
        let websiteURL: URL? = {
            if let raw = entry.snapshot.primaryWebsiteURL ?? entry.item.uris.first?.rawURI {
                return URL(string: raw.contains("://") ? raw : "https://\(raw)")
            }
            if let host = websiteHost { return URL(string: "https://\(host)") }
            return nil
        }()

        return ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                // Header: 64pt tile + 26pt title + single-line truncated account subtitle (CHANGES §2)
                HStack(spacing: 16) {
                    entry.item.tileBadge(size: 64, showWebsiteIcons: store.policy.showWebsiteIcons)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(entry.item.name)
                            .font(VaultTokens.Typography.macCodesDetailTitle)
                            .lineLimit(1)
                        if let account = entry.item.username ?? entry.snapshot.subtitle, !account.isEmpty {
                            Text(account)
                                .font(VaultTokens.Typography.macBody)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.tail)
                        }
                    }
                    Spacer(minLength: 0)
                }

                // Full-width clickable large 44pt code card with bottom progress bar
                Button {
                    copyEntry(entry)
                } label: {
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(alignment: .center) {
                            if let code = entry.snapshot.code {
                                Text(OTPRingMath.formattedCode(code))
                                    .font(.system(size: 44, weight: .semibold, design: .monospaced))
                                    .monospacedDigit()
                                    .tracking(1)
                                    .foregroundStyle(.primary)
                                    .privacySensitive()
                            } else {
                                Text("••• •••")
                                    .font(.system(size: 44, weight: .semibold, design: .monospaced))
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            InlineCopyBadge(
                                isPresented: Binding(
                                    get: { copiedCipherID == entry.id },
                                    set: { if !$0 && copiedCipherID == entry.id { copiedCipherID = nil } }
                                ),
                                trigger: copyTrigger
                            )
                        }

                        Text("Updates in \(wholeSeconds)s", bundle: .module)
                            .font(VaultTokens.Typography.macSubheadline)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.top, 18)
                    .padding(.bottom, 21)
                    .padding(.leading, 22)
                    .padding(.trailing, 18)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .overlay(alignment: .bottom) {
                        OTPProgressBar(
                            secondsRemaining: remaining,
                            period: TimeInterval(entry.snapshot.period)
                        )
                    }
                    .background(VaultTokens.Colors.cardBackground, in: cardShape)
                    .overlay(cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: contrast == .increased ? 1 : 0.5))
                    .clipShape(cardShape)
                }
                .buttonStyle(.plain)
                .accessibilityLabel(Text("Copy \(entry.item.name) verification code", bundle: .module))
                .padding(.top, 24)

                // 2-row info card: Website & Login Item ONLY — NO Account row (CHANGES §2)
                VStack(spacing: 0) {
                    if let host = websiteHost, let url = websiteURL {
                        HStack(spacing: 12) {
                            Text("Website", bundle: .module)
                                .font(VaultTokens.Typography.macBody)
                                .foregroundStyle(.secondary)
                                .frame(width: 88, alignment: .leading)
                            Link(destination: url) {
                                HStack(spacing: 4) {
                                    Text(host)
                                        .font(VaultTokens.Typography.macBody)
                                        .lineLimit(1)
                                    Image(systemName: "arrow.up.right")
                                        .font(.system(size: 10, weight: .semibold))
                                }
                            }
                            Spacer(minLength: 0)
                        }
                        .padding(.horizontal, 16)
                        .frame(minHeight: 40)

                        Divider().padding(.leading, 16)
                    }

                    HStack(spacing: 12) {
                        Text("Login Item", bundle: .module)
                            .font(VaultTokens.Typography.macBody)
                            .foregroundStyle(.secondary)
                            .frame(width: 88, alignment: .leading)

                        if let onOpenLoginItem {
                            Button {
                                onOpenLoginItem(entry.item.id)
                            } label: {
                                HStack(spacing: 4) {
                                    Text(entry.item.name)
                                        .font(VaultTokens.Typography.macBody)
                                    Image(systemName: "chevron.right")
                                        .font(.system(size: 10, weight: .semibold))
                                }
                                .foregroundStyle(Color.accentColor)
                            }
                            .buttonStyle(.plain)
                        } else {
                            Text(entry.item.name)
                                .font(VaultTokens.Typography.macBody)
                                .foregroundStyle(.primary)
                        }
                        Spacer(minLength: 0)
                    }
                    .padding(.horizontal, 16)
                    .frame(minHeight: 40)
                }
                .background(VaultTokens.Colors.cardBackground, in: cardShape)
                .overlay(cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: contrast == .increased ? 1 : 0.5))
                .padding(.top, 12)
            }
            .padding(.top, 32)
            .padding(.horizontal, 40)
            .padding(.bottom, 24)
            .frame(maxWidth: 640, alignment: .leading)
        }
    }
    #endif

    // MARK: - iPhone (`iPhone-Codes.dc.html`)

    #if !os(macOS)
    private func phoneList(displayed: [TOTPEntry], at now: Date) -> some View {
        let groupShape = RoundedRectangle(cornerRadius: VaultTokens.cardCornerRadius, style: .continuous)

        return ScrollView {
            LazyVStack(spacing: 0) {
                ForEach(displayed) { entry in
                    phoneCodeRow(entry: entry, at: now)
                }
            }
            .background(VaultTokens.Colors.cardBackground, in: groupShape)
            .overlay {
                if contrast == .increased {
                    groupShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 1)
                }
            }
            .clipShape(groupShape)
            .padding(.horizontal, 16)
            .padding(.top, 12)
            .padding(.bottom, 24)
        }
    }

    private func phoneCodeRow(entry: TOTPEntry, at now: Date) -> some View {
        let remaining = max(0, entry.snapshot.expirationDate.timeIntervalSince(now))
        let wholeSeconds = max(0, Int(ceil(remaining)))
        let codeStr = entry.snapshot.code.map(OTPRingMath.formattedCode) ?? "••• •••"

        return Button {
            copyEntry(entry)
        } label: {
            HStack(alignment: .center, spacing: 12) {
                entry.item.tileBadge(size: 40, showWebsiteIcons: store.policy.showWebsiteIcons)

                VStack(alignment: .leading, spacing: 2) {
                    if dynamicTypeSize.isAccessibilitySize {
                        Text(entry.item.name)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.primary)
                        if let account = entry.item.username ?? entry.snapshot.subtitle, !account.isEmpty {
                            Text(account)
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                    } else {
                        HStack(spacing: 6) {
                            Text(entry.item.name)
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                            if let account = entry.item.username ?? entry.snapshot.subtitle, !account.isEmpty {
                                Text(account)
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                        }
                    }

                    Text(codeStr)
                        .font(.system(size: 30, weight: .semibold, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(entry.snapshot.code == nil ? .secondary : .primary)
                        .contentTransition(reduceMotion ? .identity : .numericText())
                        .privacySensitive()
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                InlineCopyBadge(
                    isPresented: Binding(
                        get: { copiedCipherID == entry.id },
                        set: { if !$0 && copiedCipherID == entry.id { copiedCipherID = nil } }
                    ),
                    trigger: copyTrigger
                )
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            .frame(minHeight: 82)
            .overlay(alignment: .bottom) {
                OTPProgressBar(
                    secondsRemaining: remaining,
                    period: TimeInterval(entry.snapshot.period)
                )
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(
            Text("Copy \(entry.item.name) verification code, \(wholeSeconds) seconds remaining", bundle: .module)
        )
    }

    // MARK: - iPad (`iPad-Codes.dc.html`)

    private func padCardGrid(displayed: [TOTPEntry], at now: Date) -> some View {
        let columns = [GridItem(.adaptive(minimum: 240, maximum: 340), spacing: 16)]

        return ScrollView {
            LazyVGrid(columns: columns, spacing: 16) {
                ForEach(displayed) { entry in
                    padCodeCard(entry: entry, at: now)
                }
            }
            .padding(.horizontal, 28)
            .padding(.top, 12)
            .padding(.bottom, 32)
        }
    }

    private func liveRemaining(for entry: TOTPEntry, at now: Date) -> TimeInterval {
        let period = Double(max(1, entry.snapshot.period))
        let rem = entry.snapshot.expirationDate.timeIntervalSince(now)
        if rem > 0 && rem <= period { return rem }
        let elapsed = now.timeIntervalSince1970.truncatingRemainder(dividingBy: period)
        return max(0.01, period - (elapsed >= 0 ? elapsed : elapsed + period))
    }

    private func padCodeCard(entry: TOTPEntry, at now: Date) -> some View {
        let remaining = liveRemaining(for: entry, at: now)
        let wholeSeconds = max(0, Int(ceil(remaining)))
        let codeStr = entry.snapshot.code.map(OTPRingMath.formattedCode) ?? "••• •••"
        let shape = RoundedRectangle(cornerRadius: VaultTokens.padCodeCardCornerRadius, style: .continuous)

        return Button {
            copyEntry(entry)
        } label: {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 10) {
                    entry.item.tileBadge(size: 34, showWebsiteIcons: store.policy.showWebsiteIcons)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(entry.item.name)
                            .font(.headline)
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                        if let account = entry.item.username ?? entry.snapshot.subtitle, !account.isEmpty {
                            Text(account)
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                    }
                    Spacer(minLength: 0)
                }

                HStack(alignment: .firstTextBaseline) {
                    Text(codeStr)
                        .font(.system(size: 32, weight: .semibold, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(entry.snapshot.code == nil ? .secondary : .primary)
                        .contentTransition(reduceMotion ? .identity : .numericText())
                        .privacySensitive()

                    Spacer(minLength: 0)

                    InlineCopyBadge(
                        isPresented: Binding(
                            get: { copiedCipherID == entry.id },
                            set: { if !$0 && copiedCipherID == entry.id { copiedCipherID = nil } }
                        ),
                        trigger: copyTrigger
                    )
                }
            }
            .padding(.horizontal, 18)
            .padding(.top, 16)
            .padding(.bottom, 18)
            .frame(maxWidth: .infinity, alignment: .leading)
            .overlay(alignment: .bottom) {
                OTPProgressBar(
                    secondsRemaining: remaining,
                    period: TimeInterval(entry.snapshot.period)
                )
            }
            .background(VaultTokens.Colors.cardBackground, in: shape)
            .overlay {
                if contrast == .increased {
                    shape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 1)
                }
            }
            .clipShape(shape)
        }
        .buttonStyle(.plain)
        .accessibilityLabel(
            Text("Copy \(entry.item.name) verification code, \(wholeSeconds) seconds remaining", bundle: .module)
        )
    }
    #endif

    // MARK: - Actions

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
            if selectedEntryID == nil || !entries.contains(where: { $0.id == selectedEntryID }) {
                selectedEntryID = entries.first?.id
            }
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }

    private func copyEntry(_ entry: TOTPEntry) {
        if entry.snapshot.reprompt == 0, let code = entry.snapshot.code {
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
                  let code = snap.code else { return }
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

    private func flashInlineCopied(for id: String) {
        copyBadgeTask?.cancel()
        copyTrigger &+= 1
        copiedCipherID = id
        copyBadgeTask = Task {
            try? await Task.sleep(for: VaultMotion.copyBadgeDuration)
            guard !Task.isCancelled else { return }
            if copiedCipherID == id { copiedCipherID = nil }
        }
    }
}
