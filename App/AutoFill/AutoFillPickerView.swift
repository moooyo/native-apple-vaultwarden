import SwiftUI
import VaultDesignSystem
import VaultAutoFillEngine

/// Compact, privacy-preserving AutoFill credential picker aligned with the 2026-12-09 handoff (§5.12):
/// - Displays only domain/username/passkey metadata — never plaintext secrets.
/// - Shows OpenVault brand mark + requesting domain header + Close control.
/// - "Search Other Credentials" expands an inline auto-focused search field inside the sheet
///   (up to 4 filtered results, Esc clears then exits search, never jumps into the main app).
enum AutoFillStatusKind: Equatable {
    case busy
    case info
    case success
    case error
}

struct AutoFillPickerView: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    let requestingDomain: String
    let requestedKind: CredentialCandidateKind?
    let candidates: [CredentialCandidate]
    let statusMessage: String?
    let statusKind: AutoFillStatusKind
    let activeSearchQuery: String
    let showSearchOther: Bool
    let onSearch: (String) -> Void
    let onSelect: (CredentialCandidate) -> Void
    let onCancel: () -> Void

    init(
        requestingDomain: String,
        requestedKind: CredentialCandidateKind? = nil,
        candidates: [CredentialCandidate],
        statusMessage: String?,
        statusKind: AutoFillStatusKind = .info,
        activeSearchQuery: String = "",
        showSearchOther: Bool = true,
        onSearch: @escaping (String) -> Void,
        onSelect: @escaping (CredentialCandidate) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.requestingDomain = requestingDomain
        self.requestedKind = requestedKind
        self.candidates = candidates
        self.statusMessage = statusMessage
        self.statusKind = statusKind
        self.activeSearchQuery = activeSearchQuery
        self.showSearchOther = showSearchOther
        self.onSearch = onSearch
        self.onSelect = onSelect
        self.onCancel = onCancel
    }

    @State private var isSearchingOther = false
    @State private var searchText = ""
    @State private var selectHapticTrigger = 0
    @State private var searchToggleHapticTrigger = 0
    @FocusState private var isSearchFieldFocused: Bool

    private var displayedCandidates: [CredentialCandidate] {
        if isSearchingOther {
            let trimmed = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty {
                return []
            }
            // Wait until the controller delivers results for the current query so stale
            // domain-matched credentials never flash during inline search.
            if activeSearchQuery != trimmed {
                return []
            }
            return Array(candidates.prefix(25))
        }
        return candidates
    }

    var body: some View {
        NavigationStack {
            List {
                if !requestingDomain.isEmpty && !isSearchingOther {
                    Section {
                        Text(
                            requestedKind == .oneTimeCode
                                ? "Choose verification code for \(requestingDomain)"
                                : "Choose credential for \(requestingDomain)"
                        )
                        .font(VaultTokens.Typography.footnote.weight(.medium))
                        .foregroundStyle(.secondary)
                        .lineLimit(dynamicTypeSize.isAccessibilitySize ? 3 : 1)
                        .fixedSize(horizontal: false, vertical: true)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .listRowInsets(EdgeInsets(top: 4, leading: VaultTokens.Spacing.lg, bottom: 2, trailing: VaultTokens.Spacing.lg))
                        .listRowBackground(Color.clear)
                    }
                }

                if let statusMessage, !statusMessage.isEmpty {
                    let isSuccess = statusKind == .success
                    let isError = statusKind == .error
                    Section {
                        HStack(spacing: VaultTokens.Spacing.sm) {
                            switch statusKind {
                            case .success:
                                Image(systemName: "checkmark.circle.fill")
                                    .foregroundStyle(VaultTokens.Colors.strong)
                                    .accessibilityHidden(true)
                            case .error:
                                Image(systemName: "exclamationmark.triangle.fill")
                                    .foregroundStyle(VaultTokens.Colors.weak)
                                    .accessibilityHidden(true)
                            case .busy:
                                ProgressView()
                                    .controlSize(.small)
                                    .accessibilityHidden(true)
                            case .info:
                                Image(systemName: "info.circle")
                                    .foregroundStyle(.secondary)
                                    .accessibilityHidden(true)
                            }
                            Text(statusMessage)
                                .font(VaultTokens.Typography.footnote.weight((isSuccess || isError) ? .semibold : .regular))
                                .foregroundStyle((isSuccess || isError) ? .primary : .secondary)
                            Spacer(minLength: 0)
                        }
                        .accessibilityElement(children: .combine)
                        .listRowBackground(
                            isSuccess
                                ? VaultTokens.Colors.strong.opacity(0.12)
                                : (isError
                                    ? VaultTokens.Colors.weak.opacity(0.12)
                                    : VaultTokens.Colors.subtleFill.opacity(0.6))
                        )
                        .onAppear {
                            VaultAccessibility.announce(statusMessage)
                        }
                        .onChange(of: statusMessage) { _, newValue in
                            VaultAccessibility.announce(newValue)
                        }
                    }
                }

                if displayedCandidates.isEmpty {
                        if isSearchingOther {
                            let trimmed = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
                            if trimmed.isEmpty {
                                ContentUnavailableView(
                                    "Search Other Credentials",
                                    systemImage: "magnifyingglass",
                                    description: Text("Type a name, username, or website to search your vault.")
                                )
                            } else if activeSearchQuery != trimmed {
                                HStack(spacing: VaultTokens.Spacing.sm) {
                                    ProgressView()
                                    Text("Searching…")
                                        .foregroundStyle(.secondary)
                                }
                                .frame(maxWidth: .infinity, alignment: .center)
                                .listRowBackground(Color.clear)
                            } else {
                                ContentUnavailableView(
                                    "No Results",
                                    systemImage: "magnifyingglass",
                                    description: Text(
                                        "No login items match \"\(searchText)\" by name, username, or website."
                                    )
                                )
                            }
                        } else if statusMessage == nil {
                            if requestedKind == .oneTimeCode {
                                ContentUnavailableView(
                                    "No Matching Verification Codes",
                                    systemImage: "clock.badge.exclamationmark",
                                    description: Text(
                                        requestingDomain.isEmpty
                                            ? "Search your vault for a saved verification code."
                                            : "No saved verification codes matched \(requestingDomain)."
                                    )
                                )
                            } else {
                                ContentUnavailableView(
                                    "No Matching Credentials",
                                    systemImage: "key.slash",
                                    description: Text(
                                        requestingDomain.isEmpty
                                            ? "Search your vault or unlock OpenVault."
                                            : "No saved credentials matched \(requestingDomain)."
                                    )
                                )
                            }
                        }
                    } else if isSearchingOther {
                        Section("Search Results") {
                            ForEach(displayedCandidates, id: \.rowID) { candidate in
                                candidateRow(candidate)
                            }
                        }
                    } else {
                        let exactMatches = displayedCandidates.filter(\.isExactDomainMatch)
                        let otherMatches = displayedCandidates.filter { !$0.isExactDomainMatch }

                        if !exactMatches.isEmpty {
                            Section(
                                requestingDomain.isEmpty
                                    ? "Credentials"
                                    : "Matching Credentials"
                            ) {
                                ForEach(exactMatches, id: \.rowID) { candidate in
                                    candidateRow(candidate)
                                }
                            }
                        }

                        if !otherMatches.isEmpty {
                            Section(exactMatches.isEmpty && !requestingDomain.isEmpty ? "Matches for \(requestingDomain)" : "Other Matches") {
                                ForEach(otherMatches, id: \.rowID) { candidate in
                                    candidateRow(candidate)
                                }
                            }
                        }
                    }

                    if !isSearchingOther && showSearchOther {
                        Section {
                            Button {
                                enterInlineSearch()
                            } label: {
                                Label("Search Other Credentials", systemImage: "magnifyingglass")
                                    .font(VaultTokens.Typography.body.weight(.medium))
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
                            }
                            .accessibilityIdentifier("autofill-search-other-button")
                        }
                    }
            }
            #if os(iOS)
            .listStyle(.insetGrouped)
            .scrollEdgeEffectStyle(.soft, for: .top)
            #else
            .listStyle(.inset)
            #endif
            .safeAreaInset(edge: .top, spacing: 0) {
                if isSearchingOther {
                    inlineSearchBar
                        .padding(.horizontal, VaultTokens.Spacing.lg)
                        .padding(.vertical, VaultTokens.Spacing.sm)
                        .transition(reduceMotion ? .opacity : .opacity.combined(with: .move(edge: .top)))
                }
            }
            .animation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.26), value: isSearchingOther)
            .vaultHaptic(.lightImpact, trigger: selectHapticTrigger)
            .vaultHaptic(.selection, trigger: searchToggleHapticTrigger)
            .onKeyPress(.escape) {
                guard isSearchingOther else { return .ignored }
                if !searchText.isEmpty {
                    searchText = ""
                    onSearch("")
                } else {
                    exitInlineSearch()
                }
                return .handled
            }
            #if os(iOS)
            .navigationTitle("OpenVault")
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .principal) {
                    HStack(spacing: 8) {
                        OpenVaultAppIconTile(size: 24)
                        Text("OpenVault")
                            .font(.headline)
                    }
                }

                #if os(iOS)
                ToolbarItem(placement: .topBarTrailing) {
                    Button(role: .close, action: onCancel)
                }
                #else
                ToolbarItem(placement: .cancellationAction) {
                    if isSearchingOther {
                        // Omit `.cancelAction` while inline search is open so Escape clears/exits search first.
                        Button("Close", action: onCancel)
                    } else {
                        Button("Close", action: onCancel)
                            .keyboardShortcut(.cancelAction)
                    }
                }
                #endif
            }
        }
    }

    private var inlineSearchBar: some View {
        GlassEffectContainer(spacing: VaultTokens.Spacing.sm) {
            HStack(spacing: VaultTokens.Spacing.sm) {
                GlassScrim(in: Capsule(), interactive: true) {
                    HStack(spacing: 6) {
                        Image(systemName: "magnifyingglass")
                            .foregroundStyle(.secondary)
                            .accessibilityHidden(true)

                        TextField("Search credentials", text: $searchText)
                            .textFieldStyle(.plain)
                            .autocorrectionDisabled()
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            #endif
                            .focused($isSearchFieldFocused)
                            .onChange(of: searchText) { _, newValue in
                                onSearch(newValue)
                            }
                            .onKeyPress(.escape) {
                                if !searchText.isEmpty {
                                    searchText = ""
                                    onSearch("")
                                } else {
                                    exitInlineSearch()
                                }
                                return .handled
                            }

                        if !searchText.isEmpty {
                            Button {
                                searchText = ""
                                onSearch("")
                            } label: {
                                Image(systemName: "xmark.circle.fill")
                                    .foregroundStyle(.secondary)
                                    .frame(
                                        minWidth: VaultTokens.Spacing.minTouchTarget,
                                        minHeight: VaultTokens.Spacing.minTouchTarget
                                    )
                                    .contentShape(Circle())
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel("Clear search")
                        }
                    }
                    .padding(.leading, 14)
                    .padding(.trailing, searchText.isEmpty ? 14 : 4)
                    .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
                }

                Button {
                    exitInlineSearch()
                } label: {
                    GlassScrim(in: Capsule(), interactive: true) {
                        Text("Cancel")
                            .font(VaultTokens.Typography.subheadline.weight(.medium))
                            .foregroundStyle(.primary)
                            .padding(.horizontal, 14)
                            .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
                    }
                }
                .buttonStyle(.plain)
            }
        }
    }

    private func candidateRow(_ candidate: CredentialCandidate) -> some View {
        let isAccessibility = dynamicTypeSize.isAccessibilitySize
        let lineLimit = isAccessibility ? 2 : 1

        return Button {
            selectHapticTrigger &+= 1
            onSelect(candidate)
        } label: {
            if isAccessibility {
                // Vertical-first AX1-AX5 layout keeps leading/trailing icons inside card bounds
                // and lets Recently Used & username wrap without pushing icons off-screen.
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                    HStack(alignment: .center, spacing: VaultTokens.Spacing.sm) {
                        ItemTileBadge(
                            symbolName: symbolName(for: candidate.kind),
                            accentColor: accentColor(for: candidate.kind),
                            size: 32
                        )
                        Text(candidate.title)
                            .font(VaultTokens.Typography.headline)
                            .foregroundStyle(.primary)
                            .lineLimit(lineLimit)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        if candidate.kind == .passkey {
                            Image(systemName: "person.badge.key.fill")
                                .foregroundStyle(Color.accentColor)
                                .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                                .accessibilityLabel("Passkey")
                        } else if candidate.hasTOTP {
                            Image(systemName: "timer")
                                .foregroundStyle(.secondary)
                                .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                                .accessibilityLabel("Verification code")
                        }
                    }

                    if candidate.recentlyUsed {
                        Text("Recently Used")
                            .font(VaultTokens.Typography.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .minimumScaleFactor(0.75)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 2)
                            .background(VaultTokens.Colors.subtleFill, in: Capsule())
                    }

                    if let username = candidate.username, !username.isEmpty {
                        Text(username)
                            .font(VaultTokens.Typography.subheadline)
                            .foregroundStyle(.secondary)
                            .lineLimit(lineLimit)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
            } else {
                HStack(alignment: .center, spacing: VaultTokens.Spacing.md) {
                    ItemTileBadge(
                        symbolName: symbolName(for: candidate.kind),
                        accentColor: accentColor(for: candidate.kind)
                    )
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: VaultTokens.Spacing.xs) {
                            Text(candidate.title)
                                .font(VaultTokens.Typography.headline)
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                            if candidate.recentlyUsed {
                                Text("Recently Used")
                                    .font(VaultTokens.Typography.caption)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                    .fixedSize(horizontal: true, vertical: false)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(VaultTokens.Colors.subtleFill, in: Capsule())
                            }
                        }
                        if let username = candidate.username, !username.isEmpty {
                            Text(username)
                                .font(VaultTokens.Typography.subheadline)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                    }
                    Spacer()
                    if candidate.kind == .passkey {
                        Image(systemName: "person.badge.key.fill")
                            .foregroundStyle(Color.accentColor)
                            .accessibilityLabel("Passkey")
                    } else if candidate.hasTOTP {
                        Image(systemName: "timer")
                            .foregroundStyle(.secondary)
                            .accessibilityLabel("Verification code")
                    }
                }
                .contentShape(Rectangle())
            }
        }
        .buttonStyle(.plain)
    }

    private func enterInlineSearch() {
        searchToggleHapticTrigger &+= 1
        withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.26)) {
            isSearchingOther = true
        }
        Task { @MainActor in
            isSearchFieldFocused = true
        }
    }

    private func exitInlineSearch() {
        searchToggleHapticTrigger &+= 1
        searchText = ""
        onSearch("")
        isSearchFieldFocused = false
        withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.24)) {
            isSearchingOther = false
        }
    }

    private func symbolName(for kind: CredentialCandidateKind) -> String {
        switch kind {
        case .password: "key.fill"
        case .oneTimeCode: "clock.badge.checkmark.fill"
        case .passkey: "person.badge.key.fill"
        }
    }

    private func accentColor(for kind: CredentialCandidateKind) -> Color {
        switch kind {
        case .password: .blue
        case .oneTimeCode: .orange
        case .passkey: .indigo
        }
    }
}

