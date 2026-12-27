import Observation
import SwiftUI
import VaultCore
import VaultUI

@MainActor
@Observable
final class AutoFillPickerModel {
    static let searchLimit = 25

    enum StatusKind: Equatable { case loading, info, error }

    var domainLabel: String = ""
    var kind: CredentialKind = .password
    var candidates: [CredentialCandidate] = [] {
        didSet {
            mostRecentlyUsedID = Self.computeMostRecentlyUsedID(in: candidates)
            #if os(macOS)
            if let selected = selectedCandidateID,
               candidates.contains(where: { $0.id == selected }) {
                // Keep active keyboard highlight while the candidate remains in results.
            } else {
                selectedCandidateID = candidates.first?.id
            }
            #else
            if let selected = selectedCandidateID,
               !candidates.contains(where: { $0.id == selected }) {
                selectedCandidateID = nil
            }
            #endif
        }
    }
    private(set) var mostRecentlyUsedID: String?
    var selectedCandidateID: String?
    var statusMessage: String?
    var statusKind: StatusKind = .loading
    var searchText: String = ""
    var isSearchingAll: Bool = false
    var isSearching: Bool = false
    var canUnlock: Bool = false
    var showPasswordUnlock: Bool = false
    var isBiometricAvailable: Bool = false
    var autoCopyTOTPOnFill: Bool = true
    var isFilling: Bool = false
    var fillingCandidateID: String?

    var onSelect: (CredentialCandidate) -> Void = { _ in }
    var onSearch: (String, Bool) -> Void = { _, _ in }
    var onUnlock: () -> Void = {}
    var onUnlockWithPassword: (String) -> Void = { _ in }
    var onCancel: () -> Void = {}

    func moveSelection(offset: Int) {
        guard !candidates.isEmpty, !isFilling else { return }
        if let current = selectedCandidateID,
           let currentIndex = candidates.firstIndex(where: { $0.id == current }) {
            let nextIndex = max(0, min(candidates.count - 1, currentIndex + offset))
            selectedCandidateID = candidates[nextIndex].id
        } else {
            selectedCandidateID = offset >= 0 ? candidates.first?.id : candidates.last?.id
        }
    }

    func fillSelectedCandidate() {
        guard !isFilling else { return }
        let target = selectedCandidateID.flatMap { id in
            candidates.first(where: { $0.id == id })
        } ?? candidates.first
        guard let target else { return }
        onSelect(target)
    }

    func enterSearchAll() {
        guard kind != .passkey, !canUnlock, !isFilling else { return }
        isSearching = true
        isSearchingAll = true
        searchText = ""
    }

    private static func computeMostRecentlyUsedID(in candidates: [CredentialCandidate]) -> String? {
        var bestID: String?
        var bestDate: Date?
        for candidate in candidates {
            guard let date = candidate.lastUsedDate else { continue }
            if let current = bestDate {
                if date > current {
                    bestDate = date
                    bestID = candidate.id
                }
            } else {
                bestDate = date
                bestID = candidate.id
            }
        }
        return bestID
    }
}

/// AutoFill credential picker aligned with `iPhone-AutoFill.dc.html`:
/// - Header with 22pt OpenVault icon + "OpenVault" + "Choose a credential for <domain>" + 44pt-hit-target circular glass close button
/// - 40pt brand tiles (or subtle-gray tile with blue icon for Passkeys), Line 1 = username, Line 2 = "<title> · Password / Password & Code / Passkey"
/// - "Recently Used" badge on the most recently used match and lock badge on reprompt-protected items
/// - "Search Other Credentials" expands an inline search bar inside the sheet searching all vault logins
/// - Preserves visible unlock action on iOS plus Master Password fallback (shown directly when biometrics are unavailable)
struct AutoFillPickerView: View {
    let model: AutoFillPickerModel

    var body: some View {
        VStack(spacing: 0) {
            headerBar

            if model.isSearchingAll {
                AutoFillInlineSearchBar(model: model)
                    .padding(.horizontal, 16)
                    .padding(.bottom, 10)
            }

            if model.candidates.isEmpty, !model.isSearching, let status = model.statusMessage {
                AutoFillUnlockPlaceholderView(model: model, message: status)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                if !model.candidates.isEmpty, model.statusKind == .error, let message = model.statusMessage {
                    ErrorBannerView(message: message)
                        .padding(.horizontal, 16)
                        .padding(.bottom, 8)
                }

                AutoFillCandidateListView(
                    model: model,
                    onEnterSearchAll: { model.enterSearchAll() }
                )
            }
        }
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
        .background {
            if model.kind != .passkey && !model.canUnlock && !model.isSearchingAll {
                Button("") {
                    model.enterSearchAll()
                }
                .keyboardShortcut("f", modifiers: .command)
                .opacity(0)
                .frame(width: 0, height: 0)
                .accessibilityHidden(true)
            }
        }
        .onKeyPress(.upArrow) {
            guard !model.canUnlock, !model.candidates.isEmpty else { return .ignored }
            model.moveSelection(offset: -1)
            return .handled
        }
        .onKeyPress(.downArrow) {
            guard !model.canUnlock, !model.candidates.isEmpty else { return .ignored }
            model.moveSelection(offset: 1)
            return .handled
        }
        #if os(macOS)
        .frame(minWidth: 380, idealWidth: 420, minHeight: 420, idealHeight: 480)
        #endif
    }

    private var headerBar: some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    OpenVaultAppIconTile(size: 22)
                    Text("OpenVault")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(.secondary)
                }
                Text(
                    model.domainLabel.isEmpty
                        ? String(localized: "Choose a credential", bundle: .vaultUI)
                        : String(localized: "Choose a credential for \(model.domainLabel)", bundle: .vaultUI)
                )
                .font(.title3.weight(.semibold))
                .foregroundStyle(.primary)
                .lineLimit(2)
            }

            Spacer(minLength: 8)

            Button(action: model.onCancel) {
                Image(systemName: "xmark")
                    .font(.system(size: 16, weight: .semibold))
                    .frame(width: 36, height: 36)
                    .glassEffect(.regular.interactive(), in: Circle())
                    .frame(width: 44, height: 44)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .keyboardShortcut(model.isSearchingAll ? nil : .cancelAction)
            .accessibilityLabel(Text("Close", bundle: .vaultUI))
        }
        .padding(.horizontal, 20)
        .padding(.top, 16)
        .padding(.bottom, 12)
    }
}

/// Isolated search bar child view so keystrokes in `model.searchText` never invalidate the candidate list.
private struct AutoFillInlineSearchBar: View {
    @Bindable var model: AutoFillPickerModel
    @FocusState private var isSearchFocused: Bool

    var body: some View {
        HStack(spacing: 8) {
            HStack(spacing: 8) {
                Image(systemName: "magnifyingglass")
                    .foregroundStyle(.secondary)
                TextField("", text: $model.searchText, prompt: Text("Name, username, or website", bundle: .vaultUI))
                    .labelsHidden()
                    .textFieldStyle(.plain)
                    .focused($isSearchFocused)
                    .autocorrectionDisabled()
                    .onSubmit { model.fillSelectedCandidate() }
                    .onKeyPress(.upArrow) {
                        guard !model.candidates.isEmpty else { return .ignored }
                        model.moveSelection(offset: -1)
                        return .handled
                    }
                    .onKeyPress(.downArrow) {
                        guard !model.candidates.isEmpty else { return .ignored }
                        model.moveSelection(offset: 1)
                        return .handled
                    }
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                if !model.searchText.isEmpty {
                    Button { model.searchText = "" } label: {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundStyle(.secondary)
                            .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(Text("Clear search", bundle: .vaultUI))
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 6)
            .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
            .background(VaultTokens.Colors.subtleFill, in: Capsule())

            Button {
                model.isSearching = true
                model.isSearchingAll = false
                model.searchText = ""
                isSearchFocused = false
                model.onSearch("", false)
            } label: {
                Text("Cancel", bundle: .vaultUI)
                    .font(.body)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 8)
                    .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
                    .glassEffect(.regular.interactive(), in: Capsule())
            }
            .buttonStyle(.plain)
            .keyboardShortcut(.cancelAction)
        }
        .disabled(model.isFilling)
        .onAppear { isSearchFocused = true }
        .task(id: model.searchText) {
            let trimmed = model.searchText.trimmingCharacters(in: .whitespacesAndNewlines)
            model.isSearching = true
            if !trimmed.isEmpty {
                try? await Task.sleep(for: .milliseconds(120))
                guard !Task.isCancelled else { return }
            }
            model.onSearch(trimmed, true)
        }
    }
}

/// Isolated unlock placeholder child view keeping Master Password input strictly in local `@State`.
private struct AutoFillUnlockPlaceholderView: View {
    @Bindable var model: AutoFillPickerModel
    let message: String

    @State private var passwordFallback = ""
    @State private var revealPassword = false
    @FocusState private var isPasswordFocused: Bool

    var body: some View {
        if model.statusKind == .loading {
            ProgressView(message)
        } else {
            let biometry = VaultBiometryDisplay.current
            let shouldShowPassword = model.showPasswordUnlock || !model.isBiometricAvailable
            GeometryReader { proxy in
                ScrollView {
                    VStack(spacing: 14) {
                        Image(systemName: model.statusKind == .error ? "exclamationmark.triangle" : "lock.fill")
                            .font(.system(size: 32))
                            .foregroundStyle(model.statusKind == .error ? VaultTokens.Colors.weak : .secondary)
                        Text(message)
                            .font(.callout)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                            .padding(.horizontal, 24)

                        if model.canUnlock {
                            if shouldShowPassword {
                                VStack(spacing: 10) {
                                    HStack(spacing: 8) {
                                        Group {
                                            if revealPassword {
                                                TextField("", text: $passwordFallback, prompt: Text("Master Password", bundle: .vaultUI))
                                                    .autocorrectionDisabled()
                                                    #if os(iOS)
                                                    .textInputAutocapitalization(.never)
                                                    #endif
                                            } else {
                                                SecureField("", text: $passwordFallback, prompt: Text("Master Password", bundle: .vaultUI))
                                            }
                                        }
                                        .labelsHidden()
                                        .textFieldStyle(.plain)
                                        .disablePasswordAutoFill()
                                        .privacySensitive()
                                        .focused($isPasswordFocused)
                                        .onSubmit { submitPasswordFallback() }

                                        Button {
                                            revealPassword.toggle()
                                            isPasswordFocused = true
                                        } label: {
                                            Image(systemName: revealPassword ? "eye.slash" : "eye")
                                                .foregroundStyle(.secondary)
                                                #if os(iOS)
                                                .frame(
                                                    minWidth: VaultTokens.Spacing.minTouchTarget,
                                                    minHeight: VaultTokens.Spacing.minTouchTarget
                                                )
                                                #else
                                                .frame(minWidth: 28, minHeight: 28)
                                                #endif
                                                .contentShape(Rectangle())
                                        }
                                        .buttonStyle(.plain)
                                        .accessibilityLabel(Text(revealPassword ? "Hide password" : "Show password", bundle: .vaultUI))
                                    }
                                    .padding(.leading, 12)
                                    .padding(.trailing, 4)
                                    .frame(minHeight: 44)
                                    .background(VaultTokens.Colors.cardBackground, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                                    .overlay {
                                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                                            .strokeBorder(VaultTokens.Colors.separator, lineWidth: 1)
                                    }
                                    .frame(maxWidth: 300)

                                    Button(action: submitPasswordFallback) {
                                        Text("Unlock", bundle: .vaultUI).frame(minWidth: 160)
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .buttonBorderShape(.capsule)
                                    .disabled(passwordFallback.isEmpty)

                                    if model.isBiometricAvailable {
                                        Button {
                                            passwordFallback = ""
                                            revealPassword = false
                                            model.showPasswordUnlock = false
                                        } label: {
                                            HStack(spacing: 6) {
                                                Image(systemName: biometry.symbolName)
                                                biometry.unlockTitle
                                            }
                                            .font(.subheadline)
                                        }
                                        .buttonStyle(.plain)
                                        .foregroundStyle(Color.accentColor)
                                    }
                                }
                                .onAppear { isPasswordFocused = true }
                            } else {
                                Button(action: model.onUnlock) {
                                    HStack(spacing: 8) {
                                        Image(systemName: biometry.symbolName)
                                        biometry.unlockTitle
                                    }
                                }
                                .buttonStyle(.borderedProminent)
                                .buttonBorderShape(.capsule)
                                .controlSize(.large)

                                Button {
                                    model.showPasswordUnlock = true
                                    isPasswordFocused = true
                                } label: {
                                    Text("Use Master Password", bundle: .vaultUI)
                                        .font(.subheadline)
                                }
                                .buttonStyle(.plain)
                                .foregroundStyle(Color.accentColor)
                            }
                        }
                    }
                    .padding(24)
                    .frame(maxWidth: .infinity, minHeight: proxy.size.height)
                }
                .scrollDismissesKeyboard(.interactively)
            }
            .onDisappear {
                passwordFallback = ""
                revealPassword = false
            }
        }
    }

    private func submitPasswordFallback() {
        let pw = passwordFallback
        guard !pw.isEmpty else { return }
        passwordFallback = ""
        revealPassword = false
        model.onUnlockWithPassword(pw)
    }
}

/// Isolated candidate list child view observing only candidate/fill state (never `searchText` or password `@State`).
private struct AutoFillCandidateListView: View {
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    let model: AutoFillPickerModel
    let onEnterSearchAll: () -> Void
    @State private var selectionTrigger = 0
    @FocusState private var isListFocused: Bool

    var body: some View {
        ScrollViewReader { scrollProxy in
            ScrollView {
                VStack(spacing: 12) {
                    if model.candidates.isEmpty {
                        if model.isSearching {
                            ProgressView()
                                .padding(.top, 48)
                        } else {
                            ContentUnavailableView {
                                Label {
                                    Text(model.isSearchingAll ? "No Results" : "No Matching Items", bundle: .vaultUI)
                                } icon: {
                                    Image(systemName: model.isSearchingAll ? "magnifyingglass" : emptySymbol)
                                }
                            } description: {
                                if model.isSearchingAll {
                                    Text("Try searching by item name, username, or website.", bundle: .vaultUI)
                                }
                            }
                            .padding(.top, 32)
                        }
                    } else {
                        let shape = RoundedRectangle(cornerRadius: VaultTokens.cardCornerRadius, style: .continuous)
                        let recentID = model.isSearchingAll ? nil : model.mostRecentlyUsedID
                        let firstCandidateID = model.candidates.first?.id
                        LazyVStack(spacing: 0) {
                            ForEach(model.candidates) { candidate in
                                if candidate.id != firstCandidateID { Divider().padding(.leading, 68) }
                                Button {
                                    selectionTrigger &+= 1
                                    model.selectedCandidateID = candidate.id
                                    model.onSelect(candidate)
                                } label: {
                                    candidateRow(
                                        candidate,
                                        isRecentlyUsed: candidate.id == recentID,
                                        isFillingRow: model.fillingCandidateID == candidate.id,
                                        isSelected: model.selectedCandidateID == candidate.id
                                    )
                                }
                                .buttonStyle(.plain)
                                .disabled(model.isFilling)
                                .id(candidate.id)
                            }

                            if model.kind != .passkey && !model.isSearchingAll && !model.canUnlock {
                                Divider().padding(.leading, 16)
                                Button(action: onEnterSearchAll) {
                                    HStack(spacing: 10) {
                                        Image(systemName: "magnifyingglass")
                                        Text("Search Other Credentials", bundle: .vaultUI)
                                            .font(.body)
                                        Spacer()
                                    }
                                    .foregroundStyle(Color.accentColor)
                                    .padding(.horizontal, 16)
                                    .frame(minHeight: 52)
                                    .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                                .disabled(model.isFilling)
                            }
                        }
                        .background(VaultTokens.Colors.cardBackground, in: shape)
                        .clipShape(shape)
                        .overlay {
                            if contrast == .increased {
                                shape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 1)
                            }
                        }
                        .padding(.horizontal, 16)

                        if model.isSearchingAll && !model.isSearching && model.candidates.count >= AutoFillPickerModel.searchLimit {
                            Text("Type to narrow results", bundle: .vaultUI)
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                                .frame(maxWidth: .infinity)
                                .padding(.top, 2)
                        }
                    }

                    if model.kind != .passkey && model.candidates.isEmpty && !model.isSearching && !model.isSearchingAll && !model.canUnlock {
                        Button(action: onEnterSearchAll) {
                            Label { Text("Search Other Credentials", bundle: .vaultUI) } icon: { Image(systemName: "magnifyingglass") }
                        }
                        .buttonStyle(.bordered)
                        .buttonBorderShape(.capsule)
                        .disabled(model.isFilling)
                    }
                }
                .padding(.vertical, 8)
            }
            .scrollDismissesKeyboard(.interactively)
            .focusable()
            .focusEffectDisabled()
            .focused($isListFocused)
            .onKeyPress(.return) {
                guard !model.candidates.isEmpty else { return .ignored }
                selectionTrigger &+= 1
                model.fillSelectedCandidate()
                return .handled
            }
            .onChange(of: model.selectedCandidateID) { _, newID in
                if let newID {
                    scrollProxy.scrollTo(newID)
                }
            }
            #if os(macOS)
            .onAppear {
                if !model.isSearchingAll && !model.canUnlock {
                    isListFocused = true
                }
            }
            .onChange(of: model.isSearchingAll) { _, searching in
                if !searching && !model.canUnlock {
                    isListFocused = true
                }
            }
            #endif
        }
        .sensoryFeedback(.selection, trigger: selectionTrigger)
    }

    private var emptySymbol: String {
        switch model.kind {
        case .password: "key.fill"
        case .oneTimeCode: "clock.fill"
        case .passkey: "person.badge.key.fill"
        }
    }

    private func candidateRow(
        _ candidate: CredentialCandidate,
        isRecentlyUsed: Bool,
        isFillingRow: Bool,
        isSelected: Bool
    ) -> some View {
        let trimmedUsername = candidate.username?.trimmingCharacters(in: .whitespacesAndNewlines)
        let hasUsername = (trimmedUsername?.isEmpty == false)
        let primaryLine = hasUsername ? trimmedUsername! : candidate.title
        let kindLabel: String = switch candidate.kind {
        case .passkey:
            String(localized: "Passkey", bundle: .vaultUI)
        case .oneTimeCode:
            String(localized: "Verification Code", bundle: .vaultUI)
        case .password:
            (candidate.hasTOTP && model.autoCopyTOTPOnFill)
                ? String(localized: "Password & Code", bundle: .vaultUI)
                : String(localized: "Password", bundle: .vaultUI)
        }
        let secondaryLine: String = {
            if model.isSearchingAll {
                if let host = candidate.matchedHost, !host.isEmpty {
                    return hasUsername ? "\(candidate.title) · \(host)" : host
                }
                return hasUsername ? candidate.title : kindLabel
            }
            return hasUsername ? "\(candidate.title) · \(kindLabel)" : kindLabel
        }()
        let isAccessibility = dynamicTypeSize.isAccessibilitySize
        let rowLineLimit = isAccessibility ? 3 : 1

        return HStack(spacing: 12) {
            if candidate.kind == .passkey {
                Image(systemName: "person.badge.key.fill")
                    .font(.system(size: 18, weight: .semibold))
                    .foregroundStyle(Color.accentColor)
                    .frame(width: 40, height: 40)
                    .background(
                        VaultTokens.Colors.subtleFill,
                        in: RoundedRectangle(cornerRadius: 40 * VaultTokens.tileCornerFraction, style: .continuous)
                    )
            } else {
                ItemTileBadge(
                    symbolName: "key.fill",
                    monogram: candidate.title,
                    accentColor: ItemTileBadge.deterministicBrandColor(for: candidate.title, fallback: .blue),
                    size: 40
                )
            }

            VStack(alignment: .leading, spacing: 2) {
                Text(primaryLine)
                    .font(.body.weight(.semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(rowLineLimit)
                Text(secondaryLine)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .lineLimit(rowLineLimit)
                if isAccessibility && isRecentlyUsed && !isFillingRow {
                    Text("Recently Used", bundle: .vaultUI)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .background(VaultTokens.Colors.subtleFill, in: Capsule())
                        .padding(.top, 2)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            if isFillingRow {
                ProgressView()
                    .controlSize(.small)
            } else {
                HStack(spacing: 6) {
                    if candidate.reprompt != 0 {
                        Image(systemName: "lock.fill")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                            .accessibilityLabel(Text("Master password reprompt", bundle: .vaultUI))
                    }
                    if isRecentlyUsed && !isAccessibility {
                        Text("Recently Used", bundle: .vaultUI)
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .background(VaultTokens.Colors.subtleFill, in: Capsule())
                    }
                }
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .frame(minHeight: 62)
        .background(isSelected ? Color.accentColor.opacity(contrast == .increased ? 0.22 : 0.14) : Color.clear)
        .contentShape(Rectangle())
    }
}
