import Observation
import SwiftUI
import VaultCore
import VaultUI

@MainActor
@Observable
final class AutoFillPickerModel {
    enum StatusKind: Equatable { case loading, info, error }

    var domainLabel: String = ""
    var kind: CredentialKind = .password
    var candidates: [CredentialCandidate] = [] {
        didSet {
            mostRecentlyUsedID = Self.computeMostRecentlyUsedID(in: candidates)
        }
    }
    private(set) var mostRecentlyUsedID: String?
    var statusMessage: String?
    var statusKind: StatusKind = .loading
    var searchText: String = ""
    var isSearchingAll: Bool = false
    var canUnlock: Bool = false
    var isBiometricAvailable: Bool = false
    var isFilling: Bool = false
    var fillingCandidateID: String?

    var onSelect: (CredentialCandidate) -> Void = { _ in }
    var onSearch: (String, Bool) -> Void = { _, _ in }
    var onUnlock: () -> Void = {}
    var onUnlockWithPassword: (String) -> Void = { _ in }
    var onCancel: () -> Void = {}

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
/// - "Recently Used" badge on the most recently used match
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

            if model.candidates.isEmpty, let status = model.statusMessage {
                AutoFillUnlockPlaceholderView(model: model, message: status)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                AutoFillCandidateListView(
                    model: model,
                    onEnterSearchAll: {
                        model.isSearchingAll = true
                        model.searchText = ""
                    }
                )
            }
        }
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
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
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                if !model.searchText.isEmpty {
                    Button { model.searchText = "" } label: {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(Text("Clear search", bundle: .vaultUI))
                }
            }
            .padding(.horizontal, 14)
            .frame(height: 44)
            .background(VaultTokens.Colors.subtleFill, in: Capsule())

            Button {
                model.isSearchingAll = false
                model.searchText = ""
                isSearchFocused = false
                model.onSearch("", false)
            } label: {
                Text("Cancel", bundle: .vaultUI)
                    .font(.body)
                    .padding(.horizontal, 14)
                    .frame(height: 44)
                    .glassEffect(.regular.interactive(), in: Capsule())
            }
            .buttonStyle(.plain)
        }
        .disabled(model.isFilling)
        .onAppear { isSearchFocused = true }
        .task(id: model.searchText) {
            let trimmed = model.searchText.trimmingCharacters(in: .whitespacesAndNewlines)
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
    let model: AutoFillPickerModel
    let message: String

    @State private var showPasswordUnlock = false
    @State private var passwordFallback = ""
    @FocusState private var isPasswordFocused: Bool

    var body: some View {
        if model.statusKind == .loading {
            ProgressView(message)
        } else {
            let biometry = VaultBiometryDisplay.current
            let shouldShowPassword = showPasswordUnlock || !model.isBiometricAvailable
            VStack(spacing: 14) {
                Image(systemName: model.statusKind == .error ? "exclamationmark.triangle" : "lock.fill")
                    .font(.system(size: 32))
                    .foregroundStyle(.secondary)
                Text(message)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 24)

                if model.canUnlock {
                    if shouldShowPassword {
                        VStack(spacing: 10) {
                            SecureField("", text: $passwordFallback, prompt: Text("Master Password", bundle: .vaultUI))
                                .labelsHidden()
                                .textFieldStyle(.roundedBorder)
                                .disablePasswordAutoFill()
                                .privacySensitive()
                                .focused($isPasswordFocused)
                                .frame(maxWidth: 280)
                                .onSubmit { submitPasswordFallback() }
                            Button(action: submitPasswordFallback) {
                                Text("Unlock", bundle: .vaultUI).frame(minWidth: 160)
                            }
                            .buttonStyle(.borderedProminent)
                            .buttonBorderShape(.capsule)
                            .disabled(passwordFallback.isEmpty)

                            if model.isBiometricAvailable {
                                Button {
                                    passwordFallback = ""
                                    showPasswordUnlock = false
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
                            showPasswordUnlock = true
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
            .onDisappear { passwordFallback = "" }
        }
    }

    private func submitPasswordFallback() {
        let pw = passwordFallback
        guard !pw.isEmpty else { return }
        passwordFallback = ""
        model.onUnlockWithPassword(pw)
    }
}

/// Isolated candidate list child view observing only candidate/fill state (never `searchText` or password `@State`).
private struct AutoFillCandidateListView: View {
    @Environment(\.colorSchemeContrast) private var contrast
    let model: AutoFillPickerModel
    let onEnterSearchAll: () -> Void
    @State private var selectionTrigger = 0

    var body: some View {
        ScrollView {
            VStack(spacing: 12) {
                if !model.candidates.isEmpty, model.statusKind == .error, let message = model.statusMessage {
                    ErrorBannerView(message: message)
                        .padding(.horizontal, 16)
                }

                if model.candidates.isEmpty {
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
                } else {
                    let shape = RoundedRectangle(cornerRadius: VaultTokens.cardCornerRadius, style: .continuous)
                    let recentID = model.isSearchingAll ? nil : model.mostRecentlyUsedID
                    let firstCandidateID = model.candidates.first?.id
                    LazyVStack(spacing: 0) {
                        ForEach(model.candidates) { candidate in
                            if candidate.id != firstCandidateID { Divider().padding(.leading, 68) }
                            Button {
                                selectionTrigger &+= 1
                                model.onSelect(candidate)
                            } label: {
                                candidateRow(
                                    candidate,
                                    isRecentlyUsed: candidate.id == recentID,
                                    isFillingRow: model.fillingCandidateID == candidate.id
                                )
                            }
                            .buttonStyle(.plain)
                            .disabled(model.isFilling)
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
                    .overlay {
                        if contrast == .increased {
                            shape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 1)
                        }
                    }
                    .padding(.horizontal, 16)
                }

                if model.kind != .passkey && model.candidates.isEmpty && !model.isSearchingAll && !model.canUnlock {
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
        isFillingRow: Bool
    ) -> some View {
        let primaryLine = (candidate.username?.isEmpty == false) ? candidate.username! : candidate.title
        let secondaryLine: String = {
            if model.isSearchingAll {
                if let host = candidate.matchedHost, !host.isEmpty {
                    return "\(candidate.title) · \(host)"
                }
                return candidate.title
            }
            switch candidate.kind {
            case .passkey:
                return String(localized: "Passkey", bundle: .vaultUI)
            case .oneTimeCode:
                return "\(candidate.title) · " + String(localized: "Verification Code", bundle: .vaultUI)
            case .password:
                if candidate.hasTOTP {
                    return "\(candidate.title) · " + String(localized: "Password & Code", bundle: .vaultUI)
                }
                return "\(candidate.title) · " + String(localized: "Password", bundle: .vaultUI)
            }
        }()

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
                    .lineLimit(1)
                Text(secondaryLine)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            if isFillingRow {
                ProgressView()
                    .controlSize(.small)
            } else if isRecentlyUsed {
                Text("Recently Used", bundle: .vaultUI)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(VaultTokens.Colors.subtleFill, in: Capsule())
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .frame(minHeight: 62)
        .contentShape(Rectangle())
    }
}
