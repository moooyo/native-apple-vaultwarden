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
    var candidates: [CredentialCandidate] = []
    var statusMessage: String?
    var statusKind: StatusKind = .loading
    var searchText: String = ""
    var isSearchingAll: Bool = false
    var canUnlock: Bool = false
    var passwordFallback: String = ""

    var onSelect: (CredentialCandidate) -> Void = { _ in }
    var onSearch: (String, Bool) -> Void = { _, _ in }
    var onUnlock: () -> Void = {}
    var onUnlockWithPassword: (String) -> Void = { _ in }
    var onCancel: () -> Void = {}
}

/// AutoFill credential picker aligned with `iPhone-AutoFill.dc.html`:
/// - Header with 22pt OpenVault icon + "OpenVault" + "Choose a credential for <domain>" + 44pt-hit-target circular glass close button
/// - 40pt brand tiles (or subtle-gray tile with blue icon for Passkeys), Line 1 = username, Line 2 = "<title> · Password / Password & Code / Passkey"
/// - "Recently Used" badge on the most recently used match
/// - "Search Other Credentials" expands an inline search bar inside the sheet searching all vault logins
/// - Preserves visible unlock action on iOS (commit bf0b034) plus Master Password fallback
struct AutoFillPickerView: View {
    @Environment(\.colorSchemeContrast) private var contrast
    @Bindable var model: AutoFillPickerModel
    @State private var selectionTrigger = 0
    @State private var showPasswordUnlock = false
    @FocusState private var isSearchFocused: Bool

    private var mostRecentlyUsedID: String? {
        model.candidates
            .compactMap { c -> (String, Date)? in c.lastUsedDate.map { (c.id, $0) } }
            .max(by: { $0.1 < $1.1 })?.0
    }

    var body: some View {
        VStack(spacing: 0) {
            headerBar

            if model.isSearchingAll {
                inlineSearchBar
                    .padding(.horizontal, 16)
                    .padding(.bottom, 10)
            }

            if model.candidates.isEmpty, let status = model.statusMessage {
                statusPlaceholder(message: status)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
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
                            let recentID = model.isSearchingAll ? nil : mostRecentlyUsedID
                            let firstCandidateID = model.candidates.first?.id
                            LazyVStack(spacing: 0) {
                                ForEach(model.candidates) { candidate in
                                    if candidate.id != firstCandidateID { Divider().padding(.leading, 68) }
                                    Button {
                                        selectionTrigger &+= 1
                                        model.onSelect(candidate)
                                    } label: {
                                        candidateRow(candidate, isRecentlyUsed: candidate.id == recentID)
                                    }
                                    .buttonStyle(.plain)
                                }

                                if !model.isSearchingAll && !model.canUnlock {
                                    Divider().padding(.leading, 16)
                                    Button {
                                        enterSearchAllMode()
                                    } label: {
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

                        if model.candidates.isEmpty && !model.isSearchingAll && !model.canUnlock {
                            Button {
                                enterSearchAllMode()
                            } label: {
                                Label { Text("Search Other Credentials", bundle: .vaultUI) } icon: { Image(systemName: "magnifyingglass") }
                            }
                            .buttonStyle(.bordered)
                            .buttonBorderShape(.capsule)
                        }
                    }
                    .padding(.vertical, 8)
                }
            }
        }
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
        .task(id: "\(model.isSearchingAll)-\(model.searchText)") {
            guard model.isSearchingAll else { return }
            let trimmed = model.searchText.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                try? await Task.sleep(for: .milliseconds(120))
                guard !Task.isCancelled else { return }
            }
            model.onSearch(trimmed, true)
        }
        .sensoryFeedback(.selection, trigger: selectionTrigger)
        #if os(macOS)
        .frame(minWidth: 380, idealWidth: 420, minHeight: 420, idealHeight: 480)
        #endif
    }

    private func enterSearchAllMode() {
        model.isSearchingAll = true
        model.searchText = ""
        isSearchFocused = true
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

    private var inlineSearchBar: some View {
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
    }

    private var emptySymbol: String {
        switch model.kind {
        case .password: "key.fill"
        case .oneTimeCode: "clock.fill"
        case .passkey: "person.badge.key.fill"
        }
    }

    @ViewBuilder
    private func statusPlaceholder(message: String) -> some View {
        if model.statusKind == .loading {
            ProgressView(message)
        } else {
            let biometry = VaultBiometryDisplay.current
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
                    if showPasswordUnlock {
                        VStack(spacing: 10) {
                            SecureField("", text: $model.passwordFallback, prompt: Text("Master Password", bundle: .vaultUI))
                                .labelsHidden()
                                .textFieldStyle(.roundedBorder)
                                .disablePasswordAutoFill()
                                .frame(maxWidth: 280)
                                .onSubmit { submitPasswordFallback() }
                            Button(action: submitPasswordFallback) {
                                Text("Unlock", bundle: .vaultUI).frame(minWidth: 160)
                            }
                            .buttonStyle(.borderedProminent)
                            .buttonBorderShape(.capsule)
                            .disabled(model.passwordFallback.isEmpty)
                        }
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

                        Button { showPasswordUnlock = true } label: {
                            Text("Use Master Password", bundle: .vaultUI)
                                .font(.subheadline)
                        }
                        .buttonStyle(.plain)
                        .foregroundStyle(Color.accentColor)
                    }
                }
            }
            .padding(24)
        }
    }

    private func submitPasswordFallback() {
        let pw = model.passwordFallback
        guard !pw.isEmpty else { return }
        model.passwordFallback = ""
        model.onUnlockWithPassword(pw)
    }

    private func candidateRow(_ candidate: CredentialCandidate, isRecentlyUsed: Bool) -> some View {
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

            if isRecentlyUsed {
                Text("Recently Used", bundle: .vaultUI)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(VaultTokens.Colors.subtleFill, in: Capsule())
            } else if candidate.reprompt != 0 {
                Image(systemName: "lock.fill")
                    .font(.caption)
                    .foregroundStyle(VaultTokens.Colors.expiring)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .frame(minHeight: 62)
        .contentShape(Rectangle())
    }
}
