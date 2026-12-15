@preconcurrency import AuthenticationServices
import SwiftUI
import VaultDesignSystem
import VaultPrimitives
import VaultAutoFillEngine

/// Coordinates manual AutoFill credential picker flows (passwords, passkeys, and one-time codes),
/// debounced inline search, candidate selection, and picker presentation.
@MainActor
final class AutoFillPickerCoordinator {
    private unowned let host: any AutoFillExtensionHost
    private unowned let directFillCoordinator: AutoFillDirectFillCoordinator

    private var currentServiceIdentifiers: [String] = []
    private var currentDomain: String = ""
    private var currentPasskeyRequestParameters: ASPasskeyCredentialRequestParameters?
    private var currentKindFilter: CredentialCandidateKind?
    private var currentCandidates: [CredentialCandidate] = []

    init(
        host: any AutoFillExtensionHost,
        directFillCoordinator: AutoFillDirectFillCoordinator
    ) {
        self.host = host
        self.directFillCoordinator = directFillCoordinator
    }

    // MARK: - Picker Entry Points

    func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier]
    ) {
        let domains = Self.extractIdentifiers(from: serviceIdentifiers)
        currentPasskeyRequestParameters = nil
        currentKindFilter = .password
        currentServiceIdentifiers = domains
        currentDomain = domains.first ?? ""
        loadPickerCandidates(domains: domains, kind: .password)
    }

    func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier],
        requestParameters: ASPasskeyCredentialRequestParameters
    ) {
        let rpID = requestParameters.relyingPartyIdentifier.trimmingCharacters(in: .whitespacesAndNewlines)
        let domains: [String]
        if !rpID.isEmpty {
            // Restrict passkey discovery strictly to the requested Relying Party so cross-RP
            // serviceIdentifiers can never surface unselectable passkeys.
            domains = [rpID]
        } else {
            domains = Self.extractIdentifiers(from: serviceIdentifiers)
        }
        currentKindFilter = .passkey
        currentServiceIdentifiers = domains
        currentDomain = domains.first ?? ""
        currentPasskeyRequestParameters = requestParameters
        loadPickerCandidates(domains: domains, kind: .passkey)
    }

    func prepareOneTimeCodeCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier]
    ) {
        let domains = Self.extractIdentifiers(from: serviceIdentifiers)
        currentPasskeyRequestParameters = nil
        currentKindFilter = .oneTimeCode
        currentServiceIdentifiers = domains
        currentDomain = domains.first ?? ""
        loadPickerCandidates(domains: domains, kind: .oneTimeCode)
    }

    /// Presents a transient unlocking status view while an auxiliary interactive flow
    /// (such as iOS Save Password confirmation) awaits biometric unlock.
    func presentUnlockingPlaceholder(domain: String = "") {
        currentPasskeyRequestParameters = nil
        currentKindFilter = nil
        currentServiceIdentifiers = domain.isEmpty ? [] : [domain]
        currentDomain = domain
        presentPicker(
            candidates: [],
            status: String(localized: "Unlocking OpenVault…"),
            statusKind: .busy,
            activeSearchQuery: "",
            onRetryUnlock: nil
        )
    }

    // MARK: - Candidate Loading, Search & Selection

    private func loadPickerCandidates(domains: [String], kind: CredentialCandidateKind) {
        presentPicker(
            candidates: [],
            status: String(localized: "Unlocking OpenVault…"),
            statusKind: .busy,
            activeSearchQuery: "",
            onRetryUnlock: nil
        )
        host.taskTracker.runInteractive { [weak self] in
            guard let self else { return }
            do {
                let reader = try await self.host.environment.ensureUnlocked(
                    reason: String(localized: "Unlock OpenVault to browse saved credentials.")
                )
                guard !Task.isCancelled else { return }
                let list = try await reader.candidates(forDomains: domains, kind: kind)
                guard !Task.isCancelled else { return }
                self.presentPicker(
                    candidates: list,
                    status: nil,
                    statusKind: .info,
                    activeSearchQuery: "",
                    onRetryUnlock: nil
                )
            } catch {
                guard !Task.isCancelled else { return }
                await self.host.environment.lockAndReset()
                self.presentPicker(
                    candidates: [],
                    status: error.localizedDescription,
                    statusKind: .error,
                    activeSearchQuery: "",
                    onRetryUnlock: { [weak self] in
                        self?.retryPickerUnlock()
                    }
                )
            }
        }
    }

    private func retryPickerUnlock() {
        loadPickerCandidates(
            domains: currentServiceIdentifiers,
            kind: currentKindFilter ?? .password
        )
    }

    private func handleSearch(_ query: String) {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        host.taskTracker.runSearch { [weak self] in
            guard let self else { return }
            if !trimmed.isEmpty {
                do {
                    try await Task.sleep(for: .milliseconds(120))
                } catch {
                    return
                }
                guard !Task.isCancelled else { return }
            }
            do {
                let reader = try await self.host.environment.makeReader()
                let list: [CredentialCandidate]
                if trimmed.isEmpty {
                    list = try await reader.candidates(
                        forDomains: self.currentServiceIdentifiers,
                        kind: self.currentKindFilter
                    )
                } else {
                    let allMatches = try await reader.searchCandidates(query: trimmed, limit: 100)
                    let activeRequestedRPID = self.activePasskeyRPID()
                    if let currentKindFilter = self.currentKindFilter {
                        list = allMatches.filter { candidate in
                            guard candidate.kind == currentKindFilter else { return false }
                            if candidate.kind == .passkey, let requestedRPID = activeRequestedRPID {
                                return Self.isPasskeyRPID(candidate.rpID, validForRequestedRPID: requestedRPID)
                            }
                            return true
                        }
                    } else if activeRequestedRPID == nil {
                        // In credential-list mode without a passkey assertion request, only password/TOTP logins can be returned.
                        list = allMatches.filter { $0.kind != .passkey }
                    } else if let requestedRPID = activeRequestedRPID {
                        // Never allow manual search to surface cross-RP passkeys for a passkey assertion request.
                        list = allMatches.filter { candidate in
                            candidate.kind != .passkey
                                || Self.isPasskeyRPID(candidate.rpID, validForRequestedRPID: requestedRPID)
                        }
                    } else {
                        list = allMatches
                    }
                }
                guard !Task.isCancelled else { return }
                self.presentPicker(
                    candidates: list,
                    status: nil,
                    statusKind: .info,
                    activeSearchQuery: trimmed,
                    onRetryUnlock: nil
                )
            } catch is CancellationError {
                return
            } catch {
                guard !Task.isCancelled else { return }
                let retryAction: (() -> Void)?
                if let readerError = error as? VaultReaderError {
                    switch readerError {
                    case .locked, .biometricUnavailable, .leaseRevoked:
                        retryAction = { [weak self] in self?.retryPickerUnlock() }
                    default:
                        retryAction = nil
                    }
                } else {
                    retryAction = nil
                }
                self.presentPicker(
                    candidates: [],
                    status: error.localizedDescription,
                    statusKind: .error,
                    activeSearchQuery: "",
                    onRetryUnlock: retryAction
                )
            }
        }
    }

    private func handleSelection(_ candidate: CredentialCandidate) {
        host.taskTracker.runInteractive { [weak self] in
            guard let self else { return }
            do {
                let reader = try await self.host.environment.ensureUnlocked(
                    reason: String(localized: "Authenticate to fill your saved credential.")
                )
                guard !Task.isCancelled else { return }

                switch candidate.kind {
                case .password:
                    let filled = try await reader.fillPassword(
                        cipherID: candidate.cipherID,
                        includeTOTP: AutoFillDirectFillCoordinator.shouldCopyTOTPOnFill()
                    )
                    guard !Task.isCancelled else { return }
                    if let otp = filled.oneTimeCode {
                        AutoFillDirectFillCoordinator.copyOneTimeCodeLocally(otp)
                    }
                    let targetDomain = self.currentDomain.isEmpty ? (candidate.domain ?? "") : self.currentDomain
                    if !targetDomain.isEmpty {
                        await self.directFillCoordinator.issueConditionalPasskeyUpgradeTicketIfEligible(
                            reader: reader,
                            cipherID: filled.cipherID,
                            domain: targetDomain,
                            username: filled.username
                        )
                    }
                    let cred = ASPasswordCredential(user: filled.username, password: filled.password)
                    await self.host.completePasswordRequest(with: cred)

                case .oneTimeCode:
                    let filled = try await reader.fillOneTimeCode(cipherID: candidate.cipherID)
                    guard !Task.isCancelled else { return }
                    let cred = ASOneTimeCodeCredential(code: filled.code)
                    await self.host.completeOneTimeCodeRequest(with: cred)

                case .passkey:
                    guard let passkeyParams = self.currentPasskeyRequestParameters else {
                        throw VaultReaderError.invalidCredentialMaterial
                    }
                    let clientDataHash = passkeyParams.clientDataHash
                    let requestedRPID = passkeyParams.relyingPartyIdentifier
                    guard let normalizedRequestedRPID = BlindIndex.normalizeRPID(requestedRPID),
                          Self.isPasskeyRPID(candidate.rpID, validForRequestedRPID: normalizedRequestedRPID) else {
                        throw VaultReaderError.invalidCredentialMaterial
                    }
                    let relyingParty = normalizedRequestedRPID
                    self.presentPicker(
                        candidates: self.currentCandidates,
                        status: String(localized: "Signing in with passkey…"),
                        statusKind: .busy
                    )
                    let assertion = try await reader.assertPasskey(
                        recordIdentifier: candidate.id,
                        rpID: relyingParty,
                        credentialID: candidate.credentialID,
                        clientDataHash: clientDataHash,
                        userVerified: true
                    )
                    guard !Task.isCancelled else { return }
                    let cred = ASPasskeyAssertionCredential(
                        userHandle: assertion.userHandle,
                        relyingParty: relyingParty,
                        signature: assertion.signature,
                        clientDataHash: clientDataHash,
                        authenticatorData: assertion.authenticatorData,
                        credentialID: assertion.credentialID
                    )
                    self.presentPicker(
                        candidates: self.currentCandidates,
                        status: String(localized: "Signed in with passkey"),
                        statusKind: .success
                    )
                    try? await Task.sleep(for: .milliseconds(450))
                    guard !Task.isCancelled else { return }
                    await self.host.completePasskeyAssertionRequest(with: cred)
                }
            } catch {
                guard !Task.isCancelled else { return }
                await self.host.cancelRequest(for: error)
            }
        }
    }

    // MARK: - Picker Presentation & Helpers

    private func presentPicker(
        candidates: [CredentialCandidate],
        status: String?,
        statusKind: AutoFillStatusKind = .info,
        activeSearchQuery: String = "",
        onRetryUnlock: (() -> Void)? = nil
    ) {
        currentCandidates = candidates
        let pickerView = AutoFillPickerView(
            requestingDomain: currentDomain,
            requestedKind: currentKindFilter,
            candidates: candidates,
            statusMessage: status,
            statusKind: statusKind,
            activeSearchQuery: activeSearchQuery,
            showSearchOther: onRetryUnlock == nil,
            onSearch: { [weak self] query in self?.handleSearch(query) },
            onSelect: { [weak self] candidate in self?.handleSelection(candidate) },
            onCancel: { [weak self] in
                guard let self else { return }
                self.host.taskTracker.runInteractive { [weak self] in
                    guard let self else { return }
                    await self.host.cancelRequest(withCode: .userCanceled)
                }
            }
        )
        let rootView = AutoFillPickerContainerView(
            picker: pickerView,
            onRetryUnlock: onRetryUnlock
        )
        host.presentPickerRootView(rootView)
    }

    private func activePasskeyRPID() -> String? {
        guard let rpID = currentPasskeyRequestParameters?.relyingPartyIdentifier,
              !rpID.isEmpty else {
            return nil
        }
        return rpID
    }

    private static func extractIdentifiers(
        from serviceIdentifiers: [ASCredentialServiceIdentifier]
    ) -> [String] {
        var result: [String] = []
        var seen = Set<String>()
        for service in serviceIdentifiers {
            let trimmed = service.identifier.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            let key = trimmed.lowercased()
            if seen.insert(key).inserted {
                result.append(trimmed)
            }
        }
        return result
    }

    private static func isPasskeyRPID(
        _ candidateRPID: String?,
        validForRequestedRPID requestedRPID: String
    ) -> Bool {
        guard let normalizedRequested = BlindIndex.normalizeRPID(requestedRPID),
              let rawCandidate = candidateRPID,
              let normalizedCandidate = BlindIndex.normalizeRPID(rawCandidate) else {
            return false
        }
        return normalizedCandidate == normalizedRequested
    }
}

/// Hosts `AutoFillPickerView` and surfaces an interactive "Unlock Again" retry bar when
/// biometric unlock fails or is canceled in picker mode so the user is never stranded.
struct AutoFillPickerContainerView: View {
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorSchemeContrast) private var contrast

    let picker: AutoFillPickerView
    let onRetryUnlock: (() -> Void)?

    var body: some View {
        let glassStyle = GlassResolution.resolve(
            reduceTransparency: reduceTransparency,
            colorSchemeContrast: contrast
        )

        picker
            #if os(macOS)
            .macScreenCaptureProtected()
            #endif
            .safeAreaInset(edge: .bottom, spacing: 0) {
                if let onRetryUnlock {
                    Group {
                        if glassStyle == .glass {
                            Button(action: onRetryUnlock) {
                                Label(
                                    String(localized: "Unlock Again"),
                                    systemImage: "lock.open.fill"
                                )
                                .font(.body.weight(.semibold))
                                .frame(maxWidth: .infinity)
                                .frame(minHeight: VaultTokens.Spacing.minTouchTarget - 12)
                            }
                            .buttonStyle(.glassProminent)
                            .controlSize(.large)
                            .buttonBorderShape(.capsule)
                            .accessibilityIdentifier("autofill-unlock-again-button")
                        } else {
                            ProminentActionButton(
                                title: String(localized: "Unlock Again"),
                                systemImage: "lock.open.fill",
                                action: onRetryUnlock
                            )
                            .accessibilityIdentifier("autofill-unlock-again-button")
                            .padding(.horizontal, VaultTokens.Spacing.lg)
                            .padding(.vertical, VaultTokens.Spacing.md)
                            .background(VaultTokens.Colors.groupedBackground)
                            .overlay(alignment: .top) {
                                Rectangle()
                                    .fill(contrast == .increased ? VaultTokens.Colors.highContrastBorder : VaultTokens.Colors.separator)
                                    .frame(height: contrast == .increased ? 1 : 0.5)
                            }
                        }
                    }
                    .padding(.horizontal, glassStyle == .glass ? VaultTokens.Spacing.lg : 0)
                    .padding(.vertical, glassStyle == .glass ? VaultTokens.Spacing.md : 0)
                }
            }
    }
}
