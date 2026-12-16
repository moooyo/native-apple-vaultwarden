#if os(iOS)
@preconcurrency import AuthenticationServices
import SwiftUI
import VaultBase
import VaultCore

/// Coordinates iOS-only AutoFill capabilities:
/// - `ProvidesTextToInsert` (`AutoFillTextInsertView`)
/// - `SupportsGeneratePassword` (interactive & non-UI `ASGeneratePasswordsRequest`)
/// - `SupportsSavePasswordCredentials` (interactive direct online commit via `AutoFillEngine.savePassword`)
@MainActor
final class AutoFillSaveAndTextInsertCoordinator {
    private unowned let host: any AutoFillExtensionHost
    private unowned let pickerCoordinator: AutoFillPickerCoordinator
    private var isTextInsertInvalidated = false

    init(
        host: any AutoFillExtensionHost,
        pickerCoordinator: AutoFillPickerCoordinator
    ) {
        self.host = host
        self.pickerCoordinator = pickerCoordinator
    }

    func invalidateTextInsert() {
        isTextInsertInvalidated = true
    }

    // MARK: - Text-to-Insert

    func prepareInterfaceForUserChoosingTextToInsert() {
        isTextInsertInvalidated = false
        let view = AutoFillTextInsertView(
            onLoadItems: { [weak self] query, category in
                guard let self, !self.isTextInsertInvalidated else {
                    throw CancellationError()
                }
                return try await self.host.taskTracker.runAwaitedInteractive { [weak self] in
                    guard let self, !self.isTextInsertInvalidated, !Task.isCancelled else {
                        throw CancellationError()
                    }
                    let engine = try await self.host.environment.ensureUnlocked(
                        reason: String(localized: "Unlock OpenVault to insert text from your vault.")
                    )
                    guard !self.isTextInsertInvalidated, !Task.isCancelled else {
                        throw CancellationError()
                    }
                    let items = try await engine.textInsertItems(query: query, limit: 100)
                    if let category {
                        return items.filter { $0.type == category }
                    }
                    return items
                }
            },
            onLoadFields: { [weak self] cipherID in
                guard let self, !self.isTextInsertInvalidated else {
                    throw CancellationError()
                }
                return try await self.host.taskTracker.runAwaitedInteractive { [weak self] in
                    guard let self, !self.isTextInsertInvalidated, !Task.isCancelled else {
                        throw CancellationError()
                    }
                    let engine = try await self.host.environment.ensureUnlocked(
                        reason: String(localized: "Unlock OpenVault to insert text from your vault.")
                    )
                    guard !self.isTextInsertInvalidated, !Task.isCancelled else {
                        throw CancellationError()
                    }
                    return try await engine.textInsertFields(cipherID: cipherID)
                }
            },
            onInsertText: { [weak self] text in
                guard let self, !self.isTextInsertInvalidated else { return }
                self.isTextInsertInvalidated = true
                self.host.taskTracker.runInteractive { [weak self] in
                    guard let self else { return }
                    await self.host.completeTextInsertRequest(with: text)
                }
            },
            onCancel: { [weak self] in
                guard let self, !self.isTextInsertInvalidated else { return }
                self.isTextInsertInvalidated = true
                self.host.taskTracker.runInteractive { [weak self] in
                    guard let self else { return }
                    await self.host.cancelRequest(withCode: .userCanceled)
                }
            }
        )
        host.presentAuxiliaryView(view)
    }

    // MARK: - Generate Password

    @available(iOS 26.2, *)
    func performWithoutUserInteraction(
        generatePasswordsRequest: ASGeneratePasswordsRequest
    ) {
        let rules = Self.mergedPasswordRules(from: generatePasswordsRequest)
        let candidates = rules.generateCandidates()
        let host = self.host

        host.taskTracker.runBackground(priority: .userInitiated) {
            guard !Task.isCancelled else { return }
            guard !candidates.isEmpty else {
                await host.cancelRequest(withCode: .failed)
                return
            }
            await Self.completeGeneratePassword(candidates: candidates, host: host)
        }
    }

    @available(iOS 26.2, *)
    func prepareInterface(
        for generatePasswordsRequest: ASGeneratePasswordsRequest
    ) {
        let rules = Self.mergedPasswordRules(from: generatePasswordsRequest)
        let serviceID = generatePasswordsRequest.serviceIdentifier.identifier
        let generatorView = AutoFillGeneratePasswordView(
            serviceIdentifier: serviceID,
            rules: rules,
            onUsePassword: { [weak self] kind, value in
                guard let self else { return }
                let candidate = ApplePasswordRules.GeneratedCandidate(kind: kind, value: value)
                self.host.taskTracker.runInteractive { [weak self] in
                    guard let self else { return }
                    await Self.completeGeneratePassword(candidates: [candidate], host: self.host)
                }
            },
            onCancel: { [weak self] in
                guard let self else { return }
                self.host.taskTracker.runInteractive { [weak self] in
                    guard let self else { return }
                    await self.host.cancelRequest(withCode: .userCanceled)
                }
            }
        )
        host.presentAuxiliaryView(generatorView)
    }

    // MARK: - Save Password (Direct Online Vaultwarden Commit)

    @available(iOS 26.2, *)
    func performWithoutUserInteractionIfPossible(
        savePasswordRequest _: ASSavePasswordRequest
    ) {
        // V9 commits interactive password saves directly to Vaultwarden after biometric confirmation.
        let host = self.host
        host.taskTracker.runBackground(priority: .userInitiated) {
            await host.cancelRequest(withCode: .userInteractionRequired)
        }
    }

    @available(iOS 26.2, *)
    func prepareInterface(
        for savePasswordRequest: ASSavePasswordRequest
    ) {
        let serviceID = savePasswordRequest.serviceIdentifier.identifier
        let normalizedHost = DomainNormalizer.normalizeURI(serviceID)?.host ?? serviceID
        let initialTitle = savePasswordRequest.title?.trimmingCharacters(in: .whitespacesAndNewlines) ?? normalizedHost
        let initialUser = savePasswordRequest.credential.user
        let password = savePasswordRequest.credential.password

        pickerCoordinator.presentUnlockingPlaceholder(domain: normalizedHost)

        host.taskTracker.runInteractive { [weak self] in
            guard let self else { return }
            do {
                let engine = try await self.host.environment.ensureUnlocked(
                    reason: String(localized: "Authenticate to save this password in OpenVault.")
                )
                guard !Task.isCancelled else { return }
                let matches = (try? await engine.candidates(forDomains: [normalizedHost], kind: .password)) ?? []
                guard !Task.isCancelled else { return }

                let saveView = AutoFillSavePasswordView(
                    serviceIdentifier: normalizedHost,
                    existingMatches: matches,
                    initialTitle: initialTitle,
                    initialUsername: initialUser,
                    password: password,
                    onSave: { [weak self] chosenTitle, chosenUser, targetCipherID in
                        guard let self else { return }
                        self.host.taskTracker.runInteractive { [weak self] in
                            guard let self else { return }
                            do {
                                let activeEngine = try await self.host.environment.ensureUnlocked(
                                    reason: String(localized: "Authenticate to save this password in OpenVault.")
                                )
                                guard !Task.isCancelled else { return }
                                let savedCipherID = try await activeEngine.savePassword(
                                    domain: normalizedHost,
                                    username: chosenUser,
                                    password: password,
                                    title: chosenTitle,
                                    existingCipherID: targetCipherID
                                )
                                guard !Task.isCancelled else { return }
                                let publishedUser = chosenUser.isEmpty ? chosenTitle : chosenUser
                                await AutoFillDirectFillCoordinator.publishSavedPasswordIdentityBestEffort(
                                    serviceIdentifier: normalizedHost,
                                    username: publishedUser,
                                    recordIdentifier: savedCipherID
                                )
                                await self.host.completeSavePasswordRequest()
                            } catch {
                                guard !Task.isCancelled else { return }
                                await self.host.cancelRequest(for: error)
                            }
                        }
                    },
                    onCancel: { [weak self] in
                        guard let self else { return }
                        self.host.taskTracker.runInteractive { [weak self] in
                            guard let self else { return }
                            await self.host.cancelRequest(withCode: .userCanceled)
                        }
                    }
                )
                self.host.presentAuxiliaryView(saveView)
            } catch {
                guard !Task.isCancelled else { return }
                await self.host.cancelRequest(for: error)
            }
        }
    }

    // MARK: - Private Helpers

    @available(iOS 26.2, *)
    private static func completeGeneratePassword(
        candidates: [ApplePasswordRules.GeneratedCandidate],
        host: any AutoFillExtensionHost
    ) async {
        let generated = candidates.map { candidate in
            ASGeneratedPassword(
                kind: asGeneratedKind(candidate.kind),
                value: candidate.value
            )
        }
        await host.completeGeneratePasswordRequest(results: generated)
    }

    @available(iOS 26.2, *)
    private static func mergedPasswordRules(
        from request: ASGeneratePasswordsRequest
    ) -> ApplePasswordRules {
        ApplePasswordRules.merging([
            request.passwordFieldPasswordRules,
            request.confirmPasswordFieldPasswordRules,
            request.passwordRulesFromQuirks,
        ])
    }

    @available(iOS 26.2, *)
    private static func asGeneratedKind(
        _ kind: ApplePasswordRules.CandidateKind
    ) -> ASGeneratedPassword.Kind {
        switch kind {
        case .strong: return .strong
        case .alphanumeric: return .alphanumeric
        case .passphrase: return .passphrase
        }
    }
}
#endif
