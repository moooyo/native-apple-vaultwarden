#if os(iOS)
@preconcurrency import AuthenticationServices
import SwiftUI
import VaultPrimitives
import VaultAutoFillEngine

/// Coordinates iOS-only AutoFill capabilities:
/// - `ProvidesTextToInsert` (`AutoFillTextInsertView`)
/// - `SupportsGeneratePassword` (interactive & non-UI `ASGeneratePasswordsRequest`)
/// - `SupportsSavePasswordCredentials` (interactive & non-UI `ASSavePasswordRequest`)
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
                    let reader = try await self.host.environment.ensureUnlocked(
                        reason: String(localized: "Unlock OpenVault to insert text from your vault.")
                    )
                    guard !self.isTextInsertInvalidated, !Task.isCancelled else {
                        throw CancellationError()
                    }
                    return try await reader.textInsertableItems(
                        query: query,
                        category: category,
                        limit: 100
                    )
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
                    let reader = try await self.host.environment.ensureUnlocked(
                        reason: String(localized: "Unlock OpenVault to insert text from your vault.")
                    )
                    guard !self.isTextInsertInvalidated, !Task.isCancelled else {
                        throw CancellationError()
                    }
                    return try await reader.textInsertableFields(cipherID: cipherID)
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

    // MARK: - Save Password

    @available(iOS 26.2, *)
    func performWithoutUserInteractionIfPossible(
        savePasswordRequest: ASSavePasswordRequest
    ) {
        // User-initiated and form-submission saves require biometric confirmation UI.
        guard savePasswordRequest.event == .generatedPasswordFilled else {
            let host = self.host
            host.taskTracker.runBackground(priority: .userInitiated) {
                await host.cancelRequest(withCode: .userInteractionRequired)
            }
            return
        }

        let input = DraftPasswordSaveInput(
            serviceID: savePasswordRequest.serviceIdentifier.identifier,
            rawTitle: savePasswordRequest.title,
            sessionID: savePasswordRequest.sessionID,
            username: savePasswordRequest.credential.user,
            password: savePasswordRequest.credential.password
        )
        let host = self.host
        let env = host.environment

        host.taskTracker.runBackground(priority: .userInitiated) {
            do {
                guard !Task.isCancelled else { return }
                let lease = await env.makeLease()
                guard let activeLease = try await lease.activeLease(),
                      !Task.isCancelled else {
                    await host.cancelRequest(withCode: .failed)
                    return
                }
                let normalizedHost = BlindIndex.normalizeDomain(input.serviceID)?.host ?? input.serviceID
                let trimmedTitle = input.rawTitle?.trimmingCharacters(in: .whitespacesAndNewlines)
                let entry = StagedPasswordSave(
                    accountID: activeLease.accountID,
                    sessionID: input.sessionID,
                    state: .draft,
                    targetCipherID: nil,
                    title: (trimmedTitle?.isEmpty == false) ? trimmedTitle! : normalizedHost,
                    serviceIdentifier: normalizedHost,
                    username: input.username,
                    password: input.password
                )
                let inbox = try await env.makeEventInbox()
                guard !Task.isCancelled else { return }
                try await inbox.append(
                    .passwordSaved(entry),
                    lease: lease,
                    expectedSessionID: activeLease.sessionID
                )
                guard !Task.isCancelled else { return }
                await host.completeSavePasswordRequest()
            } catch {
                guard !Task.isCancelled else { return }
                await host.cancelRequest(withCode: .failed)
            }
        }
    }

    @available(iOS 26.2, *)
    func prepareInterface(
        for savePasswordRequest: ASSavePasswordRequest
    ) {
        let serviceID = savePasswordRequest.serviceIdentifier.identifier
        let normalizedHost = BlindIndex.normalizeDomain(serviceID)?.host ?? serviceID
        let initialTitle = savePasswordRequest.title?.trimmingCharacters(in: .whitespacesAndNewlines) ?? normalizedHost
        let initialUser = savePasswordRequest.credential.user
        let password = savePasswordRequest.credential.password
        let sessionID = savePasswordRequest.sessionID

        pickerCoordinator.presentUnlockingPlaceholder(domain: normalizedHost)

        host.taskTracker.runInteractive { [weak self] in
            guard let self else { return }
            do {
                let reader = try await self.host.environment.ensureUnlocked(
                    reason: String(localized: "Authenticate to save this password in OpenVault.")
                )
                guard !Task.isCancelled else { return }
                let matches = (try? await reader.editablePasswordCandidates(forDomain: normalizedHost)) ?? []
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
                                let activeReader = try await self.host.environment.ensureUnlocked(
                                    reason: String(localized: "Authenticate to save this password in OpenVault.")
                                )
                                guard !Task.isCancelled else { return }
                                let result = try await activeReader.stageConfirmedPasswordSave(
                                    sessionID: sessionID,
                                    targetCipherID: targetCipherID,
                                    title: chosenTitle,
                                    serviceIdentifier: normalizedHost,
                                    username: chosenUser,
                                    password: password
                                )
                                guard !Task.isCancelled else { return }
                                let publishedUser = result.staged.username.isEmpty
                                    ? result.staged.title
                                    : result.staged.username
                                await AutoFillDirectFillCoordinator.publishSavedPasswordIdentityBestEffort(
                                    serviceIdentifier: result.normalizedServiceIdentifier,
                                    username: publishedUser,
                                    recordIdentifier: result.recordIdentifier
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

    private struct DraftPasswordSaveInput: Sendable {
        let serviceID: String
        let rawTitle: String?
        let sessionID: String
        let username: String
        let password: String
    }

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
