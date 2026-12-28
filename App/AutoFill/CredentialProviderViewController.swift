@preconcurrency import AuthenticationServices
import SwiftUI
import VaultBase
import VaultCore
import VaultUI

#if canImport(UIKit)
import UIKit
typealias PlatformHostingController = UIHostingController
#elseif canImport(AppKit)
import AppKit
typealias PlatformHostingController = NSHostingController
#endif

/// Single-class AutoFill credential provider backed by unified `VaultEngine(mode: .autoFill)`.
@MainActor
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private enum PickerUnlockMethod {
        case biometrics
        case password(String)
    }

    private let pickerModel = AutoFillPickerModel()
    private var hostingController: PlatformHostingController<AnyView>?
    private var engine: VaultEngine?
    private var activeTask: Task<Void, Never>?
    private var searchTask: Task<Void, Never>?
    private var teardownTask: Task<Void, Never>?
    private var cancelPendingMasterPasswordUnlock: (@MainActor () -> Void)?

    private var activeDomains: [String] = []
    private var activePasskeyParams: ASPasskeyCredentialRequestParameters?
    private var isShowingPicker = false
    private var isTornDown = false
    private var didFinishExtensionRequest = false
    #if os(iOS)
    private weak var presentedRepromptController: UIViewController?
    #endif

    private var biometricFallbackTitle: String {
        String(localized: "Use Master Password", bundle: .vaultUI)
    }

    #if canImport(UIKit)
    nonisolated(unsafe) private var lifecycleObservers: [any NSObjectProtocol] = []

    override func viewDidLoad() {
        super.viewDidLoad()
        installLifecycleObserversIfNeeded()
    }

    deinit {
        for observer in lifecycleObservers {
            NotificationCenter.default.removeObserver(observer)
        }
    }

    private func installLifecycleObserversIfNeeded() {
        guard lifecycleObservers.isEmpty else { return }
        let center = NotificationCenter.default
        lifecycleObservers = [
            center.addObserver(
                forName: NSNotification.Name.NSExtensionHostDidEnterBackground,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                MainActor.assumeIsolated {
                    self?.cancel(code: .userCanceled)
                }
            },
            center.addObserver(
                forName: UIApplication.protectedDataWillBecomeUnavailableNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                MainActor.assumeIsolated {
                    self?.cancel(code: .userCanceled)
                }
            },
        ]
    }

    override func didReceiveMemoryWarning() {
        super.didReceiveMemoryWarning()
        if let engine { Task { await engine.handleMemoryWarning() } }
    }

    override func viewDidDisappear(_ animated: Bool) {
        super.viewDidDisappear(animated)
        teardown()
    }
    #elseif canImport(AppKit)
    override func loadView() {
        let preferred = NSSize(width: 420, height: 480)
        self.preferredContentSize = preferred
        self.view = NSView(frame: NSRect(origin: .zero, size: preferred))
    }

    override func viewDidDisappear() {
        super.viewDidDisappear()
        teardown()
    }
    #endif

    // MARK: - Direct QuickType Fill

    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        resetRequestLifecycle()
        runTask { [weak self] in
            guard let self else { return }
            do {
                let engine = try self.ensureEngine()
                guard await engine.unlockFromHostSession() else {
                    guard !Task.isCancelled, !self.isTornDown else { return }
                    self.cancel(code: .userInteractionRequired)
                    return
                }
                guard !Task.isCancelled, !self.isTornDown else { return }
                try await self.fulfillCredentialRequest(credentialRequest, using: engine, domainLabel: nil)
            } catch {
                guard !Task.isCancelled, !self.isTornDown else { return }
                if let af = error as? AutoFillError,
                   af == .itemNotFound || af == .domainMismatch || af == .repromptRequired {
                    await SystemCredentialIdentityPublisher.removeStaleBestEffort(credentialRequest.credentialIdentity)
                    self.cancel(for: error)
                    return
                }
                if (error as? AutoFillError) == .locked || (error as? VaultCoreError) == .locked {
                    self.cancel(code: .userInteractionRequired)
                    return
                }
                self.cancel(for: error)
            }
        }
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        resetRequestLifecycle()
        let rawDomain: String = {
            switch credentialRequest {
            case let req as ASPasswordCredentialRequest:
                return (req.credentialIdentity as? ASPasswordCredentialIdentity)?.serviceIdentifier.identifier ?? "OpenVault"
            case let req as ASPasskeyCredentialRequest:
                return (req.credentialIdentity as? ASPasskeyCredentialIdentity)?.relyingPartyIdentifier ?? "OpenVault"
            case let req as ASOneTimeCodeCredentialRequest:
                return (req.credentialIdentity as? ASOneTimeCodeCredentialIdentity)?.serviceIdentifier.identifier ?? "OpenVault"
            default:
                return "OpenVault"
            }
        }()
        let domainLabel = DomainNormalizer.extractHost(rawDomain, includeAppSchemes: true) ?? rawDomain

        presentUnlocking(domain: domainLabel)
        runTask { [weak self] in
            guard let self else { return }
            do {
                let engine = try await self.unlockEngineWithFallback(
                    domain: domainLabel,
                    reason: String(localized: "Authenticate to fill your credential.", bundle: .vaultUI)
                )
                guard !Task.isCancelled, !self.isTornDown else { return }
                try await self.fulfillCredentialRequest(credentialRequest, using: engine, domainLabel: domainLabel)
            } catch {
                guard !Task.isCancelled, !self.isTornDown else { return }
                if let af = error as? AutoFillError,
                   af == .itemNotFound || af == .domainMismatch || af == .repromptRequired {
                    await SystemCredentialIdentityPublisher.removeStaleBestEffort(credentialRequest.credentialIdentity)
                }
                self.cancel(for: error)
            }
        }
    }

    private func fulfillCredentialRequest(
        _ credentialRequest: any ASCredentialRequest,
        using engine: VaultEngine,
        domainLabel: String?
    ) async throws {
        switch credentialRequest {
        case let req as ASPasswordCredentialRequest:
            guard let id = req.credentialIdentity as? ASPasswordCredentialIdentity,
                  let cipherID = id.recordIdentifier, !cipherID.isEmpty else {
                throw AutoFillError.itemNotFound
            }
            let policy = await engine.policy()
            try await completePasswordFill(
                engine: engine,
                cipherID: cipherID,
                expectedDomains: [id.serviceIdentifier.identifier],
                policy: policy
            )

        case let req as ASPasskeyCredentialRequest:
            guard let id = req.credentialIdentity as? ASPasskeyCredentialIdentity,
                  let cipherID = id.recordIdentifier, !cipherID.isEmpty else {
                throw AutoFillError.invalidCredentialMaterial
            }
            if let domainLabel {
                presentUnlocking(domain: domainLabel)
            }
            try await completePasskeyAssertion(
                engine: engine,
                cipherID: cipherID,
                credentialID: id.credentialID,
                rpID: id.relyingPartyIdentifier,
                clientDataHash: req.clientDataHash
            )

        case let req as ASOneTimeCodeCredentialRequest:
            guard let id = req.credentialIdentity as? ASOneTimeCodeCredentialIdentity,
                  let cipherID = id.recordIdentifier, !cipherID.isEmpty else {
                throw AutoFillError.itemNotFound
            }
            try await completeTOTPFill(
                engine: engine,
                cipherID: cipherID,
                expectedDomains: [id.serviceIdentifier.identifier]
            )

        default:
            throw AutoFillError.invalidCredentialMaterial
        }
    }

    // MARK: - Interactive Passkey Registration

    override func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        resetRequestLifecycle()
        guard let request = registrationRequest as? ASPasskeyCredentialRequest,
              let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity else {
            cancel(for: AutoFillError.invalidCredentialMaterial)
            return
        }

        let displayDomain = DomainNormalizer.extractHost(identity.relyingPartyIdentifier, includeAppSchemes: true)
            ?? identity.relyingPartyIdentifier
        presentUnlocking(domain: displayDomain)
        runTask { [weak self] in
            guard let self else { return }
            do {
                let engine = try await self.unlockEngineWithFallback(
                    domain: displayDomain,
                    reason: String(localized: "Authenticate to save a new passkey in OpenVault.", bundle: .vaultUI)
                )
                guard !Task.isCancelled, !self.isTornDown else { return }
                self.presentUnlocking(domain: displayDomain)

                let algorithms = request.supportedAlgorithms.compactMap { COSEAlgorithm(rawValue: $0.rawValue) }
                if !request.supportedAlgorithms.isEmpty && algorithms.isEmpty {
                    throw AutoFillError.unsupportedAlgorithm
                }
                let excluded = (request.excludedCredentials ?? []).map(\.credentialID)

                // Attach to an existing matching login for the same exact RP + username instead of creating a duplicate item.
                let targetCipherID = (try? await engine.findExistingLoginForPasskeyRegistration(
                    rpID: identity.relyingPartyIdentifier,
                    userName: identity.userName
                ))?.cipherID

                let output = try await engine.registerPasskey(
                    rpID: identity.relyingPartyIdentifier,
                    rpName: identity.relyingPartyIdentifier,
                    userHandle: identity.userHandle,
                    userName: identity.userName,
                    userDisplayName: identity.userName,
                    clientDataHash: request.clientDataHash,
                    supportedAlgorithms: algorithms.isEmpty ? [.es256, .edDSA] : algorithms,
                    excludedCredentialIDs: excluded,
                    targetCipherID: targetCipherID
                )
                guard !Task.isCancelled, !self.isTornDown else { return }

                let normalizedRP = DomainNormalizer.normalizeRPID(identity.relyingPartyIdentifier) ?? identity.relyingPartyIdentifier
                await SystemCredentialIdentityPublisher.saveBestEffort([
                    PublishedCredentialIdentity(
                        recordIdentifier: output.cipherID,
                        kind: .passkey,
                        serviceIdentifier: normalizedRP,
                        user: identity.userName,
                        rpID: normalizedRP,
                        credentialID: output.credentialID,
                        userHandle: identity.userHandle,
                        rank: 15
                    ),
                ])
                let credential = ASPasskeyRegistrationCredential(
                    relyingParty: identity.relyingPartyIdentifier,
                    clientDataHash: request.clientDataHash,
                    credentialID: output.credentialID,
                    attestationObject: output.attestationObject
                )
                await self.finishAndComplete { context in
                    await context.completeRegistrationRequest(using: credential)
                }
            } catch {
                guard !Task.isCancelled, !self.isTornDown else { return }
                self.cancel(for: error)
            }
        }
    }

    // MARK: - Manual Credential Picker

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        let domains = serviceIdentifiers.map(\.identifier)
        preparePicker(domains: domains, displayDomain: domains.first, kind: .password, passkeyParams: nil)
    }

    override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier],
        requestParameters: ASPasskeyCredentialRequestParameters
    ) {
        // Passkey-initiated pickers strictly list matching passkeys for the requested RP ID
        // without mixing in non-passkey password items.
        _ = serviceIdentifiers
        preparePicker(
            domains: [requestParameters.relyingPartyIdentifier],
            displayDomain: requestParameters.relyingPartyIdentifier,
            kind: .passkey,
            passkeyParams: requestParameters
        )
    }

    override func prepareOneTimeCodeCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        let domains = serviceIdentifiers.map(\.identifier)
        preparePicker(domains: domains, displayDomain: domains.first, kind: .oneTimeCode, passkeyParams: nil)
    }

    private func preparePicker(
        domains: [String],
        displayDomain: String?,
        kind: CredentialKind,
        passkeyParams: ASPasskeyCredentialRequestParameters?
    ) {
        resetRequestLifecycle()
        activeDomains = domains
        activePasskeyParams = passkeyParams
        pickerModel.domainLabel = displayDomain.flatMap {
            DomainNormalizer.extractHost($0, includeAppSchemes: true) ?? $0
        } ?? ""
        pickerModel.kind = kind
        pickerModel.candidates = []
        pickerModel.selectedCandidateID = nil
        pickerModel.searchText = ""
        pickerModel.isSearchingAll = false
        pickerModel.isSearching = false
        pickerModel.isFilling = false
        pickerModel.fillingCandidateID = nil
        pickerModel.statusKind = .loading
        pickerModel.statusMessage = String(localized: "Unlocking OpenVault…", bundle: .vaultUI)
        pickerModel.canUnlock = false
        pickerModel.showPasswordUnlock = false
        pickerModel.isBiometricAvailable = false
        pickerModel.onCancel = { [weak self] in self?.cancel(code: .userCanceled) }
        pickerModel.onUnlock = { [weak self] in self?.performPickerUnlock(using: .biometrics) }
        pickerModel.onUnlockWithPassword = { [weak self] pw in self?.performPickerUnlock(using: .password(pw)) }
        pickerModel.onSearch = { [weak self] query, searchAll in self?.handleSearch(query: query, searchAll: searchAll) }
        pickerModel.onSelect = { [weak self] candidate in self?.handleSelection(candidate) }
        embedPickerView()

        runTask { [weak self] in
            guard let self else { return }
            do {
                let engine = try self.ensureEngine()
                var unlocked = await engine.isUnlocked
                if !unlocked {
                    unlocked = await engine.unlockFromHostSession()
                }
                if unlocked {
                    guard !Task.isCancelled, !self.isTornDown else { return }
                    self.pickerModel.canUnlock = false
                    self.pickerModel.showPasswordUnlock = false
                    let shouldAutoSearch = self.activeDomains.isEmpty && kind != .passkey
                    self.pickerModel.isSearching = true
                    self.pickerModel.isSearchingAll = shouldAutoSearch
                    self.handleSearch(query: "", searchAll: shouldAutoSearch)
                    return
                }
                let bioAvailable = await engine.isBiometricUnlockAvailable()
                guard !Task.isCancelled, !self.isTornDown else { return }
                self.pickerModel.isBiometricAvailable = bioAvailable
                if bioAvailable {
                    self.performPickerUnlock(using: .biometrics)
                    return
                }
                self.pickerModel.showPasswordUnlock = true
                self.pickerModel.statusKind = .info
                self.pickerModel.statusMessage = String(localized: "Unlock OpenVault to browse credentials.", bundle: .vaultUI)
                self.pickerModel.canUnlock = true
            } catch {
                guard !Task.isCancelled, !self.isTornDown else { return }
                self.pickerModel.statusKind = .error
                self.pickerModel.statusMessage = error.localizedDescription
                self.pickerModel.canUnlock = false
            }
        }
    }

    private func performPickerUnlock(using method: PickerUnlockMethod) {
        pickerModel.statusKind = .loading
        pickerModel.statusMessage = String(localized: "Unlocking OpenVault…", bundle: .vaultUI)
        pickerModel.canUnlock = false
        runTask { [weak self] in
            guard let self else { return }
            do {
                let engine = try self.ensureEngine()
                switch method {
                case .biometrics:
                    _ = try await engine.unlockWithBiometrics(
                        reason: String(localized: "Unlock OpenVault to browse credentials.", bundle: .vaultUI),
                        fallbackTitle: self.biometricFallbackTitle
                    )
                case .password(let password):
                    _ = try await engine.unlockWithPassword(password)
                }
                guard !Task.isCancelled, !self.isTornDown else { return }
                self.pickerModel.showPasswordUnlock = false
                let shouldAutoSearch = self.pickerModel.isSearchingAll || (self.activeDomains.isEmpty && self.pickerModel.kind != .passkey)
                self.pickerModel.isSearching = true
                self.pickerModel.isSearchingAll = shouldAutoSearch
                self.handleSearch(
                    query: self.pickerModel.searchText.trimmingCharacters(in: .whitespacesAndNewlines),
                    searchAll: shouldAutoSearch
                )
            } catch {
                guard !Task.isCancelled, !self.isTornDown else { return }
                if case VaultCoreError.securityBridge(.userFallback) = error {
                    self.pickerModel.candidates = []
                    self.pickerModel.showPasswordUnlock = true
                    self.pickerModel.statusKind = .info
                    self.pickerModel.statusMessage = String(localized: "Enter your master password to unlock OpenVault.", bundle: .vaultUI)
                    self.pickerModel.canUnlock = true
                    return
                }
                if case VaultCoreError.cancelled = error {
                    self.pickerModel.candidates = []
                    self.pickerModel.showPasswordUnlock = false
                    self.pickerModel.statusKind = .info
                    self.pickerModel.statusMessage = String(localized: "Unlock OpenVault to browse credentials.", bundle: .vaultUI)
                    self.pickerModel.canUnlock = true
                    return
                }
                if case VaultCoreError.securityBridge(.userCancelled) = error {
                    self.pickerModel.candidates = []
                    self.pickerModel.showPasswordUnlock = false
                    self.pickerModel.statusKind = .info
                    self.pickerModel.statusMessage = String(localized: "Unlock OpenVault to browse credentials.", bundle: .vaultUI)
                    self.pickerModel.canUnlock = true
                    return
                }
                if case VaultCoreError.securityBridge(.biometricInvalidated) = error {
                    self.pickerModel.isBiometricAvailable = false
                    self.pickerModel.showPasswordUnlock = true
                } else if case .password = method {
                    self.pickerModel.showPasswordUnlock = true
                }
                self.pickerModel.candidates = []
                self.pickerModel.statusKind = .error
                self.pickerModel.statusMessage = error.localizedDescription
                self.pickerModel.canUnlock = true
            }
        }
    }

    private func handleSearch(query: String, searchAll: Bool) {
        searchTask?.cancel()
        pickerModel.isSearching = true
        searchTask = Task { [weak self] in
            guard let self, !self.isTornDown, let engine = self.engine, await engine.isUnlocked else {
                if !Task.isCancelled {
                    self?.pickerModel.isSearching = false
                }
                return
            }
            do {
                self.pickerModel.autoCopyTOTPOnFill = (await engine.policy()).autoCopyTOTPOnFill
                let results: [CredentialCandidate]
                if let params = self.activePasskeyParams, self.pickerModel.kind == .passkey {
                    let rpID = params.relyingPartyIdentifier
                    let allowed = params.allowedCredentials
                    let rawPasskeys: [CredentialCandidate]
                    if query.isEmpty {
                        rawPasskeys = try await engine.candidates(
                            forDomains: [rpID],
                            kind: .passkey,
                            includeReprompt: true
                        )
                    } else {
                        rawPasskeys = try await engine.searchCandidates(
                            query: query,
                            kind: .passkey,
                            rpID: rpID,
                            limit: AutoFillPickerModel.searchLimit,
                            includeReprompt: true
                        )
                    }
                    results = Self.filterAllowedPasskeys(rawPasskeys, allowedCredentials: allowed)
                } else if !searchAll && query.isEmpty {
                    if self.activeDomains.isEmpty {
                        results = try await engine.searchCandidates(
                            query: "",
                            kind: self.pickerModel.kind,
                            rpID: nil,
                            limit: AutoFillPickerModel.searchLimit,
                            includeReprompt: true
                        )
                    } else {
                        results = try await engine.candidates(
                            forDomains: self.activeDomains,
                            kind: self.pickerModel.kind,
                            includeReprompt: true
                        )
                    }
                } else {
                    results = try await engine.searchCandidates(
                        query: query,
                        kind: self.pickerModel.kind,
                        rpID: nil,
                        limit: AutoFillPickerModel.searchLimit,
                        includeReprompt: true
                    )
                }
                guard !Task.isCancelled, !self.isTornDown else { return }
                self.pickerModel.candidates = results
                self.pickerModel.isSearching = false
                self.pickerModel.statusMessage = nil
            } catch {
                guard !Task.isCancelled, !self.isTornDown else { return }
                self.pickerModel.isSearching = false
                self.pickerModel.statusKind = .error
                self.pickerModel.statusMessage = error.localizedDescription
            }
        }
    }

    private static func filterAllowedPasskeys(
        _ candidates: [CredentialCandidate],
        allowedCredentials: [Data]
    ) -> [CredentialCandidate] {
        guard !allowedCredentials.isEmpty else { return candidates }
        let allowed = Set(allowedCredentials)
        return candidates.filter { candidate in
            guard let credID = candidate.passkeyCredentialID else { return false }
            return allowed.contains(credID)
        }
    }

    private func handleSelection(_ candidate: CredentialCandidate) {
        guard !pickerModel.isFilling, !isTornDown else { return }
        pickerModel.isFilling = true
        pickerModel.fillingCandidateID = candidate.id
        pickerModel.statusMessage = nil

        runTask { [weak self] in
            guard let self else { return }
            do {
                let engine = try await self.unlockEngineWithFallback(
                    domain: self.pickerModel.domainLabel,
                    reason: String(localized: "Authenticate to fill this credential.", bundle: .vaultUI)
                )
                guard !Task.isCancelled, !self.isTornDown else { return }

                var repromptPassword: String?
                if candidate.reprompt != 0 {
                    let domain = self.pickerModel.domainLabel.isEmpty ? candidate.title : self.pickerModel.domainLabel
                    repromptPassword = try await self.presentRepromptVerification(
                        engine: engine,
                        domain: domain,
                        reason: String(localized: "Enter your master password to fill \"\(candidate.title)\".", bundle: .vaultUI)
                    )
                    guard !Task.isCancelled, !self.isTornDown else { return }
                }

                if !self.isShowingPicker {
                    self.embedPickerView()
                }
                switch candidate.kind {
                case .password:
                    let policy = await engine.policy()
                    try await self.completePasswordFill(
                        engine: engine,
                        cipherID: candidate.cipherID,
                        expectedDomains: [],
                        policy: policy,
                        repromptPassword: repromptPassword
                    )
                case .oneTimeCode:
                    try await self.completeTOTPFill(
                        engine: engine,
                        cipherID: candidate.cipherID,
                        repromptPassword: repromptPassword
                    )
                case .passkey:
                    guard let params = self.activePasskeyParams,
                          let credID = candidate.passkeyCredentialID,
                          params.allowedCredentials.isEmpty || params.allowedCredentials.contains(credID) else {
                        throw AutoFillError.invalidCredentialMaterial
                    }
                    try await self.completePasskeyAssertion(
                        engine: engine,
                        cipherID: candidate.cipherID,
                        credentialID: credID,
                        rpID: params.relyingPartyIdentifier,
                        clientDataHash: params.clientDataHash,
                        repromptPassword: repromptPassword
                    )
                }
            } catch {
                guard !Task.isCancelled, !self.isTornDown else { return }
                self.pickerModel.isFilling = false
                self.pickerModel.fillingCandidateID = nil
                if !self.isShowingPicker {
                    self.embedPickerView()
                }
                if case VaultCoreError.cancelled = error {
                    return
                }
                if case VaultCoreError.securityBridge(.userCancelled) = error {
                    return
                }
                self.pickerModel.statusKind = .error
                self.pickerModel.statusMessage = error.localizedDescription
            }
        }
    }

    // MARK: - iOS Save Password

    #if os(iOS)
    @available(iOS 26.2, *)
    override func performWithoutUserInteractionIfPossible(savePasswordRequest _: ASSavePasswordRequest) {
        resetRequestLifecycle()
        cancel(code: .userInteractionRequired)
    }

    @available(iOS 26.2, *)
    override func prepareInterface(for savePasswordRequest: ASSavePasswordRequest) {
        resetRequestLifecycle()
        let serviceID = savePasswordRequest.serviceIdentifier.identifier
        let displayHost = DomainNormalizer.extractHost(serviceID, includeAppSchemes: true) ?? serviceID
        let initialTitle = savePasswordRequest.title?.trimmingCharacters(in: .whitespacesAndNewlines) ?? displayHost
        let initialUser = savePasswordRequest.credential.user
        let password = savePasswordRequest.credential.password

        presentUnlocking(domain: displayHost)
        runTask { [weak self] in
            guard let self else { return }
            do {
                let engine = try await self.unlockEngineWithFallback(
                    domain: displayHost,
                    reason: String(localized: "Authenticate to save this password in OpenVault.", bundle: .vaultUI)
                )
                guard !Task.isCancelled, !self.isTornDown else { return }
                let matches = (try? await engine.candidates(
                    forDomains: [serviceID],
                    kind: .password,
                    includeReprompt: true
                )) ?? []
                let folders = (try? await engine.autoFillFolders()) ?? []
                guard !Task.isCancelled, !self.isTornDown else { return }

                let saveView = AutoFillSavePasswordView(
                    serviceIdentifier: displayHost,
                    existingMatches: matches,
                    folders: folders,
                    initialTitle: initialTitle,
                    initialUsername: initialUser,
                    password: password,
                    onSave: { [weak self] title, user, targetCipherID, folderID in
                        guard let self, !self.isTornDown else { throw AutoFillError.cancelled }
                        let active = try await self.unlockEngineWithFallback(
                            domain: displayHost,
                            reason: String(localized: "Authenticate to save this password in OpenVault.", bundle: .vaultUI)
                        )
                        guard !Task.isCancelled, !self.isTornDown else { throw AutoFillError.cancelled }

                        let existingMatch = targetCipherID.flatMap { target in
                            matches.first(where: { $0.cipherID == target })
                        }
                        var repromptPassword: String?
                        if let existingMatch, existingMatch.reprompt != 0 {
                            repromptPassword = try await self.presentRepromptVerification(
                                engine: active,
                                domain: displayHost,
                                reason: String(localized: "Enter your master password to update \"\(existingMatch.title)\".", bundle: .vaultUI),
                                presentAsModalSheet: true
                            )
                            guard !Task.isCancelled, !self.isTornDown else { throw AutoFillError.cancelled }
                        }

                        let savedID = try await active.savePassword(
                            domain: serviceID,
                            username: user,
                            password: password,
                            title: title,
                            folderID: targetCipherID == nil ? folderID : nil,
                            existingCipherID: targetCipherID,
                            repromptPassword: repromptPassword
                        )
                        guard !Task.isCancelled, !self.isTornDown else { return }
                        if (existingMatch?.reprompt ?? 0) == 0 {
                            await Self.publishSavedPasswordIdentity(
                                savedID: savedID,
                                serviceID: serviceID,
                                displayHost: displayHost,
                                title: title,
                                username: user,
                                existingMatch: existingMatch
                            )
                        }
                    },
                    onComplete: { [weak self] in
                        await self?.finishAndComplete { context in
                            await context.completeSavePasswordRequest()
                        }
                    },
                    onCancel: { [weak self] in self?.cancel(code: .userCanceled) }
                )
                self.embedRootView(saveView)
            } catch {
                guard !Task.isCancelled, !self.isTornDown else { return }
                self.cancel(for: error)
            }
        }
    }

    private static func publishSavedPasswordIdentity(
        savedID: String,
        serviceID: String,
        displayHost: String,
        title: String,
        username: String,
        existingMatch: CredentialCandidate?
    ) async {
        let trimmedService = serviceID.trimmingCharacters(in: .whitespacesAndNewlines)
        let lowerService = trimmedService.lowercased()
        // Non-web mobile app schemes are not published to `ASCredentialIdentityStore`.
        guard !trimmedService.isEmpty,
              !lowerService.hasPrefix("iosapp://"),
              !lowerService.hasPrefix("androidapp://") else {
            return
        }

        let trimmedUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedTitle = title.trimmingCharacters(in: .whitespacesAndNewlines)
        let previousUser = existingMatch?.username?.trimmingCharacters(in: .whitespacesAndNewlines)
        let previousLabel = (previousUser?.isEmpty == false) ? previousUser! : (existingMatch?.title ?? displayHost)
        let resolvedUser: String
        if existingMatch != nil {
            resolvedUser = trimmedUser.isEmpty ? previousLabel : trimmedUser
        } else {
            resolvedUser = trimmedUser.isEmpty ? (trimmedTitle.isEmpty ? displayHost : trimmedTitle) : trimmedUser
        }

        if let existingMatch, previousLabel != resolvedUser {
            var staleServices: [String] = [trimmedService]
            if let matchedHost = existingMatch.matchedHost,
               !matchedHost.isEmpty,
               !staleServices.contains(matchedHost) {
                staleServices.append(matchedHost)
            }
            if !displayHost.isEmpty, !staleServices.contains(displayHost) {
                staleServices.append(displayHost)
            }
            if !trimmedService.contains("://"), !displayHost.isEmpty {
                let httpsService = "https://\(displayHost)"
                if !staleServices.contains(httpsService) {
                    staleServices.append(httpsService)
                }
            }
            for staleService in staleServices {
                let serviceType: ASCredentialServiceIdentifier.IdentifierType =
                    staleService.contains("://") ? .URL : .domain
                let staleIdentity = ASPasswordCredentialIdentity(
                    serviceIdentifier: ASCredentialServiceIdentifier(identifier: staleService, type: serviceType),
                    user: previousLabel,
                    recordIdentifier: existingMatch.cipherID
                )
                await SystemCredentialIdentityPublisher.removeStaleBestEffort(staleIdentity)
            }
        }

        await SystemCredentialIdentityPublisher.saveBestEffort([
            PublishedCredentialIdentity(
                recordIdentifier: savedID,
                kind: .password,
                serviceIdentifier: trimmedService,
                user: resolvedUser,
                rank: 10
            ),
        ])
    }
    #endif

    // MARK: - Shared Fill Completion Helpers

    private func completePasswordFill(
        engine: VaultEngine,
        cipherID: String,
        expectedDomains: [String],
        policy: CorePolicySnapshot,
        repromptPassword: String? = nil
    ) async throws {
        let filled = try await engine.fillPassword(
            cipherID: cipherID,
            expectedDomains: expectedDomains,
            includeTOTP: policy.autoCopyTOTPOnFill,
            repromptPassword: repromptPassword
        )
        guard !Task.isCancelled, !isTornDown else { return }
        if let otp = filled.totpCode {
            #if os(iOS)
            let lifetime: TimeInterval? = policy.clipboardClearSeconds > 0 ? TimeInterval(policy.clipboardClearSeconds) : nil
            VaultClipboard.shared.copySecret(otp, lifetime: lifetime)
            #else
            // On macOS, the AutoFill XPC extension terminates right after `completeRequest`.
            // Hand off pasteboard ownership to the running host app so it clears the TOTP after
            // `clipboardClearSeconds` (and immediately on vault lock), while still marking
            // `.currentHostOnly` / Concealed / Transient as defense-in-depth.
            if let changeCount = VaultClipboard.shared.copySecret(otp, lifetime: nil),
               policy.clipboardClearSeconds > 0 {
                _ = await engine.scheduleAutoFillClipboardClear(
                    changeCount: changeCount,
                    afterSeconds: policy.clipboardClearSeconds
                )
            }
            #endif
        }
        #if os(macOS)
        if let hintDomain = expectedDomains.first ?? activeDomains.first {
            _ = await engine.reportAutoFillRecentDomain(hintDomain)
        }
        #endif
        let credential = ASPasswordCredential(user: filled.username, password: filled.password)
        await finishAndComplete { context in
            context.completeRequest(withSelectedCredential: credential)
        }
    }

    private func completeTOTPFill(
        engine: VaultEngine,
        cipherID: String,
        expectedDomains: [String] = [],
        repromptPassword: String? = nil
    ) async throws {
        let filled = try await engine.fillTOTP(
            cipherID: cipherID,
            expectedDomains: expectedDomains,
            repromptPassword: repromptPassword
        )
        guard !Task.isCancelled, !isTornDown else { return }
        #if os(macOS)
        if let hintDomain = expectedDomains.first ?? activeDomains.first {
            _ = await engine.reportAutoFillRecentDomain(hintDomain)
        }
        #endif
        let credential = ASOneTimeCodeCredential(code: filled.code)
        await finishAndComplete { context in
            await context.completeOneTimeCodeRequest(using: credential)
        }
    }

    private func completePasskeyAssertion(
        engine: VaultEngine,
        cipherID: String,
        credentialID: Data,
        rpID: String,
        clientDataHash: Data,
        repromptPassword: String? = nil
    ) async throws {
        let assertion = try await engine.assertPasskey(
            cipherID: cipherID,
            credentialID: credentialID,
            rpID: rpID,
            clientDataHash: clientDataHash,
            repromptPassword: repromptPassword
        )
        guard !Task.isCancelled, !isTornDown else { return }
        #if os(macOS)
        _ = await engine.reportAutoFillRecentDomain(rpID)
        #endif
        let credential = ASPasskeyAssertionCredential(
            userHandle: assertion.userHandle,
            relyingParty: rpID,
            signature: assertion.signature,
            clientDataHash: clientDataHash,
            authenticatorData: assertion.authenticatorData,
            credentialID: assertion.credentialID
        )
        await finishAndComplete { context in
            await context.completeAssertionRequest(using: credential)
        }
    }

    // MARK: - Engine & View Embedding Helpers

    private func resetRequestLifecycle() {
        isTornDown = false
        didFinishExtensionRequest = false
    }

    private func ensureEngine() throws -> VaultEngine {
        guard !isTornDown else { throw AutoFillError.cancelled }
        if let existing = engine { return existing }
        #if os(iOS)
        let devType = DeviceMetadata.DeviceType.iOS
        #else
        let devType = DeviceMetadata.DeviceType.macOSDesktop
        #endif
        let bootstrapped = try HostContainerBootstrap.bootstrap(
            device: DeviceMetadata(
                type: devType,
                identifier: OpenVaultConstants.persistentDeviceIdentifier(),
                name: "OpenVault AutoFill"
            ),
            mode: .autoFill,
            appGroupID: OpenVaultConstants.configuredAppGroupID,
            failWhenConfiguredAppGroupUnavailable: true
        )
        engine = bootstrapped.engine
        return bootstrapped.engine
    }

    /// Unlocks via the active host session when available, falling back to biometrics and finally
    /// an interactive Master Password prompt when the host app is locked or biometrics fails.
    private func unlockEngineWithFallback(domain: String, reason: String) async throws -> VaultEngine {
        guard !isTornDown else { throw AutoFillError.cancelled }
        if let engine, await engine.isUnlocked { return engine }
        let activeEngine = try ensureEngine()
        if await activeEngine.unlockFromHostSession() {
            return activeEngine
        }
        var initialError: String?

        if await activeEngine.isBiometricUnlockAvailable() {
            do {
                _ = try await activeEngine.unlockWithBiometrics(
                    reason: reason,
                    fallbackTitle: biometricFallbackTitle
                )
                return activeEngine
            } catch VaultCoreError.securityBridge(.userFallback) {
                initialError = nil
            } catch VaultCoreError.cancelled, VaultCoreError.securityBridge(.userCancelled) {
                throw VaultCoreError.cancelled
            } catch {
                initialError = error.localizedDescription
            }
        }

        return try await presentMasterPasswordUnlock(
            engine: activeEngine,
            domain: domain,
            initialError: initialError
        )
    }

    private func presentMasterPasswordUnlock(
        engine: VaultEngine,
        domain: String,
        initialError: String?
    ) async throws -> VaultEngine {
        cancelPendingMasterPasswordUnlock?()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                if Task.isCancelled || self.isTornDown {
                    continuation.resume(throwing: VaultCoreError.cancelled)
                    return
                }
                var resumed = false
                let finish: @MainActor (Result<VaultEngine, Error>) -> Void = { [weak self] result in
                    guard !resumed else { return }
                    resumed = true
                    self?.cancelPendingMasterPasswordUnlock = nil
                    continuation.resume(with: result)
                }
                self.cancelPendingMasterPasswordUnlock = {
                    finish(.failure(VaultCoreError.cancelled))
                }
                self.embedRootView(
                    AutoFillMasterPasswordUnlockView(
                        domain: domain,
                        initialError: initialError,
                        onUnlock: { [weak self] password in
                            guard let self, !self.isTornDown else {
                                throw VaultCoreError.cancelled
                            }
                            _ = try await engine.unlockWithPassword(password)
                            if Task.isCancelled || self.isTornDown {
                                await engine.lock()
                                throw VaultCoreError.cancelled
                            }
                            finish(.success(engine))
                        },
                        onCancel: {
                            finish(.failure(VaultCoreError.cancelled))
                        }
                    )
                )
            }
        } onCancel: {
            Task { @MainActor [weak self] in
                self?.cancelPendingMasterPasswordUnlock?()
            }
        }
    }

    private func presentRepromptVerification(
        engine: VaultEngine,
        domain: String,
        reason: String,
        presentAsModalSheet: Bool = false
    ) async throws -> String {
        cancelPendingMasterPasswordUnlock?()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                if Task.isCancelled || self.isTornDown {
                    continuation.resume(throwing: VaultCoreError.cancelled)
                    return
                }
                var resumed = false
                #if os(iOS)
                var presentedSheet: UIViewController?
                #endif
                let finish: @MainActor (Result<String, Error>) -> Void = { [weak self] result in
                    guard !resumed else { return }
                    resumed = true
                    self?.cancelPendingMasterPasswordUnlock = nil
                    #if os(iOS)
                    if let sheet = presentedSheet {
                        presentedSheet = nil
                        if self?.presentedRepromptController === sheet {
                            self?.presentedRepromptController = nil
                        }
                        if sheet.presentingViewController != nil {
                            sheet.dismiss(animated: true)
                        }
                    }
                    #endif
                    continuation.resume(with: result)
                }
                self.cancelPendingMasterPasswordUnlock = {
                    finish(.failure(VaultCoreError.cancelled))
                }
                let promptView = AutoFillMasterPasswordUnlockView(
                    domain: domain,
                    titleKey: "Confirm master password",
                    subtitle: reason,
                    submitTitleKey: "Verify",
                    initialError: nil,
                    onUnlock: { [weak self] password in
                        guard let self, !self.isTornDown else {
                            throw VaultCoreError.cancelled
                        }
                        let verified = try await engine.verifyMasterPassword(password)
                        if Task.isCancelled || self.isTornDown {
                            throw VaultCoreError.cancelled
                        }
                        guard verified else {
                            throw VaultCoreError.invalidCredentials
                        }
                        finish(.success(password))
                    },
                    onCancel: {
                        finish(.failure(VaultCoreError.cancelled))
                    }
                )
                #if os(iOS)
                if presentAsModalSheet {
                    let sheetHost = UIHostingController(rootView: promptView)
                    sheetHost.modalPresentationStyle = .formSheet
                    presentedSheet = sheetHost
                    self.presentedRepromptController = sheetHost
                    self.present(sheetHost, animated: true)
                    return
                }
                #endif
                _ = presentAsModalSheet
                self.embedRootView(promptView)
            }
        } onCancel: {
            Task { @MainActor [weak self] in
                self?.cancelPendingMasterPasswordUnlock?()
            }
        }
    }

    private func presentUnlocking(domain: String) {
        embedRootView(
            NavigationStack {
                ProgressView { Text("Unlocking OpenVault…", bundle: .vaultUI) }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .navigationTitle(domain)
                    #if os(iOS)
                    .navigationBarTitleDisplayMode(.inline)
                    #endif
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button(role: .cancel) { [weak self] in self?.cancel(code: .userCanceled) }
                        }
                    }
            }
            #if os(macOS)
            .frame(minWidth: 380, minHeight: 420)
            #endif
        )
    }

    private func embedPickerView() {
        isShowingPicker = true
        embedRootView(AutoFillPickerView(model: pickerModel), preservesPickerFlag: true)
    }

    private func embedRootView<V: View>(_ root: V, preservesPickerFlag: Bool = false) {
        if !preservesPickerFlag {
            isShowingPicker = false
        }
        let wrapped = AnyView(root)
        if let existing = hostingController {
            existing.rootView = wrapped
            return
        }
        let host = PlatformHostingController(rootView: wrapped)
        addChild(host)
        host.view.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(host.view)
        NSLayoutConstraint.activate([
            host.view.topAnchor.constraint(equalTo: view.topAnchor),
            host.view.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            host.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            host.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
        ])
        #if canImport(UIKit)
        host.didMove(toParent: self)
        #endif
        hostingController = host
    }

    private func runTask(_ operation: @escaping @MainActor () async -> Void) {
        activeTask?.cancel()
        activeTask = Task { @MainActor in await operation() }
    }

    // MARK: - Centralized Teardown & Request Completion

    private func cancel(code: ASExtensionError.Code, failureReason: String? = nil) {
        var userInfo: [String: Any]?
        if code != .userCanceled, let failureReason, !failureReason.isEmpty {
            var info: [String: Any] = [
                NSLocalizedDescriptionKey: failureReason,
                NSLocalizedFailureReasonErrorKey: failureReason,
            ]
            #if os(iOS)
            info[ASExtensionLocalizedFailureReasonErrorKey] = failureReason
            #endif
            userInfo = info
        }
        finishAndCancel(error: NSError(domain: ASExtensionErrorDomain, code: code.rawValue, userInfo: userInfo))
    }

    private func cancel(for error: Error) {
        let code: ASExtensionError.Code
        if let af = error as? AutoFillError {
            switch af {
            case .cancelled: code = .userCanceled
            case .itemNotFound: code = .credentialIdentityNotFound
            case .excludedCredentialMatch: code = .matchedExcludedCredential
            default: code = .failed
            }
        } else if let core = error as? VaultCoreError {
            switch core {
            case .cancelled, .securityBridge(.userCancelled): code = .userCanceled
            case .itemNotFound: code = .credentialIdentityNotFound
            default: code = .failed
            }
        } else {
            code = .failed
        }
        let reason: String? = (code == .userCanceled) ? nil : error.localizedDescription
        cancel(code: code, failureReason: reason)
    }

    /// Cancels background tasks, clears UI/secrets, awaits `engine.lock()` + SQLite suspension,
    /// and evicts `PublicSuffixList` BEFORE calling `extensionContext.complete*`.
    private func finishAndComplete(
        _ completion: @escaping @MainActor (ASCredentialProviderExtensionContext) async -> Void
    ) async {
        guard !didFinishExtensionRequest else { return }
        didFinishExtensionRequest = true
        // Detach the currently executing completion task so `detachForTeardown()` does not cancel it.
        activeTask = nil
        let engineToLock = detachForTeardown()
        let task = Task { @MainActor [extensionContext] in
            if let engineToLock {
                await Self.lockAndSuspend(engineToLock)
            }
            await completion(extensionContext)
        }
        teardownTask = task
        await task.value
    }

    /// Cancels in-flight tasks, clears UI/secrets, awaits `engine.lock()` + SQLite suspension,
    /// and evicts `PublicSuffixList` BEFORE calling `extensionContext.cancelRequest(withError:)`.
    private func finishAndCancel(error: NSError) {
        guard !didFinishExtensionRequest else { return }
        didFinishExtensionRequest = true
        let engineToLock = detachForTeardown()
        if let engineToLock {
            teardownTask = Task { @MainActor [extensionContext] in
                await Self.lockAndSuspend(engineToLock)
                extensionContext.cancelRequest(withError: error)
            }
        } else {
            extensionContext.cancelRequest(withError: error)
        }
    }

    private func teardown() {
        let engineToLock = detachForTeardown()
        if let engineToLock {
            teardownTask = Task {
                await Self.lockAndSuspend(engineToLock)
            }
        }
    }

    /// Synchronously clears all sensitive state and returns the detached engine (if any) to lock/close.
    private func detachForTeardown() -> VaultEngine? {
        isTornDown = true
        isShowingPicker = false
        cancelPendingMasterPasswordUnlock?()
        cancelPendingMasterPasswordUnlock = nil
        #if os(iOS)
        if let repromptSheet = presentedRepromptController {
            presentedRepromptController = nil
            if repromptSheet.presentingViewController != nil {
                repromptSheet.dismiss(animated: false)
            }
        }
        #endif
        activeTask?.cancel()
        activeTask = nil
        searchTask?.cancel()
        searchTask = nil

        pickerModel.candidates = []
        pickerModel.selectedCandidateID = nil
        pickerModel.searchText = ""
        pickerModel.isSearchingAll = false
        pickerModel.isSearching = false
        pickerModel.isFilling = false
        pickerModel.fillingCandidateID = nil
        pickerModel.statusMessage = nil
        pickerModel.canUnlock = false
        pickerModel.showPasswordUnlock = false
        hostingController?.rootView = AnyView(EmptyView())

        let capturedEngine = engine
        engine = nil
        PublicSuffixList.evictCache()
        return capturedEngine
    }

    private static func lockAndSuspend(_ engine: VaultEngine) async {
        await engine.lock()
        await engine.database.suspendForBackground()
        PublicSuffixList.evictCache()
    }
}

private struct AutoFillMasterPasswordUnlockView: View {
    let domain: String
    let titleKey: LocalizedStringKey
    let subtitle: String?
    let submitTitleKey: LocalizedStringKey
    let initialError: String?
    let onUnlock: @MainActor (String) async throws -> Void
    let onCancel: @MainActor () -> Void

    @State private var password = ""
    @State private var revealPassword = false
    @State private var isUnlocking = false
    @State private var didComplete = false
    @State private var errorMessage: String?
    @State private var unlockTask: Task<Void, Never>?
    @FocusState private var isFocused: Bool

    init(
        domain: String,
        titleKey: LocalizedStringKey = "Unlock OpenVault",
        subtitle: String? = nil,
        submitTitleKey: LocalizedStringKey = "Unlock",
        initialError: String?,
        onUnlock: @escaping @MainActor (String) async throws -> Void,
        onCancel: @escaping @MainActor () -> Void
    ) {
        self.domain = domain
        self.titleKey = titleKey
        self.subtitle = subtitle
        self.submitTitleKey = submitTitleKey
        self.initialError = initialError
        self.onUnlock = onUnlock
        self.onCancel = onCancel
        _errorMessage = State(initialValue: initialError)
    }

    var body: some View {
        NavigationStack {
            GeometryReader { proxy in
                ScrollView {
                    VStack(spacing: VaultTokens.Spacing.lg) {
                        OpenVaultAppIconTile(size: 56)

                        VStack(spacing: VaultTokens.Spacing.xs) {
                            Text(titleKey, bundle: .vaultUI)
                                .font(VaultTokens.Typography.title)
                                .multilineTextAlignment(.center)
                            if let subtitle, !subtitle.isEmpty {
                                Text(subtitle)
                                    .font(VaultTokens.Typography.subheadline)
                                    .foregroundStyle(.secondary)
                                    .multilineTextAlignment(.center)
                                    .frame(maxWidth: 320)
                            } else if !domain.isEmpty {
                                Text(domain)
                                    .font(VaultTokens.Typography.subheadline)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                        }

                        HStack(spacing: 8) {
                            Group {
                                if revealPassword {
                                    TextField(text: $password) {
                                        Text("Master Password", bundle: .vaultUI)
                                    }
                                    .autocorrectionDisabled()
                                    #if os(iOS)
                                    .textInputAutocapitalization(.never)
                                    #endif
                                } else {
                                    SecureField(text: $password) {
                                        Text("Master Password", bundle: .vaultUI)
                                    }
                                }
                            }
                            .textFieldStyle(.plain)
                            .disablePasswordAutoFill()
                            .privacySensitive()
                            .focused($isFocused)
                            .onSubmit { submit() }

                            Button {
                                revealPassword.toggle()
                                isFocused = true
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
                        .frame(maxWidth: 320)

                        if let errorMessage {
                            ErrorBannerView(message: errorMessage)
                                .frame(maxWidth: 320)
                        }

                        Button { submit() } label: {
                            if isUnlocking {
                                ProgressView().controlSize(.small)
                                    .frame(maxWidth: 260)
                            } else {
                                Text(submitTitleKey, bundle: .vaultUI)
                                    .frame(maxWidth: 260)
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .buttonBorderShape(.capsule)
                        .controlSize(.large)
                        .disabled(isUnlocking || password.isEmpty)
                    }
                    .padding(VaultTokens.Spacing.xl)
                    .frame(maxWidth: .infinity, minHeight: proxy.size.height)
                }
                .scrollDismissesKeyboard(.interactively)
            }
            .background(VaultTokens.Colors.groupedBackground)
            #if os(macOS)
            .frame(minWidth: 380, minHeight: 420)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(role: .cancel) {
                        unlockTask?.cancel()
                        unlockTask = nil
                        password = ""
                        revealPassword = false
                        didComplete = true
                        onCancel()
                    }
                    .keyboardShortcut(.cancelAction)
                }
            }
            .onAppear { isFocused = true }
            .onDisappear {
                unlockTask?.cancel()
                unlockTask = nil
                password = ""
                revealPassword = false
                if !didComplete {
                    onCancel()
                }
            }
        }
    }

    private func submit() {
        let candidate = password
        guard !candidate.isEmpty, !isUnlocking else { return }
        isUnlocking = true
        errorMessage = nil
        password = ""
        revealPassword = false
        unlockTask?.cancel()
        unlockTask = Task { @MainActor in
            do {
                try await onUnlock(candidate)
                didComplete = true
                unlockTask = nil
            } catch {
                guard !Task.isCancelled else { return }
                unlockTask = nil
                isUnlocking = false
                errorMessage = error.localizedDescription
                isFocused = true
            }
        }
    }
}
