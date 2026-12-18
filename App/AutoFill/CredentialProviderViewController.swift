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
    private let pickerModel = AutoFillPickerModel()
    private var hostingController: PlatformHostingController<AnyView>?
    private var engine: VaultEngine?
    private var activeTask: Task<Void, Never>?
    private var searchTask: Task<Void, Never>?

    private var activeDomains: [String] = []
    private var activePasskeyParams: ASPasskeyCredentialRequestParameters?

    #if canImport(UIKit)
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
        cancel(code: .userInteractionRequired)
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        runTask { [weak self] in
            guard let self else { return }
            do {
                let engine = try await self.unlockEngine(reason: String(localized: "Authenticate to fill your credential.", bundle: .vaultUI))
                guard !Task.isCancelled else { return }

                switch credentialRequest {
                case let req as ASPasswordCredentialRequest:
                    guard let id = req.credentialIdentity as? ASPasswordCredentialIdentity,
                          let cipherID = id.recordIdentifier, !cipherID.isEmpty else {
                        throw AutoFillError.itemNotFound
                    }
                    let policy = await engine.policy()
                    try await self.completePasswordFill(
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
                    try await self.completePasskeyAssertion(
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
                    try await self.completeTOTPFill(engine: engine, cipherID: cipherID)

                default:
                    throw AutoFillError.invalidCredentialMaterial
                }
            } catch {
                guard !Task.isCancelled else { return }
                if let af = error as? AutoFillError, af == .itemNotFound {
                    await SystemCredentialIdentityPublisher.removeStaleBestEffort(credentialRequest.credentialIdentity)
                }
                self.cancel(for: error)
            }
        }
    }

    // MARK: - Interactive Passkey Registration

    override func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        guard let request = registrationRequest as? ASPasskeyCredentialRequest,
              let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity else {
            cancel(for: AutoFillError.invalidCredentialMaterial)
            return
        }

        presentUnlocking(domain: identity.relyingPartyIdentifier)
        runTask { [weak self] in
            guard let self else { return }
            do {
                let engine = try await self.unlockEngine(reason: String(localized: "Authenticate to save a new passkey in OpenVault.", bundle: .vaultUI))
                guard !Task.isCancelled else { return }

                let algorithms = request.supportedAlgorithms.compactMap { COSEAlgorithm(rawValue: $0.rawValue) }
                if !request.supportedAlgorithms.isEmpty && algorithms.isEmpty {
                    throw AutoFillError.unsupportedAlgorithm
                }
                let excluded = (request.excludedCredentials ?? []).map(\.credentialID)
                let output = try await engine.registerPasskey(
                    rpID: identity.relyingPartyIdentifier,
                    rpName: identity.relyingPartyIdentifier,
                    userHandle: identity.userHandle,
                    userName: identity.userName,
                    userDisplayName: identity.userName,
                    clientDataHash: request.clientDataHash,
                    supportedAlgorithms: algorithms.isEmpty ? [.es256, .edDSA] : algorithms,
                    excludedCredentialIDs: excluded
                )
                guard !Task.isCancelled else { return }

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
                await self.extensionContext.completeRegistrationRequest(using: credential)
            } catch {
                guard !Task.isCancelled else { return }
                self.cancel(for: error)
            }
        }
    }

    // MARK: - Manual Credential Picker

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        preparePicker(domains: serviceIdentifiers.map(\.identifier), kind: .password, passkeyParams: nil)
    }

    override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier],
        requestParameters: ASPasskeyCredentialRequestParameters
    ) {
        let domains = [requestParameters.relyingPartyIdentifier] + serviceIdentifiers.map(\.identifier)
        preparePicker(domains: domains, kind: .passkey, passkeyParams: requestParameters)
    }

    override func prepareOneTimeCodeCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        preparePicker(domains: serviceIdentifiers.map(\.identifier), kind: .oneTimeCode, passkeyParams: nil)
    }

    private func preparePicker(
        domains: [String],
        kind: CredentialKind,
        passkeyParams: ASPasskeyCredentialRequestParameters?
    ) {
        activeDomains = domains
        activePasskeyParams = passkeyParams
        pickerModel.domainLabel = domains.first.flatMap { DomainNormalizer.normalizeURI($0)?.host ?? $0 } ?? ""
        pickerModel.kind = kind
        pickerModel.candidates = []
        pickerModel.statusKind = .info
        pickerModel.statusMessage = String(localized: "Unlock OpenVault to browse credentials.", bundle: .vaultUI)
        pickerModel.canUnlock = true
        pickerModel.onCancel = { [weak self] in self?.cancel(code: .userCanceled) }
        pickerModel.onUnlock = { [weak self] in self?.unlockPicker() }
        pickerModel.onUnlockWithPassword = { [weak self] pw in self?.unlockPickerWithPassword(pw) }
        pickerModel.onSearch = { [weak self] query, searchAll in self?.handleSearch(query: query, searchAll: searchAll) }
        pickerModel.onSelect = { [weak self] candidate in self?.handleSelection(candidate) }
        embedRootView(AutoFillPickerView(model: pickerModel))
        #if os(macOS)
        unlockPicker()
        #endif
    }

    private func unlockPickerWithPassword(_ password: String) {
        pickerModel.statusKind = .loading
        pickerModel.statusMessage = String(localized: "Unlocking OpenVault…", bundle: .vaultUI)
        pickerModel.canUnlock = false
        runTask { [weak self] in
            guard let self else { return }
            do {
                let engine = try self.ensureEngine()
                _ = try await engine.unlockWithPassword(password)
                guard !Task.isCancelled else { return }
                self.handleSearch(
                    query: self.pickerModel.searchText.trimmingCharacters(in: .whitespacesAndNewlines),
                    searchAll: self.pickerModel.isSearchingAll
                )
            } catch {
                guard !Task.isCancelled else { return }
                self.pickerModel.candidates = []
                self.pickerModel.statusKind = .error
                self.pickerModel.statusMessage = error.localizedDescription
                self.pickerModel.canUnlock = true
            }
        }
    }

    private func unlockPicker() {
        pickerModel.statusKind = .loading
        pickerModel.statusMessage = String(localized: "Unlocking OpenVault…", bundle: .vaultUI)
        pickerModel.canUnlock = false
        runTask { [weak self] in
            guard let self else { return }
            do {
                _ = try await self.unlockEngine(reason: String(localized: "Unlock OpenVault to browse credentials.", bundle: .vaultUI))
                guard !Task.isCancelled else { return }
                self.handleSearch(
                    query: self.pickerModel.searchText.trimmingCharacters(in: .whitespacesAndNewlines),
                    searchAll: self.pickerModel.isSearchingAll
                )
            } catch {
                guard !Task.isCancelled else { return }
                self.pickerModel.candidates = []
                self.pickerModel.statusKind = .error
                self.pickerModel.statusMessage = error.localizedDescription
                self.pickerModel.canUnlock = true
            }
        }
    }

    private func handleSearch(query: String, searchAll: Bool) {
        searchTask?.cancel()
        searchTask = Task { [weak self] in
            guard let self, let engine = self.engine, await engine.isUnlocked else { return }
            do {
                let results: [CredentialCandidate]
                if !searchAll && query.isEmpty {
                    results = try await engine.candidates(forDomains: self.activeDomains, kind: self.pickerModel.kind)
                } else {
                    results = try await engine.searchCandidates(
                        query: query,
                        kind: self.pickerModel.kind,
                        rpID: self.activePasskeyParams?.relyingPartyIdentifier
                    )
                }
                guard !Task.isCancelled else { return }
                self.pickerModel.candidates = results
                self.pickerModel.statusMessage = nil
            } catch {
                guard !Task.isCancelled else { return }
                self.pickerModel.statusKind = .error
                self.pickerModel.statusMessage = error.localizedDescription
            }
        }
    }

    private func handleSelection(_ candidate: CredentialCandidate) {
        runTask { [weak self] in
            guard let self else { return }
            do {
                let engine = try await self.unlockEngine(reason: String(localized: "Authenticate to fill this credential.", bundle: .vaultUI))
                guard !Task.isCancelled else { return }
                switch candidate.kind {
                case .password:
                    let policy = await engine.policy()
                    try await self.completePasswordFill(engine: engine, cipherID: candidate.cipherID, expectedDomains: [], policy: policy)
                case .oneTimeCode:
                    try await self.completeTOTPFill(engine: engine, cipherID: candidate.cipherID)
                case .passkey:
                    guard let params = self.activePasskeyParams,
                          let credID = candidate.passkeyCredentialID else {
                        throw AutoFillError.invalidCredentialMaterial
                    }
                    try await self.completePasskeyAssertion(
                        engine: engine,
                        cipherID: candidate.cipherID,
                        credentialID: credID,
                        rpID: params.relyingPartyIdentifier,
                        clientDataHash: params.clientDataHash
                    )
                }
            } catch {
                guard !Task.isCancelled else { return }
                self.pickerModel.statusKind = .error
                self.pickerModel.statusMessage = error.localizedDescription
            }
        }
    }

    // MARK: - iOS Save Password

    #if os(iOS)
    @available(iOS 26.2, *)
    override func performWithoutUserInteractionIfPossible(savePasswordRequest _: ASSavePasswordRequest) {
        cancel(code: .userInteractionRequired)
    }

    @available(iOS 26.2, *)
    override func prepareInterface(for savePasswordRequest: ASSavePasswordRequest) {
        let serviceID = savePasswordRequest.serviceIdentifier.identifier
        let host = DomainNormalizer.normalizeURI(serviceID)?.host ?? serviceID
        let initialTitle = savePasswordRequest.title?.trimmingCharacters(in: .whitespacesAndNewlines) ?? host
        let initialUser = savePasswordRequest.credential.user
        let password = savePasswordRequest.credential.password

        presentUnlocking(domain: host)
        runTask { [weak self] in
            guard let self else { return }
            do {
                let engine = try await self.unlockEngine(reason: String(localized: "Authenticate to save this password in OpenVault.", bundle: .vaultUI))
                guard !Task.isCancelled else { return }
                let matches = (try? await engine.candidates(forDomains: [host], kind: .password)) ?? []
                guard !Task.isCancelled else { return }

                let saveView = AutoFillSavePasswordView(
                    serviceIdentifier: host,
                    existingMatches: matches,
                    initialTitle: initialTitle,
                    initialUsername: initialUser,
                    password: password,
                    onSave: { [weak self] title, user, targetCipherID in
                        guard let self else { return }
                        self.runTask { [weak self] in
                            guard let self else { return }
                            do {
                                let active = try await self.unlockEngine(reason: String(localized: "Authenticate to save this password in OpenVault.", bundle: .vaultUI))
                                let savedID = try await active.savePassword(
                                    domain: host,
                                    username: user,
                                    password: password,
                                    title: title,
                                    existingCipherID: targetCipherID
                                )
                                await SystemCredentialIdentityPublisher.saveBestEffort([
                                    PublishedCredentialIdentity(
                                        recordIdentifier: savedID,
                                        kind: .password,
                                        serviceIdentifier: host,
                                        user: user.isEmpty ? title : user,
                                        rank: 10
                                    ),
                                ])
                                await self.extensionContext.completeSavePasswordRequest()
                            } catch {
                                self.cancel(for: error)
                            }
                        }
                    },
                    onCancel: { [weak self] in self?.cancel(code: .userCanceled) }
                )
                self.embedRootView(saveView)
            } catch {
                guard !Task.isCancelled else { return }
                self.cancel(for: error)
            }
        }
    }
    #endif

    // MARK: - Shared Fill Completion Helpers

    private func completePasswordFill(
        engine: VaultEngine,
        cipherID: String,
        expectedDomains: [String],
        policy: CorePolicySnapshot
    ) async throws {
        let filled = try await engine.fillPassword(
            cipherID: cipherID,
            expectedDomains: expectedDomains,
            includeTOTP: policy.autoCopyTOTPOnFill
        )
        guard !Task.isCancelled else { return }
        if let otp = filled.totpCode {
            let lifetime: TimeInterval? = policy.clipboardClearSeconds > 0 ? TimeInterval(policy.clipboardClearSeconds) : nil
            VaultClipboard.shared.copySecret(otp, lifetime: lifetime)
        }
        extensionContext.completeRequest(withSelectedCredential: ASPasswordCredential(user: filled.username, password: filled.password))
    }

    private func completeTOTPFill(engine: VaultEngine, cipherID: String) async throws {
        let filled = try await engine.fillTOTP(cipherID: cipherID)
        guard !Task.isCancelled else { return }
        await extensionContext.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: filled.code))
    }

    private func completePasskeyAssertion(
        engine: VaultEngine,
        cipherID: String,
        credentialID: Data,
        rpID: String,
        clientDataHash: Data
    ) async throws {
        let assertion = try await engine.assertPasskey(
            cipherID: cipherID,
            credentialID: credentialID,
            rpID: rpID,
            clientDataHash: clientDataHash
        )
        guard !Task.isCancelled else { return }
        let credential = ASPasskeyAssertionCredential(
            userHandle: assertion.userHandle,
            relyingParty: rpID,
            signature: assertion.signature,
            clientDataHash: clientDataHash,
            authenticatorData: assertion.authenticatorData,
            credentialID: assertion.credentialID
        )
        await extensionContext.completeAssertionRequest(using: credential)
    }

    // MARK: - Engine & View Embedding Helpers

    private func ensureEngine() throws -> VaultEngine {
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

    private func unlockEngine(reason: String) async throws -> VaultEngine {
        if let engine, await engine.isUnlocked { return engine }
        let activeEngine = try ensureEngine()
        _ = try await activeEngine.unlockWithBiometrics(reason: reason, fallbackTitle: nil)
        return activeEngine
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

    private func embedRootView<V: View>(_ root: V) {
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

    private func cancel(code: ASExtensionError.Code) {
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue))
    }

    private func cancel(for error: Error) {
        let code: ASExtensionError.Code
        if let af = error as? AutoFillError {
            switch af {
            case .cancelled: code = .userCanceled
            case .itemNotFound: code = .credentialIdentityNotFound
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
        cancel(code: code)
    }

    private func teardown() {
        activeTask?.cancel()
        activeTask = nil
        searchTask?.cancel()
        searchTask = nil
        if let engine {
            self.engine = nil
            Task { await engine.lock() }
        }
    }
}
