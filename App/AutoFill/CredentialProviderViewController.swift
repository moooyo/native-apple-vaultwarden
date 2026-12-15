@preconcurrency import AuthenticationServices
import SwiftUI
import VaultDesignSystem
import VaultPrimitives
import VaultAutoFillEngine

#if canImport(UIKit)
import UIKit
typealias PlatformHostingController = UIHostingController
#elseif canImport(AppKit)
import AppKit
typealias PlatformHostingController = NSHostingController
#endif

/// Unified ASCredentialProviderViewController shared across iOS/iPadOS and signed macOS.
/// Enforces biometric unlock + lock-free lease validation on every interactive fill, passkey
/// assertion, and passkey registration, and uses write-only ECIES public-key sealing for
/// non-UI background callbacks (`SupportsConditionalPasskeyRegistration`, `SupportsCredentialUpdate`).
@MainActor
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private let environment = AutoFillExtensionEnvironment()
    private var activeTask: Task<Void, Never>?
    private var searchTask: Task<Void, Never>?
    private var currentServiceIdentifiers: [String] = []
    private var currentDomain: String = ""
    private var currentPasskeyRequest: ASPasskeyCredentialRequest?
    private var currentPasskeyRequestParameters: ASPasskeyCredentialRequestParameters?
    private var currentKindFilter: CredentialCandidateKind?
    private var currentCandidates: [CredentialCandidate] = []
    private var hostingController: PlatformHostingController<AutoFillPickerContainerView>?
    #if os(iOS)
    private var auxiliaryHostingController: UIViewController?
    #endif

    deinit {
        activeTask?.cancel()
        searchTask?.cancel()
    }

    #if canImport(UIKit)
    override func viewDidDisappear(_ animated: Bool) {
        super.viewDidDisappear(animated)
        activeTask?.cancel()
        searchTask?.cancel()
        let env = environment
        Task { await env.lockAndReset() }
    }

    override func didReceiveMemoryWarning() {
        super.didReceiveMemoryWarning()
        let env = environment
        if viewIfLoaded?.window != nil {
            Task { await env.handleMemoryWarning() }
        } else {
            activeTask?.cancel()
            searchTask?.cancel()
            Task { await env.lockAndReset() }
        }
    }
    #elseif canImport(AppKit)
    override func loadView() {
        let preferred = NSSize(width: 420, height: 480)
        self.preferredContentSize = preferred
        self.view = NSView(frame: NSRect(origin: .zero, size: preferred))
    }

    override func viewDidDisappear() {
        super.viewDidDisappear()
        activeTask?.cancel()
        searchTask?.cancel()
        let env = environment
        Task { await env.lockAndReset() }
    }
    #endif

    // MARK: - Password / Passkey / TOTP Direct AutoFill

    override func provideCredentialWithoutUserInteraction(
        for credentialRequest: any ASCredentialRequest
    ) {
        // OpenVault always requires explicit biometric verification for credential filling.
        extensionContext.cancelRequest(withError: NSError(
            domain: ASExtensionErrorDomain,
            code: ASExtensionError.userInteractionRequired.rawValue
        ))
    }

    override func prepareInterfaceToProvideCredential(
        for credentialRequest: any ASCredentialRequest
    ) {
        activeTask?.cancel()
        activeTask = Task { [weak self] in
            guard let self else { return }
            do {
                let targetAccountID = await resolveTargetAccountID(for: credentialRequest)
                let reader = try await environment.makeReader()
                _ = try await reader.unlockWithBiometrics(
                    reason: String(localized: "Authenticate to fill your saved credential."),
                    targetAccountID: targetAccountID
                )

                switch credentialRequest {
                case let passwordRequest as ASPasswordCredentialRequest:
                    guard let identity = passwordRequest.credentialIdentity as? ASPasswordCredentialIdentity,
                          let recordID = identity.recordIdentifier else {
                        throw VaultReaderError.invalidRecordIdentifier
                    }
                    let filled = try await reader.fillPassword(
                        recordIdentifier: recordID,
                        serviceIdentifier: identity.serviceIdentifier.identifier,
                        user: identity.user,
                        includeTOTP: Self.shouldCopyTOTPOnFill()
                    )
                    if let otp = filled.oneTimeCode {
                        Self.copyOneTimeCodeLocally(otp)
                    }
                    await issueConditionalPasskeyUpgradeTicketIfEligible(
                        reader: reader,
                        cipherID: filled.cipherID,
                        domain: identity.serviceIdentifier.identifier,
                        username: filled.username
                    )
                    let credential = ASPasswordCredential(
                        user: filled.username,
                        password: filled.password
                    )
                    await environment.lockAndReset()
                    extensionContext.completeRequest(withSelectedCredential: credential, completionHandler: nil)

                case let passkeyRequest as ASPasskeyCredentialRequest:
                    guard let identity = passkeyRequest.credentialIdentity as? ASPasskeyCredentialIdentity else {
                        throw VaultReaderError.invalidCredentialMaterial
                    }
                    let assertion = try await reader.assertPasskey(
                        recordIdentifier: identity.recordIdentifier,
                        rpID: identity.relyingPartyIdentifier,
                        credentialID: identity.credentialID,
                        clientDataHash: passkeyRequest.clientDataHash,
                        userVerified: true
                    )
                    let credential = ASPasskeyAssertionCredential(
                        userHandle: assertion.userHandle,
                        relyingParty: identity.relyingPartyIdentifier,
                        signature: assertion.signature,
                        clientDataHash: passkeyRequest.clientDataHash,
                        authenticatorData: assertion.authenticatorData,
                        credentialID: assertion.credentialID
                    )
                    await environment.lockAndReset()
                    extensionContext.completeAssertionRequest(using: credential, completionHandler: nil)

                case let otpRequest as ASOneTimeCodeCredentialRequest:
                    guard let identity = otpRequest.credentialIdentity as? ASOneTimeCodeCredentialIdentity,
                          let recordID = identity.recordIdentifier else {
                        throw VaultReaderError.invalidRecordIdentifier
                    }
                    let filled = try await reader.fillOneTimeCode(
                        recordIdentifier: recordID,
                        serviceIdentifier: identity.serviceIdentifier.identifier,
                        user: identity.label
                    )
                    let credential = ASOneTimeCodeCredential(code: filled.code)
                    await environment.lockAndReset()
                    extensionContext.completeOneTimeCodeRequest(using: credential, completionHandler: nil)

                default:
                    throw VaultReaderError.invalidCredentialMaterial
                }
            } catch {
                await environment.lockAndReset()
                cancelWithSystemError(for: error)
            }
        }
    }

    // MARK: - Interactive Passkey Registration

    override func prepareInterface(
        forPasskeyRegistration registrationRequest: any ASCredentialRequest
    ) {
        guard let request = registrationRequest as? ASPasskeyCredentialRequest else {
            cancelWithSystemError(for: VaultReaderError.invalidCredentialMaterial)
            return
        }
        activeTask?.cancel()
        activeTask = Task { [weak self] in
            guard let self else { return }
            do {
                let reader = try await environment.makeReader()
                _ = try await reader.unlockWithBiometrics(
                    reason: String(localized: "Authenticate to save a new passkey in OpenVault.")
                )
                guard let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity else {
                    throw VaultReaderError.invalidCredentialMaterial
                }
                let algorithms = request.supportedAlgorithms.compactMap {
                    COSEAlgorithm(rawValue: $0.rawValue)
                }
                if !request.supportedAlgorithms.isEmpty && algorithms.isEmpty {
                    throw VaultReaderError.unsupportedAlgorithm
                }
                let excluded = (request.excludedCredentials ?? []).map(\.credentialID)

                let output = try await reader.registerPasskey(
                    rpID: identity.relyingPartyIdentifier,
                    rpName: identity.relyingPartyIdentifier,
                    userName: identity.userName,
                    userHandle: identity.userHandle,
                    userDisplayName: identity.userName,
                    clientDataHash: request.clientDataHash,
                    supportedAlgorithms: algorithms.isEmpty ? [.es256] : algorithms,
                    excludedCredentialIDs: excluded
                )
                await Self.publishSavedPasskeyIdentityBestEffort(
                    relyingParty: identity.relyingPartyIdentifier,
                    userName: identity.userName,
                    userHandle: identity.userHandle,
                    credentialID: output.credentialID,
                    recordIdentifier: output.recordIdentifier
                )
                let credential = ASPasskeyRegistrationCredential(
                    relyingParty: identity.relyingPartyIdentifier,
                    clientDataHash: request.clientDataHash,
                    credentialID: output.credentialID,
                    attestationObject: output.attestationObject
                )
                await environment.lockAndReset()
                await extensionContext.completeRegistrationRequest(using: credential)
            } catch {
                await environment.lockAndReset()
                cancelWithSystemError(for: error)
            }
        }
    }

    // MARK: - Background Conditional Passkey Registration (No UI)

    override func performWithoutUserInteractionIfPossible(
        passkeyRegistration registrationRequest: ASPasskeyCredentialRequest
    ) {
        activeTask?.cancel()
        activeTask = Task { [weak self] in
            guard let self else { return }
            do {
                guard OpenVaultConstants.Preference.isConditionalPasskeyUpgradeEnabled() else {
                    cancelSilently(code: .failed)
                    return
                }
                guard registrationRequest.userVerificationPreference != .required else {
                    // Silent background registration cannot perform interactive user verification.
                    cancelSilently(code: .failed)
                    return
                }
                guard let identity = registrationRequest.credentialIdentity as? ASPasskeyCredentialIdentity,
                      let normalizedRPID = BlindIndex.normalizeRPID(identity.relyingPartyIdentifier),
                      registrationRequest.clientDataHash.count == 32,
                      !identity.userName.isEmpty,
                      !identity.userHandle.isEmpty else {
                    cancelSilently(code: .failed)
                    return
                }

                let lease = await environment.makeLease()
                let activeLeases = try await lease.allActiveLeases()
                guard !activeLeases.isEmpty else {
                    cancelSilently(code: .failed)
                    return
                }

                let excluded = (registrationRequest.excludedCredentials ?? []).map(\.credentialID)
                let ticketStore = await environment.makeConditionalTicketStore()
                guard let matched = await ticketStore.claimMatchingAcrossLeases(
                    leases: activeLeases,
                    rpID: normalizedRPID,
                    userName: identity.userName,
                    excludedCredentialIDs: excluded
                ) else {
                    cancelSilently(code: .failed)
                    return
                }

                let activeLease = matched.lease
                let ticket: ConditionalPasskeyUpgradeTicket
                switch matched.consumption {
                case .matched(let matchedTicket):
                    ticket = matchedTicket
                case .matchedExcludedCredential:
                    cancelSilently(code: .matchedExcludedCredential)
                    return
                case .rejected:
                    cancelSilently(code: .failed)
                    return
                }

                do {
                    let requestedAlgorithms = registrationRequest.supportedAlgorithms.compactMap {
                        COSEAlgorithm(rawValue: $0.rawValue)
                    }
                    if !registrationRequest.supportedAlgorithms.isEmpty && requestedAlgorithms.isEmpty {
                        await ticketStore.releaseClaim(ticketID: ticket.id)
                        cancelSilently(code: .failed)
                        return
                    }
                    let selectedAlgorithm = requestedAlgorithms.first ?? .es256

                    let credentialID = try SecureRandom.bytes(32)
                    let regResult = try Fido2Authenticator.register(
                        RegistrationRequest(
                            rpId: normalizedRPID,
                            clientDataHash: registrationRequest.clientDataHash,
                            credentialId: credentialID,
                            algorithm: selectedAlgorithm,
                            userVerified: false,
                            backupEligible: true,
                            backupState: true,
                            signCount: 0
                        )
                    )

                    var pkcs8Bytes = regResult.credentialKey.pkcs8Representation
                    defer { pkcs8Bytes.withUnsafeMutableBytes(SecureBytes.erase) }
                    let staged = StagedPasskeyRegistration(
                        id: UUID().uuidString.lowercased(),
                        accountID: activeLease.accountID,
                        cipherID: ticket.cipherID,
                        rpId: normalizedRPID,
                        rpName: normalizedRPID,
                        userName: identity.userName,
                        userHandle: identity.userHandle,
                        userDisplayName: identity.userName,
                        credentialID: regResult.credentialId,
                        algorithm: selectedAlgorithm.rawValue,
                        pkcs8PrivateKeyBase64URL: Base64URL.encode(pkcs8Bytes),
                        creationDate: Date()
                    )

                    // Durably stage via write-only ECIES public key BEFORE finalizing the atomic
                    // claim or returning attestationObject; release the claim on transient failure.
                    let inbox = try await environment.makeEventInbox()
                    try await inbox.append(
                        .passkeyRegistered(staged),
                        lease: lease,
                        expectedSessionID: activeLease.sessionID
                    )
                    await ticketStore.finalizeClaim(ticket: ticket)

                    let passkeyRecordID = CredentialRecordIdentifier.encode(
                        accountID: activeLease.accountID,
                        cipherID: ticket.cipherID,
                        kind: .passkey,
                        serviceIdentifier: normalizedRPID,
                        user: identity.userName
                    )
                    await Self.publishSavedPasskeyIdentityBestEffort(
                        relyingParty: normalizedRPID,
                        userName: identity.userName,
                        userHandle: identity.userHandle,
                        credentialID: regResult.credentialId,
                        recordIdentifier: passkeyRecordID
                    )

                    let credential = ASPasskeyRegistrationCredential(
                        relyingParty: identity.relyingPartyIdentifier,
                        clientDataHash: registrationRequest.clientDataHash,
                        credentialID: regResult.credentialId,
                        attestationObject: regResult.attestationObject
                    )
                    await extensionContext.completeRegistrationRequest(using: credential)
                } catch {
                    await ticketStore.releaseClaim(ticketID: ticket.id)
                    cancelSilently(code: .failed)
                }
            } catch {
                cancelSilently(code: .failed)
            }
        }
    }

    // MARK: - Relying-Party Credential Update Reports (`SupportsCredentialUpdate`, No UI)

    override func reportPublicKeyCredentialUpdate(
        forRelyingParty relyingParty: String,
        userHandle: Data,
        newName: String
    ) {
        enqueueCredentialUpdateReport(
            .passkeyUserNameUpdated(
                rpID: relyingParty,
                userHandle: userHandle,
                newName: newName,
                reportedAt: Date()
            )
        )
    }

    override func reportUnknownPublicKeyCredential(
        forRelyingParty relyingParty: String,
        credentialID: Data
    ) {
        enqueueCredentialUpdateReport(
            .unknownPasskey(
                rpID: relyingParty,
                credentialID: credentialID,
                reportedAt: Date()
            )
        )
    }

    override func reportAllAcceptedPublicKeyCredentials(
        forRelyingParty relyingParty: String,
        userHandle: Data,
        acceptedCredentialIDs: [Data]
    ) {
        enqueueCredentialUpdateReport(
            .allAcceptedPasskeys(
                rpID: relyingParty,
                userHandle: userHandle,
                acceptedCredentialIDs: acceptedCredentialIDs,
                reportedAt: Date()
            )
        )
    }

    override func reportUnusedPasswordCredential(
        forDomain domain: String,
        userName: String
    ) {
        enqueueCredentialUpdateReport(
            .unusedPassword(
                domain: domain,
                userName: userName,
                reportedAt: Date()
            )
        )
    }

    private func enqueueCredentialUpdateReport(_ event: AutoFillCredentialUpdateEvent) {
        // `report*` callbacks are synchronous void hooks with no `extensionContext.complete*`
        // counterpart. Dispatch the inbox write asynchronously without blocking `@MainActor`,
        // holding an OS user-initiated activity token until the bounded write completes.
        let env = self.environment
        Task(priority: .userInitiated) {
            let token = ProcessInfo.processInfo.beginActivity(
                options: .userInitiated,
                reason: "Enqueue OpenVault AutoFill credential update report"
            )
            defer { ProcessInfo.processInfo.endActivity(token) }

            let writeTask = Task.detached(priority: .userInitiated) {
                let lease = await env.makeLease()
                guard let activeLeases = try? await lease.allActiveLeases(),
                      !activeLeases.isEmpty,
                      let inbox = try? await env.makeEventInbox() else {
                    return
                }
                for activeLease in activeLeases {
                    let staged = StagedCredentialUpdate(accountID: activeLease.accountID, event: event)
                    try? await inbox.append(.credentialUpdated(staged))
                }
            }

            let timeoutTask = Task.detached(priority: .utility) {
                try? await Task.sleep(for: .milliseconds(2500))
                writeTask.cancel()
            }
            await writeTask.value
            timeoutTask.cancel()
        }
    }

    // MARK: - Manual Credential Pickers (Password, Passkey, One-Time Code)

    override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier]
    ) {
        let domains = Self.extractIdentifiers(from: serviceIdentifiers)
        currentPasskeyRequest = nil
        currentPasskeyRequestParameters = nil
        currentKindFilter = .password
        currentServiceIdentifiers = domains
        currentDomain = domains.first ?? ""
        loadPickerCandidates(domains: domains, kind: .password)
    }

    override func prepareCredentialList(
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
        currentPasskeyRequest = nil
        currentPasskeyRequestParameters = requestParameters
        loadPickerCandidates(domains: domains, kind: .passkey)
    }

    override func prepareOneTimeCodeCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier]
    ) {
        let domains = Self.extractIdentifiers(from: serviceIdentifiers)
        currentPasskeyRequest = nil
        currentPasskeyRequestParameters = nil
        currentKindFilter = .oneTimeCode
        currentServiceIdentifiers = domains
        currentDomain = domains.first ?? ""
        loadPickerCandidates(domains: domains, kind: .oneTimeCode)
    }

    private func loadPickerCandidates(domains: [String], kind: CredentialCandidateKind) {
        presentPicker(
            candidates: [],
            status: String(localized: "Unlocking OpenVault…"),
            statusKind: .busy,
            activeSearchQuery: "",
            onRetryUnlock: nil
        )
        searchTask?.cancel()
        activeTask?.cancel()
        activeTask = Task { [weak self] in
            guard let self else { return }
            do {
                let reader = try await environment.makeReader()
                _ = try await reader.unlockWithBiometrics(
                    reason: String(localized: "Unlock OpenVault to browse saved credentials.")
                )
                let list = try await reader.candidates(forDomains: domains, kind: kind)
                guard !Task.isCancelled else { return }
                presentPicker(
                    candidates: list,
                    status: nil,
                    statusKind: .info,
                    activeSearchQuery: "",
                    onRetryUnlock: nil
                )
            } catch {
                guard !Task.isCancelled else { return }
                await environment.lockAndReset()
                presentPicker(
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
        searchTask?.cancel()
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        searchTask = Task { [weak self] in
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
                let reader = try await environment.makeReader()
                let list: [CredentialCandidate]
                if trimmed.isEmpty {
                    list = try await reader.candidates(
                        forDomains: currentServiceIdentifiers,
                        kind: currentKindFilter
                    )
                } else {
                    let allMatches = try await reader.searchCandidates(query: trimmed, limit: 100)
                    let activeRequestedRPID = activePasskeyRPID()
                    if let currentKindFilter {
                        list = allMatches.filter { candidate in
                            guard candidate.kind == currentKindFilter else { return false }
                            if candidate.kind == .passkey, let requestedRPID = activeRequestedRPID {
                                return Self.isPasskeyRPID(candidate.rpID, validForRequestedRPID: requestedRPID)
                            }
                            return true
                        }
                    } else if activeRequestedRPID == nil {
                        // In credential-list mode without a passkey assertion request, only password/TOTP logins can be returned (§5.12).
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
                presentPicker(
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
                presentPicker(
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
        searchTask?.cancel()
        activeTask?.cancel()
        activeTask = Task { [weak self] in
            guard let self else { return }
            do {
                let reader = try await environment.makeReader()
                switch candidate.kind {
                case .password:
                    let filled = try await reader.fillPassword(
                        cipherID: candidate.cipherID,
                        includeTOTP: Self.shouldCopyTOTPOnFill()
                    )
                    if let otp = filled.oneTimeCode {
                        Self.copyOneTimeCodeLocally(otp)
                    }
                    let targetDomain = currentDomain.isEmpty ? (candidate.domain ?? "") : currentDomain
                    if !targetDomain.isEmpty {
                        await issueConditionalPasskeyUpgradeTicketIfEligible(
                            reader: reader,
                            cipherID: filled.cipherID,
                            domain: targetDomain,
                            username: filled.username
                        )
                    }
                    let cred = ASPasswordCredential(user: filled.username, password: filled.password)
                    await environment.lockAndReset()
                    extensionContext.completeRequest(withSelectedCredential: cred, completionHandler: nil)

                case .oneTimeCode:
                    let filled = try await reader.fillOneTimeCode(cipherID: candidate.cipherID)
                    let cred = ASOneTimeCodeCredential(code: filled.code)
                    await environment.lockAndReset()
                    extensionContext.completeOneTimeCodeRequest(using: cred, completionHandler: nil)

                case .passkey:
                    let clientDataHash: Data
                    let requestedRPID: String
                    if let passkeyReq = currentPasskeyRequest {
                        clientDataHash = passkeyReq.clientDataHash
                        requestedRPID = (passkeyReq.credentialIdentity as? ASPasskeyCredentialIdentity)?.relyingPartyIdentifier
                            ?? currentDomain
                    } else if let passkeyParams = currentPasskeyRequestParameters {
                        clientDataHash = passkeyParams.clientDataHash
                        requestedRPID = passkeyParams.relyingPartyIdentifier
                    } else {
                        throw VaultReaderError.invalidCredentialMaterial
                    }
                    guard let normalizedRequestedRPID = BlindIndex.normalizeRPID(requestedRPID),
                          Self.isPasskeyRPID(candidate.rpID, validForRequestedRPID: normalizedRequestedRPID) else {
                        throw VaultReaderError.invalidCredentialMaterial
                    }
                    let relyingParty = normalizedRequestedRPID
                    presentPicker(
                        candidates: currentCandidates,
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
                    let cred = ASPasskeyAssertionCredential(
                        userHandle: assertion.userHandle,
                        relyingParty: relyingParty,
                        signature: assertion.signature,
                        clientDataHash: clientDataHash,
                        authenticatorData: assertion.authenticatorData,
                        credentialID: assertion.credentialID
                    )
                    presentPicker(
                        candidates: currentCandidates,
                        status: String(localized: "Signed in with passkey"),
                        statusKind: .success
                    )
                    try? await Task.sleep(for: .milliseconds(450))
                    await environment.lockAndReset()
                    extensionContext.completeAssertionRequest(using: cred, completionHandler: nil)
                }
            } catch {
                await environment.lockAndReset()
                cancelWithSystemError(for: error)
            }
        }
    }

    private func issueConditionalPasskeyUpgradeTicketIfEligible(
        reader: VaultReader,
        cipherID: String,
        domain: String,
        username: String
    ) async {
        guard OpenVaultConstants.Preference.isConditionalPasskeyUpgradeEnabled() else { return }
        guard let context = try? await reader.conditionalPasskeyUpgradeContext(
            cipherID: cipherID,
            domain: domain,
            username: username
        ) else {
            return
        }
        let store = await environment.makeConditionalTicketStore()
        _ = try? await store.issue(
            accountID: context.accountID,
            sessionID: context.sessionID,
            cipherID: context.cipherID,
            domain: context.domain,
            username: context.username,
            existingCredentialIDs: context.existingCredentialIDs
        )
    }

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
                self.searchTask?.cancel()
                self.activeTask?.cancel()
                Task { @MainActor in
                    await self.environment.lockAndReset()
                    self.extensionContext.cancelRequest(withError: NSError(
                        domain: ASExtensionErrorDomain,
                        code: ASExtensionError.userCanceled.rawValue
                    ))
                }
            }
        )
        let rootView = AutoFillPickerContainerView(
            picker: pickerView,
            onRetryUnlock: onRetryUnlock
        )

        if let hostingController {
            hostingController.rootView = rootView
            return
        }

        let host = PlatformHostingController(rootView: rootView)
        #if os(iOS)
        clearAuxiliaryHostingController()
        #endif
        addChild(host)
        #if canImport(UIKit)
        host.view.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(host.view)
        NSLayoutConstraint.activate([
            host.view.topAnchor.constraint(equalTo: view.topAnchor),
            host.view.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            host.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            host.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
        ])
        host.didMove(toParent: self)
        #elseif canImport(AppKit)
        host.view.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(host.view)
        NSLayoutConstraint.activate([
            host.view.topAnchor.constraint(equalTo: view.topAnchor),
            host.view.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            host.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            host.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
        ])
        #endif
        self.hostingController = host
    }

    private func cancelSilently(code: ASExtensionError.Code) {
        extensionContext.cancelRequest(withError: NSError(
            domain: ASExtensionErrorDomain,
            code: code.rawValue
        ))
    }

    private func cancelWithSystemError(for error: Error) {
        let code: ASExtensionError.Code
        if let readerError = error as? VaultReaderError {
            switch readerError {
            case .biometricUnavailable, .leaseRevoked, .locked, .snapshotUpgradeRequired:
                code = .userInteractionRequired
            case .notFound, .invalidRecordIdentifier:
                code = .credentialIdentityNotFound
            case .excludedCredentialExists:
                code = .matchedExcludedCredential
            default:
                code = .failed
            }
        } else {
            code = .failed
        }
        extensionContext.cancelRequest(withError: NSError(
            domain: ASExtensionErrorDomain,
            code: code.rawValue
        ))
    }

    private func activePasskeyRPID() -> String? {
        if let passkeyReq = currentPasskeyRequest {
            let rp = (passkeyReq.credentialIdentity as? ASPasskeyCredentialIdentity)?.relyingPartyIdentifier
                ?? currentDomain
            return rp.isEmpty ? nil : rp
        }
        if let passkeyParams = currentPasskeyRequestParameters {
            return passkeyParams.relyingPartyIdentifier.isEmpty ? nil : passkeyParams.relyingPartyIdentifier
        }
        return nil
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

    private static func isPasskeyRPID(_ candidateRPID: String?, validForRequestedRPID requestedRPID: String) -> Bool {
        guard let normalizedRequested = BlindIndex.normalizeRPID(requestedRPID),
              let rawCandidate = candidateRPID,
              let normalizedCandidate = BlindIndex.normalizeRPID(rawCandidate) else {
            return false
        }
        return normalizedCandidate == normalizedRequested
    }

    private func resolveTargetAccountID(
        for credentialRequest: any ASCredentialRequest
    ) async -> String? {
        let lease = await environment.makeLease()
        switch credentialRequest {
        case let passwordRequest as ASPasswordCredentialRequest:
            guard let identity = passwordRequest.credentialIdentity as? ASPasswordCredentialIdentity,
                  let recordID = identity.recordIdentifier else {
                return nil
            }
            return await lease.resolveTargetLease(
                recordIdentifier: recordID,
                kind: .password,
                serviceIdentifier: identity.serviceIdentifier.identifier,
                user: identity.user
            )?.accountID

        case let passkeyRequest as ASPasskeyCredentialRequest:
            guard let identity = passkeyRequest.credentialIdentity as? ASPasskeyCredentialIdentity,
                  let recordID = identity.recordIdentifier else {
                return nil
            }
            return await lease.resolveTargetLease(
                recordIdentifier: recordID,
                kind: .passkey,
                serviceIdentifier: identity.relyingPartyIdentifier,
                user: identity.userName
            )?.accountID

        case let otpRequest as ASOneTimeCodeCredentialRequest:
            guard let identity = otpRequest.credentialIdentity as? ASOneTimeCodeCredentialIdentity,
                  let recordID = identity.recordIdentifier else {
                return nil
            }
            return await lease.resolveTargetLease(
                recordIdentifier: recordID,
                kind: .oneTimeCode,
                serviceIdentifier: identity.serviceIdentifier.identifier,
                user: identity.label
            )?.accountID

        default:
            return nil
        }
    }

    private static func publishSavedPasskeyIdentityBestEffort(
        relyingParty: String,
        userName: String,
        userHandle: Data,
        credentialID: Data,
        recordIdentifier: String
    ) async {
        guard !recordIdentifier.isEmpty else { return }
        let store = ASCredentialIdentityStore.shared
        let state = await store.state()
        guard state.isEnabled, state.supportsIncrementalUpdates else { return }

        let identity = ASPasskeyCredentialIdentity(
            relyingPartyIdentifier: relyingParty,
            userName: userName,
            credentialID: credentialID,
            userHandle: userHandle,
            recordIdentifier: recordIdentifier
        )
        identity.rank = 10
        try? await store.saveCredentialIdentities([identity])
    }

    private static func shouldCopyTOTPOnFill() -> Bool {
        OpenVaultConstants.Preference.shouldCopyCodeAfterFill()
    }

    private static func copyOneTimeCodeLocally(_ code: String) {
        #if canImport(UIKit)
        UIPasteboard.general.setItems(
            [[UIPasteboard.typeAutomatic: code]],
            options: [
                .localOnly: true,
                .expirationDate: Date().addingTimeInterval(60),
            ]
        )
        #elseif canImport(AppKit)
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.declareTypes([
            .string,
            NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"),
            NSPasteboard.PasteboardType("org.nspasteboard.TransientType"),
            NSPasteboard.PasteboardType("org.nspasteboard.AutoGeneratedType"),
            NSPasteboard.PasteboardType("com.apple.is-remote-clipboard"),
        ], owner: nil)
        pb.setString(code, forType: .string)
        pb.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        pb.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
        pb.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.AutoGeneratedType"))
        pb.setData(Data(), forType: NSPasteboard.PasteboardType("com.apple.is-remote-clipboard"))
        // Rely on `org.nspasteboard.TransientType` / `ConcealedType` / `com.apple.is-remote-clipboard`
        // markers rather than an in-extension timer, because the OS tears down the AutoFill
        // extension immediately after `completeRequest`.
        #endif
    }

    // MARK: - iOS Text-to-Insert, Generate Password & Save Password

    #if os(iOS)
    override func prepareInterfaceForUserChoosingTextToInsert() {
        let view = AutoFillTextInsertView(
            onLoadItems: { [weak self] query, category in
                guard let self else { return [] }
                let reader = try await self.environment.ensureUnlocked(
                    reason: String(localized: "Unlock OpenVault to insert text from your vault.")
                )
                return try await reader.textInsertableItems(
                    query: query,
                    category: category,
                    limit: 100
                )
            },
            onLoadFields: { [weak self] cipherID in
                guard let self else { return [] }
                let reader = try await self.environment.makeReader()
                return try await reader.textInsertableFields(cipherID: cipherID)
            },
            onInsertText: { [weak self] text in
                guard let self else { return }
                Task { @MainActor in
                    await self.environment.lockAndReset()
                    self.extensionContext.completeRequest(withTextToInsert: text, completionHandler: nil)
                }
            },
            onCancel: { [weak self] in
                guard let self else { return }
                Task { @MainActor in
                    await self.environment.lockAndReset()
                    self.cancelSilently(code: .userCanceled)
                }
            }
        )
        presentAuxiliarySwiftUIView(view)
    }

    @available(iOS 26.2, *)
    override func performWithoutUserInteraction(
        generatePasswordsRequest: ASGeneratePasswordsRequest
    ) {
        let rules = Self.mergedPasswordRules(from: generatePasswordsRequest)
        let generated = rules.generateCandidates().map { candidate in
            ASGeneratedPassword(
                kind: Self.asGeneratedKind(candidate.kind),
                value: candidate.value
            )
        }
        guard !generated.isEmpty else {
            cancelSilently(code: .failed)
            return
        }
        extensionContext.completeGeneratePasswordRequest(results: generated, completionHandler: nil)
    }

    @available(iOS 26.2, *)
    override func prepareInterface(
        for generatePasswordsRequest: ASGeneratePasswordsRequest
    ) {
        let rules = Self.mergedPasswordRules(from: generatePasswordsRequest)
        let serviceID = generatePasswordsRequest.serviceIdentifier.identifier
        let generatorView = AutoFillGeneratePasswordView(
            serviceIdentifier: serviceID,
            rules: rules,
            onUsePassword: { [weak self] kind, value in
                guard let self else { return }
                let result = ASGeneratedPassword(
                    kind: Self.asGeneratedKind(kind),
                    value: value
                )
                self.extensionContext.completeGeneratePasswordRequest(
                    results: [result],
                    completionHandler: nil
                )
            },
            onCancel: { [weak self] in
                self?.cancelSilently(code: .userCanceled)
            }
        )
        presentAuxiliarySwiftUIView(generatorView)
    }

    @available(iOS 26.2, *)
    override func performWithoutUserInteractionIfPossible(
        savePasswordRequest: ASSavePasswordRequest
    ) {
        // User-initiated and form-submission saves require biometric confirmation UI.
        guard savePasswordRequest.event == .generatedPasswordFilled else {
            cancelSilently(code: .userInteractionRequired)
            return
        }

        activeTask?.cancel()
        activeTask = Task { [weak self] in
            guard let self else { return }
            do {
                let lease = await environment.makeLease()
                guard let activeLease = try await lease.activeLease() else {
                    cancelSilently(code: .failed)
                    return
                }
                let serviceID = savePasswordRequest.serviceIdentifier.identifier
                let normalizedHost = BlindIndex.normalizeDomain(serviceID)?.host ?? serviceID
                let title = savePasswordRequest.title?.trimmingCharacters(in: .whitespacesAndNewlines)
                let entry = StagedPasswordSave(
                    accountID: activeLease.accountID,
                    sessionID: savePasswordRequest.sessionID,
                    state: .draft,
                    targetCipherID: nil,
                    title: (title?.isEmpty == false) ? title! : normalizedHost,
                    serviceIdentifier: normalizedHost,
                    username: savePasswordRequest.credential.user,
                    password: savePasswordRequest.credential.password
                )
                let inbox = try await environment.makeEventInbox()
                try await inbox.append(
                    .passwordSaved(entry),
                    lease: lease,
                    expectedSessionID: activeLease.sessionID
                )
                extensionContext.completeSavePasswordRequest(completionHandler: nil)
            } catch {
                cancelSilently(code: .failed)
            }
        }
    }

    @available(iOS 26.2, *)
    override func prepareInterface(
        for savePasswordRequest: ASSavePasswordRequest
    ) {
        let serviceID = savePasswordRequest.serviceIdentifier.identifier
        let normalizedHost = BlindIndex.normalizeDomain(serviceID)?.host ?? serviceID
        let initialTitle = savePasswordRequest.title?.trimmingCharacters(in: .whitespacesAndNewlines) ?? normalizedHost
        let initialUser = savePasswordRequest.credential.user
        let password = savePasswordRequest.credential.password

        presentPicker(
            candidates: [],
            status: String(localized: "Unlocking OpenVault…"),
            statusKind: .busy,
            activeSearchQuery: ""
        )

        activeTask?.cancel()
        activeTask = Task { [weak self] in
            guard let self else { return }
            do {
                let reader = try await environment.makeReader()
                _ = try await reader.unlockWithBiometrics(
                    reason: String(localized: "Authenticate to save this password in OpenVault.")
                )
                let matches = (try? await reader.editablePasswordCandidates(forDomain: normalizedHost)) ?? []

                let saveView = AutoFillSavePasswordView(
                    serviceIdentifier: normalizedHost,
                    existingMatches: matches,
                    initialTitle: initialTitle,
                    initialUsername: initialUser,
                    password: password,
                    onSave: { [weak self] chosenTitle, chosenUser, targetCipherID in
                        guard let self else { return }
                        Task { @MainActor in
                            do {
                                let result = try await reader.stageConfirmedPasswordSave(
                                    sessionID: savePasswordRequest.sessionID,
                                    targetCipherID: targetCipherID,
                                    title: chosenTitle,
                                    serviceIdentifier: normalizedHost,
                                    username: chosenUser,
                                    password: password
                                )
                                let publishedUser = result.staged.username.isEmpty
                                    ? result.staged.title
                                    : result.staged.username
                                await Self.publishSavedPasswordIdentityBestEffort(
                                    serviceIdentifier: result.normalizedServiceIdentifier,
                                    username: publishedUser,
                                    recordIdentifier: result.recordIdentifier
                                )
                                await self.environment.lockAndReset()
                                self.extensionContext.completeSavePasswordRequest(completionHandler: nil)
                            } catch {
                                await self.environment.lockAndReset()
                                self.cancelWithSystemError(for: error)
                            }
                        }
                    },
                    onCancel: { [weak self] in
                        guard let self else { return }
                        Task { @MainActor in
                            await self.environment.lockAndReset()
                            self.cancelSilently(code: .userCanceled)
                        }
                    }
                )
                presentAuxiliarySwiftUIView(saveView)
            } catch {
                await environment.lockAndReset()
                cancelWithSystemError(for: error)
            }
        }
    }

    private func presentAuxiliarySwiftUIView<V: View>(_ rootView: V) {
        if let hostingController {
            hostingController.willMove(toParent: nil)
            hostingController.view.removeFromSuperview()
            hostingController.removeFromParent()
            self.hostingController = nil
        }
        clearAuxiliaryHostingController()

        let host = UIHostingController(rootView: rootView)
        addChild(host)
        host.view.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(host.view)
        NSLayoutConstraint.activate([
            host.view.topAnchor.constraint(equalTo: view.topAnchor),
            host.view.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            host.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            host.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
        ])
        host.didMove(toParent: self)
        auxiliaryHostingController = host
    }

    private func clearAuxiliaryHostingController() {
        guard let auxiliaryHostingController else { return }
        auxiliaryHostingController.willMove(toParent: nil)
        auxiliaryHostingController.view.removeFromSuperview()
        auxiliaryHostingController.removeFromParent()
        self.auxiliaryHostingController = nil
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

    private static func publishSavedPasswordIdentityBestEffort(
        serviceIdentifier: String,
        username: String,
        recordIdentifier: String
    ) async {
        let store = ASCredentialIdentityStore.shared
        let state = await store.state()
        guard state.isEnabled, state.supportsIncrementalUpdates else { return }

        let serviceType: ASCredentialServiceIdentifier.IdentifierType =
            serviceIdentifier.contains("://") ? .URL : .domain
        let service = ASCredentialServiceIdentifier(
            identifier: serviceIdentifier,
            type: serviceType
        )
        let identity = ASPasswordCredentialIdentity(
            serviceIdentifier: service,
            user: username,
            recordIdentifier: recordIdentifier
        )
        identity.rank = 10
        try? await store.saveCredentialIdentities([identity])
    }
    #endif
}

/// Hosts `AutoFillPickerView` and surfaces an interactive "Unlock Again" retry bar when
/// biometric unlock fails or is canceled in picker mode so the user is never stranded.
private struct AutoFillPickerContainerView: View {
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
