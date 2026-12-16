@preconcurrency import AuthenticationServices
import Foundation
import VaultBase
import VaultCore

#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

/// Handles direct QuickType credential filling (password, FIDO2 passkey assertion, and TOTP),
/// OS credential identity store publishing/cleanup, conditional passkey upgrade ticket issuance,
/// and privacy-preserving local clipboard TOTP copy.
@MainActor
final class AutoFillDirectFillCoordinator {
    private unowned let host: any AutoFillExtensionHost

    init(host: any AutoFillExtensionHost) {
        self.host = host
    }

    func provideCredentialWithoutUserInteraction(
        for _: any ASCredentialRequest
    ) {
        host.taskTracker.runInteractive { [weak self] in
            guard let self else { return }
            await self.host.cancelRequest(withCode: .userInteractionRequired)
        }
    }

    func prepareInterfaceToProvideCredential(
        for credentialRequest: any ASCredentialRequest
    ) {
        host.taskTracker.runInteractive { [weak self] in
            guard let self else { return }
            do {
                let engine = try await self.host.environment.ensureUnlocked(
                    reason: String(localized: "Authenticate to fill your saved credential.")
                )
                guard !Task.isCancelled else { return }
                let policy = await engine.policy()

                switch credentialRequest {
                case let passwordRequest as ASPasswordCredentialRequest:
                    guard let identity = passwordRequest.credentialIdentity as? ASPasswordCredentialIdentity,
                          let cipherID = identity.recordIdentifier, !cipherID.isEmpty else {
                        throw AutoFillError.itemNotFound
                    }
                    let filled = try await engine.fillPassword(
                        cipherID: cipherID,
                        expectedDomains: [identity.serviceIdentifier.identifier],
                        includeTOTP: policy.autoCopyTOTPOnFill
                    )
                    guard !Task.isCancelled else { return }
                    if let otp = filled.totpCode {
                        Self.copyOneTimeCodeLocally(otp, clipboardClearSeconds: policy.clipboardClearSeconds)
                    }
                    await engine.issueConditionalPasskeyTicketIfEligible(
                        cipherID: filled.cipherID,
                        domain: identity.serviceIdentifier.identifier,
                        username: filled.username
                    )
                    let credential = ASPasswordCredential(
                        user: filled.username,
                        password: filled.password
                    )
                    await self.host.completePasswordRequest(with: credential)

                case let passkeyRequest as ASPasskeyCredentialRequest:
                    guard let identity = passkeyRequest.credentialIdentity as? ASPasskeyCredentialIdentity,
                          let cipherID = identity.recordIdentifier, !cipherID.isEmpty else {
                        throw AutoFillError.invalidCredentialMaterial
                    }
                    let assertion = try await engine.assertPasskey(
                        cipherID: cipherID,
                        credentialID: identity.credentialID,
                        rpID: identity.relyingPartyIdentifier,
                        clientDataHash: passkeyRequest.clientDataHash
                    )
                    guard !Task.isCancelled else { return }
                    let credential = ASPasskeyAssertionCredential(
                        userHandle: assertion.userHandle,
                        relyingParty: identity.relyingPartyIdentifier,
                        signature: assertion.signature,
                        clientDataHash: passkeyRequest.clientDataHash,
                        authenticatorData: assertion.authenticatorData,
                        credentialID: assertion.credentialID
                    )
                    await self.host.completePasskeyAssertionRequest(with: credential)

                case let otpRequest as ASOneTimeCodeCredentialRequest:
                    guard let identity = otpRequest.credentialIdentity as? ASOneTimeCodeCredentialIdentity,
                          let cipherID = identity.recordIdentifier, !cipherID.isEmpty else {
                        throw AutoFillError.itemNotFound
                    }
                    let filled = try await engine.fillTOTP(cipherID: cipherID)
                    guard !Task.isCancelled else { return }
                    let credential = ASOneTimeCodeCredential(code: filled.code)
                    await self.host.completeOneTimeCodeRequest(with: credential)

                default:
                    throw AutoFillError.invalidCredentialMaterial
                }
            } catch {
                guard !Task.isCancelled else { return }
                if let afError = error as? AutoFillError, afError == .itemNotFound {
                    await Self.removeStaleCredentialIdentityBestEffort(
                        credentialRequest.credentialIdentity
                    )
                }
                await self.host.cancelRequest(for: error)
            }
        }
    }

    // MARK: - Credential Identity Store Publishing & Cleanup

    static func publishSavedPasskeyIdentityBestEffort(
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

    #if os(iOS)
    static func publishSavedPasswordIdentityBestEffort(
        serviceIdentifier: String,
        username: String,
        recordIdentifier: String
    ) async {
        guard !recordIdentifier.isEmpty else { return }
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

    static func removeStaleCredentialIdentityBestEffort(
        _ identity: any ASCredentialIdentity
    ) async {
        let store = ASCredentialIdentityStore.shared
        let state = await store.state()
        guard state.isEnabled, state.supportsIncrementalUpdates else { return }
        try? await store.removeCredentialIdentities([identity])
    }

    // MARK: - TOTP Clipboard Helper

    static func copyOneTimeCodeLocally(_ code: String, clipboardClearSeconds: Int) {
        #if canImport(UIKit)
        var options: [UIPasteboard.OptionsKey: Any] = [.localOnly: true]
        if clipboardClearSeconds > 0 {
            options[.expirationDate] = Date().addingTimeInterval(TimeInterval(clipboardClearSeconds))
        }
        UIPasteboard.general.setItems([[UIPasteboard.typeAutomatic: code]], options: options)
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
        #endif
    }
}
