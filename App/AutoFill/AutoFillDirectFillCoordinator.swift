@preconcurrency import AuthenticationServices
import Foundation
import VaultPrimitives
import VaultAutoFillEngine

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
        // OpenVault always requires explicit biometric verification for credential filling.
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
                let targetAccountID = await self.resolveTargetAccountID(for: credentialRequest)
                let reader = try await self.host.environment.ensureUnlocked(
                    reason: String(localized: "Authenticate to fill your saved credential."),
                    targetAccountID: targetAccountID
                )
                guard !Task.isCancelled else { return }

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
                    guard !Task.isCancelled else { return }
                    if let otp = filled.oneTimeCode {
                        Self.copyOneTimeCodeLocally(otp)
                    }
                    await self.issueConditionalPasskeyUpgradeTicketIfEligible(
                        reader: reader,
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
                          let recordID = identity.recordIdentifier else {
                        throw VaultReaderError.invalidRecordIdentifier
                    }
                    let filled = try await reader.fillOneTimeCode(
                        recordIdentifier: recordID,
                        serviceIdentifier: identity.serviceIdentifier.identifier,
                        user: identity.label
                    )
                    guard !Task.isCancelled else { return }
                    let credential = ASOneTimeCodeCredential(code: filled.code)
                    await self.host.completeOneTimeCodeRequest(with: credential)

                default:
                    throw VaultReaderError.invalidCredentialMaterial
                }
            } catch {
                guard !Task.isCancelled else { return }
                if let readerError = error as? VaultReaderError {
                    switch readerError {
                    case .notFound, .invalidRecordIdentifier:
                        await Self.removeStaleCredentialIdentityBestEffort(
                            credentialRequest.credentialIdentity
                        )
                    default:
                        break
                    }
                }
                await self.host.cancelRequest(for: error)
            }
        }
    }

    // MARK: - Conditional Passkey Upgrade Ticket Issuance

    func issueConditionalPasskeyUpgradeTicketIfEligible(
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
        let store = await host.environment.makeConditionalTicketStore()
        _ = try? await store.issue(
            accountID: context.accountID,
            sessionID: context.sessionID,
            cipherID: context.cipherID,
            domain: context.domain,
            username: context.username,
            existingCredentialIDs: context.existingCredentialIDs
        )
    }

    // MARK: - Target Account Resolution

    private func resolveTargetAccountID(
        for credentialRequest: any ASCredentialRequest
    ) async -> String? {
        let lease = await host.environment.makeLease()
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

    // MARK: - TOTP Clipboard Helpers

    static func shouldCopyTOTPOnFill() -> Bool {
        OpenVaultConstants.Preference.shouldCopyCodeAfterFill()
    }

    static func copyOneTimeCodeLocally(_ code: String) {
        #if canImport(UIKit)
        var options: [UIPasteboard.OptionsKey: Any] = [
            .localOnly: true,
        ]
        if let lifetime = OpenVaultConstants.Preference.clipboardLifetime(
            in: OpenVaultConstants.Preference.defaults
        ), lifetime > 0 {
            options[.expirationDate] = Date().addingTimeInterval(lifetime)
        }
        UIPasteboard.general.setItems(
            [[UIPasteboard.typeAutomatic: code]],
            options: options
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
}
