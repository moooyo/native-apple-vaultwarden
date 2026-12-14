import Foundation
import VaultAutoFillEngine
import VaultCoreAPI
import VaultPrimitives

struct RelocationTicket: Sendable {
    let preview: ServerRelocationPreview
    let lease: AccountSessionLease
    let source: RelocationSource
    let destination: ServerRoute
    let deadline: ContinuousClock.Instant
}

struct RelocationActivation: Sendable {
    let ticket: RelocationTicket
    let configJSON: String
}

extension VaultContainer: ServerRelocationServicing {
    public func previewServerRelocation(accountID: String, serverURL: String, identityURL: String?,
                                        apiURL: String?) async throws -> ServerRelocationPreview {
        relocationTickets[accountID] = nil
        let lease = try await activeLease(for: accountID)
        let route = try ServerRoute(loginEnvironment(serverURL: serverURL, identityURL: identityURL, apiURL: apiURL, homelab: nil))
        let source = try await database.relocationSource(lease: lease, destination: route)
        let inbox = try await pendingAutoFillHandoffStatus(accountID: accountID)
        let imports = try transferCheckpointStore()?.checkedIncomplete(accountID: accountID).count ?? 0
        guard let base = source.account.serverURL else { throw VaultCoreError.accountNotFound }
        let preview = ServerRelocationPreview(
            accountID: accountID, sourceURL: base, destinationURL: route.base,
            identityURL: route.identity, apiURL: route.api, otherAccountsOnSource: source.siblings,
            queuedChanges: source.changes.count - source.blocked, blockedChanges: source.blocked,
            stagedEvents: inbox.pendingEventCount + inbox.quarantinedEventCount,
            unfinishedImports: imports, pendingUploads: source.uploads
        )
        if preview.canRelocate {
            relocationTickets[accountID] = RelocationTicket(preview: preview, lease: lease, source: source,
                                                          destination: route, deadline: .now + .seconds(300))
        }
        return preview
    }

    public func cancelServerRelocation(_ preview: ServerRelocationPreview) {
        if relocationTickets[preview.accountID]?.preview.id == preview.id { relocationTickets[preview.accountID] = nil }
    }

    public func confirmServerRelocation(_ preview: ServerRelocationPreview, request: LoginRequest) async throws -> LoginOutcome {
        let id = preview.accountID
        guard let ticket = relocationTickets[id], ticket.preview == preview, preview.canRelocate,
              relocationAttempts.insert(preview.id).inserted else {
            throw VaultCoreError.conflict("Review the server move again.")
        }
        defer { relocationAttempts.remove(preview.id) }
        do {
            let candidate = try loginEnvironment(serverURL: request.serverURL, identityURL: request.identityURL,
                                                 apiURL: request.apiURL, homelab: request.homelabConfig)
            guard ServerRoute(candidate) == ticket.destination,
                  request.email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == ticket.source.account.email?.lowercased() else {
                throw VaultCoreError.conflict("The destination or account changed. Review the move again.")
            }
            try await validateRelocation(ticket)
            let result = try await passwordSignIn(request, relocation: ticket)
            if case .authenticated = result {
                cancelServerRelocation(preview)
            } else {
                try await validateRelocation(ticket)
            }
            return result
        } catch {
            cancelServerRelocation(preview)
            throw VaultCoreError.map(error)
        }
    }

    func validateRelocation(_ ticket: RelocationTicket) async throws {
        let id = ticket.lease.accountID
        try Task.checkCancellation()
        guard ticket.deadline > .now, relocationTickets[id]?.preview.id == ticket.preview.id,
              try await database.relocationSource(lease: ticket.lease, destination: ticket.destination) == ticket.source,
              try transferCheckpointStore()?.checkedIncomplete(accountID: id).isEmpty != false,
              try await !pendingAutoFillHandoffStatus(accountID: id).hasAnyPendingWork,
              ticket.deadline > .now, relocationTickets[id]?.preview.id == ticket.preview.id else {
            throw VaultCoreError.conflict("The account changed or the preview expired. Review the move again.")
        }
        try Task.checkCancellation()
    }

    /// Only fresh settings from the destination form are staged. Neither the old
    /// header values nor its TLS credentials are sent to the candidate server.
    private func stageDestination(_ environment: ServerEnvironment, ticket: RelocationTicket) async throws -> RelocationActivation {
        let id = ticket.lease.accountID
        let previous = try ticket.source.config.map { try JSONDecoder().decode(StoredHomelabPublicConfig.self, from: Data($0.utf8)) }
        let alternate = !(previous?.alternateSlot ?? false)
        let stagedSlot = alternate ? id + ":network-alt" : id
        let defaults = try loginEnvironment(serverURL: ticket.destination.base, identityURL: nil, apiURL: nil, homelab: nil)
        let version = UUID()
        let bundle = HomelabSecretBundle(version: version, customHeaders: environment.customHeaders,
                                         clientCertificatePKCS12: environment.clientCertificatePKCS12,
                                         clientCertificatePassword: environment.clientCertificatePassword)
        let config = StoredHomelabPublicConfig(
            version: version, alternateSlot: alternate, requiresSecrets: !bundle.isEmpty,
            notificationsURL: environment.notificationsBaseURL == defaults.notificationsBaseURL ? nil : environment.notificationsBaseURL.absoluteString,
            iconsURL: environment.iconsBaseURL == defaults.iconsBaseURL ? nil : environment.iconsBaseURL.absoluteString,
            pinnedSPKISHA256: environment.pinnedSPKISHA256Strings.subtracting(defaults.pinnedSPKISHA256Strings).sorted(),
            customRootCADER: environment.customRootCADER
        )
        let json = String(decoding: try JSONEncoder().encode(config), as: UTF8.self)
        let secrets = bundle.isEmpty ? nil : bundle
        // Write-ahead cleanup marker: only the committed SQL pointer determines
        // which slot to keep, even after termination during a Keychain write.
        try await database.setPreferenceJSON("true", forKey: Self.relocationCleanupKey(id))
        try await sessionTokenStore.setHomelabSecrets(secrets, accountID: stagedSlot)
        guard try await sessionTokenStore.homelabSecrets(accountID: stagedSlot) == secrets else {
            throw VaultCoreError.storage("Could not verify destination settings.")
        }
        return RelocationActivation(ticket: ticket, configJSON: json)
    }

    static func relocationCleanupKey(_ id: String) -> String { "account.relocation.cleanup.\(id)" }

    /// Entry points hold the account transition slot, never a network gate.
    func recoverServerMoveIfNeeded(_ id: String) async throws {
        guard try await database.preferenceJSON(forKey: Self.relocationCleanupKey(id)) != nil else { return }
        try await networkConfigGate.run { [self] in try await finishRelocationCleanup(id) }
    }

    /// Idempotent under networkConfigGate. A failed cleanup leaves its marker
    /// for the next sign-in or unlock; never guess the slot if SQL is unavailable.
    private func finishRelocationCleanup(_ id: String) async throws {
        let key = Self.relocationCleanupKey(id)
        guard try await database.preferenceJSON(forKey: key) != nil else { return }
        let raw = try await database.preferenceJSON(forKey: Self.homelabConfigPreferenceKey(for: id))
        let active = try raw.map { try JSONDecoder().decode(StoredHomelabPublicConfig.self, from: Data($0.utf8)) }
        let inactive = active?.alternateSlot == true ? id : id + ":network-alt"
        try await eventInbox?.reopenRetainedInbox(accountID: id)
        try await sessionTokenStore.setHomelabSecrets(nil, accountID: inactive)
        try await database.clearRelocationCleanupMarker(accountID: id)
    }

    /// Called only after authentication, key comparison and a complete read-only
    /// candidate pull. No remote I/O runs under the local cutover gates.
    func cutOverServer(_ ticket: RelocationTicket, environment: ServerEnvironment,
                       install: @escaping @Sendable (RelocationActivation) async throws -> LoginOutcome) async throws -> LoginOutcome {
        let id = ticket.lease.accountID
        guard let engine = existingAccountEngine(for: id), await !engine.importGate.isBusy else {
            throw VaultCoreError.conflict("Finish the current import before moving this account.")
        }
        return try await engine.importGate.run { [self] in
            try await networkConfigGate.run { [self] in
                try await validateRelocation(ticket)
                let staged: RelocationActivation
                do {
                    staged = try await stageDestination(environment, ticket: ticket)
                    try await validateRelocation(ticket)
                    try await freezeServerMove(ticket)
                } catch {
                    try? await finishRelocationCleanup(id)
                    throw error
                }
                // Once admission closes, finish or fail closed even if a sheet disappears.
                return try await Task { [self] in
                    try await completeServerMove(staged, install: install)
                }.value
            }
        }
    }

    private func freezeServerMove(_ ticket: RelocationTicket) async throws {
        let id = ticket.lease.accountID
        guard ticket.deadline > .now, relocationTickets[id]?.preview.id == ticket.preview.id else {
            throw VaultCoreError.conflict("Review the server move again.")
        }
        try Task.checkCancellation()
        relocationTickets[id] = nil
        try await database.freezeRelocation(ticket)
    }

    private func completeServerMove(_ staged: RelocationActivation,
                                    install: @escaping @Sendable (RelocationActivation) async throws -> LoginOutcome) async throws -> LoginOutcome {
        let id = staged.ticket.lease.accountID
        removalAssessments[id] = nil
        await authMiddleware.revoke(accountID: id)
        await keyring.lock(accountID: id)
        _ = await teardownAndRemoveRuntimeForSignOut(accountID: id)
        do {
            try await autoFillLease.revokeIfMatching(accountID: id)
            try await eventInbox?.retireEmptyInbox(accountID: id)
            await conditionalTicketStore.clear(accountID: id)
            await keychain.disableBiometricUnlock(accountID: id)
            await sshAgentServer?.approvalCache.clear(accountID: id)
            try await sessionTokenStore.setRememberedDevice(nil, accountID: id)
            let result = try await install(staged)
            try? await finishRelocationCleanup(id)
            return result
        } catch {
            try? await finishRelocationCleanup(id)
            try? await autoFillLease.revokeIfMatching(accountID: id)
            await database.fenceWriter(accountID: id)
            await keyring.lock(accountID: id)
            await authMiddleware.revoke(accountID: id)
            _ = await teardownAndRemoveRuntimeForSignOut(accountID: id)
            _ = await sessionActor(for: id).setState(.locked)
            emit(.locked(accountID: id))
            throw error
        }
    }
}
