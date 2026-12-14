import Foundation
import VaultAutoFillEngine
import VaultCoreAPI
import VaultPrimitives

// MARK: - Coherent Host DB Status Snapshot & Freshness Guard (Package N)

private struct RawHostFileUploadSnapshot: Sendable {
    let job: FileUploadJob
    let kind: PendingFileUpload.Kind
    let usableWithoutProof: Bool
    let requiresReprompt: Bool
}

private struct RawHostSyncStatusSnapshot: Sendable {
    let revision: UInt64
    let stateDigest: UInt64
    let pendingCommands: [PendingChangeSummary]
    let fileUploads: [RawHostFileUploadSnapshot]
    let rescanRequired: Bool
    let autoFillSnapshotPending: Bool
    let systemSuggestionsPending: Bool
}

extension VaultDatabase {
    /// Reads pending commands, file upload metadata, rescan state, and projection targets
    /// in a single synchronous actor turn on the authoritative SQLCipher writer.
    fileprivate func readCoherentSyncStatusSnapshot(
        accountID: String,
        lease: AccountSessionLease,
        now: Date
    ) throws -> RawHostSyncStatusSnapshot {
        try requireSyncPermit(.session(lease))

        let revision = try vaultRevisionState(accountID: accountID).revision
        let commands = try pendingChangeSummaries(accountID: accountID)
        let pendingTargets = try pendingProjectionTargets(accountID: accountID)
        let state = try syncState(accountID: accountID)
        let jobs = try fileUploads(accountID: accountID)

        let rescanRequired = state != nil && state?.lastRevisionDate == nil
        let snapshotPending = pendingTargets[.autofillSnapshot] != nil || pendingTargets[.autofillRecents] != nil
        let suggestionsPending = pendingTargets[.osCredentialStore] != nil

        var rawUploads: [RawHostFileUploadSnapshot] = []
        rawUploads.reserveCapacity(jobs.count)
        for job in jobs {
            let kind: PendingFileUpload.Kind
            var needsReprompt = false
            var usable = try completeStagingExists(job)
            switch job.document.request {
            case .attachment(let owner, let key, let org, let protected, _):
                kind = .attachment
                let row = try resolvedCipher(owner, accountID: accountID)
                needsReprompt = protected || (row?.reprompt ?? 0) != 0
                usable = usable
                    && row?.id == owner
                    && row?.edit == true
                    && row?.deletedDate == nil
                    && row?.encCipherKey == key
                    && row?.organizationID == org
            case .fileSend(let request):
                kind = .fileSend
                usable = usable && request.deletionDate > now
            }
            rawUploads.append(
                RawHostFileUploadSnapshot(
                    job: job,
                    kind: kind,
                    usableWithoutProof: usable,
                    requiresReprompt: needsReprompt
                )
            )
        }

        let digest = Self.computeHostStatusDigest(
            revision: revision,
            commands: commands,
            jobs: jobs,
            rescanRequired: rescanRequired,
            snapshotPending: snapshotPending,
            suggestionsPending: suggestionsPending
        )

        return RawHostSyncStatusSnapshot(
            revision: revision,
            stateDigest: digest,
            pendingCommands: commands,
            fileUploads: rawUploads,
            rescanRequired: rescanRequired,
            autoFillSnapshotPending: snapshotPending,
            systemSuggestionsPending: suggestionsPending
        )
    }

    /// Rechecks that `lease` is still accepted and that the host revision and structural
    /// status metadata have not changed since `readCoherentSyncStatusSnapshot`.
    func verifyCoherentSyncStatusFreshness(
        lease: AccountSessionLease,
        expectedRevision: UInt64,
        expectedDigest: UInt64?
    ) throws -> Bool {
        guard try accepts(lease) else {
            throw VaultCoreError.locked
        }
        let accountID = lease.accountID
        let currentRevision = try vaultRevisionState(accountID: accountID).revision
        guard currentRevision == expectedRevision else {
            return false
        }
        guard let expectedDigest else {
            return true
        }
        let commands = try pendingChangeSummaries(accountID: accountID)
        let pendingTargets = try pendingProjectionTargets(accountID: accountID)
        let state = try syncState(accountID: accountID)
        let jobs = try fileUploads(accountID: accountID)

        let rescanRequired = state != nil && state?.lastRevisionDate == nil
        let snapshotPending = pendingTargets[.autofillSnapshot] != nil || pendingTargets[.autofillRecents] != nil
        let suggestionsPending = pendingTargets[.osCredentialStore] != nil
        let currentDigest = Self.computeHostStatusDigest(
            revision: currentRevision,
            commands: commands,
            jobs: jobs,
            rescanRequired: rescanRequired,
            snapshotPending: snapshotPending,
            suggestionsPending: suggestionsPending
        )
        return currentDigest == expectedDigest
    }

    /// Deterministic non-sensitive FNV-1a 64-bit digest over structural status facts only.
    private static func computeHostStatusDigest(
        revision: UInt64,
        commands: [PendingChangeSummary],
        jobs: [FileUploadJob],
        rescanRequired: Bool,
        snapshotPending: Bool,
        suggestionsPending: Bool
    ) -> UInt64 {
        var hash: UInt64 = 0xcbf2_9ce4_8422_2325
        let prime: UInt64 = 0x0000_0100_0000_01b3

        @inline(__always)
        func mix(_ value: UInt64) {
            hash ^= value
            hash &*= prime
        }

        @inline(__always)
        func mixString(_ value: String) {
            for byte in value.utf8 {
                hash ^= UInt64(byte)
                hash &*= prime
            }
            mix(0xff)
        }

        mix(revision)
        mix(rescanRequired ? 1 : 0)
        mix(snapshotPending ? 1 : 0)
        mix(suggestionsPending ? 1 : 0)
        mix(UInt64(commands.count))
        for command in commands {
            mix(UInt64(bitPattern: command.id))
            mixString(command.status.rawValue)
            mixString(command.issue?.rawValue ?? "")
            mix(UInt64(max(0, command.attemptCount)))
        }
        mix(UInt64(jobs.count))
        for job in jobs {
            mixString(job.id.uuidString)
            mixString(job.phase.rawValue)
        }
        return hash
    }
}

extension VaultContainer: SyncStatusSamplingServicing {
    public func hostSyncStatusSample(accountID: String) async throws -> SyncHostStatusSample {
        let maxAttempts = 3
        for attempt in 1...maxAttempts {
            let lease = try await activeLease(for: accountID)
            let activeUploads = activeFileUploads
            let raw = try await database.readCoherentSyncStatusSnapshot(
                accountID: accountID,
                lease: lease,
                now: now()
            )

            var uploads: [PendingFileUpload] = []
            uploads.reserveCapacity(raw.fileUploads.count)
            for item in raw.fileUploads {
                let job = item.job
                let proof = try? await keyring.decryptString(job.document.ownerProof, accountID: accountID)
                let state: PendingFileUpload.State
                if !item.usableWithoutProof || proof != job.id.uuidString {
                    state = .unavailable
                } else {
                    state = switch job.phase {
                    case .preparing: .unavailable
                    case .ready: .ready
                    case .reserved:
                        job.document.uploadType == FileUploadType.direct.rawValue ? .reserved : .needsReview
                    case .uploaded: .verifying
                    case .uploading: item.kind == .attachment ? .verifying : .needsReview
                    case .reserving, .review: .needsReview
                    }
                }
                uploads.append(
                    PendingFileUpload(
                        id: job.id,
                        kind: item.kind,
                        state: state,
                        createdAt: job.createdAt,
                        byteCount: job.byteCount,
                        isActive: activeUploads.contains(job.id),
                        requiresReprompt: item.requiresReprompt
                    )
                )
            }

            let context = SyncStatusSampleContext(
                accountID: accountID,
                sessionID: lease.sessionID,
                leaseGeneration: lease.generation,
                sampleRevision: raw.revision,
                stateDigest: raw.stateDigest
            )

            // When file upload proof decryption ran across async suspension, verify that
            // the host state did not change mid-sample before certifying the snapshot.
            if !raw.fileUploads.isEmpty {
                let stillFresh = try await isHostSyncStatusSampleFresh(context)
                if !stillFresh {
                    if attempt < maxAttempts {
                        continue
                    }
                    throw VaultCoreError.conflict("Vault status changed while sampling.")
                }
            }

            return SyncHostStatusSample(
                context: context,
                pendingCommands: .known(raw.pendingCommands),
                fileUploads: .known(uploads),
                rescanRequired: .known(raw.rescanRequired),
                autoFillSnapshotPending: .known(raw.autoFillSnapshotPending),
                systemSuggestionsPending: .known(raw.systemSuggestionsPending)
            )
        }
        throw VaultCoreError.conflict("Vault status changed while sampling.")
    }

    public nonisolated func isHostSyncStatusSampleFresh(
        _ context: SyncStatusSampleContext
    ) async throws -> Bool {
        let lease = try await activeLease(for: context.accountID)
        if let expectedSession = context.sessionID, lease.sessionID != expectedSession {
            return false
        }
        guard lease.generation == context.leaseGeneration else {
            return false
        }
        return try await database.verifyCoherentSyncStatusFreshness(
            lease: lease,
            expectedRevision: context.sampleRevision,
            expectedDigest: context.stateDigest
        )
    }
}
