import Foundation
import Observation
import VaultCoreAPI
import VaultPrimitives

/// Focused `@MainActor @Observable` ViewModel managing pending Login with Device
/// approval requests and subscribing reactively to `.session(.deviceApprovalRequested)`.
@MainActor
@Observable
public final class DeviceApprovalViewModel {
    public private(set) var pendingDeviceApprovals: [PendingDeviceApproval] = []
    public private(set) var isLoadingDeviceApprovals: Bool = false
    public private(set) var respondingDeviceApprovalID: String?
    public var errorMessage: String?

    @ObservationIgnored private let core: any VaultSessionServicing
    @ObservationIgnored private var generation: UInt64 = 0
    @ObservationIgnored private var eventSubscription: VaultEventSubscription?
    @ObservationIgnored private var eventRefreshTask: Task<Void, Never>?

    public init(
        core: any VaultSessionServicing,
        dispatcher: VaultEventDispatcher? = nil
    ) {
        self.core = core
        if let dispatcher {
            observe(via: dispatcher)
        }
    }

    isolated deinit {
        eventSubscription?.cancel()
        eventRefreshTask?.cancel()
    }

    /// Subscribes to `dispatcher` so incoming `.session(.deviceApprovalRequested)` notifications
    /// refresh pending approvals automatically and lock/sign-out events clear transient state.
    public func observe(accountID: String? = nil, via dispatcher: VaultEventDispatcher) {
        eventSubscription?.cancel()
        eventRefreshTask?.cancel()
        eventRefreshTask = nil
        eventSubscription = dispatcher.subscribe(accountID: accountID) { [weak self] event in
            guard let self else { return }
            switch event {
            case .session(.deviceApprovalRequested(let eventAccountID, _)):
                self.eventRefreshTask?.cancel()
                self.eventRefreshTask = Task { @MainActor [weak self] in
                    await self?.loadPendingDeviceApprovals(accountID: eventAccountID)
                }
            case .session(.locked), .session(.signedOut):
                self.clear()
            default:
                break
            }
        }
    }

    /// Detaches any active `VaultEventDispatcher` subscription and cancels pending refreshes.
    public func stopObserving() {
        eventSubscription?.cancel()
        eventSubscription = nil
        eventRefreshTask?.cancel()
        eventRefreshTask = nil
    }

    /// Purges transient approval state and fences any in-flight load/response operations.
    public func clear() {
        eventRefreshTask?.cancel()
        eventRefreshTask = nil
        generation &+= 1
        pendingDeviceApprovals = []
        isLoadingDeviceApprovals = false
        respondingDeviceApprovalID = nil
        errorMessage = nil
    }

    /// Refreshes pending Login with Device requests awaiting approval on `accountID`.
    public func loadPendingDeviceApprovals(accountID: String) async {
        generation &+= 1
        let capturedGeneration = generation
        isLoadingDeviceApprovals = true
        errorMessage = nil
        defer {
            if generation == capturedGeneration {
                isLoadingDeviceApprovals = false
            }
        }
        do {
            let approvals = try await core.pendingDeviceApprovals(accountID: accountID)
            guard generation == capturedGeneration else { return }
            pendingDeviceApprovals = approvals
        } catch {
            guard generation == capturedGeneration else { return }
            errorMessage = error.localizedDescription
        }
    }

    /// Approves or denies a pending Login with Device request and removes it from `pendingDeviceApprovals`.
    public func respondToDeviceApproval(
        accountID: String,
        requestID: String,
        approve: Bool,
        expectedFingerprintPhrase: String? = nil
    ) async throws {
        let capturedGeneration = generation
        respondingDeviceApprovalID = requestID
        errorMessage = nil
        defer {
            if generation == capturedGeneration, respondingDeviceApprovalID == requestID {
                respondingDeviceApprovalID = nil
            }
        }
        do {
            try await core.respondToDeviceApproval(
                accountID: accountID,
                requestID: requestID,
                approve: approve,
                expectedFingerprintPhrase: expectedFingerprintPhrase
            )
            guard generation == capturedGeneration else { return }
            pendingDeviceApprovals.removeAll { $0.id == requestID }
        } catch {
            guard generation == capturedGeneration else { throw error }
            errorMessage = error.localizedDescription
            throw error
        }
    }
}
