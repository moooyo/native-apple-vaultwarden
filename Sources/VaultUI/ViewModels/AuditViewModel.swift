import Foundation
import Observation
import VaultCoreAPI
import VaultPrimitives

// MARK: - Audit

/// Offline vault security health & legacy cipher-key upgrade ViewModel.
@MainActor
@Observable
public final class AuditViewModel {
    public private(set) var report: VaultHealthReport?
    public private(set) var auditedAccountID: String?
    public private(set) var lastUpgradeSummary: CipherKeyUpgradeSummary?
    public private(set) var breachReport: VaultBreachReport?
    public private(set) var isAnalyzing: Bool = false
    public private(set) var isUpgradingKeys: Bool = false
    public private(set) var isCheckingBreaches: Bool = false
    public var errorMessage: String?
    public var breachErrorMessage: String?

    private let service: any VaultAuditServicing
    private var generation: UInt64 = 0

    public init(service: any VaultAuditServicing) {
        self.service = service
    }

    public convenience init(core: any VaultToolsServicing) {
        if let direct = core as? any VaultAuditServicing {
            self.init(service: direct)
        } else {
            self.init(service: VaultToolsAuditServiceAdapter(tools: core))
        }
    }

    /// Runs offline vault health diagnostics for `accountID`.
    @discardableResult
    public func runAudit(accountID: String) async -> VaultHealthReport? {
        let opGeneration = generation
        isAnalyzing = true
        errorMessage = nil
        defer {
            if generation == opGeneration {
                isAnalyzing = false
            }
        }

        do {
            let generated = try await service.healthReport(accountID: accountID)
            guard generation == opGeneration else {
                return nil
            }
            report = generated
            auditedAccountID = accountID
            return generated
        } catch {
            if generation == opGeneration {
                errorMessage = error.localizedDescription
            }
            return nil
        }
    }

    /// Upgrades legacy user-keyed ciphers to per-item keys and refreshes the health report.
    @discardableResult
    public func upgradeLegacyCipherKeys(accountID: String) async throws -> CipherKeyUpgradeSummary {
        let opGeneration = generation
        isUpgradingKeys = true
        errorMessage = nil
        defer {
            if generation == opGeneration {
                isUpgradingKeys = false
            }
        }

        do {
            let summary = try await service.upgradeLegacyCipherKeys(accountID: accountID)
            guard generation == opGeneration else {
                return summary
            }
            lastUpgradeSummary = summary
            if report != nil {
                let refreshed = try? await service.healthReport(accountID: accountID)
                if generation == opGeneration {
                    report = refreshed
                    auditedAccountID = refreshed == nil ? nil : accountID
                }
            }
            return summary
        } catch {
            if generation == opGeneration {
                errorMessage = error.localizedDescription
            }
            throw error
        }
    }

    /// Runs an opt-in Have I Been Pwned k-anonymity breach check across active login passwords.
    @discardableResult
    public func runBreachCheck(accountID: String) async -> VaultBreachReport? {
        let opGeneration = generation
        isCheckingBreaches = true
        breachErrorMessage = nil
        defer {
            if generation == opGeneration {
                isCheckingBreaches = false
            }
        }

        do {
            let result = try await service.checkVaultBreaches(accountID: accountID)
            guard generation == opGeneration else {
                return nil
            }
            breachReport = result
            return result
        } catch {
            if generation == opGeneration {
                breachErrorMessage = error.localizedDescription
            }
            return nil
        }
    }

    public func clear() {
        generation &+= 1
        report = nil
        auditedAccountID = nil
        lastUpgradeSummary = nil
        breachReport = nil
        isAnalyzing = false
        isUpgradingKeys = false
        isCheckingBreaches = false
        errorMessage = nil
        breachErrorMessage = nil
    }
}
