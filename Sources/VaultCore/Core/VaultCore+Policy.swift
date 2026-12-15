import Foundation
import VaultPrimitives
import VaultAutoFillEngine
import VaultCoreAPI

extension VaultContainer {
    private static let corePolicyPreferenceKey = "openvault.core.policy.v1"

    func requireAnyUnlockedAccount() async throws {
        let unlocked = await keyring.unlockedAccountIDs()
        guard !unlocked.isEmpty else {
            throw VaultCoreError.locked
        }
    }

    public func corePolicyPreferences() async throws -> CorePolicySnapshot {
        do {
            if let raw = try await database.preferenceJSON(forKey: Self.corePolicyPreferenceKey) {
                var policy = try JSONDecoder().decode(CorePolicySnapshot.self, from: Data(raw.utf8))
                if let id = try await database.activeSession()?.accountID {
                    policy.autoFillIndependentBiometric = await autoFillAccessMode(for: id) == .independentBiometric
                }
                return policy
            }
            let activeMode: AutoFillAccessMode
            if let activeID = try? await database.activeSession()?.accountID {
                activeMode = await autoFillAccessMode(for: activeID)
            } else {
                activeMode = configuration.autoFillAccessMode
            }
            let sshEnabled = await sshAgentController.isEnabled
            let sshCompat = await sshAgentController.useBitwardenCompatPath
            return CorePolicySnapshot(
                autoFillIndependentBiometric: activeMode == .independentBiometric,
                conditionalPasskeyUpgradeEnabled: true,
                copyCodeAfterFill: true,
                sshAgentEnabled: sshEnabled,
                sshAgentUseCompatPath: sshCompat,
                sshApprovalPolicy: .askEveryTime
            )
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    public func updateCorePolicyPreferences(_ patch: CorePolicyPatch) async throws -> CorePolicySnapshot {
        try await requireAnyUnlockedAccount()
        if patch.autoFillIndependentBiometric != nil {
            throw VaultCoreError.invalidInput(
                "Use setAutoFillIndependentBiometric to modify independent biometric AutoFill."
            )
        }
        return try await applyCorePolicyPatch(patch)
    }

    func applyCorePolicyPatch(_ patch: CorePolicyPatch) async throws -> CorePolicySnapshot {
        try await policyCoordinator.run { [self] in try await self.commitCorePolicyPatch(patch) }
    }

    private func commitCorePolicyPatch(_ patch: CorePolicyPatch) async throws -> CorePolicySnapshot {
        var current = try await corePolicyPreferences()
        if let expected = patch.expectedVersion, expected != current.version {
            throw VaultCoreError.conflict("Settings changed in another window. Review the current settings.")
        }
        current.version += 1
        if let value = patch.autoFillIndependentBiometric {
            current.autoFillIndependentBiometric = value
        }
        if let value = patch.conditionalPasskeyUpgradeEnabled {
            current.conditionalPasskeyUpgradeEnabled = value
        }
        if let value = patch.copyCodeAfterFill {
            current.copyCodeAfterFill = value
        }
        if let value = patch.sshAgentEnabled {
            current.sshAgentEnabled = value
        }
        if let value = patch.sshAgentUseCompatPath {
            current.sshAgentUseCompatPath = value
        }
        if let value = patch.sshApprovalPolicy {
            current.sshApprovalPolicy = value
        }
        if let value = patch.autoLockPolicyJSON {
            let policy = try JSONDecoder().decode(AutoLockPolicy.self, from: Data(value.utf8))
            switch policy {
            case .minutes(let minutes), .onSystemIdle(let minutes):
                guard (1...525_600).contains(minutes) else { throw VaultCoreError.invalidInput("Invalid lock interval.") }
            default: break
            }
            current.autoLockPolicyJSON = value
        }

        // Fail closed while the authority changes; interrupted writes are repaired on unlock.
        if patch.conditionalPasskeyUpgradeEnabled == false || patch.copyCodeAfterFill == false {
            try publishProviderPolicy(current, suspended: true)
        }
        if patch.conditionalPasskeyUpgradeEnabled == false { await conditionalTicketStore.clear() }
        try await persistCorePolicySnapshot(current)
        return current
    }

    func persistCorePolicySnapshot(_ snapshot: CorePolicySnapshot) async throws {
        do {
            let encoded = try JSONEncoder().encode(snapshot)
            guard let json = String(data: encoded, encoding: .utf8) else {
                throw VaultCoreError.storage("Failed to encode core policy snapshot.")
            }
            try await database.setPreferenceJSON(json, forKey: Self.corePolicyPreferenceKey, at: now())
        } catch {
            throw VaultCoreError.map(error)
        }

        try publishProviderPolicy(snapshot)
    }

    private func publishProviderPolicy(_ policy: CorePolicySnapshot, suspended: Bool = false) throws {
        guard let group = OpenVaultConstants.configuredAppGroupID else { return }
        guard let defaults = UserDefaults(suiteName: group) else {
            throw VaultCoreError.storage("AutoFill settings could not be updated.")
        }
        try OpenVaultConstants.Preference.publishProviderPolicy(
            revision: policy.version, copyCode: !suspended && policy.copyCodeAfterFill,
            conditionalUpgrade: !suspended && policy.conditionalPasskeyUpgradeEnabled, in: defaults
        )
    }

    func refreshProviderPolicy() async {
        try? await policyCoordinator.run { [self] in
            do {
                let policy = try await corePolicyPreferences()
                try publishProviderPolicy(policy)
            } catch {
                try publishProviderPolicy(CorePolicySnapshot(), suspended: true)
            }
        }
    }
}
