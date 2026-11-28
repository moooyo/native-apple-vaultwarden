import Darwin
import Foundation
import KeychainBridge
import OpenDirectory
import VaultRepository

@MainActor
struct MacSSHAgentAuthentication {
    let auth: AuthRepository
    let beforeVerification: () async -> Void
    let onCredentialActivity: () -> Void

    func verify(_ approval: MacSSHAgentApproval, factor: MacSSHApprovalPanelModel.Factor) async -> MacSSHApprovalPanelModel.Verification {
        await beforeVerification()
        guard !Task.isCancelled, await auth.currentSessionLease() == approval.lease,
              !(await auth.requiresNewLogin()), !Task.isCancelled else { return .cancelled }
        switch factor {
        case .touchID(let request, let validity):
            let reason = macSSHAgentText("Approve the SSH key request in OpenVault")
            let fallback = macSSHAgentText("Use Password…")
            do {
                try validity.check()
                if approval.locked {
                    try await auth.unlockWithMacTouchID(reason: reason, fallbackTitle: fallback, expectedSession: approval.lease,
                                                       request: request, checkAuthorization: validity.check)
                } else {
                    try await request.evaluate(reason: reason, fallbackTitle: fallback)
                }
                try validity.check()
                onCredentialActivity()
                return .verified
            } catch is MacTouchIDRequest.IncompatiblePresentation {
                return .incompatiblePresentation
            } catch KeychainError.authenticationFailed {
                return .touchIDRejected
            } catch KeychainError.passwordFallback, KeychainError.unavailable, KeychainError.notFound {
                return .passwordRequired
            } catch {
                return .cancelled
            }
        case .password(let password, let validity):
            do {
                try validity.check()
                // Unlike presentation, submitting a password is deliberate local interaction.
                onCredentialActivity()
                if approval.locked {
                    try await auth.unlockWithMasterPassword(password, expectedSession: approval.lease, checkAuthorization: validity.check)
                    try validity.check()
                    return .verified
                }
                let passed = await Self.verifyLoginPassword(password)
                try validity.check()
                return passed ? .verified : .passwordRejected
            } catch RepositoryError.authenticationFailed { return .passwordRejected }
            catch { return .cancelled }
        }
    }

    private static func verifyLoginPassword(_ password: String) async -> Bool {
        // Resolve the account from the process UID, never from a socket peer or user input.
        guard !password.isEmpty, !Task.isCancelled else { return false }
        let check = Task.detached(priority: .userInitiated) {
            let uid = getuid()
            guard uid != 0, uid == geteuid(), !Task.isCancelled else { return false }
            var account = passwd()
            var result: UnsafeMutablePointer<passwd>?
            var storage = [CChar](repeating: 0, count: Int(max(4096, sysconf(_SC_GETPW_R_SIZE_MAX))))
            let name = storage.withUnsafeMutableBufferPointer { buffer -> String? in
                guard getpwuid_r(uid, &account, buffer.baseAddress, buffer.count, &result) == 0,
                      result != nil, let bytes = account.pw_name else { return nil }
                return String(validatingCString: bytes)
            }
            guard let name, let node = try? ODNode(session: ODSession.default(), type: ODNodeType(kODNodeTypeAuthentication)),
                  let record = try? node.record(withRecordType: kODRecordTypeUsers, name: name, attributes: [kODAttributeTypeUniqueID]),
                  let ids = try? record.values(forAttribute: kODAttributeTypeUniqueID) as? [String], ids == [String(uid)],
                  !Task.isCancelled else { return false }
            do { try record.verifyPassword(password); return !Task.isCancelled }
            catch { return false }
        }
        return await withTaskCancellationHandler { await check.value } onCancel: { check.cancel() }
    }
}
