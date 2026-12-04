import Foundation
import VaultRepository

/// Headless test runner for VaultRepository (no XCTest on this CLT host).
/// Exercises the auth (login / 2FA / unlock), vault CRUD, lock, and DI-container paths
/// end-to-end against a fake AuthAPI/VaultAPI + a real KeyVault + a temp-DB VaultStore +
/// in-memory KeychainBridge seams.
func runAllTests() async -> Int {
    var r = TestRunner()
    checkSendShareLinks(&r)
    await checkOfflineSendSnapshots(&r)
    await checkFunctionalSendProtocol(&r)
    await checkScopedSyncDenials(&r)
    await checkColdSyncRenewsMissingBearer(&r)
    await checkUnlockDoesNotWaitForIdentityStore(&r)
    await checkSyncRenewsExpiringBearer(&r)
    await checkChangedAccountKeyStopsQueue(&r)
    await checkOutboxConflictUsesLatestServerVersion(&r)
    await checkOutboxConflictKeepsIndependentCopy(&r)
    await checkOutboxCanAbandonBlockedOperations(&r)
    await checkAmbiguousCreateDoesNotResend(&r)

    // Login pipeline: happy path (PBKDF2), Argon2id rejection, 2FA round-trip.
    await checkLoginHappyPath(&r)
    await checkPBKDF2LoginLimits(&r)
    await checkAccountTwoFactorManagement(&r)
    await checkSignInRecoveryCode(&r)
    await checkEmergencyAccess(&r)
    checkDeviceLoginKey(&r)
    await checkDeviceApprovalSession(&r)
    await checkVaultTransferAuthorization(&r)
    await checkVaultTransferIdentityBatching(&r)
    await checkConcurrentLoginSupersession(&r)
    await checkLoginTransitionWithdrawsActiveMarker(&r)
    await checkLogoutSupersedesLoginCommit(&r)
    await checkNewLoginSupersedesSuspendedLogout(&r)
    await checkSameAccountLoginWaitsForLogoutCleanup(&r)
    await checkConcurrentLogoutTakesOverCleanup(&r)
    await checkFailedLoginCommitRollsBackTransition(&r)
    await checkArgon2idRejected(&r)
    await checkTwoFactorRequired(&r)
    await checkWebAuthnSecurityKeyTypedSubmission(&r)
    await checkRememberedTwoFactorDevice(&r)
    await checkMultiProviderEmailCodeRequest(&r)
    await checkConcurrentTwoFactorSubmissionIsRejected(&r)
    await checkTwoFactorRejectsServerSwitch(&r)
    await checkTwoFactorWithoutPending(&r)
    await checkAccountIDUsesCanonicalFullServerBase(&r)
    await checkColdSessionRestoration(&r)
    #if os(macOS)
    await checkMacLoginKeychain(&r)
    await checkStandaloneVaultSession(&r)
    await checkStandaloneRefreshRotationRace(&r)
    await checkStandaloneLockDuringRefresh(&r)
    await checkLocalBiometricUnlock(&r)
    await checkLocalBiometricRevocation(&r)
    await checkLocalBiometricInterruption(&r)
    await checkMacSessionTimeoutCAS(&r)
    await checkMacSessionTimeoutRevocationFailures(&r)
    await checkMacSessionTimeoutWhileLocking(&r)
    #endif
    await checkStaleSessionMarkerIsCleared(&r)
    await checkLegacyAccountMarkerIsQuarantined(&r)
    await checkLogoutSupersedesSessionRestore(&r)
    await checkBiometricKeyIsAccountBound(&r)
    await checkSessionRestoresAfterSync(&r)
    await checkPasskeyRegistrationImportIsIdempotent(&r)
    await checkPasskeyImportsCoalesceWithPendingCreate(&r)
    await checkPasskeyImportFallsBackWhenTargetDisappears(&r)
    await checkPasskeyImportFallsBackWhenTargetIsSoftDeleted(&r)
    await checkCipherAccessIsAccountScoped(&r)

    // Vault CRUD + lock.
    await checkCreateCipher(&r)
    await checkLegacyCipherKeyUpgrade(&r)
    await checkSoftDeletedCipherIsHidden(&r)
    await checkAllCipherTypesRoundTrip(&r)
    await checkIncompleteSSHKeysAreRejected(&r)
    await checkIncompleteSSHKeyConflictCannotBeCopied(&r)
    await checkSSHAgentVaultScope(&r)
    await checkCreateCipherLockedFails(&r)
    await checkLock(&r)
    await checkGeneratorHistoryIsolation(&r)

    // Offline outbox paths (create / update / delete enqueue + optimistic local rows).
    await checkCreateCipherOffline(&r)
    await checkOfflineCreateUpdateCoalesces(&r)
    await checkOfflineCreateDeleteCancels(&r)
    await checkMutationWaitsForInFlightCreate(&r)
    await checkDeleteWaitsForInFlightFullSync(&r)
    await checkUpdateCipherOffline(&r)
    await checkPersonalCipherKeyUpdateOffline(&r)
    await checkDeleteCipherOffline(&r)

    // Online update / delete round-trips.
    await checkUpdateCipherOnline(&r)
    await checkPersonalCipherKeyUpdateOnline(&r)
    await checkOrganizationUpdateWithoutKeyIsRejected(&r)
    await checkDeleteCipherOnline(&r)
    await checkFolderAndTrashLifecycle(&r)
    await checkStaleDraftDoesNotOverwriteNewerCipher(&r)

    // refresh() + logout().
    await checkRefreshSuccess(&r)
    await checkRefreshFailureThrows(&r)
    await checkRefreshNoTokenThrows(&r)
    await checkRefreshTokenIsAccountScoped(&r)
    await checkConcurrentRefreshesAreSerialized(&r)
    await checkLockWaitsForRefreshRotation(&r)
    await checkLogout(&r)

    // DI container resolution via the Has* protocols.
    await checkServiceContainer(&r)

    return r.summary()
}

if ProcessInfo.processInfo.environment["OPENVAULT_CHECK_LARGE_SEARCH"] == "1" {
    var runner = TestRunner()
    await checkLargeVaultSearch(&runner)
    if runner.summary() != 0 { exit(1) }
} else if await runAllTests() != 0 {
    exit(1)
}
