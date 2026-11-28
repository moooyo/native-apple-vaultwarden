import Foundation
import KeychainBridge
import VaultRepository
import UIShared

@MainActor
func checkUnlockLogoutFailure(_ runner: inout TestRunner) async {
    let email = "locked-fixture@example.test"
    let auth = FakeAuthService(email: email)
    let model = UnlockModel(auth: auth)
    await model.loadAccount()
    await auth.setLogoutSucceeds(false)
    runner.expectTrue(!(await model.logout()), "failed logout does not report success")
    runner.expectTrue(model.errorMessage != nil && model.email == email, "failed logout keeps the locked account visible")
    await auth.setLogoutSucceeds(true)
    runner.expectTrue(await model.logout(), "retry reports a successful logout")
    runner.expectTrue(model.state == .locked && model.email == nil, "successful logout clears the account")
}

@MainActor
func checkUnlockPasswordSuccess(_ r: inout TestRunner) async {
    let auth = FakeAuthService()
    let model = UnlockModel(auth: auth)
    r.expect(model.state, .locked, "Unlock: initial state is .locked")

    model.password = "correct horse"
    await model.unlockWithPassword()

    r.expect(model.state, .unlocked, "Unlock: success → .unlocked")
    r.expect(model.password, "", "Unlock: password field cleared on success")
    r.expectNotNil(model.unlockedSession, "Unlock: captures the committed session lease")
    r.expect(model.unlockedSession, await auth.transferSession(), "Unlock: lease matches the current session")
    r.expectTrue(await auth.isUnlocked(), "Unlock: underlying service is unlocked")
    r.expect(await auth.unlockMasterCalls, ["correct horse"], "Unlock: master password forwarded")
    r.expectFalse(await model.logout(), "Unlock: logout cannot race the success presentation")
    model.discardUnlockResult()
    r.expect(model.state, .locked, "Unlock: revoked visual success returns to the lock screen")
    r.expectNil(model.unlockedSession, "Unlock: revoked visual success clears its lease")
}

@MainActor
func checkUnlockPasswordError(_ r: inout TestRunner) async {
    let auth = FakeAuthService()
    await auth.setUnlockMasterError(RepositoryError.authenticationFailed)
    let model = UnlockModel(auth: auth)

    model.password = "wrong"
    await model.unlockWithPassword()

    r.expect(model.state, .passwordWrong, "Unlock: bad credentials are distinct from other errors")
    r.expect(model.password, "wrong", "Unlock: explicitly rejected password stays editable")
    r.expectFalse(await auth.isUnlocked(), "Unlock: bad credentials leave the service locked")
    model.password += "!"
    r.expect(model.state, .locked, "Unlock: editing clears the wrong-password error")

    await auth.setUnlockMasterError(RepositoryError.notAuthenticated)
    await model.unlockWithPassword()
    r.expect(model.state, .error("请先登录。"), "Unlock: non-credential failures do not report a wrong password")
    r.expect(model.password, "", "Unlock: non-credential failures clear the password")
}

@MainActor
func checkUnlockPasswordWhilePending(_ r: inout TestRunner) async {
    let enteredPassword = "fixture password"
    for cancelled in [false, true] {
        let gate = PausedAuthSubmission()
        let auth = FakeAuthService(submissionGate: gate)
        let model = UnlockModel(auth: auth)
        model.password = enteredPassword

        let attempt = Task { await model.unlockWithPassword() }
        await gate.waitUntilStarted()
        r.expect(model.state, .unlocking, "Unlock: KDF reports pending progress")
        await model.unlockWithPassword()
        await model.unlockWithBiometrics()
        r.expect(await auth.unlockMasterCalls.count, 1, "Unlock: cannot repeat a pending submit")
        r.expect(await auth.biometricCalls.count, 0, "Unlock: biometrics cannot overlap a pending password")
        if cancelled {
            attempt.cancel()
        } else {
            await auth.setUnlockMasterError(RepositoryError.authenticationFailed)
            model.password = ""
        }
        await gate.finish()
        await attempt.value

        r.expect(model.state, .locked, "Unlock: cancelled or discarded attempt remains locked")
        r.expect(model.password, "", "Unlock: completion never restores a cleared credential")
        r.expectNil(model.unlockedSession, "Unlock: no success lease was captured")
    }
}

@MainActor
func checkUnlockBiometricsSuccess(_ r: inout TestRunner) async {
    let auth = FakeAuthService()
    let model = UnlockModel(auth: auth)
    model.password = "unused fixture credential"

    await model.unlockWithBiometrics(reason: "Test")

    r.expect(model.state, .unlocked, "Unlock(bio): success → .unlocked")
    r.expect(model.password, "", "Unlock(bio): clears any typed master password on success")
    let calls = await auth.biometricCalls
    r.expect(calls, ["Test"], "Unlock(bio): reason forwarded")
}

@MainActor
func checkUnlockBiometricsError(_ r: inout TestRunner) async {
    let cases: [(KeychainError, UnlockModel.State)] = [
        (.authenticationFailed, .biometricFailed),
        (.userCanceled, .locked),
        (.passwordFallback, .passwordFallback),
        (.unavailable, .biometricUnavailable),
        (.notFound, .biometricUnavailable),
        (.invalidUserKey, .biometricUnavailable)
    ]
    for (error, expected) in cases {
        let auth = FakeAuthService()
        await auth.setUnlockBiometricsError(error)
        let model = UnlockModel(auth: auth)
        model.password = "unused fixture credential"

        await model.unlockWithBiometrics()

        r.expect(model.state, expected, "Unlock(bio): maps \(error) to the expected outcome")
        r.expect(model.password, "", "Unlock(bio): clears unused master-password input")
        r.expectFalse(await auth.isUnlocked(), "Unlock(bio): leaves the service locked")
    }
}

@MainActor
func checkUnlockBiometricsWhilePending(_ r: inout TestRunner) async {
    let gate = PausedAuthSubmission()
    let auth = FakeAuthService(biometricGate: gate)
    let model = UnlockModel(auth: auth)

    let prompt = Task { await model.unlockWithBiometrics() }
    await gate.waitUntilStarted()
    r.expect(model.state, .unlocking, "Unlock(bio): reports active evaluation")
    await model.unlockWithBiometrics()
    r.expect(await auth.biometricCalls.count, 1, "Unlock(bio): no duplicate in-flight request")
    r.expectFalse(await model.logout(), "Unlock(bio): no logout while undergoing evaluation")
    prompt.cancel()
    await gate.finish()
    await prompt.value

    r.expect(model.state, .locked, "Unlock(bio): task cancellation does not present failure")
    r.expectNil(model.errorMessage, "Unlock(bio): no error for cancellation")
    r.expectNil(model.unlockedSession, "Unlock(bio): cancellation does not expose a lease")
}
