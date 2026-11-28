import UIKit
import XCTest

@MainActor
final class UnlockTests: XCTestCase {
    override func setUpWithError() throws {
        try super.setUpWithError()
        continueAfterFailure = false
        XCUIDevice.shared.orientation = UIDevice.current.userInterfaceIdiom == .pad ? .landscapeLeft : .portrait
    }

    func testAutomaticBiometricMismatchWaitsForExplicitRetry() {
        let app = launch("--fixture-biometric-mismatch")
        let biometric = app.buttons["unlock.biometric"]
        let password = app.buttons["unlock.use-password"]
        let failure = app.staticTexts["未能识别面容"]

        XCTAssertTrue(failure.waitForExistence(timeout: 5))
        XCTAssertEqual(biometric.label, "再试一次")
        XCTAssertTrue(biometric.isEnabled)
        XCTAssertTrue(password.isEnabled)
        XCTAssertFalse(vault(in: app).waitForExistence(timeout: 2), "A mismatch must not auto-prompt again.")

        biometric.tap()
        XCTAssertTrue(vault(in: app).waitForExistence(timeout: 7))
        XCTAssertTrue(biometric.waitForNonExistence(timeout: 5))
    }

    func testCancellationIsQuietAndForegroundRetriesOnlyOnce() {
        let app = launch("--fixture-biometric-cancelled")
        let biometric = app.buttons["unlock.biometric"]

        XCTAssertTrue(biometric.waitForExistence(timeout: 5))
        XCTAssertTrue(biometric.wait(for: \.isEnabled, toEqual: true, timeout: 5))
        XCTAssertEqual(biometric.label, "使用面容 ID 解锁")
        XCTAssertFalse(app.staticTexts["未能识别面容"].exists)
        XCTAssertFalse(vault(in: app).waitForExistence(timeout: 2), "Cancellation must not cause another prompt in the same visit.")

        app.buttons["unlock.use-password"].tap()
        let password = app.secureTextFields["unlock.password"]
        XCTAssertTrue(password.waitForExistence(timeout: 5))
        password.typeText("discard-on-background")
        XCUIDevice.shared.press(.home)
        XCTAssertTrue(app.wait(for: .runningBackground, timeout: 5))
        app.activate()
        XCTAssertTrue(vault(in: app).waitForExistence(timeout: 7), "A new foreground visit should retry available biometrics.")
        XCTAssertTrue(password.waitForNonExistence(timeout: 5))
    }

    func testUnavailableBiometryProvidesPasswordWithoutMismatch() {
        let app = launch("--fixture-biometric-unavailable")
        let password = app.secureTextFields["unlock.password"]
        let submit = app.buttons["unlock.submit"]

        XCTAssertTrue(password.waitForExistence(timeout: 5))
        XCTAssertTrue(password.wait(for: \.isEnabled, toEqual: true, timeout: 5))
        XCTAssertFalse(submit.isEnabled)
        XCTAssertFalse(app.buttons["unlock.use-biometry"].exists)
        XCTAssertFalse(app.staticTexts["未能识别面容"].exists)
        XCTAssertFalse(vault(in: app).exists)
    }

    func testPasswordShowsDerivationAndKeepsOnlyInvalidEntry() {
        let app = launch("--fixture-unlock-password")
        let password = app.secureTextFields["unlock.password"]
        let submit = app.buttons["unlock.submit"]
        let failure = app.staticTexts["主密码不正确"]

        XCTAssertTrue(password.waitForExistence(timeout: 5))
        XCTAssertFalse(submit.isEnabled)
        password.tap()
        password.typeText("fixture-onl")
        let initialValue = password.value as? String
        XCTAssertTrue(submit.isEnabled)
        password.typeText("\n")
        XCTAssertTrue(submit.wait(for: \.label, toEqual: "正在解锁…", timeout: 5))
        XCTAssertFalse(submit.isEnabled)
        XCTAssertFalse(vault(in: app).exists)

        XCTAssertTrue(failure.waitForExistence(timeout: 5))
        XCTAssertEqual(password.value as? String, initialValue)
        XCTAssertTrue(submit.isEnabled)
        password.typeText("y")
        XCTAssertTrue(failure.waitForNonExistence(timeout: 5))
        XCTAssertEqual((password.value as? String)?.count, (initialValue?.count ?? 0) + 1)
        XCTAssertTrue(submit.wait(for: \.isHittable, toEqual: true, timeout: 5), "The button remains reachable above the keyboard.")
        submit.tap()
        XCTAssertTrue(submit.wait(for: \.label, toEqual: "已解锁", timeout: 5))
        XCTAssertFalse(submit.isEnabled)
        XCTAssertTrue(vault(in: app).waitForExistence(timeout: 7))
        XCTAssertTrue(password.waitForNonExistence(timeout: 5))
    }

    private func launch(_ scenario: String) -> XCUIApplication {
        let app = XCUIApplication()
        app.launchArguments = [scenario]
        app.launch()
        return app
    }

    private func vault(in app: XCUIApplication) -> XCUIElement {
        if UIDevice.current.userInterfaceIdiom == .pad { app.buttons["pad.item.sample-studio"] }
        else { app.buttons["vault.settings"] }
    }
}
