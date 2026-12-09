import XCTest

@MainActor
final class PadRegressionTests: XCTestCase {
    override func setUp() async throws {
        try await super.setUp()
        continueAfterFailure = false
        try requirePad()
    }

    func testPadLoginFlowAndBoard() {
        let app = launchFixtureApp(mode: .signedOut, appearance: .light)

        let title = app.staticTexts["Sign in to OpenVault"].firstMatch
        XCTAssertTrue(title.waitForExistence(timeout: 10), "Expected LoginScreen on iPad.")
        captureBoard("iPad-Login", from: app)

        let emailField = findEmailTextField(in: app)
        XCTAssertTrue(emailField.waitForExistence(timeout: 5))
        emailField.tap()
        emailField.typeText("alex@example.test")

        let passwordField = findMasterPasswordField(in: app)
        XCTAssertTrue(passwordField.waitForExistence(timeout: 5))
        passwordField.tap()
        passwordField.typeText("correct-horse-battery-staple")

        let signInButton = app.buttons["Sign In"].firstMatch
        XCTAssertTrue(signInButton.waitForExistence(timeout: 5))
        signInButton.tap()

        waitForVaultHome(in: app, timeout: 10)
    }

    func testPadUnlockFlowAndBoard() {
        let app = launchFixtureApp(mode: .locked, appearance: .light)

        // Per 2026-12-09 handoff §0, lock screen shows logo + account email without "Vault Locked" text.
        let emailText = app.staticTexts["alex@example.test"].firstMatch
        let lockedEmailA11y = app.staticTexts["Vault Locked: alex@example.test"].firstMatch
        XCTAssertTrue(
            emailText.waitForExistence(timeout: 10) || lockedEmailA11y.waitForExistence(timeout: 2),
            "Expected UnlockScreen account email on iPad."
        )
        XCTAssertFalse(
            app.staticTexts["Vault Locked"].exists,
            "UnlockScreen must not display redundant 'Vault Locked' title."
        )
        captureBoard("iPad-Unlock", from: app)

        let usePasswordButton = app.buttons["Use Master Password"].firstMatch
        if usePasswordButton.waitForExistence(timeout: 4) {
            usePasswordButton.tap()
        }

        let passwordField = findMasterPasswordField(in: app)
        XCTAssertTrue(passwordField.waitForExistence(timeout: 5))
        passwordField.tap()
        passwordField.typeText("correct-horse-battery-staple")

        let unlockButton = app.buttons["Unlock Vault"].firstMatch
        XCTAssertTrue(unlockButton.waitForExistence(timeout: 5))
        unlockButton.tap()

        waitForVaultHome(in: app, timeout: 10)
    }

    func testPadPrimaryWorkspaceBoards() {
        let app = launchFixtureApp(mode: .unlocked, appearance: .light)
        waitForVaultHome(in: app)

        // Select GitHub in the split-view list so the detail pane is populated for the iPad-Vault board.
        let githubRow = app.descendants(matching: .any)["vault-item-cipher-github"].firstMatch
        if githubRow.waitForExistence(timeout: 5), githubRow.isHittable {
            githubRow.tap()
            _ = app.buttons["Reveal secret"].firstMatch.waitForExistence(timeout: 6)
        }
        captureBoard("iPad-Vault", from: app)

        // Codes tab.
        selectTab("Codes", in: app)
        XCTAssertTrue(app.navigationBars["Codes"].firstMatch.waitForExistence(timeout: 6))
        XCTAssertTrue(app.staticTexts["GitHub"].firstMatch.waitForExistence(timeout: 8))
        captureBoard("iPad-Codes", from: app)

        // Send tab.
        selectTab("Send", in: app)
        XCTAssertTrue(app.navigationBars["Send"].firstMatch.waitForExistence(timeout: 6))
        XCTAssertTrue(app.staticTexts["Q4 Release Notes Token"].firstMatch.waitForExistence(timeout: 8))
        captureBoard("iPad-Send", from: app)

        // Generator tab.
        selectTab("Generator", in: app)
        XCTAssertTrue(app.navigationBars["Generator"].firstMatch.waitForExistence(timeout: 6))
        XCTAssertTrue(app.staticTexts["canyon-velvet-lantern-49"].firstMatch.waitForExistence(timeout: 8))
        captureBoard("iPad-Generator", from: app)

        // Settings sheet via dedicated Settings gear button.
        tapSettingsGear(in: app)
        XCTAssertTrue(app.navigationBars["Settings"].firstMatch.waitForExistence(timeout: 6))
        XCTAssertTrue(app.staticTexts["alex@example.test"].firstMatch.waitForExistence(timeout: 6))
        captureBoard("iPad-Settings", from: app)

        let doneButton = app.buttons["settings-done-button"].firstMatch
        if doneButton.waitForExistence(timeout: 3), doneButton.isHittable {
            doneButton.tap()
        } else {
            app.navigationBars["Settings"].buttons["Done"].firstMatch.tap()
        }

        // Search tab (captured last since iPadOS hides the top floating tab bar while search is active).
        selectTab("Search", in: app)
        let searchField = findSearchField(in: app)
        searchField.tap()
        searchField.typeText("GitHub")
        XCTAssertTrue(app.staticTexts["GitHub"].firstMatch.waitForExistence(timeout: 8))
        captureBoard("iPad-Search", from: app)
        dismissActiveSearch(in: app)
    }
}
