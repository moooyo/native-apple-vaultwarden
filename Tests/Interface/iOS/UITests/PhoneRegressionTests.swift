import XCTest

@MainActor
final class PhoneRegressionTests: XCTestCase {
    override func setUp() async throws {
        try await super.setUp()
        continueAfterFailure = false
        try requirePhone()
    }

    func testLoginFlowAndBoard() {
        let app = launchFixtureApp(mode: .signedOut, appearance: .light)

        let title = app.staticTexts["Sign in to OpenVault"].firstMatch
        XCTAssertTrue(title.waitForExistence(timeout: 10), "Expected LoginScreen title.")
        captureBoard("iPhone-Login", from: app)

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
        if !signInButton.isHittable {
            app.swipeUp()
        }
        signInButton.tap()

        waitForVaultHome(in: app, timeout: 10)
    }

    func testUnlockFlowAndBoard() {
        let app = launchFixtureApp(mode: .locked, appearance: .light)

        let lockedTitle = app.staticTexts["Vault Locked"].firstMatch
        XCTAssertTrue(lockedTitle.waitForExistence(timeout: 10), "Expected UnlockScreen title.")
        captureBoard("iPhone-Unlock", from: app)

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

    func testVaultDetailNewItemAndTrashBoards() {
        let app = launchFixtureApp(mode: .unlocked, appearance: .light)
        waitForVaultHome(in: app)

        XCTAssertTrue(app.staticTexts["Cloud Console"].firstMatch.waitForExistence(timeout: 5))
        captureBoard("iPhone-Vault", from: app)

        // Open GitHub item detail and reveal password.
        let githubRow = app.descendants(matching: .any)["vault-item-cipher-github"].firstMatch
        XCTAssertTrue(githubRow.waitForExistence(timeout: 5))
        githubRow.tap()

        let revealButton = app.buttons["Reveal secret"].firstMatch
        XCTAssertTrue(revealButton.waitForExistence(timeout: 8), "Expected Reveal secret button on detail screen.")
        revealButton.tap()

        let hideButton = app.buttons["Hide secret"].firstMatch
        XCTAssertTrue(hideButton.waitForExistence(timeout: 5), "Expected password to transition to revealed state.")
        captureBoard("iPhone-Item", from: app)

        // Navigate back to Vault home.
        let backButton = app.navigationBars.buttons.element(boundBy: 0)
        XCTAssertTrue(backButton.waitForExistence(timeout: 5))
        backButton.tap()
        waitForVaultHome(in: app)

        // Open New Item menu -> Login -> unified ItemEditSheet.
        let newItemButton = app.buttons["new-item-menu-button"].firstMatch
        XCTAssertTrue(newItemButton.waitForExistence(timeout: 5))
        newItemButton.tap()

        let loginChoice = app.buttons["Login"].firstMatch
        XCTAssertTrue(loginChoice.waitForExistence(timeout: 5))
        loginChoice.tap()

        let sheetTitle = app.navigationBars["New Item"].firstMatch
        XCTAssertTrue(sheetTitle.waitForExistence(timeout: 6), "Expected unified ItemEditSheet.")
        captureBoard("iPhone-NewItem", from: app)

        let cancelButton = app.navigationBars["New Item"].buttons["Cancel"].firstMatch
        XCTAssertTrue(cancelButton.waitForExistence(timeout: 5))
        cancelButton.tap()
        waitForVaultHome(in: app)

        // Navigate to Trash hidden items list.
        let listContainer = app.collectionViews.firstMatch.exists ? app.collectionViews.firstMatch : app.tables.firstMatch
        let trashRow = app.descendants(matching: .any)["hidden-trash-row"].firstMatch
        XCTAssertTrue(
            scrollUntilHittable(trashRow, in: listContainer.exists ? listContainer : app),
            "Expected Trash row in Hidden Items section."
        )
        trashRow.tap()

        let trashedItem = app.staticTexts["Old Wi-Fi Passphrase"].firstMatch
        XCTAssertTrue(trashedItem.waitForExistence(timeout: 8), "Expected fixture trashed item.")
        captureBoard("iPhone-Trash", from: app)
    }

    func testSearchCodesGeneratorSendSettingsAndTransferBoards() {
        let app = launchFixtureApp(mode: .unlocked, appearance: .light)
        waitForVaultHome(in: app)

        // Search tab (native bottom search).
        selectTab("Search", in: app)
        let searchField = findSearchField(in: app)
        searchField.tap()
        searchField.typeText("GitHub")

        let searchResult = app.staticTexts["GitHub"].firstMatch
        XCTAssertTrue(searchResult.waitForExistence(timeout: 8), "Expected filtered GitHub search result.")
        captureBoard("iPhone-Search", from: app)
        dismissActiveSearch(in: app)

        // Codes tab.
        selectTab("Codes", in: app)
        XCTAssertTrue(app.navigationBars["Codes"].firstMatch.waitForExistence(timeout: 6))
        XCTAssertTrue(app.staticTexts["GitHub"].firstMatch.waitForExistence(timeout: 8))
        captureBoard("iPhone-Codes", from: app)

        // Generator tab.
        selectTab("Generator", in: app)
        XCTAssertTrue(app.navigationBars["Generator"].firstMatch.waitForExistence(timeout: 6))
        XCTAssertTrue(app.staticTexts["canyon-velvet-lantern-49"].firstMatch.waitForExistence(timeout: 8))
        captureBoard("iPhone-Generator", from: app)

        // Send tab.
        selectTab("Send", in: app)
        XCTAssertTrue(app.navigationBars["Send"].firstMatch.waitForExistence(timeout: 6))
        XCTAssertTrue(app.staticTexts["Q4 Release Notes Token"].firstMatch.waitForExistence(timeout: 8))
        captureBoard("iPhone-Send", from: app)

        // Settings gear button -> Settings sheet.
        tapSettingsGear(in: app)
        XCTAssertTrue(app.navigationBars["Settings"].firstMatch.waitForExistence(timeout: 6))
        XCTAssertTrue(app.staticTexts["alex@example.test"].firstMatch.waitForExistence(timeout: 6))
        captureBoard("iPhone-Settings", from: app)

        // Navigate into Import & Export (TransferScreen).
        let settingsContainer = app.collectionViews.firstMatch.exists ? app.collectionViews.firstMatch : app
        let transferLink = app.buttons["Import & Export"].firstMatch
        let transferCell = app.staticTexts["Import & Export"].firstMatch
        if !scrollUntilHittable(transferLink, in: settingsContainer) {
            XCTAssertTrue(
                scrollUntilHittable(transferCell, in: settingsContainer),
                "Expected Import & Export row in Settings."
            )
            transferCell.tap()
        } else {
            transferLink.tap()
        }

        XCTAssertTrue(app.navigationBars["Import & Export"].firstMatch.waitForExistence(timeout: 8))
        captureBoard("iPhone-Transfer", from: app)
    }

    func testAutoFillPreviewBoard() {
        let app = launchFixtureApp(mode: .unlocked, appearance: .light, showAutoFillPreview: true)

        XCTAssertTrue(app.navigationBars["OpenVault"].firstMatch.waitForExistence(timeout: 8))
        XCTAssertTrue(app.staticTexts["GitHub"].firstMatch.waitForExistence(timeout: 8))
        captureBoard("iPhone-AutoFill", from: app)
    }
}
