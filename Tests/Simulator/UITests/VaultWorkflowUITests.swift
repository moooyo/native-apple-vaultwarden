import XCTest

@MainActor
final class VaultWorkflowUITests: XCTestCase {
    func testEditPersistsAndUndoDoesNotCoverToolbar() throws {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["-AppleLanguages", "(en)", "-AppleLocale", "en_US"]
        let timeout: TimeInterval = 10
        let row = app.descendants(matching: .any)["vault-item-simulator-note"].firstMatch
        let edit = app.buttons["Edit"].firstMatch
        let newItem = app.descendants(matching: .any)["new-item-menu-button"].firstMatch
        let title = "Simulator Note Revised"

        func launchAndUnlock() {
            app.launch()
            let password = app.secureTextFields.firstMatch
            XCTAssertTrue(password.waitForExistence(timeout: timeout), app.staticTexts["fixture-setup-error"].exists ? app.staticTexts["fixture-setup-error"].label : "Expected the vault lock screen.")
            password.tap()
            password.typeText("SimulatorFixture123!")
            app.buttons["Unlock"].tap()
            XCTAssertTrue(row.waitForExistence(timeout: timeout))
            XCTAssertFalse(app.alerts.firstMatch.exists)
            if UIDevice.current.userInterfaceIdiom == .pad {
                // Dismiss the overlay sidebar by tapping blank content below the fixture's rows.
                app.coordinate(withNormalizedOffset: CGVector(dx: 0.8, dy: 0.8)).tap()
            }
        }

        func openRow() {
            row.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.5)).tap()
        }

        launchAndUnlock()
        openRow()
        XCTAssertTrue(edit.waitForExistence(timeout: timeout))
        edit.tap()
        let name = app.textFields["Item name"].firstMatch
        XCTAssertTrue(name.waitForExistence(timeout: timeout))
        name.tap()
        name.typeText(" Revised")
        app.buttons["Save"].firstMatch.tap()
        XCTAssertTrue(app.staticTexts[title].waitForExistence(timeout: timeout))
        XCTAssertFalse(name.exists)
        XCTAssertFalse(app.alerts.firstMatch.exists)

        app.terminate()
        launchAndUnlock()
        openRow()
        XCTAssertTrue(app.staticTexts[title].waitForExistence(timeout: timeout))
        let more = app.buttons["item-detail-more-menu"].firstMatch
        XCTAssertTrue(more.waitForExistence(timeout: timeout))
        more.tap()
        app.buttons["Move to Trash"].firstMatch.tap()

        let undo = app.buttons["Undo"].firstMatch
        // The banner expires; take the snapshot and tap within the same presentation.
        XCTAssertTrue(undo.waitForExistence(timeout: 5))
        XCTAssertFalse(row.exists)
        XCTAssertTrue(newItem.isHittable)
        XCTAssertTrue(undo.isHittable)
        XCTAssertGreaterThanOrEqual(undo.frame.minY, newItem.frame.maxY)
        let banner = XCTAttachment(screenshot: app.screenshot())
        banner.name = "Undo banner and navigation controls"
        banner.lifetime = .keepAlways
        add(banner)
        undo.tap()

        XCTAssertTrue(row.waitForExistence(timeout: timeout))
        openRow()
        XCTAssertTrue(app.staticTexts[title].waitForExistence(timeout: timeout))
        XCTAssertTrue(edit.exists)
        XCTAssertFalse(app.alerts.firstMatch.exists)
    }
}
