import XCTest

@MainActor
final class VaultWorkflowUITests: XCTestCase {
    func testEditPersistsAndUndoDoesNotCoverToolbar() throws {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["-AppleLanguages", "(en)", "-AppleLocale", "en_US"]
        let landscape = ProcessInfo.processInfo.environment["OPENVAULT_SIM_LANDSCAPE"] == "1"
        let timeout: TimeInterval = 10
        if landscape {
            XCTAssertEqual(UIDevice.current.userInterfaceIdiom, .pad, "The landscape workflow requires an iPad.")
        }
        let row = app.descendants(matching: .any)["vault-item-simulator-note"].firstMatch
        let edit = app.buttons["Edit"].firstMatch
        let newItem = app.descendants(matching: .any)["new-item-menu-button"].firstMatch
        let title = "Simulator Note Revised"

        func capture(_ name: String) {
            let screenshot = XCTAttachment(screenshot: app.screenshot())
            screenshot.name = name
            screenshot.lifetime = .keepAlways
            add(screenshot)
        }

        func launchAndUnlock() {
            app.launch()
            if landscape {
                XCUIDevice.shared.orientation = .landscapeLeft
                let window = app.windows.firstMatch
                let wide = NSPredicate { _, _ in window.frame.width > window.frame.height }
                let rotated = XCTNSPredicateExpectation(predicate: wide, object: nil)
                XCTAssertEqual(XCTWaiter.wait(for: [rotated], timeout: timeout), .completed, "The fixture did not enter landscape.")
            }
            let password = app.secureTextFields.firstMatch
            XCTAssertTrue(password.waitForExistence(timeout: timeout), app.staticTexts["fixture-setup-error"].exists ? app.staticTexts["fixture-setup-error"].label : "Expected the vault lock screen.")
            password.tap()
            password.typeText("SimulatorFixture123!")
            app.buttons["Unlock"].tap()
            XCTAssertTrue(row.waitForExistence(timeout: timeout))
            XCTAssertFalse(app.alerts.firstMatch.exists)
            if landscape { capture("Landscape vault after unlock") }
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
        if landscape {
            XCTAssertTrue(name.isHittable)
            XCTAssertTrue(app.buttons["Save"].firstMatch.isHittable)
            capture("Landscape item editor")
        }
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
        capture("Undo banner and navigation controls")
        undo.tap()

        XCTAssertTrue(row.waitForExistence(timeout: timeout))
        // The confirmation banner changes the list's top inset while it is visible.
        XCTAssertTrue(app.staticTexts["Item restored"].firstMatch.waitForNonExistence(timeout: timeout))
        openRow()
        XCTAssertTrue(edit.waitForExistence(timeout: timeout), "The restored item should reopen in detail.")
        XCTAssertTrue(app.staticTexts[title].exists)
        XCTAssertFalse(app.alerts.firstMatch.exists)
    }
}
