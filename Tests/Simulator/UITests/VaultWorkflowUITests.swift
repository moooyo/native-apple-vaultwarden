import XCTest

@MainActor
final class VaultWorkflowUITests: XCTestCase {
    func testEditPersistsAndUndoDoesNotCoverToolbar() throws {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["-AppleLanguages", "(en)", "-AppleLocale", "en_US"]
        let environment = ProcessInfo.processInfo.environment
        let narrowWindow = environment["OPENVAULT_SIM_NARROW_WINDOW"] == "1"
        let landscape = narrowWindow || environment["OPENVAULT_SIM_LANDSCAPE"] == "1"
        let timeout: TimeInterval = 10
        if landscape {
            XCTAssertEqual(UIDevice.current.userInterfaceIdiom, .pad, "This workflow requires an iPad.")
        }
        if narrowWindow { enableWindowedApps() }
        let row = app.descendants(matching: .any)["vault-item-simulator-note"].firstMatch
        let edit = app.buttons["Edit"].firstMatch
        let newItem = app.descendants(matching: .any)["new-item-menu-button"].firstMatch
        let title = "Simulator Note Revised"

        func capture(_ name: String) {
            let screenshot = XCTAttachment(screenshot: narrowWindow ? XCUIScreen.main.screenshot() : app.screenshot())
            screenshot.name = name
            screenshot.lifetime = .keepAlways
            add(screenshot)
        }

        func launchAndUnlock() {
            app.launch()
            if landscape && !narrowWindow {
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
            if narrowWindow {
                resizeWindowIfNeeded(app.windows.firstMatch)
                capture("Native narrow vault window")
            } else if landscape {
                capture("Landscape vault after unlock")
            }
            if !narrowWindow && UIDevice.current.userInterfaceIdiom == .pad {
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
            capture(narrowWindow ? "Native narrow item editor" : "Landscape item editor")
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
        // Windowed-mode accessibility queries can outlast the banner's four-second lifetime.
        // In the narrow case, capture the layout and tap Undo without querying other controls first.
        if !narrowWindow {
            XCTAssertFalse(row.exists)
            XCTAssertTrue(newItem.isHittable)
            XCTAssertTrue(undo.isHittable)
            XCTAssertGreaterThanOrEqual(undo.frame.minY, newItem.frame.maxY)
        }
        capture("Undo banner and navigation controls")
        undo.tap()

        XCTAssertTrue(row.waitForExistence(timeout: timeout))
        // The confirmation banner changes the list's top inset while it is visible.
        XCTAssertTrue(app.staticTexts["Item restored"].firstMatch.waitForNonExistence(timeout: timeout))
        openRow()
        XCTAssertTrue(edit.waitForExistence(timeout: timeout), "The restored item should reopen in detail.")
        XCTAssertTrue(app.staticTexts[title].exists)
        XCTAssertFalse(app.alerts.firstMatch.exists)
        if narrowWindow { XCTAssertLessThanOrEqual(app.windows.firstMatch.frame.width, Self.narrowWidthLimit) }
    }

    private static let narrowWidthLimit: CGFloat = 430

    private func enableWindowedApps() {
        XCUIDevice.shared.orientation = .landscapeLeft
        let settings = XCUIApplication(bundleIdentifier: "com.apple.Preferences")
        settings.launch()
        let multitasking = settings.buttons["com.apple.settings.multitaskingAndGestures"]
        if !multitasking.isHittable { settings.swipeUp() }
        XCTAssertTrue(multitasking.isHittable, "Open Multitasking & Gestures on the disposable iPad.")
        multitasking.tap()
        let windowed = settings.buttons["com.apple.settings.multitaskingAndGestures.windowedApps"]
        XCTAssertTrue(windowed.waitForExistence(timeout: 10), "Windowed Apps must be available on the selected iPad runtime.")
        windowed.tap()
    }

    private func resizeWindowIfNeeded(_ window: XCUIElement) {
        let initialFrame = window.frame
        // A relaunched app can keep the window geometry the system assigned before termination.
        if initialFrame.width > Self.narrowWidthLimit {
            // Drag the native bottom-right resize handle, not a simulated SwiftUI size class.
            let handle = window.coordinate(withNormalizedOffset: CGVector(dx: 0.988, dy: 0.984))
            let destination = window.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.94))
            handle.press(forDuration: 0.2, thenDragTo: destination, withVelocity: .slow, thenHoldForDuration: 0.5)
        }
        let narrow = NSPredicate { _, _ in window.exists && window.frame.width <= Self.narrowWidthLimit }
        let resized = XCTNSPredicateExpectation(predicate: narrow, object: nil)
        XCTAssertEqual(XCTWaiter.wait(for: [resized], timeout: 10), .completed, "Expected a native window no wider than \(Self.narrowWidthLimit) pt; frame: \(window.frame).")
        print("Native iPad window: \(window.frame.width) × \(window.frame.height) pt")
    }
}
