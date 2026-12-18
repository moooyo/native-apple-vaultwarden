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
        XCTAssertTrue(undo.waitForExistence(timeout: 5))
        if !narrowWindow {
            XCTAssertFalse(row.exists)
            XCTAssertTrue(newItem.isHittable)
            XCTAssertTrue(undo.isHittable)
            XCTAssertGreaterThanOrEqual(undo.frame.minY, newItem.frame.maxY)
        }
        capture("Undo banner and navigation controls")
        undo.tap()

        XCTAssertTrue(row.waitForExistence(timeout: timeout))
        XCTAssertTrue(app.staticTexts["Item restored"].firstMatch.waitForNonExistence(timeout: timeout))
        openRow()
        XCTAssertTrue(edit.waitForExistence(timeout: timeout), "The restored item should reopen in detail.")
        XCTAssertTrue(app.staticTexts[title].exists)
        XCTAssertFalse(app.alerts.firstMatch.exists)
        if narrowWindow { XCTAssertLessThanOrEqual(app.windows.firstMatch.frame.width, Self.narrowWidthLimit) }
    }

    /// Walks through every major screen and interaction in the design handoff and saves screenshots
    /// for automated visual comparison against the handoff artboards.
    func testVisualWalkthroughAllScreens() throws {
        let environment = ProcessInfo.processInfo.environment
        guard environment["OPENVAULT_SIM_NARROW_WINDOW"] != "1" else { return }

        continueAfterFailure = true
        let isPad = UIDevice.current.userInterfaceIdiom == .pad
        let landscape = environment["OPENVAULT_SIM_LANDSCAPE"] == "1"
        let prefix = isPad ? "iPad" : "iPhone"
        let timeout: TimeInterval = 10

        func capture(_ app: XCUIApplication, _ name: String) {
            let screenshot = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
            screenshot.name = "\(prefix)-\(name)"
            screenshot.lifetime = .keepAlways
            add(screenshot)
        }

        // 1. Login Screen
        let loginApp = XCUIApplication()
        loginApp.launchArguments = ["-AppleLanguages", "(en)", "-AppleLocale", "en_US", "--walkthrough-signed-out"]
        loginApp.launch()
        if isPad && landscape { XCUIDevice.shared.orientation = .landscapeLeft }
        let emailField = loginApp.textFields.firstMatch
        if emailField.waitForExistence(timeout: timeout) {
            capture(loginApp, "01-Login")
        }
        loginApp.terminate()

        // 2. Rich Vault: Unlock Screen -> Unlocked Workspace
        let app = XCUIApplication()
        app.launchArguments = ["-AppleLanguages", "(en)", "-AppleLocale", "en_US", "--walkthrough-rich-vault"]
        app.launch()
        if isPad && landscape { XCUIDevice.shared.orientation = .landscapeLeft }

        let password = app.secureTextFields.firstMatch
        XCTAssertTrue(password.waitForExistence(timeout: timeout), "Expected unlock screen.")
        capture(app, "02-Unlock")

        password.tap()
        password.typeText("SimulatorFixture123!")
        app.buttons["Unlock"].firstMatch.tap()

        let githubVisible = app.staticTexts["GitHub"].firstMatch
        XCTAssertTrue(githubVisible.waitForExistence(timeout: timeout), "Expected rich seeded vault.")
        capture(app, "03-Vault-Main")

        // 3. Filter chip interaction (verify pure-white count + collapsed overview on iPhone)
        let loginChip = app.buttons.matching(NSPredicate(format: "label BEGINSWITH %@", "Login")).firstMatch
        if loginChip.exists && loginChip.isHittable {
            loginChip.tap()
            usleep(400_000)
            capture(app, "04-Vault-Filter-Login")
            let allChip = app.buttons.matching(NSPredicate(format: "label BEGINSWITH %@", "All")).firstMatch
            if allChip.exists && allChip.isHittable { allChip.tap() }
            usleep(300_000)
        }

        // 4. Vault Search
        let searchBtn = app.buttons["Search"].firstMatch
        if searchBtn.exists && searchBtn.isHittable {
            searchBtn.tap()
            usleep(450_000)
            capture(app, "05-Vault-Search")
            if isPad {
                let closeBtn = app.buttons["Close"].firstMatch
                if closeBtn.exists && closeBtn.isHittable { closeBtn.tap() }
            } else {
                let backBtn = app.navigationBars.buttons.element(boundBy: 0)
                if backBtn.exists && backBtn.isHittable { backBtn.tap() }
            }
            usleep(350_000)
        }

        // 5. Login Detail & In-Place Edit (tap GitHub in Pinned on iPhone or list on iPad)
        let githubTarget = app.descendants(matching: .any)["vault-item-walkthrough-github"].firstMatch
        let openGitHub = githubTarget.exists && githubTarget.isHittable ? githubTarget : githubVisible
        if openGitHub.waitForExistence(timeout: 5) {
            openGitHub.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.5)).tap()
            usleep(550_000)
            capture(app, "06-Detail-Login")

            let editBtn = app.buttons["Edit"].firstMatch
            if editBtn.waitForExistence(timeout: 4) && editBtn.isHittable {
                editBtn.tap()
                usleep(450_000)
                capture(app, "07-Detail-Login-Edit")
                let cancelBtn = app.buttons["Cancel"].firstMatch
                if cancelBtn.exists && cancelBtn.isHittable { cancelBtn.tap() }
                usleep(350_000)
            }

            if !isPad {
                let backBtn = app.navigationBars.buttons.element(boundBy: 0)
                if backBtn.exists && backBtn.isHittable { backBtn.tap() }
                usleep(350_000)
            }
        }

        // 6. Folder Detail (iPhone)
        if !isPad {
            let workFolder = app.staticTexts["Work"].firstMatch
            if workFolder.exists && workFolder.isHittable {
                workFolder.tap()
                usleep(450_000)
                capture(app, "08-Folder-Work")
                let backBtn = app.navigationBars.buttons.element(boundBy: 0)
                if backBtn.exists && backBtn.isHittable { backBtn.tap() }
                usleep(350_000)
            }
        }

        // 7. SSH Key Detail
        let sshRow = app.descendants(matching: .any)["vault-item-walkthrough-ssh"].firstMatch
        for _ in 0..<3 where !sshRow.isHittable { app.swipeUp() }
        if sshRow.waitForExistence(timeout: 3) && sshRow.isHittable {
            sshRow.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.5)).tap()
            usleep(450_000)
            capture(app, "09-Detail-SSH")
            if !isPad {
                let backBtn = app.navigationBars.buttons.element(boundBy: 0)
                if backBtn.exists && backBtn.isHittable { backBtn.tap() }
                usleep(350_000)
            }
        }

        // 8. Combined Trash & Archive (on iPhone)
        if !isPad {
            app.swipeUp()
            app.swipeUp()
            let trashCell = app.staticTexts["Trash"].firstMatch
            if trashCell.exists && trashCell.isHittable {
                trashCell.tap()
                usleep(450_000)
                capture(app, "10-Trash-Archive")
                let backBtn = app.navigationBars.buttons.element(boundBy: 0)
                if backBtn.exists && backBtn.isHittable { backBtn.tap() }
                usleep(350_000)
            }
            app.swipeDown()
            app.swipeDown()
        }

        // 9. New Item Sheet
        let newItemBtn = app.descendants(matching: .any)["new-item-menu-button"].firstMatch
        if newItemBtn.exists && newItemBtn.isHittable {
            newItemBtn.tap()
            usleep(500_000)
            capture(app, "11-New-Item-Sheet")
            let closeBtn = app.buttons["Cancel"].firstMatch.exists ? app.buttons["Cancel"].firstMatch : app.buttons["Close"].firstMatch
            if closeBtn.exists && closeBtn.isHittable {
                closeBtn.tap()
            } else {
                app.swipeDown(velocity: .fast)
            }
            usleep(450_000)
        }

        // 10. Codes Tab
        let codesTab = app.buttons["Codes"].firstMatch
        if codesTab.exists && codesTab.isHittable {
            codesTab.tap()
            usleep(600_000)
            capture(app, "12-Codes")
        }

        // 11. Send Tab + New Send Sheet
        let sendTab = app.buttons["Send"].firstMatch
        if sendTab.exists && sendTab.isHittable {
            sendTab.tap()
            usleep(500_000)
            capture(app, "13-Send")

            let newSendBtn = app.buttons["New Send"].firstMatch
            if newSendBtn.exists && newSendBtn.isHittable {
                newSendBtn.tap()
                usleep(500_000)
                capture(app, "14-Send-New-Sheet")
                let closeBtn = app.buttons["Close"].firstMatch.exists ? app.buttons["Close"].firstMatch : app.buttons["Cancel"].firstMatch
                if closeBtn.exists && closeBtn.isHittable {
                    closeBtn.tap()
                } else {
                    app.swipeDown(velocity: .fast)
                }
                usleep(450_000)
            }
        }

        // 12. Generator Tab (Password, Passphrase, Email Alias)
        let genTab = app.buttons["Generator"].firstMatch
        if genTab.exists && genTab.isHittable {
            genTab.tap()
            usleep(500_000)
            capture(app, "15-Generator-Password")

            let passphraseSeg = app.buttons["Passphrase"].firstMatch
            if passphraseSeg.exists && passphraseSeg.isHittable {
                passphraseSeg.tap()
                usleep(350_000)
                capture(app, "16-Generator-Passphrase")
            }

            let aliasSeg = app.buttons["Email Alias"].firstMatch
            if aliasSeg.exists && aliasSeg.isHittable {
                aliasSeg.tap()
                usleep(350_000)
                capture(app, "17-Generator-Alias")
            }
        }

        // 13. Account / Settings Tab + Import & Export
        let accountTab = app.buttons["Account & Settings"].firstMatch
        if accountTab.exists && accountTab.isHittable {
            accountTab.tap()
            usleep(500_000)
            capture(app, "18-Settings")

            let importExportRow = app.staticTexts["Import & Export"].firstMatch
            if !importExportRow.isHittable { app.swipeUp() }
            if importExportRow.exists && importExportRow.isHittable {
                importExportRow.tap()
                usleep(450_000)
                capture(app, "19-Import-Export")
            }
        }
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
        if initialFrame.width > Self.narrowWidthLimit {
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
