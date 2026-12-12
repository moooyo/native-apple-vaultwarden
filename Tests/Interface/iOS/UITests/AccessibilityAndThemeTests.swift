import UIKit
import XCTest

@MainActor
final class AccessibilityAndThemeTests: XCTestCase {
    override func setUp() async throws {
        try await super.setUp()
        continueAfterFailure = false
    }

    func testDarkModeVaultRenderingAndAccessibilityContracts() {
        let app = launchFixtureApp(mode: .unlocked, appearance: .dark)
        waitForVaultHome(in: app)

        // Verify dedicated Settings gear button has explicit "Settings" accessibility label
        // (Product Correction #2: never rely on an unlabeled gear icon or embed Settings as a tab).
        let settingsButton = app.buttons["settings-gear-button"].firstMatch
        XCTAssertTrue(
            settingsButton.waitForExistence(timeout: 6),
            "Expected dedicated Settings gear button in toolbar."
        )
        XCTAssertEqual(
            settingsButton.label,
            "Settings",
            "Settings gear button must expose explicit 'Settings' accessibility label."
        )
        XCTAssertTrue(settingsButton.isHittable, "Settings gear button should be hittable.")

        // Verify Settings is NOT a tab in the bottom/top tab bar.
        XCTAssertFalse(
            app.tabBars.buttons["Settings"].exists,
            "Settings must remain a separate toolbar gear button, not a tab bar item."
        )

        // Verify native Search tab exists (Product Correction #1).
        let searchTabInBar = app.tabBars.buttons["Search"].firstMatch
        let searchTabButton = app.buttons["Search"].firstMatch
        XCTAssertTrue(
            searchTabInBar.waitForExistence(timeout: 4) || searchTabButton.waitForExistence(timeout: 4),
            "Expected native Search tab."
        )

        // Verify the 4 primary tabs exist.
        for tabName in ["Vault", "Codes", "Send", "Generator"] {
            let existsInTabBar = app.tabBars.buttons[tabName].firstMatch.exists
            let existsAsButton = app.buttons[tabName].firstMatch.exists
            let existsAsText = app.staticTexts[tabName].firstMatch.exists
            XCTAssertTrue(
                existsInTabBar || existsAsButton || existsAsText,
                "Expected primary tab '\(tabName)' to exist."
            )
        }

        let isPad = UIDevice.current.userInterfaceIdiom == .pad
        if isPad {
            let githubRow = app.descendants(matching: .any)["vault-item-cipher-github"].firstMatch
            if githubRow.waitForExistence(timeout: 4), githubRow.isHittable {
                githubRow.tap()
                _ = app.buttons["Reveal secret"].firstMatch.waitForExistence(timeout: 5)
            }
            captureBoard("iPad-Vault-Dark", from: app)
        } else {
            captureBoard("iPhone-Vault-Dark", from: app)
        }
    }

    /// Opt-in gallery test (`OPENVAULT_RUN_A11Y_GALLERY=1`) that captures core screens under
    /// extreme Dynamic Type (AX5) and Reduce Transparency without asserting compact-only scroll positions.
    func testAccessibilityGalleryCapture() throws {
        guard ProcessInfo.processInfo.environment["OPENVAULT_RUN_A11Y_GALLERY"] == "1" else {
            throw XCTSkip("Opt-in AX5/Reduce Transparency gallery capture.")
        }
        let prefix = UIDevice.current.userInterfaceIdiom == .pad ? "iPad" : "iPhone"

        let loginApp = launchFixtureApp(mode: .signedOut, appearance: .light)
        _ = loginApp.staticTexts["Sign in to OpenVault"].firstMatch.waitForExistence(timeout: 6)
        captureBoard("\(prefix)-Login", from: loginApp)

        let unlockApp = launchFixtureApp(mode: .locked, appearance: .light)
        _ = unlockApp.buttons["Use Master Password"].firstMatch.waitForExistence(timeout: 6)
        captureBoard("\(prefix)-Unlock", from: unlockApp)

        let autoFillApp = launchFixtureApp(mode: .unlocked, appearance: .light, showAutoFillPreview: true)
        _ = autoFillApp.staticTexts["GitHub"].firstMatch.waitForExistence(timeout: 6)
        captureBoard("\(prefix)-AutoFill", from: autoFillApp)

        let app = launchFixtureApp(mode: .unlocked, appearance: .light)
        _ = app.navigationBars["Vault"].firstMatch.waitForExistence(timeout: 8)
        captureBoard("\(prefix)-Vault", from: app)

        let githubRow = app.descendants(matching: .any)["vault-item-cipher-github"].firstMatch
        let listContainer = app.collectionViews.firstMatch.exists
            ? app.collectionViews.firstMatch
            : app.tables.firstMatch
        if scrollUntilHittable(githubRow, in: listContainer, maxSwipes: 6) {
            githubRow.tap()
            _ = app.buttons["Reveal secret"].firstMatch.waitForExistence(timeout: 5)
            captureBoard("\(prefix)-ItemDetail", from: app)
            if UIDevice.current.userInterfaceIdiom == .phone {
                let backButton = app.buttons["Back"].firstMatch
                if backButton.waitForExistence(timeout: 2), backButton.isHittable {
                    backButton.tap()
                }
            }
        }

        selectTab("Codes", in: app)
        _ = app.navigationBars["Codes"].firstMatch.waitForExistence(timeout: 6)
        captureBoard("\(prefix)-Codes", from: app)

        selectTab("Generator", in: app)
        if !app.navigationBars["Generator"].firstMatch.waitForExistence(timeout: 3) {
            // On iPadOS AX5, the first tap on an overflowing floating tab bar item can scroll it into view.
            selectTab("Generator", in: app)
            _ = app.navigationBars["Generator"].firstMatch.waitForExistence(timeout: 6)
        }
        captureBoard("\(prefix)-Generator", from: app)

        selectTab("Send", in: app)
        if !app.navigationBars["Send"].firstMatch.waitForExistence(timeout: 3) {
            selectTab("Send", in: app)
            _ = app.navigationBars["Send"].firstMatch.waitForExistence(timeout: 6)
        }
        captureBoard("\(prefix)-Send", from: app)

        let sendRow = app.staticTexts["Q4 Release Notes Token"].firstMatch
        if sendRow.waitForExistence(timeout: 4), sendRow.isHittable {
            sendRow.tap()
            _ = app.buttons["Edit"].firstMatch.waitForExistence(timeout: 5)
            captureBoard("\(prefix)-SendDetail", from: app)
            let closeButton = app.buttons["Close"].firstMatch
            if closeButton.waitForExistence(timeout: 2), closeButton.isHittable {
                closeButton.tap()
            } else {
                let doneButton = app.buttons["Done"].firstMatch
                if doneButton.waitForExistence(timeout: 2), doneButton.isHittable {
                    doneButton.tap()
                }
            }
        }

        let settingsGear = app.buttons["settings-gear-button"].firstMatch
        if settingsGear.waitForExistence(timeout: 4), settingsGear.isHittable {
            settingsGear.tap()
            _ = app.navigationBars["Settings"].firstMatch.waitForExistence(timeout: 6)
            captureBoard("\(prefix)-Settings", from: app)
        }
    }
}
