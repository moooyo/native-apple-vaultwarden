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
}
