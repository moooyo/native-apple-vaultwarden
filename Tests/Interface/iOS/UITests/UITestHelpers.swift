import UIKit
import XCTest

enum FixtureMode: String {
    case signedOut
    case locked
    case unlocked
}

enum FixtureAppearance: String {
    case light
    case dark
}

@MainActor
extension XCTestCase {
    func requirePhone(file: StaticString = #filePath, line: UInt = #line) throws {
        guard UIDevice.current.userInterfaceIdiom == .phone else {
            throw XCTSkip("iPhone-only UI regression test.", file: file, line: line)
        }
    }

    func requirePad(file: StaticString = #filePath, line: UInt = #line) throws {
        guard UIDevice.current.userInterfaceIdiom == .pad else {
            throw XCTSkip("iPad-only UI regression test.", file: file, line: line)
        }
    }

    func launchFixtureApp(
        mode: FixtureMode = .unlocked,
        appearance: FixtureAppearance = .light,
        locale: String = "en",
        showAutoFillPreview: Bool = false
    ) -> XCUIApplication {
        let app = XCUIApplication()
        let effectiveAppearance: FixtureAppearance
        if let forced = ProcessInfo.processInfo.environment["OPENVAULT_FORCE_APPEARANCE"]?.lowercased(),
           let parsed = FixtureAppearance(rawValue: forced) {
            effectiveAppearance = parsed
        } else {
            effectiveAppearance = appearance
        }
        let effectiveLocale = ProcessInfo.processInfo.environment["OPENVAULT_FORCE_LOCALE"] ?? locale
        var args = [
            "-AppleLanguages", "(\(effectiveLocale))",
            "--mode", mode.rawValue,
            "--appearance", effectiveAppearance.rawValue,
            "--locale", effectiveLocale,
        ]
        if showAutoFillPreview {
            args.append("--show-autofill-preview")
        }
        app.launchArguments = args
        app.launch()
        return app
    }

    func captureBoard(_ boardName: String, from app: XCUIApplication) {
        // Allow transitions and animations to settle before capturing.
        RunLoop.current.run(until: Date(timeIntervalSinceNow: 0.4))
        let attachment = XCTAttachment(screenshot: app.screenshot())
        attachment.name = "\(boardName).png"
        attachment.lifetime = .keepAlways
        add(attachment)
    }

    func waitForVaultHome(in app: XCUIApplication, timeout: TimeInterval = 10) {
        let githubRow = app.descendants(matching: .any)["vault-item-cipher-github"].firstMatch
        if !githubRow.waitForExistence(timeout: timeout) {
            let fallbackText = app.staticTexts["GitHub"].firstMatch
            XCTAssertTrue(
                fallbackText.waitForExistence(timeout: 5),
                "Expected Vault home screen with GitHub fixture item. Hierarchy:\n\(app.debugDescription)"
            )
        }
    }

    func selectTab(_ name: String, in app: XCUIApplication, timeout: TimeInterval = 6) {
        let tabBarButton = app.tabBars.buttons[name].firstMatch
        if tabBarButton.waitForExistence(timeout: 2), tabBarButton.isHittable {
            tabBarButton.tap()
            return
        }

        // iPadOS sidebar-adaptable TabView may present tabs in a floating top bar or sidebar.
        let matchingButton = app.buttons[name].firstMatch
        if matchingButton.waitForExistence(timeout: timeout), matchingButton.isHittable {
            matchingButton.tap()
            return
        }

        let staticLabel = app.staticTexts[name].firstMatch
        if staticLabel.waitForExistence(timeout: 2), staticLabel.isHittable {
            staticLabel.tap()
            return
        }

        XCTFail("Could not find hittable tab '\(name)'. Hierarchy:\n\(app.debugDescription)")
    }

    func scrollUntilHittable(
        _ element: XCUIElement,
        in container: XCUIElement,
        maxSwipes: Int = 8
    ) -> Bool {
        if element.exists && element.isHittable {
            return true
        }
        for _ in 0..<maxSwipes {
            container.swipeUp()
            if element.exists && element.isHittable {
                return true
            }
        }
        return element.exists && element.isHittable
    }

    func tapSettingsGear(in app: XCUIApplication, timeout: TimeInterval = 6) {
        let byIdentifier = app.buttons["settings-gear-button"].firstMatch
        if byIdentifier.waitForExistence(timeout: timeout) {
            XCTAssertEqual(byIdentifier.label, "Settings")
            byIdentifier.tap()
            return
        }

        let byLabel = app.buttons["Settings"].firstMatch
        XCTAssertTrue(
            byLabel.waitForExistence(timeout: 3),
            "Expected Settings gear button. Hierarchy:\n\(app.debugDescription)"
        )
        byLabel.tap()
    }

    func findEmailTextField(in app: XCUIApplication, timeout: TimeInterval = 5) -> XCUIElement {
        let byPrompt = app.textFields["you@example.com"].firstMatch
        if byPrompt.waitForExistence(timeout: timeout) {
            return byPrompt
        }
        let byLabel = app.textFields["Email Address"].firstMatch
        if byLabel.waitForExistence(timeout: 1) {
            return byLabel
        }
        return app.textFields.element(boundBy: 1)
    }

    func findMasterPasswordField(in app: XCUIApplication, timeout: TimeInterval = 5) -> XCUIElement {
        let byPrompt = app.secureTextFields["Enter master password"].firstMatch
        if byPrompt.waitForExistence(timeout: timeout) {
            return byPrompt
        }
        return app.secureTextFields.firstMatch
    }

    func findSearchField(in app: XCUIApplication, timeout: TimeInterval = 6) -> XCUIElement {
        let searchField = app.searchFields.firstMatch
        if searchField.waitForExistence(timeout: 2), searchField.isHittable {
            return searchField
        }
        // On iPadOS 27, .searchable collapses to a magnifying-glass button in the navigation bar.
        let navSearchButton = app.navigationBars.buttons["Search"].firstMatch
        if navSearchButton.exists && navSearchButton.isHittable {
            navSearchButton.tap()
            if searchField.waitForExistence(timeout: timeout) {
                return searchField
            }
        }
        // On compact widths, pull down gently to reveal a collapsed navigation-bar search field.
        app.swipeDown()
        if searchField.waitForExistence(timeout: timeout) {
            return searchField
        }
        let textFieldFallback = app.textFields["Search vault"].firstMatch
        if textFieldFallback.waitForExistence(timeout: 2) {
            return textFieldFallback
        }
        XCTFail("Expected native search field on Search tab. Hierarchy:\n\(app.debugDescription)")
        return searchField
    }

    func dismissActiveSearch(in app: XCUIApplication) {
        let closeButton = app.navigationBars.buttons["Close"].firstMatch
        if closeButton.exists && closeButton.isHittable {
            closeButton.tap()
            return
        }
        let cancelButton = app.navigationBars.buttons["Cancel"].firstMatch
        if cancelButton.exists && cancelButton.isHittable {
            cancelButton.tap()
            return
        }
        let keyboardSearch = app.keyboards.buttons["Search"].firstMatch
        if keyboardSearch.exists && keyboardSearch.isHittable {
            keyboardSearch.tap()
        }
    }
}
