import XCTest

@MainActor
final class AutoFillDeviceUITests: XCTestCase {
    func testSystemPasswordFillAndCancel() throws {
        continueAfterFailure = false
        let rawURL = try XCTUnwrap(ProcessInfo.processInfo.environment["OPENVAULT_AUTOFILL_FORM_URL"])
        let url = try XCTUnwrap(URL(string: rawURL))
        XCTAssertEqual(url.scheme, "https")
        XCTAssertEqual(url.host, "openvault-lab.zshrc.dev")

        let safari = XCUIApplication(bundleIdentifier: "com.apple.mobilesafari")
        safari.open(url)
        let clear = safari.buttons["Clear fields"].firstMatch
        let verify = safari.buttons["Verify locally"].firstMatch
        let password = safari.secureTextFields["Password"].firstMatch
        let empty = safari.staticTexts["Both fields are empty."].firstMatch
        let passed = safari.staticTexts["PASS: Both fields match the synthetic credentials."].firstMatch

        XCTAssertTrue(verify.waitForExistence(timeout: 20), "Expected the disposable AutoFill form in Safari.")
        clear.tap()
        verify.tap()
        XCTAssertTrue(empty.waitForExistence(timeout: 5))

        password.tap()
        print("Open Passwords, choose OpenVault AutoFill Lab, and confirm Face ID if requested. Select the synthetic login. Do not type the fixture values.")
        XCTAssertTrue(passed.waitForExistence(timeout: 90), "Both synthetic values must reach the Safari form through AutoFill.")

        clear.tap()
        let neutral = safari.staticTexts["No credentials are sent."].firstMatch
        XCTAssertTrue(neutral.waitForExistence(timeout: 5))
        password.tap()
        print("Open Passwords again, then cancel. Tap Verify locally after returning to Safari.")
        XCTAssertTrue(neutral.waitForNonExistence(timeout: 90), "Waiting for the operator to verify cancellation.")
        XCTAssertTrue(empty.waitForExistence(timeout: 5), "Cancelling should leave both fields empty.")
    }
}
