import AppKit
import KeychainBridge
import SwiftUI
import UIShared
import VaultRepository

extension ReviewBoards {
    func checkTouchIDSettingsAndFallback() async throws {
        let renderer = WindowRenderer(directory: FileManager.default.temporaryDirectory, dark: false)
        let service = FakeAuthService(email: "touchid@example.invalid", unlocked: true)
        let settings = SettingsModel()
        let changes = ReviewTouchIDChanges()
        let (preferences, suite) = try isolatedPreferences()
        defer { preferences.removePersistentDomain(forName: suite) }
        try await renderer.inspect(width: 720, height: 465, title: "Settings") {
            MacSettingsView(auth: service, syncModel: SyncStatusModel(vault: FakeVaultService()), settings: settings,
                            timeoutSettings: MacSessionTimeoutModel(defaults: preferences), initialPane: .security,
                            onSetTouchID: { enabled in
                                try await changes.request(enabled)
                                settings.biometricUnlockEnabled = enabled
                            }, onSync: {}, onAuthChange: {})
                .defaultAppStorage(preferences)
                .environment(\.macTouchIDAvailabilityOverride, true)
        } perform: { window in
            defer { changes.resolve(succeeds: false) }
            try await pressTouchIDSwitch(in: window, state: .off)
            try await waitFor("Touch ID enable is pending") { changes.isPending && touchIDSwitch(in: window)?.isEnabled == false }
            try require(changes.attempts == [true] && !settings.biometricUnlockEnabled && touchIDSwitch(in: window)?.state == .off,
                        "Touch ID does not enable before enrollment completes")
            changes.resolve(succeeds: false)
            try await waitFor("rejected enrollment keeps the native Touch ID switch off") {
                touchIDSwitch(in: window)?.state == .off && touchIDSwitch(in: window)?.isEnabled == true
            }

            try await pressTouchIDSwitch(in: window, state: .off)
            try await waitFor("retry Touch ID enrollment") { changes.isPending }
            changes.resolve(succeeds: true)
            try await pressTouchIDSwitch(in: window, state: .on)
            try await waitFor("Touch ID removal is pending") { changes.isPending && touchIDSwitch(in: window)?.isEnabled == false }
            try require(settings.biometricUnlockEnabled && touchIDSwitch(in: window)?.state == .on,
                        "Touch ID remains enabled until removal succeeds")
            changes.resolve(succeeds: false)
            try await pressTouchIDSwitch(in: window, state: .on)
            try await waitFor("retry Touch ID removal") { changes.isPending }
            changes.resolve(succeeds: true)
            try await waitFor("successful removal turns off the native Touch ID switch") {
                !settings.biometricUnlockEnabled && touchIDSwitch(in: window)?.state == .off
            }
            try require(changes.attempts == [true, true, false, false], "the native switch submits each requested change once")
        }

        await service.lock()
        try await checkAutomaticTouchID(using: renderer, auth: service)
        try await checkTouchIDPasswordRace(using: renderer, auth: service)
        try await checkTouchIDAvailabilityRecovery(using: renderer, auth: service)
        try await checkTouchIDFallback(using: renderer, auth: service)
        try await checkTouchIDYieldsToSSH(using: renderer, auth: service)
        try await checkTouchIDYieldsToMenu(using: renderer)
        try await checkDismissedMenuDoesNotPrompt(using: renderer)
        try await checkMenuTouchIDOutcomes(using: renderer)
        print("Touch ID: passive glyph, foreground gating, commit timing, stale results, password entry, retry, fallback, SSH and menu handoffs, menu feedback, and Settings passed.")
    }

    private func checkAutomaticTouchID(using renderer: WindowRenderer, auth: FakeAuthService) async throws {
        let prompt = ReviewTouchIDPrompt()
        var appActive = false
        var verification = [Bool]()
        var credentialActivities = 0
        var unlocks = 0
        try await renderer.inspect(width: 1280, height: 800, pretendsKey: true) {
            MacUnlockView(auth: auth, biometricsEnabled: true, onCredentialActivity: { credentialActivities += 1 },
                          onVerificationChanged: { verification.append($0) }, authenticateTouchID: prompt.authenticate,
                          isApplicationActive: { appActive }) { unlocks += 1 }
                .environment(\.macTouchIDAvailabilityOverride, true)
        } perform: { host in
            defer { prompt.finish() }
            guard let window = host as? ReviewWindow else { throw ReviewError.windowMissing }
            try require(prompt.attempts.isEmpty, "a key window in an inactive application must not start Touch ID")
            window.pretendsKey = false
            appActive = true
            NotificationCenter.default.post(name: NSApplication.didBecomeActiveNotification, object: NSApp)
            try await Task.sleep(for: .milliseconds(150))
            try require(prompt.attempts.isEmpty, "activation alone cannot start Touch ID in a non-key window")
            window.pretendsKey = true
            try await waitFor("the key unlock window starts the embedded policy without a click") { prompt.attempts.count == 1 }
            guard let native = touchIDHost(in: window) else { throw CheckFailure(message: "Missing embedded Touch ID view") }
            try require(native.window === window && !native.authenticationView.bounds.isEmpty
                        && native.authenticationView.context === prompt.attempts[0].request.context,
                        "the displayed SDK view is laid out and shares the evaluated context")
            try require(reviewNode(.button, named: "unlock.touch-id", in: window) == nil
                        && reviewNode(.button, named: "使用触控 ID 解锁", in: window) == nil
                        && reviewNode(.staticText, named: "使用触控 ID 解锁", in: window) != nil,
                        "Touch ID is presented as status, not an accessibility button")
            try require(reviewNode(.button, named: "退出登录…", in: window)?.isAccessibilityEnabled?() == true
                        || reviewNode(.link, named: "退出登录…", in: window)?.isAccessibilityEnabled?() == true,
                        "waiting for Touch ID does not disable sign-out")
            try require(masterUnlockField(in: window) == nil && unlocks == 0 && credentialActivities == 0
                        && verification.isEmpty, "waiting does not reserve the workspace transition or count as input")

            window.pretendsKey = false
            window.pretendsKey = true
            prompt.resolve(0, with: .success(()))
            try await waitFor("the replaced request has drained and refocus starts one fresh request") {
                prompt.completions[0] == true && prompt.attempts.count == 2
            }
            try require(prompt.attempts[0].request.context !== prompt.attempts[1].request.context,
                        "a revoked request never reuses its context")
            try require(unlocks == 0 && credentialActivities == 0 && verification.isEmpty,
                        "late success cannot hold back the workspace or start a success animation")

            appActive = false
            NotificationCenter.default.post(name: NSApplication.willResignActiveNotification, object: NSApp)
            prompt.resolve(1, with: .failure(KeychainError.authenticationFailed))
            try await waitFor("application deactivation cancels before the window stops being key") { prompt.completions[1] == true }
            appActive = true
            NotificationCenter.default.post(name: NSApplication.didBecomeActiveNotification, object: NSApp)
            try await waitFor("returning to the key window starts one current request") { prompt.attempts.count == 3 }
            try require(reviewNode(.staticText, named: "已解锁", in: window) == nil && unlocks == 0,
                        "no success animation plays while the current request is pending")
            prompt.resolve(2, with: .success(()))
            try await waitFor("authenticated success starts its feedback") {
                reviewNode(.staticText, named: "已解锁", in: window) != nil
            }
            try require(unlocks == 0 && credentialActivities == 1 && verification == [true],
                        "only an authenticated commit reserves the workspace, and feedback comes first")
            try await waitFor("verified Touch ID finishes the unlock transition") { unlocks == 1 }
            try require(prompt.attempts.count == 3 && prompt.attempts.allSatisfy { $0.request.isEmbedded && $0.reason == "使用触控 ID 解锁 OpenVault" },
                        "only the current authenticated request enters and no modal fallback is used")
        }

        let closing = ReviewTouchIDPrompt()
        try await renderer.inspect(width: 1280, height: 800, pretendsKey: true) {
            MacUnlockView(auth: auth, biometricsEnabled: true, authenticateTouchID: closing.authenticate,
                          isApplicationActive: { true }) { unlocks += 1 }
                .environment(\.macTouchIDAvailabilityOverride, true)
        } perform: { window in
            defer { closing.finish() }
            try await waitFor("the reopened lock view authenticates independently") { closing.attempts.count == 1 }
            window.close()
            closing.resolve(0, with: .success(()))
            try await waitFor("closing cancels an outstanding request") { closing.completions[0] == true }
            try require(unlocks == 1 && closing.attempts.count == 1, "a closed lock view cannot play a success animation or rearm")
        }
    }

    private func checkTouchIDPasswordRace(using renderer: WindowRenderer, auth: FakeAuthService) async throws {
        let prompt = ReviewTouchIDPrompt()
        let credential = "touch-id-password-fixture"
        var unlocks = 0
        try await renderer.inspect(width: 1280, height: 800, pretendsKey: true) {
            MacUnlockView(auth: auth, biometricsEnabled: true, authenticateTouchID: prompt.authenticate,
                          isApplicationActive: { true }) { unlocks += 1 }
                .environment(\.macTouchIDAvailabilityOverride, true)
        } perform: { window in
            defer { prompt.finish() }
            try await waitFor("automatic Touch ID is waiting") { prompt.attempts.count == 1 }
            guard let capture = reviewCredentialKeyView(in: window) else { throw CheckFailure(message: "Missing credential input capture") }
            try require(capture.consume(reviewCredentialKey("t", in: window)), "typing still opens the native password field during Touch ID")
            try await waitFor("the first character reaches the focused secure editor") {
                masterUnlockField(in: window)?.currentEditor() != nil && masterUnlockField(in: window)?.stringValue == "t"
            }
            guard let field = masterUnlockField(in: window), let editor = field.currentEditor() as? NSTextView else {
                throw CheckFailure(message: "Missing the master password editor")
            }
            try require(prompt.isPending(0), "revealing the password keeps embedded authentication available")
            editor.doCommand(by: #selector(NSResponder.deleteBackward(_:)))
            editor.doCommand(by: #selector(NSResponder.cancelOperation(_:)))
            try await waitFor("Escape collapses the empty master password while Touch ID is waiting") { masterUnlockField(in: window) == nil }
            try require(prompt.isPending(0), "hiding the empty password does not create another Touch ID request")
            try require(capture.consume(reviewCredentialKey("t", in: window)), "the first key reopens the password field")
            try await waitFor("the reopened master password editor is focused") { masterUnlockField(in: window)?.currentEditor() != nil }
            guard let resumedEditor = masterUnlockField(in: window)?.currentEditor() as? NSTextView else {
                throw CheckFailure(message: "Missing the reopened master password editor")
            }
            let pasteboard = NSPasteboard.withUniqueName()
            defer { pasteboard.releaseGlobally() }
            try require(pasteboard.setString(String(credential.dropFirst()), forType: .string)
                        && resumedEditor.readSelection(from: pasteboard, type: .string), "enter the remainder through the native editor")
            resumedEditor.doCommand(by: #selector(NSResponder.insertNewline(_:)))
            prompt.resolve(0, with: .success(()))
            try await waitFor("only the submitted master password unlocks") { unlocks == 1 }
            let passwords = await auth.unlockMasterCalls
            try require(prompt.completions[0] == true && prompt.attempts.count == 1 && passwords == [credential],
                        "submission cancels the outstanding biometric and preserves the full password")
        }
    }

    private func checkTouchIDAvailabilityRecovery(using renderer: WindowRenderer, auth: FakeAuthService) async throws {
        let prompt = ReviewTouchIDPrompt()
        let inputs = ReviewTouchIDInputs()
        var unlocks = 0
        try await renderer.inspect(width: 1280, height: 800, pretendsKey: true) {
            ReviewTouchIDAvailabilityHost(inputs: inputs) {
                MacUnlockView(auth: auth, biometricsEnabled: true, authenticateTouchID: prompt.authenticate,
                              isApplicationActive: { true }) { unlocks += 1 }
            }
        } perform: { window in
            defer { prompt.finish() }
            try await waitFor("Touch ID awaits a finger while available") { prompt.attempts.count == 1 }
            prompt.resolve(0, with: .failure(KeychainError.unavailable))
            _ = try await reviewCredentialPasswordLink("unlock.use-password", in: window)
            inputs.isAvailable = false
            try await waitFor("the availability loss is reflected in the hosted form") { touchIDHost(in: window) == nil }
            // Let SwiftUI apply the false availability before simulating a replacement sensor.
            try await Task.sleep(for: .milliseconds(150))
            inputs.isAvailable = true
            try await waitFor("a recovered sensor rearms in a still-key lock window") { prompt.attempts.count == 2 }
            try require(prompt.attempts[0].request !== prompt.attempts[1].request && unlocks == 0,
                        "a transient outage recovers without approving or reusing the failed context")
        }
    }

    private func checkTouchIDFallback(using renderer: WindowRenderer, auth: FakeAuthService) async throws {
        for (error, expected) in [(KeychainError.authenticationFailed, [true, true, true]), (.userCanceled, [true]),
                                  (.unavailable, [true]), (.passwordFallback, [true])] {
            var attempts = [MacTouchIDRequest]()
            try await renderer.inspect(width: 1280, height: 800, pretendsKey: true) {
                MacUnlockView(auth: auth, biometricsEnabled: true, authenticateTouchID: { request, _, _ in
                    attempts.append(request)
                    throw error
                }, isApplicationActive: { true }) { attempts.removeAll() }
                    .environment(\.macTouchIDAvailabilityOverride, true)
            } perform: { window in
                _ = try await reviewCredentialPasswordLink("unlock.use-password", in: window)
                try await Task.sleep(for: .milliseconds(550))
                try require(attempts.map(\.isEmbedded) == expected && Set(attempts.map(ObjectIdentifier.init)).count == expected.count
                            && masterUnlockField(in: window) == nil,
                            "an embedded error never opens a dialog or starts an unbounded retry: \(error)")
            }
        }

        var attempts = [MacTouchIDRequest]()
        var unlocked = false
        try await renderer.inspect(width: 1280, height: 800, pretendsKey: true) {
            MacUnlockView(auth: auth, biometricsEnabled: true, authenticateTouchID: { request, _, _ in
                attempts.append(request)
                if request.isEmbedded { throw MacTouchIDRequest.IncompatiblePresentation() }
                throw KeychainError.userCanceled
            }, isApplicationActive: { true }) { unlocked = true }
                .environment(\.macTouchIDAvailabilityOverride, true)
        } perform: { window in
            let opener = try await reviewCredentialPasswordLink("unlock.use-password", in: window)
            try require(attempts.map(\.isEmbedded) == [true, false] && attempts[0].context !== attempts[1].context && !unlocked,
                        "only an incompatible native presentation opens one ordinary fallback using a fresh context")
            try require(opener.accessibilityPerformPress?() == true, "cancelling the fallback leaves an accessible password entry")
            try await waitFor("the fallback link opens the password editor") { masterUnlockField(in: window)?.currentEditor() != nil }
        }
    }

    private func checkTouchIDYieldsToSSH(using renderer: WindowRenderer, auth: FakeAuthService) async throws {
        let prompt = ReviewTouchIDPrompt()
        let coordinator = MacUnlockTouchIDCoordinator()
        var panel: MacSSHApprovalPanel?
        let ssh = MacSSHAgentPrompt(authenticate: { _, _ in .cancelled }, touchIDAvailable: { false },
                                    dismissalTime: .zero, present: { panel = $0 as? MacSSHApprovalPanel }, windowTouchID: coordinator)
        var unlocks = 0
        try await renderer.inspect(width: 1280, height: 800, pretendsKey: true) {
            MacUnlockView(auth: auth, biometricsEnabled: true, authenticateTouchID: prompt.authenticate,
                          touchIDCoordinator: coordinator, isApplicationActive: { true }) { unlocks += 1 }
                .environment(\.macTouchIDAvailabilityOverride, true)
        } perform: { window in
            defer { prompt.finish() }
            try await waitFor("the vault policy is pending before an SSH approval") { prompt.attempts.count == 1 }
            let approval = Task { await ssh.request(MacSSHAgentChecks.panelApproval(locked: true)) }
            defer { approval.cancel(); ssh.reject() }
            try await waitFor("SSH revokes the vault request before presenting") { touchIDHost(in: window) == nil }
            try require(panel == nil && window.isKeyWindow, "SSH waits for cancellation without taking the vault window's focus")
            prompt.resolve(0, with: .success(()))
            try await waitFor("a cancelled vault request drains before presenting the approval") { panel != nil }
            try require(prompt.completions[0] == true && prompt.attempts.count == 1 && unlocks == 0,
                        "a stale vault result cannot unlock, and the passive policy stays paused while the approval is open")
            panel?.model.deny()
            let duration = await approval.value
            try require(duration == nil, "dismissing the SSH approval does not authorize it")
            try await waitFor("the still-key vault window rearms after the panel is gone") { prompt.attempts.count == 2 }
            try require(prompt.attempts[1].request !== prompt.attempts[0].request && unlocks == 0,
                        "SSH handoff resumes only a fresh vault context")
        }
    }

    private func checkTouchIDYieldsToMenu(using renderer: WindowRenderer) async throws {
        let auth = FakeAuthService(email: "menu@example.invalid")
        let prompt = ReviewTouchIDPrompt()
        let coordinator = MacUnlockTouchIDCoordinator()
        var menuRefreshed = false
        var windowUnlocks = 0
        try await renderer.inspect(width: 1280, height: 800, pretendsKey: true) {
            HStack {
                if !menuRefreshed {
                    MacUnlockView(auth: auth, biometricsEnabled: true, authenticateTouchID: prompt.authenticate,
                                  touchIDCoordinator: coordinator, isApplicationActive: { true }) { windowUnlocks += 1 }
                }
                MenuBarContent(auth: auth, vault: FakeVaultService(), phase: menuRefreshed ? .main : .unlock,
                               biometricsEnabled: true, onRefresh: { menuRefreshed = true }, windowTouchID: coordinator)
            }
            .environment(\.macTouchIDAvailabilityOverride, true)
        } perform: { window in
            defer { prompt.finish() }
            try await waitFor("the vault policy is pending before menu Touch ID") { prompt.attempts.count == 1 }
            let menu = try await reviewAX(.button, named: "使用触控 ID 解锁", in: window)
            try require(menu.accessibilityPerformPress?() == true, "request Touch ID from the menu bar")
            try await waitFor("the menu first revokes the vault request") { touchIDHost(in: window) == nil }
            try require(await auth.biometricCalls.isEmpty && !menuRefreshed, "the menu waits for the current policy to drain")
            prompt.resolve(0, with: .success(()))
            try await waitFor("the explicit menu request completes") { menuRefreshed }
            try require(await auth.biometricCalls == ["使用触控 ID 解锁 OpenVault"] && prompt.completions[0] == true
                        && windowUnlocks == 0, "only the menu's separate authentication runs after cancelling the passive request")
        }
    }

    private func checkDismissedMenuDoesNotPrompt(using renderer: WindowRenderer) async throws {
        let auth = FakeAuthService(email: "menu-dismiss@example.invalid")
        let prompt = ReviewTouchIDPrompt()
        let coordinator = MacUnlockTouchIDCoordinator()
        let visibility = ReviewTouchIDInputs()
        try await renderer.inspect(width: 1280, height: 800, pretendsKey: true) {
            HStack {
                MacUnlockView(auth: auth, biometricsEnabled: true, authenticateTouchID: prompt.authenticate,
                              touchIDCoordinator: coordinator, isApplicationActive: { true }) {}
                ReviewTouchIDMenuHost(inputs: visibility) {
                    MenuBarContent(auth: auth, vault: FakeVaultService(), phase: .unlock,
                                   biometricsEnabled: true, windowTouchID: coordinator)
                }
            }
            .environment(\.macTouchIDAvailabilityOverride, true)
        } perform: { window in
            defer { prompt.finish() }
            try await waitFor("the vault policy is pending before menu dismissal") { prompt.attempts.count == 1 }
            let menu = try await reviewAX(.button, named: "使用触控 ID 解锁", in: window)
            try require(menu.accessibilityPerformPress?() == true, "request menu Touch ID while the vault is waiting")
            try await waitFor("the menu waits for the vault policy to drain") { touchIDHost(in: window) == nil }
            visibility.showsMenu = false
            try await waitFor("the menu is gone before the previous operation resolves") {
                reviewNode(.button, named: "使用触控 ID 解锁", in: window) == nil
            }
            prompt.resolve(0, with: .success(()))
            try await waitFor("the remaining lock window resumes its own evaluation") { prompt.attempts.count == 2 }
            try require(await auth.biometricCalls.isEmpty && prompt.completions[0] == true,
                        "a dismissed menu cannot launch a new system prompt or consume a late result")
        }
    }

    private func checkMenuTouchIDOutcomes(using renderer: WindowRenderer) async throws {
        let auth = FakeAuthService(email: "menu-feedback@example.invalid")
        var refreshed = 0
        try await renderer.inspect(width: 380, height: 560) {
            MenuBarContent(auth: auth, vault: FakeVaultService(), phase: .unlock, biometricsEnabled: true,
                           onRefresh: { refreshed += 1 })
                .environment(\.macTouchIDAvailabilityOverride, true)
        } perform: { window in
            let outcomes: [(KeychainError, String?)] = [
                (.authenticationFailed, "触控 ID 未能识别你的指纹。"),
                (.userCanceled, nil),
                (.unavailable, "触控 ID 暂不可用，请使用主密码。")
            ]
            for (index, outcome) in outcomes.enumerated() {
                await auth.setUnlockBiometricsError(outcome.0)
                let button = try await reviewAX(.button, named: "使用触控 ID 解锁", in: window)
                try require(button.accessibilityPerformPress?() == true, "start the system Touch ID action")
                try await waitFor("menu Touch ID outcome finishes") { refreshed == index + 1 }
                if let message = outcome.1 {
                    _ = try await reviewAX(.staticText, named: message, in: window)
                } else {
                    try require(reviewNode(.staticText, named: "触控 ID 未能识别你的指纹。", in: window) == nil
                                && reviewNode(.staticText, named: "验证失败，请检查输入后重试。", in: window) == nil,
                                "user cancellation is silent and clears the previous biometric error")
                }
            }
            try require(await auth.biometricCalls.count == outcomes.count, "the menu opens one system prompt per explicit action")
            try require(!(await auth.isUnlocked()), "neither a mismatch nor cancellation unlocks the vault")
        }
    }

    private func touchIDHost(in window: NSWindow) -> MacEmbeddedTouchID.Host? {
        touchIDSubviews(in: window).compactMap { $0 as? MacEmbeddedTouchID.Host }.first
    }

    private func masterUnlockField(in window: NSWindow) -> NSSecureTextField? {
        touchIDSubviews(in: window).compactMap { $0 as? NSSecureTextField }
            .first { !$0.isHiddenOrHasHiddenAncestor && $0.accessibilityIdentifier() == "unlock.password" }
    }

    func reviewCredentialPasswordLink(_ identifier: String, in window: NSWindow) async throws -> AnyObject {
        @MainActor func link() -> AnyObject? {
            reviewNode(.link, named: identifier, in: window) ?? reviewNode(.button, named: identifier, in: window)
        }
        try await waitFor("find \(identifier)") { link() != nil }
        guard let node = link() else { throw CheckFailure(message: "Missing password link \(identifier)") }
        return node
    }

    private func pressTouchIDSwitch(in window: NSWindow, state: NSControl.StateValue) async throws {
        try await waitFor("Touch ID switch is enabled with its expected state") {
            touchIDSwitch(in: window)?.state == state && touchIDSwitch(in: window)?.isEnabled == true
        }
        touchIDSwitch(in: window)?.performClick(nil)
    }

    private func touchIDSwitch(in window: NSWindow) -> NSSwitch? {
        window.contentView?.layoutSubtreeIfNeeded()
        let switches = touchIDSubviews(in: window).compactMap { $0 as? NSSwitch }.filter { !$0.isHiddenOrHasHiddenAncestor }
        return switches.first { $0.accessibilityIdentifier() == "settings.touch-id" }
            ?? switches.min { $0.convert($0.bounds, to: nil).midY < $1.convert($1.bounds, to: nil).midY }
    }

    private func touchIDSubviews(in window: NSWindow) -> [NSView] {
        var pending = window.contentView.map { [$0] } ?? []
        var views: [NSView] = []
        while let view = pending.popLast() {
            views.append(view)
            pending += view.subviews
        }
        return views
    }
}

@MainActor @Observable private final class ReviewTouchIDInputs {
    var showsMenu = true
    var isAvailable = true
}

private struct ReviewTouchIDAvailabilityHost<Content: View>: View {
    let inputs: ReviewTouchIDInputs
    @ViewBuilder let content: () -> Content

    var body: some View { content().environment(\.macTouchIDAvailabilityOverride, inputs.isAvailable) }
}

private struct ReviewTouchIDMenuHost<Content: View>: View {
    let inputs: ReviewTouchIDInputs
    @ViewBuilder let content: () -> Content

    var body: some View { if inputs.showsMenu { content() } }
}

@MainActor private final class ReviewTouchIDPrompt {
    struct Attempt {
        let request: MacTouchIDRequest
        let reason: String
    }

    private(set) var attempts: [Attempt] = []
    private(set) var completions: [Int: Bool] = [:]
    private var pending: [Int: CheckedContinuation<Void, any Error>] = [:]

    func authenticate(_ request: MacTouchIDRequest, reason: String,
                      beforeInstallingKeys: @escaping @MainActor @Sendable () -> Void) async throws {
        let index = attempts.count
        attempts.append(.init(request: request, reason: reason))
        defer { completions[index] = Task.isCancelled }
        // Intentionally deliver late results even when the caller has cancelled the task.
        try await withCheckedThrowingContinuation { pending[index] = $0 }
        beforeInstallingKeys()
    }

    func isPending(_ index: Int) -> Bool { pending[index] != nil }

    func resolve(_ index: Int, with result: Result<Void, any Error>) {
        pending.removeValue(forKey: index)?.resume(with: result)
    }

    func finish() {
        for index in Array(pending.keys) { resolve(index, with: .failure(CancellationError())) }
    }
}

@MainActor private final class ReviewTouchIDChanges {
    private(set) var attempts: [Bool] = []
    private var continuation: CheckedContinuation<Void, any Error>?
    var isPending: Bool { continuation != nil }

    func request(_ enabled: Bool) async throws {
        attempts.append(enabled)
        try await withCheckedThrowingContinuation { continuation = $0 }
    }

    func resolve(succeeds: Bool) {
        let pending = continuation
        continuation = nil
        if succeeds { pending?.resume() }
        else { pending?.resume(throwing: RepositoryError.authenticationFailed) }
    }
}
