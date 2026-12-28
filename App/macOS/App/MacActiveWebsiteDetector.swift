import AppKit
import CoreServices
import Foundation
import VaultBase
import VaultUI

/// On-demand macOS active website detector for the menu bar popover.
///
/// Tracks the last active external application via `NSWorkspace` notifications and, only when the
/// menu bar popover opens (never polling in the background), queries supported browsers' active tab
/// URL via Apple Events (Automation) with a short-lived in-memory AutoFill recent-domain fallback.
@MainActor
final class MacActiveWebsiteDetector {
    struct Resolution: Sendable, Equatable {
        let siteContext: MacMenuBarSiteContext?
        let permissionPrompt: MacMenuBarSiteContext.PermissionPrompt?

        static let empty = Resolution(siteContext: nil, permissionPrompt: nil)
    }

    private enum BrowserDialect: Sendable {
        case safari
        case chromium
    }

    private enum BrowserQueryResult: Sendable {
        case url(rawURL: String, host: String)
        case noWebURL
        case needsPermission
        case permissionDenied
        case unavailable
    }

    private struct RecentAutoFillHint {
        let rawURL: String
        let displayHost: String
        let recordedAt: Date
    }

    private static let dismissedPromptsDefaultsKey = "dev.moooyo.openvault.macos.dismissed-browser-prompts"
    private static let recentAutoFillTTL: TimeInterval = 120

    private static let supportedBrowsers: [String: BrowserDialect] = [
        // Safari / WebKit family (`URL of current tab of front window`)
        "com.apple.Safari": .safari,
        "com.apple.SafariTechnologyPreview": .safari,
        "com.kagi.kagimacOS": .safari,
        "com.kagi.kagimacOS.RC": .safari,

        // Chromium & scriptable tab browsers (`URL of active tab of front window`)
        "com.google.Chrome": .chromium,
        "com.google.Chrome.beta": .chromium,
        "com.google.Chrome.dev": .chromium,
        "com.google.Chrome.canary": .chromium,
        "org.chromium.Chromium": .chromium,
        "company.thebrowser.Browser": .chromium,
        "company.thebrowser.dia": .chromium,
        "com.brave.Browser": .chromium,
        "com.brave.Browser.beta": .chromium,
        "com.brave.Browser.nightly": .chromium,
        "com.microsoft.edgemac": .chromium,
        "com.microsoft.edgemac.Beta": .chromium,
        "com.microsoft.edgemac.Dev": .chromium,
        "com.microsoft.edgemac.Canary": .chromium,
        "com.vivaldi.Vivaldi": .chromium,
        "com.operasoftware.Opera": .chromium,
        "com.operasoftware.OperaGX": .chromium,
    ]

    private let worker = BrowserAppleEventsWorker()
    private var workspaceObservers: [NSObjectProtocol] = []
    private var lastExternalApplication: NSRunningApplication?
    private var recentAutoFillHint: RecentAutoFillHint?
    private var dismissedPromptBundleIDs: Set<String>

    init() {
        let saved = UserDefaults.standard.stringArray(forKey: Self.dismissedPromptsDefaultsKey) ?? []
        self.dismissedPromptBundleIDs = Set(saved)
    }

    isolated deinit {
        stop()
    }

    func start() {
        guard workspaceObservers.isEmpty else { return }
        let selfPID = ProcessInfo.processInfo.processIdentifier
        if let frontmost = NSWorkspace.shared.frontmostApplication,
           frontmost.processIdentifier != selfPID {
            lastExternalApplication = frontmost
        }

        let center = NSWorkspace.shared.notificationCenter
        let activateObserver = center.addObserver(
            forName: NSWorkspace.didActivateApplicationNotification,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            let app = notification.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication
            MainActor.assumeIsolated {
                guard let self, let app, app.processIdentifier != selfPID else { return }
                self.lastExternalApplication = app
            }
        }
        let terminateObserver = center.addObserver(
            forName: NSWorkspace.didTerminateApplicationNotification,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            let app = notification.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication
            MainActor.assumeIsolated {
                guard let self, let app else { return }
                if self.lastExternalApplication?.processIdentifier == app.processIdentifier {
                    self.lastExternalApplication = nil
                }
            }
        }
        workspaceObservers = [activateObserver, terminateObserver]
    }

    func stop() {
        let center = NSWorkspace.shared.notificationCenter
        for observer in workspaceObservers {
            center.removeObserver(observer)
        }
        workspaceObservers.removeAll()
        lastExternalApplication = nil
        recentAutoFillHint = nil
    }

    func recordAutoFillDomain(_ rawDomain: String, at now: Date = Date()) {
        let trimmed = rawDomain.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let normalized = DomainNormalizer.normalizeDomain(trimmed, includeAppSchemes: false) else {
            return
        }
        recentAutoFillHint = RecentAutoFillHint(
            rawURL: trimmed,
            displayHost: normalized.host,
            recordedAt: now
        )
    }

    func clearRecentAutoFillHint() {
        recentAutoFillHint = nil
    }

    func dismissPermissionPrompt(for bundleID: String) {
        dismissedPromptBundleIDs.insert(bundleID)
        UserDefaults.standard.set(Array(dismissedPromptBundleIDs).sorted(), forKey: Self.dismissedPromptsDefaultsKey)
    }

    func resetDismissedPermissionPrompts() {
        dismissedPromptBundleIDs.removeAll()
        UserDefaults.standard.removeObject(forKey: Self.dismissedPromptsDefaultsKey)
    }

    /// Resolves the active website context on-demand without triggering unexpected permission popups.
    func resolve(enabled: Bool) async -> Resolution {
        guard enabled else { return .empty }
        let now = Date()
        let fallbackContext = activeAutoFillFallbackContext(at: now)

        guard let browser = currentTargetBrowser() else {
            return Resolution(siteContext: fallbackContext, permissionPrompt: nil)
        }

        let result = await worker.queryActiveURL(
            bundleID: browser.bundleID,
            dialect: browser.dialect,
            promptIfNeeded: false
        )

        switch result {
        case .url(let rawURL, let host):
            return Resolution(
                siteContext: MacMenuBarSiteContext(
                    rawURL: rawURL,
                    displayHost: host,
                    source: .browser(name: browser.displayName)
                ),
                permissionPrompt: nil
            )
        case .noWebURL:
            return .empty
        case .needsPermission:
            let prompt = dismissedPromptBundleIDs.contains(browser.bundleID)
                ? nil
                : MacMenuBarSiteContext.PermissionPrompt(
                    browserBundleID: browser.bundleID,
                    browserName: browser.displayName
                )
            return Resolution(siteContext: fallbackContext, permissionPrompt: prompt)
        case .permissionDenied, .unavailable:
            return Resolution(siteContext: fallbackContext, permissionPrompt: nil)
        }
    }

    /// Explicitly prompts macOS Automation permission for `bundleID` after user clicks Allow,
    /// then immediately resolves the active tab URL if granted.
    func requestAuthorizationAndResolve(bundleID: String, enabled: Bool) async -> Resolution {
        guard enabled, let dialect = Self.supportedBrowsers[bundleID] else {
            return .empty
        }
        dismissedPromptBundleIDs.remove(bundleID)
        UserDefaults.standard.set(Array(dismissedPromptBundleIDs).sorted(), forKey: Self.dismissedPromptsDefaultsKey)

        let runningApp = NSRunningApplication.runningApplications(withBundleIdentifier: bundleID)
            .first(where: { !$0.isTerminated })
        guard let runningApp else {
            return Resolution(siteContext: activeAutoFillFallbackContext(at: Date()), permissionPrompt: nil)
        }
        let browserName = runningApp.localizedName ?? bundleID

        let result = await worker.queryActiveURL(
            bundleID: bundleID,
            dialect: dialect,
            promptIfNeeded: true
        )

        switch result {
        case .url(let rawURL, let host):
            return Resolution(
                siteContext: MacMenuBarSiteContext(
                    rawURL: rawURL,
                    displayHost: host,
                    source: .browser(name: browserName)
                ),
                permissionPrompt: nil
            )
        case .noWebURL:
            return .empty
        case .needsPermission, .permissionDenied, .unavailable:
            return Resolution(siteContext: activeAutoFillFallbackContext(at: Date()), permissionPrompt: nil)
        }
    }

    // MARK: - Helpers

    private func currentTargetBrowser() -> (bundleID: String, displayName: String, dialect: BrowserDialect)? {
        let selfPID = ProcessInfo.processInfo.processIdentifier
        if let frontmost = NSWorkspace.shared.frontmostApplication,
           frontmost.processIdentifier != selfPID {
            lastExternalApplication = frontmost
        }
        guard let app = lastExternalApplication,
              !app.isTerminated,
              let bundleID = app.bundleIdentifier,
              let dialect = Self.supportedBrowsers[bundleID] else {
            return nil
        }
        return (bundleID, app.localizedName ?? bundleID, dialect)
    }

    private func activeAutoFillFallbackContext(at now: Date) -> MacMenuBarSiteContext? {
        guard let hint = recentAutoFillHint else { return nil }
        let age = now.timeIntervalSince(hint.recordedAt)
        guard age >= 0, age <= Self.recentAutoFillTTL else {
            recentAutoFillHint = nil
            return nil
        }
        return MacMenuBarSiteContext(
            rawURL: hint.rawURL,
            displayHost: hint.displayHost,
            source: .recentAutoFill
        )
    }

    // MARK: - Serial Background Apple Events Worker

    private final class BrowserAppleEventsWorker: @unchecked Sendable {
        private let queue = DispatchQueue(
            label: "dev.moooyo.openvault.browser-detector",
            qos: .userInitiated
        )
        private var compiledScripts: [String: NSAppleScript] = [:]

        func queryActiveURL(
            bundleID: String,
            dialect: BrowserDialect,
            promptIfNeeded: Bool
        ) async -> BrowserQueryResult {
            await withCheckedContinuation { continuation in
                queue.async { [weak self] in
                    guard let self else {
                        continuation.resume(returning: .unavailable)
                        return
                    }
                    let result = self.executeOnWorkerQueue(
                        bundleID: bundleID,
                        dialect: dialect,
                        promptIfNeeded: promptIfNeeded
                    )
                    continuation.resume(returning: result)
                }
            }
        }

        private func executeOnWorkerQueue(
            bundleID: String,
            dialect: BrowserDialect,
            promptIfNeeded: Bool
        ) -> BrowserQueryResult {
            let targetDescriptor = NSAppleEventDescriptor(bundleIdentifier: bundleID)
            let status: OSStatus = withExtendedLifetime(targetDescriptor) {
                guard let targetAE = targetDescriptor.aeDesc else {
                    return OSStatus(procNotFound)
                }
                return AEDeterminePermissionToAutomateTarget(
                    targetAE,
                    AEEventClass(typeWildCard),
                    AEEventID(typeWildCard),
                    promptIfNeeded
                )
            }

            switch status {
            case noErr:
                break
            case OSStatus(errAEEventWouldRequireUserConsent):
                return .needsPermission
            case OSStatus(errAEEventNotPermitted):
                return .permissionDenied
            default:
                return .unavailable
            }

            guard let script = scriptForBrowser(bundleID: bundleID, dialect: dialect) else {
                return .unavailable
            }
            var errorInfo: NSDictionary?
            let output = script.executeAndReturnError(&errorInfo)
            if errorInfo != nil {
                return .noWebURL
            }
            guard let raw = output.stringValue?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !raw.isEmpty else {
                return .noWebURL
            }

            let lowerPrefix = raw.prefix(8).lowercased()
            guard lowerPrefix.hasPrefix("https://") || lowerPrefix.hasPrefix("http://"),
                  let normalized = DomainNormalizer.normalizeDomain(raw, includeAppSchemes: false) else {
                return .noWebURL
            }
            return .url(rawURL: raw, host: normalized.host)
        }

        private func scriptForBrowser(bundleID: String, dialect: BrowserDialect) -> NSAppleScript? {
            if let cached = compiledScripts[bundleID] {
                return cached
            }
            let source: String
            switch dialect {
            case .safari:
                source = """
                with timeout of 1 seconds
                    tell application id "\(bundleID)"
                        if (count of windows) > 0 then
                            try
                                return URL of current tab of front window
                            on error
                                if (count of documents) > 0 then
                                    return URL of front document
                                end if
                            end try
                        end if
                    end tell
                end timeout
                """
            case .chromium:
                source = """
                with timeout of 1 seconds
                    tell application id "\(bundleID)"
                        if (count of windows) > 0 then
                            try
                                return URL of active tab of front window
                            end try
                        end if
                    end tell
                end timeout
                """
            }
            guard let script = NSAppleScript(source: source) else {
                return nil
            }
            var compileError: NSDictionary?
            script.compileAndReturnError(&compileError)
            guard compileError == nil else { return nil }
            compiledScripts[bundleID] = script
            return script
        }
    }
}
