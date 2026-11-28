import AppKit

/// The lock screen and workspace share a window frame; only sign-in uses a separate size.
enum MacWindowSize {
    static let vaultDefault = CGSize(width: 1280, height: 800)
    static let vaultMinimum = CGSize(width: 850, height: 560)
    @MainActor static let credentialsContent = NSWindow.contentRect(
        forFrameRect: CGRect(x: 0, y: 0, width: 560, height: 500),
        styleMask: [.titled, .closable, .miniaturizable]
    ).size
}
