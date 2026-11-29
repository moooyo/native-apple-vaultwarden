import AppKit
import CoreGraphics
import KeychainBridge
import SwiftUI

@MainActor
final class MacSSHAgentPrompt: NSObject, NSWindowDelegate {
    private struct Pending {
        let panel: MacSSHApprovalPanel
        let model: MacSSHApprovalPanelModel
        let resumesWindowTouchID: Bool
        var result: CheckedContinuation<MacSSHApprovalDuration?, Never>?
        var dismissal: Task<Void, Never>?
    }

    private var pending: Pending?
    private var generation: UInt64 = 0
    private let present: (NSPanel) -> Void
    private let authenticate: MacSSHApprovalPanelModel.Authenticate
    private let touchIDAvailable: () -> Bool
    private let receiptTime: Duration
    private let dismissalTime: Duration
    private let windowTouchID: MacUnlockTouchIDCoordinator?

    init(authenticate: @escaping MacSSHApprovalPanelModel.Authenticate, touchIDAvailable: @escaping () -> Bool = { MacTouchIDRequest.isAvailable },
         receiptTime: Duration = .milliseconds(1200), dismissalTime: Duration = .milliseconds(280),
         present: @escaping (NSPanel) -> Void = { $0.orderFrontRegardless() }, windowTouchID: MacUnlockTouchIDCoordinator? = nil) {
        self.authenticate = authenticate
        self.touchIDAvailable = touchIDAvailable
        self.receiptTime = receiptTime
        self.dismissalTime = dismissalTime
        self.present = present
        self.windowTouchID = windowTouchID
    }

    func request(_ approval: MacSSHAgentApproval) async -> MacSSHApprovalDuration? {
        let generation = self.generation
        if let dismissal = pending?.dismissal { await dismissal.value }
        guard generation == self.generation, pending == nil, !Task.isCancelled else { return nil }
        let suspendedWindow = approval.locked ? windowTouchID : nil
        // The nonactivating panel does not take the vault window's focus. Yield its passive
        // evaluation explicitly before starting the SSH request's own authentication.
        await suspendedWindow?.pause()
        guard generation == self.generation, pending == nil, !Task.isCancelled else {
            suspendedWindow?.resume()
            return nil
        }
        let id = approval.id
        return await withTaskCancellationHandler {
            await withCheckedContinuation { result in
                guard !Task.isCancelled else {
                    suspendedWindow?.resume()
                    result.resume(returning: nil)
                    return
                }
                let model = MacSSHApprovalPanelModel(approval: approval, authenticate: authenticate, decide: { [weak self] decision in
                    self?.decide(id, duration: decision)
                }, touchIDAvailable: touchIDAvailable())
                let panel = MacSSHApprovalPanel(model: model)
                panel.delegate = self
                pending = Pending(panel: panel, model: model, resumesWindowTouchID: suspendedWindow != nil, result: result)
                present(panel)
                model.begin()
            }
        } onCancel: { [weak self] in
            Task { @MainActor in self?.complete(id, approved: false) }
        }
    }

    func complete(_ id: UUID, approved: Bool) {
        guard let current = pending, current.model.approval.id == id, current.dismissal == nil else { return }
        pending?.result = nil
        let showSuccess = approved && current.model.isAuthorized
        current.model.complete(approved: showSuccess)
        pending?.dismissal = Task { [weak self, receiptTime, dismissalTime] in
            do {
                if showSuccess { try await Task.sleep(for: receiptTime) }
                guard !Task.isCancelled, let model = self?.pending?.model, model.approval.id == id else { return }
                model.dismiss()
                try await Task.sleep(for: dismissalTime)
            } catch { return }
            self?.dismiss(id)
        }
        current.result?.resume(returning: nil)
    }

    func reject() {
        generation &+= 1
        guard let current = pending else { return }
        let id = current.model.approval.id
        if current.model.phase == .approved { dismiss(id) }
        else { complete(id, approved: false) }
    }

    func windowWillClose(_ notification: Notification) {
        guard let current = pending, notification.object as? NSWindow === current.panel else { return }
        let id = current.model.approval.id
        complete(id, approved: false)
        dismiss(id)
    }

    private func decide(_ id: UUID, duration: MacSSHApprovalDuration?) {
        guard let current = pending, current.model.approval.id == id, let result = current.result else { return }
        if let duration {
            pending?.result = nil
            result.resume(returning: duration)
        } else {
            complete(id, approved: false)
        }
    }

    private func dismiss(_ id: UUID) {
        guard let current = pending, current.model.approval.id == id else { return }
        pending = nil
        current.dismissal?.cancel()
        current.model.dismiss()
        current.panel.orderOut(nil)
        if current.resumesWindowTouchID { windowTouchID?.resume() }
    }
}

@MainActor
final class MacSSHApprovalPanel: NSPanel {
    let model: MacSSHApprovalPanelModel

    init(model: MacSSHApprovalPanelModel) {
        self.model = model
        super.init(contentRect: CGRect(origin: .zero, size: MacSSHApprovalPanelView.size),
                   styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: false)
        backgroundColor = .clear
        isOpaque = false
        hasShadow = true
        isFloatingPanel = true
        level = .floating
        hidesOnDeactivate = false
        isReleasedWhenClosed = false
        isExcludedFromWindowsMenu = true
        isRestorable = false
        collectionBehavior = [.moveToActiveSpace, .fullScreenAuxiliary, .ignoresCycle]
        contentView = NSHostingView(rootView: MacSSHApprovalPanelView(model: model).macInterfaceLanguage())
        if let screen = Self.requestScreen() {
            setFrameOrigin(Self.position(for: frame.size, in: screen.visibleFrame))
        }
    }

    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { false }

    override func sendEvent(_ event: NSEvent) {
        if event.type == .keyDown {
            guard isKeyWindow else { return }
            if event.keyCode == 53, !model.showsPassword,
               event.modifierFlags.intersection([.command, .option, .control, .shift]).isEmpty {
                model.deny()
                return
            }
        }
        super.sendEvent(event)
    }

    static func position(for size: CGSize, in bounds: CGRect) -> CGPoint {
        CGPoint(x: bounds.midX - size.width / 2,
                y: max(bounds.minY, min(bounds.maxY - size.height, bounds.maxY - bounds.height / 3 - size.height / 2)))
    }

    private static func requestScreen() -> NSScreen? {
        let screens = NSScreen.screens
        if let pid = NSWorkspace.shared.frontmostApplication?.processIdentifier,
           let windows = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]] {
            for window in windows where window[kCGWindowOwnerPID as String] as? pid_t == pid
                && window[kCGWindowLayer as String] as? Int == 0 {
                guard let dictionary = window[kCGWindowBounds as String] as? NSDictionary,
                      let bounds = CGRect(dictionaryRepresentation: dictionary as CFDictionary),
                      bounds.width > 0, bounds.height > 0 else { continue }
                let intersections = screens.compactMap { screen -> (NSScreen, CGFloat)? in
                    guard let number = screen.deviceDescription[NSDeviceDescriptionKey("NSScreenNumber")] as? NSNumber else { return nil }
                    let overlap = CGDisplayBounds(number.uint32Value).intersection(bounds)
                    guard !overlap.isNull, !overlap.isEmpty else { return nil }
                    return (screen, overlap.width * overlap.height)
                }
                if let screen = intersections.max(by: { $0.1 < $1.1 })?.0 { return screen }
            }
        }
        return screens.first(where: { $0.frame.contains(NSEvent.mouseLocation) }) ?? NSScreen.main
    }
}
