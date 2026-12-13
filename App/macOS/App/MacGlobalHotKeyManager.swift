import Carbon.HIToolbox
import Foundation

/// Registers the global `⇧⌘L` Lock Vault shortcut on macOS (§7.12) using the Carbon
/// `RegisterEventHotKey` API (which does not require Accessibility permissions).
@MainActor
final class MacGlobalHotKeyManager {
    private static let hotKeySignature: OSType = 0x4F564C4B // 'OVLK'
    private static let lockHotKeyID: UInt32 = 1

    private var eventHandlerRef: EventHandlerRef?
    private var hotKeyRef: EventHotKeyRef?
    private var onLockVault: (@MainActor () -> Void)?

    var isRegistered: Bool { hotKeyRef != nil }

    isolated deinit {
        unregister()
    }

    func registerLockVaultHotKey(handler: @escaping @MainActor () -> Void) {
        unregister()
        onLockVault = handler

        var eventSpec = EventTypeSpec(
            eventClass: OSType(kEventClassKeyboard),
            eventKind: UInt32(kEventHotKeyPressed)
        )

        let userData = Unmanaged.passUnretained(self).toOpaque()
        let installStatus = InstallEventHandler(
            GetApplicationEventTarget(),
            Self.hotKeyCallback,
            1,
            &eventSpec,
            userData,
            &eventHandlerRef
        )
        guard installStatus == noErr else { return }

        let hotKeyID = EventHotKeyID(signature: Self.hotKeySignature, id: Self.lockHotKeyID)
        let registerStatus = RegisterEventHotKey(
            UInt32(kVK_ANSI_L),
            UInt32(cmdKey | shiftKey),
            hotKeyID,
            GetApplicationEventTarget(),
            0,
            &hotKeyRef
        )
        if registerStatus != noErr {
            unregister()
        }
    }

    func unregister() {
        if let hotKeyRef {
            UnregisterEventHotKey(hotKeyRef)
            self.hotKeyRef = nil
        }
        if let eventHandlerRef {
            RemoveEventHandler(eventHandlerRef)
            self.eventHandlerRef = nil
        }
        onLockVault = nil
    }

    private func handleHotKey(signature: OSType, id: UInt32) {
        guard signature == Self.hotKeySignature, id == Self.lockHotKeyID else {
            return
        }
        onLockVault?()
    }

    private static let hotKeyCallback: EventHandlerUPP = { _, event, userData in
        guard let event, let userData else { return OSStatus(eventNotHandledErr) }
        var hotKeyID = EventHotKeyID()
        let status = GetEventParameter(
            event,
            EventParamName(kEventParamDirectObject),
            EventParamType(typeEventHotKeyID),
            nil,
            MemoryLayout<EventHotKeyID>.size,
            nil,
            &hotKeyID
        )
        guard status == noErr,
              hotKeyID.signature == MacGlobalHotKeyManager.hotKeySignature,
              hotKeyID.id == MacGlobalHotKeyManager.lockHotKeyID else {
            return OSStatus(eventNotHandledErr)
        }
        let signature = hotKeyID.signature
        let id = hotKeyID.id
        let manager = Unmanaged<MacGlobalHotKeyManager>.fromOpaque(userData).takeUnretainedValue()
        MainActor.assumeIsolated {
            manager.handleHotKey(signature: signature, id: id)
        }
        return noErr
    }
}
