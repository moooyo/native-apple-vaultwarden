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
    private var registeredKeyCode: UInt32?
    private var inputSourceObserver: NSObjectProtocol?
    private var onLockVault: (@MainActor () -> Void)?
    private var onRegistrationChanged: (@MainActor (Bool) -> Void)?

    var isRegistered: Bool { hotKeyRef != nil }

    isolated deinit {
        unregister()
    }

    @discardableResult
    func registerLockVaultHotKey(
        handler: @escaping @MainActor () -> Void,
        onRegistrationChanged: (@MainActor (Bool) -> Void)? = nil
    ) -> Bool {
        unregister()
        onLockVault = handler
        self.onRegistrationChanged = onRegistrationChanged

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
        guard installStatus == noErr else {
            unregister()
            return false
        }

        let keyCode = Self.virtualKeyCodeForLogicalL()
        let hotKeyID = EventHotKeyID(signature: Self.hotKeySignature, id: Self.lockHotKeyID)
        let registerStatus = RegisterEventHotKey(
            keyCode,
            UInt32(cmdKey | shiftKey),
            hotKeyID,
            GetApplicationEventTarget(),
            0,
            &hotKeyRef
        )
        guard registerStatus == noErr else {
            unregister()
            return false
        }
        registeredKeyCode = keyCode
        startObservingKeyboardInputSourceChanges()
        return true
    }

    private func startObservingKeyboardInputSourceChanges() {
        guard inputSourceObserver == nil else { return }
        let name = Notification.Name(kTISNotifySelectedKeyboardInputSourceChanged as String)
        inputSourceObserver = DistributedNotificationCenter.default().addObserver(
            forName: name,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.reregisterForCurrentInputSourceIfNeeded()
            }
        }
    }

    private func reregisterForCurrentInputSourceIfNeeded() {
        guard onLockVault != nil, eventHandlerRef != nil else { return }
        let newKeyCode = Self.virtualKeyCodeForLogicalL()
        if hotKeyRef != nil && registeredKeyCode == newKeyCode {
            return
        }
        if let hotKeyRef {
            UnregisterEventHotKey(hotKeyRef)
            self.hotKeyRef = nil
            registeredKeyCode = nil
        }
        let hotKeyID = EventHotKeyID(signature: Self.hotKeySignature, id: Self.lockHotKeyID)
        let registerStatus = RegisterEventHotKey(
            newKeyCode,
            UInt32(cmdKey | shiftKey),
            hotKeyID,
            GetApplicationEventTarget(),
            0,
            &hotKeyRef
        )
        if registerStatus == noErr {
            registeredKeyCode = newKeyCode
        } else {
            hotKeyRef = nil
            registeredKeyCode = nil
        }
        onRegistrationChanged?(hotKeyRef != nil)
    }

    /// Resolves the physical virtual keycode producing logical `"l"` under the active keyboard layout
    /// so `⇧⌘L` maps to the user's actual `L` key on non-QWERTY layouts (Dvorak, Colemak, AZERTY, etc.).
    private static func virtualKeyCodeForLogicalL() -> UInt32 {
        let candidates: [TISInputSource?] = [
            TISCopyCurrentKeyboardLayoutInputSource()?.takeRetainedValue(),
            TISCopyCurrentASCIICapableKeyboardLayoutInputSource()?.takeRetainedValue(),
        ]
        for case let source? in candidates {
            guard let rawLayoutData = TISGetInputSourceProperty(source, kTISPropertyUnicodeKeyLayoutData) else {
                continue
            }
            let layoutData = Unmanaged<CFData>.fromOpaque(rawLayoutData).takeUnretainedValue()
            guard let bytePtr = CFDataGetBytePtr(layoutData) else {
                continue
            }
            let layoutPtr = UnsafeRawPointer(bytePtr).assumingMemoryBound(to: UCKeyboardLayout.self)
            let keyboardType = UInt32(LMGetKbdType())
            for keyCode in UInt16(0)..<UInt16(128) {
                var deadKeyState: UInt32 = 0
                var chars = [UniChar](repeating: 0, count: 4)
                var actualLength = 0
                let status = UCKeyTranslate(
                    layoutPtr,
                    keyCode,
                    UInt16(kUCKeyActionDisplay),
                    0,
                    keyboardType,
                    OptionBits(kUCKeyTranslateNoDeadKeysBit),
                    &deadKeyState,
                    chars.count,
                    &actualLength,
                    &chars
                )
                if status == noErr, actualLength == 1, chars[0] == 0x6C || chars[0] == 0x4C {
                    return UInt32(keyCode)
                }
            }
        }
        return UInt32(kVK_ANSI_L)
    }

    func unregister() {
        if let inputSourceObserver {
            DistributedNotificationCenter.default().removeObserver(inputSourceObserver)
            self.inputSourceObserver = nil
        }
        if let hotKeyRef {
            UnregisterEventHotKey(hotKeyRef)
            self.hotKeyRef = nil
        }
        registeredKeyCode = nil
        if let eventHandlerRef {
            RemoveEventHandler(eventHandlerRef)
            self.eventHandlerRef = nil
        }
        onLockVault = nil
        onRegistrationChanged = nil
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
