import AppKit
import LocalAuthentication
import SwiftUI
import VaultCore
import VaultSSHAgent
import VaultUI

/// Coordinates displaying the floating SSH Agent Approval NSPanel on macOS
/// aligned with `Mac-SSHApprove.dc.html` and `Mac-SSHApprove-Locked.dc.html` (400 × 444 pt).
@MainActor
final class MacSSHApprovalCoordinator {
    static let shared = MacSSHApprovalCoordinator()

    private var activePanel: NSPanel?
    private var activeFinish: (@MainActor (SSHApprovalDecision) -> Void)?

    private init() {}

    func requestApproval(_ request: SSHApprovalRequest, store: VaultStore) async -> SSHApprovalDecision {
        // Safely deny any superseded request so its continuation never leaks.
        activeFinish?(SSHApprovalDecision(approved: false))

        return await withCheckedContinuation { continuation in
            var hasResumed = false
            let finish: @MainActor (SSHApprovalDecision) -> Void = { [weak self] decision in
                guard !hasResumed else { return }
                hasResumed = true
                self?.activePanel?.close()
                self?.activePanel = nil
                self?.activeFinish = nil
                continuation.resume(returning: decision)
            }

            let rootView = MacSSHApprovalPanelView(
                request: request,
                store: store,
                onComplete: finish
            )

            let hosting = NSHostingController(rootView: rootView)
            let panel = NSPanel(
                contentRect: NSRect(x: 0, y: 0, width: 400, height: 444),
                styleMask: [.titled, .fullSizeContentView],
                backing: .buffered,
                defer: false
            )
            panel.titleVisibility = .hidden
            panel.titlebarAppearsTransparent = true
            panel.isMovableByWindowBackground = true
            panel.level = .floating
            panel.isFloatingPanel = true
            panel.hidesOnDeactivate = false
            panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
            panel.contentViewController = hosting
            panel.setContentSize(NSSize(width: 400, height: 444))
            panel.center()

            self.activePanel = panel
            self.activeFinish = finish

            NSApp.activate(ignoringOtherApps: true)
            panel.makeKeyAndOrderFront(nil)
        }
    }
}

private struct MacSSHApprovalPanelView: View {
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.controlActiveState) private var controlActiveState

    let request: SSHApprovalRequest
    let store: VaultStore
    let onComplete: @MainActor (SSHApprovalDecision) -> Void

    @State private var selectedTTL: SSHApprovalPolicyPreference
    @State private var password = ""
    @State private var showPasswordField: Bool
    @State private var isBusy = false
    @State private var hasAutoPrompted = false
    @State private var errorMessage: String?
    @State private var shakeTrigger = 0
    @FocusState private var isKeyCaptureFocused: Bool
    @FocusState private var isPasswordFocused: Bool

    init(
        request: SSHApprovalRequest,
        store: VaultStore,
        onComplete: @escaping @MainActor (SSHApprovalDecision) -> Void
    ) {
        self.request = request
        self.store = store
        self.onComplete = onComplete
        _selectedTTL = State(initialValue: request.defaultPolicy)
        let canBioUnlock = !request.isVaultLocked || (store.activeAccount?.biometricUnlockEnabled == true && store.biometricAvailable)
        _showPasswordField = State(initialValue: request.isVaultLocked && !canBioUnlock)
    }

    private var callingAppIcon: NSImage {
        if let bundlePath = request.peer.callingAppBundlePath {
            return NSWorkspace.shared.icon(forFile: bundlePath)
        }
        return NSWorkspace.shared.icon(forFile: "/System/Applications/Utilities/Terminal.app")
    }

    private var callingAppName: String {
        request.peer.displayName
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            topBar
            unifiedRequestCard
            Spacer(minLength: 0)
            authSection
        }
        .padding(.horizontal, 22)
        .padding(.top, 16)
        .padding(.bottom, 22)
        .frame(width: 400, height: 444)
        .background(.regularMaterial)
        .focusable(!showPasswordField)
        .focused($isKeyCaptureFocused)
        .focusEffectDisabled()
        .onAppear {
            if showPasswordField {
                isPasswordFocused = true
            } else {
                isKeyCaptureFocused = true
                if !hasAutoPrompted {
                    hasAutoPrompted = true
                    Task {
                        try? await Task.sleep(for: .milliseconds(220))
                        guard !showPasswordField, !isBusy else { return }
                        if request.isVaultLocked {
                            unlockAndApproveWithBiometrics()
                        } else {
                            authenticateAndApproveUnlocked()
                        }
                    }
                }
            }
        }
        .onKeyPress { keyPress in
            guard !showPasswordField, !isBusy else { return .ignored }
            if keyPress.key == .escape {
                onComplete(SSHApprovalDecision(approved: false))
                return .handled
            }
            if keyPress.key == .return {
                if request.isVaultLocked {
                    unlockAndApproveWithBiometrics()
                } else {
                    authenticateAndApproveUnlocked()
                }
                return .handled
            }
            let ch = keyPress.characters
            if keyPress.modifiers.isDisjoint(with: [.command, .control]),
               !ch.isEmpty, ch != " ", ch != "\t", ch != "\r", ch != "\n",
               ch.unicodeScalars.allSatisfy({ !CharacterSet.controlCharacters.contains($0) }) {
                if request.isVaultLocked {
                    password = ch
                    showPasswordField = true
                    isPasswordFocused = true
                } else {
                    authenticateAndApproveUnlocked()
                }
                return .handled
            }
            return .ignored
        }
    }

    // Top bar: 20pt Bold "OpenVault" + 30pt capsule "Cancel" (`Mac-SSHApprove.dc.html:28-31`)
    private var topBar: some View {
        HStack(alignment: .center) {
            Text("OpenVault")
                .font(.system(size: 20, weight: .bold))
                .foregroundStyle(.primary)
            Spacer()
            Button {
                onComplete(SSHApprovalDecision(approved: false))
            } label: {
                Text("Cancel", bundle: .vaultUI)
                    .font(.system(size: 13, weight: .medium))
                    .padding(.horizontal, 12)
                    .frame(height: 30)
            }
            .buttonStyle(.bordered)
            .buttonBorderShape(.capsule)
            .keyboardShortcut(.cancelAction)
        }
    }

    // Single unified 22pt-radius 3-row opaque card (`Mac-SSHApprove.dc.html:34-56`)
    private var unifiedRequestCard: some View {
        let shape = RoundedRectangle(cornerRadius: 22, style: .continuous)
        return VStack(spacing: 0) {
            // Row 1: Calling app 44pt icon + request headline & command
            HStack(alignment: .center, spacing: 12) {
                Image(nsImage: callingAppIcon)
                    .resizable()
                    .scaledToFit()
                    .frame(width: 44, height: 44)
                    .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))

                VStack(alignment: .leading, spacing: 2) {
                    Text(callingAppName)
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Text(request.peer.commandDescription ?? request.operationSummary)
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Group {
                        if request.isVaultLocked {
                            Text("Unlock OpenVault to sign SSH request", bundle: .vaultUI)
                        } else {
                            Text("\(callingAppName) wants to use your SSH key", bundle: .vaultUI)
                        }
                    }
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 14)

            Divider().padding(.leading, 16)

            // Row 2: Key name · algorithm + full wrapping SHA256 fingerprint
            VStack(alignment: .leading, spacing: 4) {
                Text("\(request.keyName) · \(request.keyAlgorithm)")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                Text(request.fingerprint)
                    .font(.system(size: 13, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 16)
            .padding(.vertical, 12)

            Divider().padding(.leading, 16)

            // Row 3: Approval duration inline popup menu
            HStack(spacing: 12) {
                Text("Allow For", bundle: .vaultUI)
                    .font(.system(size: 14))
                    .foregroundStyle(.primary)
                Spacer(minLength: 0)
                Picker("", selection: $selectedTTL) {
                    Text("Once", bundle: .vaultUI).tag(SSHApprovalPolicyPreference.askEveryTime)
                    Text("15 Minutes", bundle: .vaultUI).tag(SSHApprovalPolicyPreference.cache15Minutes)
                    Text("Until Vault Locks", bundle: .vaultUI).tag(SSHApprovalPolicyPreference.untilVaultLocks)
                }
                .labelsHidden()
                .pickerStyle(.menu)
                .fixedSize()
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
        }
        .background(VaultTokens.Colors.cardBackground, in: shape)
        .overlay(
            shape.strokeBorder(VaultTokens.Colors.separator, lineWidth: contrast == .increased ? 1 : 0.5)
        )
    }

    private var authSection: some View {
        VStack(spacing: 8) {
            if request.isVaultLocked && showPasswordField {
                HStack(spacing: 6) {
                    ZStack(alignment: .leading) {
                        if password.isEmpty {
                            Text("Master Password", bundle: .vaultUI)
                                .font(.system(size: 14))
                                .foregroundStyle(VaultTokens.Colors.placeholderText)
                                .allowsHitTesting(false)
                        }
                        SecureField("", text: $password)
                            .labelsHidden()
                            .textFieldStyle(.plain)
                            .font(.system(size: 14))
                            .accessibilityLabel(Text("Master Password", bundle: .vaultUI))
                            .focused($isPasswordFocused)
                            .onSubmit { unlockAndApproveWithPassword() }
                            .onExitCommand {
                                if store.activeAccount?.biometricUnlockEnabled == true && store.biometricAvailable && password.isEmpty {
                                    showPasswordField = false
                                    isKeyCaptureFocused = true
                                }
                            }
                    }

                    Button { unlockAndApproveWithPassword() } label: {
                        Group {
                            if isBusy {
                                ProgressView().controlSize(.mini)
                            } else {
                                Image(systemName: "arrow.right")
                                    .font(.system(size: 13, weight: .semibold))
                            }
                        }
                        .frame(width: 26, height: 26)
                        .foregroundStyle(.white)
                        .background(password.isEmpty ? Color.secondary.opacity(0.4) : Color.accentColor, in: Circle())
                    }
                    .buttonStyle(.plain)
                    .disabled(isBusy || password.isEmpty)
                    .keyboardShortcut(.defaultAction)
                    .accessibilityLabel(Text("Unlock & Approve", bundle: .vaultUI))
                }
                .padding(.leading, 14)
                .padding(.trailing, 5)
                .frame(width: 280, height: 36)
                .background(VaultTokens.Colors.cardBackground, in: Capsule())
                .overlay(Capsule().strokeBorder(VaultTokens.Colors.separator, lineWidth: contrast == .increased ? 1 : 0.5))
                .vaultShake(trigger: shakeTrigger)
            } else {
                Button {
                    if request.isVaultLocked {
                        unlockAndApproveWithBiometrics()
                    } else {
                        authenticateAndApproveUnlocked()
                    }
                } label: {
                    VStack(spacing: 8) {
                        if isBusy {
                            ProgressView().controlSize(.regular)
                                .frame(height: 44)
                        } else {
                            Image(systemName: "touchid")
                                .font(.system(size: 40, weight: .light))
                                .foregroundStyle(controlActiveState == .key ? Color.pink : Color.secondary)
                                .frame(height: 44)
                        }
                        Text(
                            request.isVaultLocked
                                ? "Unlock with Touch ID & Approve"
                                : "Approve with Touch ID",
                            bundle: .vaultUI
                        )
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 6)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .disabled(isBusy)
            }

            if let errorMessage {
                Text(errorMessage)
                    .font(.system(size: 11))
                    .foregroundStyle(.red)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: .infinity)
            }
        }
        .frame(maxWidth: .infinity)
    }

    private func authenticateAndApproveUnlocked() {
        guard !isBusy else { return }
        isBusy = true
        errorMessage = nil
        Task {
            defer { isBusy = false }
            let reason = String(localized: "Allow \(callingAppName) to sign with \(request.keyName)", bundle: .vaultUI)
            let ok = await SSHDeviceOwnerAuth.evaluatePresence(reason: reason)
            if ok {
                onComplete(SSHApprovalDecision(approved: true, ttl: selectedTTL))
            } else {
                errorMessage = String(localized: "Authentication canceled.", bundle: .vaultUI)
                shakeTrigger &+= 1
            }
        }
    }

    private func unlockAndApproveWithBiometrics() {
        guard !isBusy else { return }
        isBusy = true
        errorMessage = nil
        Task {
            defer { isBusy = false }
            do {
                try await store.unlockWithBiometrics(
                    reason: String(localized: "Unlock OpenVault to sign with \(request.keyName)", bundle: .vaultUI)
                )
                onComplete(SSHApprovalDecision(approved: true, ttl: selectedTTL))
            } catch {
                errorMessage = error.localizedDescription
                showPasswordField = true
                isPasswordFocused = true
                shakeTrigger &+= 1
            }
        }
    }

    private func unlockAndApproveWithPassword() {
        let pw = password
        guard !pw.isEmpty, !isBusy else { return }
        isBusy = true
        errorMessage = nil
        Task {
            defer { isBusy = false }
            do {
                try await store.unlockWithPassword(pw)
                password = ""
                onComplete(SSHApprovalDecision(approved: true, ttl: selectedTTL))
            } catch {
                password = ""
                errorMessage = error.localizedDescription
                shakeTrigger &+= 1
            }
        }
    }
}
