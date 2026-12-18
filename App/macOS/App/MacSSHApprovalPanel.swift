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
        VStack(alignment: .leading, spacing: 16) {
            topBar
            callingAppHeader
            unifiedKeyAndDurationCard
            Spacer(minLength: 0)
            authSection
        }
        .padding(.horizontal, 22)
        .padding(.top, 14)
        .padding(.bottom, 20)
        .frame(width: 400, height: 444)
        .background(VaultTokens.Colors.groupedBackground)
        .focusable(!showPasswordField)
        .focused($isKeyCaptureFocused)
        .focusEffectDisabled()
        .onAppear {
            if showPasswordField {
                isPasswordFocused = true
            } else {
                isKeyCaptureFocused = true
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

    // Top bar: OpenVault identity + Cancel (`Mac-SSHApprove.dc.html:28-31`)
    private var topBar: some View {
        HStack {
            HStack(spacing: 7) {
                OpenVaultAppIconTile(size: 20)
                Text("OpenVault")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button {
                onComplete(SSHApprovalDecision(approved: false))
            } label: {
                Text("Cancel", bundle: .vaultUI)
                    .font(.system(size: 13))
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .keyboardShortcut(.cancelAction)
        }
    }

    private var callingAppHeader: some View {
        HStack(spacing: 12) {
            Image(nsImage: callingAppIcon)
                .resizable()
                .scaledToFit()
                .frame(width: 44, height: 44)
                .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))

            VStack(alignment: .leading, spacing: 3) {
                Text(
                    request.isVaultLocked
                        ? String(localized: "Unlock OpenVault to sign SSH request", bundle: .vaultUI)
                        : String(localized: "\(callingAppName) wants to use your SSH key", bundle: .vaultUI)
                )
                .font(.system(size: 15, weight: .semibold))
                .foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)

                Text(request.peer.commandDescription ?? request.operationSummary)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            Spacer(minLength: 0)
        }
    }

    // Unified 3-row info card (`Mac-SSHApprove.dc.html:42-56`): Key · Algorithm, Full Wrapping Fingerprint, Inline Allow Picker
    private var unifiedKeyAndDurationCard: some View {
        let shape = RoundedRectangle(cornerRadius: 10, style: .continuous)
        return VStack(spacing: 0) {
            HStack(alignment: .firstTextBaseline, spacing: 12) {
                Text("SSH Key", bundle: .vaultUI)
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
                    .frame(width: 72, alignment: .leading)
                Text("\(request.keyName) · \(request.keyAlgorithm)")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 10)

            Divider().padding(.leading, 12)

            HStack(alignment: .top, spacing: 12) {
                Text("Fingerprint", bundle: .vaultUI)
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
                    .frame(width: 72, alignment: .leading)
                Text(request.fingerprint)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(.primary)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 10)

            Divider().padding(.leading, 12)

            HStack(spacing: 12) {
                Text("Allow For", bundle: .vaultUI)
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
                    .frame(width: 72, alignment: .leading)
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
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
        }
        .background(VaultTokens.Colors.cardBackground, in: shape)
        .overlay {
            if contrast == .increased {
                shape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 1)
            }
        }
    }

    private var authSection: some View {
        VStack(spacing: 10) {
            if request.isVaultLocked && showPasswordField {
                VStack(spacing: 10) {
                    HStack(spacing: 8) {
                        SecureField(String(localized: "Master Password", bundle: .vaultUI), text: $password)
                            .textFieldStyle(.roundedBorder)
                            .focused($isPasswordFocused)
                            .vaultShake(trigger: shakeTrigger)
                            .onSubmit { unlockAndApproveWithPassword() }
                        Button { unlockAndApproveWithPassword() } label: {
                            Group {
                                if isBusy {
                                    ProgressView().controlSize(.small)
                                } else {
                                    Text("Unlock & Approve", bundle: .vaultUI)
                                }
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .keyboardShortcut(.defaultAction)
                        .disabled(isBusy || password.isEmpty)
                    }
                }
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
                                : "Authenticate with Touch ID or Mac password to approve.",
                            bundle: .vaultUI
                        )
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 6)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .disabled(isBusy)

                if request.isVaultLocked {
                    Button {
                        showPasswordField = true
                        isPasswordFocused = true
                    } label: {
                        Text("Enter Master Password…", bundle: .vaultUI)
                            .font(.system(size: 11))
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(Color.accentColor)
                }
            }

            if let errorMessage {
                Text(errorMessage)
                    .font(.system(size: 11))
                    .foregroundStyle(.red)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: .infinity)
            }
        }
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
