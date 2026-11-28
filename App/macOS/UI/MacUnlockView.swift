import AppKit
import DesignSystem
import KeychainBridge
import LocalAuthentication
import SwiftUI
import UIShared
import VaultRepository

struct MacUnlockView: View {
    typealias AuthenticateTouchID = @MainActor (MacTouchIDRequest, String) async throws -> Void

    private enum Phase { case idle, touchID, deriving, retryTouchID, signingOut, unlocked }
    private enum Failure { case password, unlock, signOut }

    let auth: any AuthService
    var biometricsEnabled = false
    var timeoutSignOutFailed = false
    var onCredentialActivity: () -> Void = {}
    var onVerificationChanged: (Bool) -> Void = { _ in }
    var onLoggedOut: () -> Void = {}
    var authenticateTouchID: AuthenticateTouchID = { _, _ in throw KeychainError.unavailable }
    var authenticatePassword: (@MainActor (String) async throws -> Void)?
    let onUnlocked: () -> Void

    @State private var phase = Phase.idle
    @State private var email: String?
    @State private var touchIDAvailable = false
    @State private var touchIDRequest: MacTouchIDRequest?
    @State private var readyRequest: MacTouchIDRequest?
    @State private var touchIDIncompatible = false
    @State private var touchIDUnavailable = false
    @State private var touchIDUsed = false
    @State private var verifying: Task<Void, Never>?
    @State private var showsPassword = false
    @State private var password = ""
    @State private var failure: Failure?
    @State private var errorCount = 0
    @State private var confirmingLogout = false
    @Environment(\.locale) private var locale
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorSchemeContrast) private var contrast

    private var isBusy: Bool { phase == .touchID || phase == .deriving || phase == .signingOut || phase == .unlocked }
    private var allowsPassword: Bool { !isBusy && !confirmingLogout }
    private var offersTouchID: Bool { touchIDAvailable && !touchIDUnavailable }
    private var passwordBinding: Binding<String> {
        Binding(get: { password }, set: {
            onCredentialActivity()
            password = $0
            failure = nil
        })
    }

    var body: some View {
        GeometryReader { geometry in
            VStack(spacing: 0) {
                mark
                Text(verbatim: email ?? "")
                    .font(.system(size: 13, weight: .medium))
                    .lineLimit(1).truncationMode(.middle).frame(height: 17)
                    .privacySensitive().padding(.top, 16)
                touchID.padding(.top, 48)
                credentialSlot.padding(.top, 8)
                errorLine
                Spacer(minLength: 0)
                Button("退出登录…") {
                    onCredentialActivity()
                    confirmingLogout = true
                }
                .buttonStyle(.link)
                .font(.system(size: 12)).foregroundStyle(.secondary)
                .disabled(isBusy)
                .padding(.bottom, 26)
            }
            .padding(.top, max(16, min(geometry.size.height * 0.295, geometry.size.height - 338)))
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        }
        .background {
            Color(nsColor: .windowBackgroundColor)
            if contrast != .increased {
                RadialGradient(colors: [Color.accentColor.opacity(0.13), .clear], center: .top,
                               startRadius: 0, endRadius: 490)
                    .accessibilityHidden(true)
            }
        }
        .modifier(MacTouchIDAvailability(isAvailable: $touchIDAvailable, enabled: biometricsEnabled))
        .onChange(of: touchIDAvailable, initial: true) { _, available in
            touchIDUnavailable = false
            if available { prepareTouchID() }
            else {
                if phase == .touchID {
                    verifying?.cancel()
                    phase = .idle
                    onVerificationChanged(false)
                }
                touchIDRequest?.cancel()
                touchIDRequest = nil
                readyRequest = nil
            }
        }
        .task { email = await auth.accountEmail() }
        .alert("退出登录？", isPresented: $confirmingLogout) {
            Button("取消", role: .cancel) {}
            Button("退出登录", role: .destructive, action: signOut)
        } message: { Text("下次访问保险库时需要重新登录。") }
        .onDisappear {
            verifying?.cancel()
            touchIDRequest?.cancel()
            password = ""
            onVerificationChanged(false)
        }
    }

    @ViewBuilder private var mark: some View {
        let icon = OpenVaultMark(size: 84)
            .overlay(alignment: .bottomTrailing) {
                MacUnlockBadge(opened: phase == .unlocked)
                    .offset(x: 4, y: 4)
            }
            .accessibilityHidden(true)
        if reduceMotion {
            icon
        } else {
            icon.keyframeAnimator(initialValue: 1.0, trigger: phase == .unlocked) { content, scale in
                content.scaleEffect(scale)
            } keyframes: { _ in
                KeyframeTrack {
                    SpringKeyframe(1.08, duration: 0.21, spring: .snappy)
                    SpringKeyframe(1.0, duration: 0.34, spring: .snappy)
                }
            }
        }
    }

    private var touchID: some View {
        ZStack {
            if let request = touchIDRequest, offersTouchID {
                if request.isEmbedded {
                    MacEmbeddedTouchID(request: request, controlSize: .large) { ready in
                        guard touchIDRequest === ready else { return }
                        readyRequest = ready
                        startTouchIDIfReady()
                    }
                    .id(ObjectIdentifier(request)).allowsHitTesting(false).accessibilityHidden(true)
                } else if phase == .touchID {
                    ProgressView().accessibilityHidden(true)
                } else if phase == .unlocked {
                    Image(systemName: "checkmark").font(.system(size: 27, weight: .semibold)).accessibilityHidden(true)
                }
                if phase != .unlocked {
                    Button(action: unlockWithTouchID) {
                        ZStack {
                            Color.clear
                            if phase == .idle || (!request.isEmbedded && phase == .retryTouchID) {
                                MacTouchIDGlyph(size: 52)
                            }
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .disabled(isBusy || (request.isEmbedded && readyRequest !== request))
                    .accessibilityLabel(text(phase == .retryTouchID ? "Try Again" : "Unlock with Touch ID"))
                    .accessibilityIdentifier("unlock.touch-id")
                }
            }
        }
        .frame(width: 56, height: 56)
    }

    private var credentialSlot: some View {
        MacCredentialSlot(password: passwordBinding, showsPassword: showsPassword, acceptsPassword: allowsPassword,
                          progress: phase == .unlocked ? .succeeded : isBusy ? .checking : .idle,
                          prompt: text("Master password"), submitLabel: text("Unlock"), status: text(status),
                          passwordAffordance: !offersTouchID && phase == .idle,
                          identifier: "unlock", errorCount: errorCount, onReveal: revealPassword,
                          onHide: hidePassword, onSubmit: unlockWithPassword)
            .font(.system(size: 15, weight: .medium))
    }

    private var status: String {
        switch phase {
        case .idle: offersTouchID ? "Unlock with Touch ID" : "Use Master Password"
        case .touchID, .deriving: "Unlocking…"
        case .retryTouchID: "Try Again"
        case .unlocked: "Unlocked"
        case .signingOut: "Signing out…"
        }
    }

    private var errorLine: some View {
        Group {
            if let failure {
                let message = switch failure {
                case .password: "The master password is incorrect."
                case .unlock: "OpenVault could not unlock the vault. Try again."
                case .signOut: "OpenVault could not remove the local session. Try again."
                }
                MacCredentialError(message: text(message), highContrast: contrast == .increased, identifier: "unlock.error")
            } else if timeoutSignOutFailed {
                Text("Automatic sign-out did not complete. The vault is locked. To retry, select Sign Out.", tableName: "MacSettings")
                    .foregroundStyle(.secondary)
            }
        }
        .font(.system(size: 12)).frame(height: 24)
    }

    private func revealPassword(_ first: String) -> Bool {
        guard allowsPassword, !showsPassword else { return false }
        onCredentialActivity()
        failure = nil
        password = first
        showsPassword = true
        return true
    }

    private func hidePassword() {
        guard allowsPassword, password.isEmpty else { return }
        failure = nil
        showsPassword = false
    }

    private func unlockWithPassword() {
        guard allowsPassword, showsPassword, !password.isEmpty else { return }
        onCredentialActivity()
        onVerificationChanged(true)
        failure = nil
        phase = .deriving
        let input = password
        verifying = Task { @MainActor in
            do {
                try Task.checkCancellation()
                if let authenticatePassword { try await authenticatePassword(input) }
                else { try await auth.unlockWithMasterPassword(input) }
                try Task.checkCancellation()
                await showSuccess()
            } catch {
                guard !Task.isCancelled else { return }
                phase = .idle
                if error as? RepositoryError == .authenticationFailed {
                    failure = .password
                    errorCount += 1
                    AccessibilityNotification.Announcement(text("The master password is incorrect.")).post()
                } else {
                    failure = .unlock
                }
                onVerificationChanged(false)
            }
        }
    }

    private func prepareTouchID() {
        readyRequest = nil
        touchIDUsed = false
        touchIDRequest = MacTouchIDRequest(embedded: !touchIDIncompatible)
    }

    private func unlockWithTouchID() {
        guard offersTouchID, allowsPassword, let request = touchIDRequest else { return }
        onCredentialActivity()
        onVerificationChanged(true)
        failure = nil
        phase = .touchID
        if touchIDUsed { request.cancel(); prepareTouchID() }
        startTouchIDIfReady()
    }

    private func startTouchIDIfReady() {
        guard phase == .touchID, !touchIDUsed, let request = touchIDRequest,
              !request.isEmbedded || readyRequest === request else { return }
        touchIDUsed = true
        verifying = Task { @MainActor in
            do { try await verifyTouchID(request) }
            catch { touchIDFailed(error) }
        }
    }

    private func verifyTouchID(_ request: MacTouchIDRequest) async throws {
        try Task.checkCancellation()
        let reason = text("Unlock OpenVault with Touch ID")
        do {
            try await authenticateTouchID(request, reason)
        } catch is MacTouchIDRequest.IncompatiblePresentation where request.isEmbedded {
            try Task.checkCancellation()
            request.cancel()
            touchIDIncompatible = true
            prepareTouchID()
            guard let ordinaryRequest = touchIDRequest else { throw KeychainError.unavailable }
            touchIDUsed = true
            try await authenticateTouchID(ordinaryRequest, reason)
        }
        try Task.checkCancellation()
        await showSuccess()
    }

    private func touchIDFailed(_ error: Error) {
        guard !Task.isCancelled else { return }
        switch error {
        case KeychainError.authenticationFailed:
            phase = .retryTouchID
            AccessibilityNotification.Announcement(text("Try Again")).post()
        case KeychainError.userCanceled, is CancellationError:
            phase = .idle
            touchIDRequest?.cancel()
            if offersTouchID { prepareTouchID() }
        case KeychainError.unavailable, KeychainError.passwordFallback, KeychainError.notFound:
            touchIDRequest?.cancel()
            touchIDRequest = nil
            touchIDUnavailable = true
            phase = .idle
        default:
            phase = .retryTouchID
        }
        onVerificationChanged(false)
    }

    private func showSuccess() async {
        phase = .unlocked
        password = ""
        do { try await Task.sleep(for: reduceMotion ? .milliseconds(200) : .milliseconds(700)) }
        catch { return }
        onUnlocked()
    }

    private func signOut() {
        guard !isBusy else { return }
        onCredentialActivity()
        password = ""
        phase = .signingOut
        verifying = Task { @MainActor in
            let signedOut = await auth.logout()
            guard !Task.isCancelled else { return }
            phase = .idle
            if signedOut { onLoggedOut() }
            else { failure = .signOut }
        }
    }

    private func text(_ key: String) -> String { MacLocalization.text(key, locale: locale) }
}

private struct MacUnlockBadge: View {
    let opened: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        ZStack {
            Circle().fill(Color(nsColor: .windowBackgroundColor))
                .overlay { Circle().strokeBorder(Color(nsColor: .separatorColor), lineWidth: 0.5) }
                .shadow(color: .black.opacity(0.12), radius: 10, y: 3)
            ZStack {
                Path { path in
                    path.move(to: CGPoint(x: 4.5, y: 8))
                    path.addLine(to: CGPoint(x: 4.5, y: 5))
                    path.addQuadCurve(to: CGPoint(x: 7.5, y: 1.5), control: CGPoint(x: 4.5, y: 1.5))
                    path.addQuadCurve(to: CGPoint(x: 10.5, y: 5), control: CGPoint(x: 10.5, y: 1.5))
                    path.addLine(to: CGPoint(x: 10.5, y: 8))
                }
                .stroke(style: StrokeStyle(lineWidth: 1.8, lineCap: .round))
                .rotationEffect(.degrees(opened && !reduceMotion ? 24 : 0), anchor: UnitPoint(x: 0.7, y: 0.53))
                .offset(y: opened && !reduceMotion ? -1.6 : 0)
                RoundedRectangle(cornerRadius: 2).frame(width: 11, height: 7).offset(y: 3)
            }
            .frame(width: 15, height: 15)
            .foregroundStyle(opened ? Color.accentColor : .primary)
        }
        .frame(width: 30, height: 30)
        .animation(reduceMotion ? .easeInOut(duration: 0.2) : .spring(duration: 0.45), value: opened)
    }
}

/// Refresh when a window or menu returns, not on each vault lock-state poll.
struct MacTouchIDAvailability: ViewModifier {
    @Binding var isAvailable: Bool
    var enabled = true
    @Environment(\.appearsActive) private var appearsActive
    @Environment(\.macTouchIDAvailabilityOverride) private var availabilityOverride

    func body(content: Content) -> some View {
        content
            .onAppear(perform: refresh)
            .onChange(of: enabled) { _, _ in refresh() }
            .onChange(of: appearsActive) { _, active in if active { refresh() } }
    }

    private func refresh() {
        guard enabled else { isAvailable = false; return }
        if let availabilityOverride { isAvailable = availabilityOverride; return }
        let context = LAContext()
        isAvailable = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
            && context.biometryType == .touchID
    }
}

extension EnvironmentValues {
    @Entry var macTouchIDAvailabilityOverride: Bool?
}
