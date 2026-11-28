import AppKit
import SwiftUI

struct MacSSHApprovalPanelView: View {
    static let size = CGSize(width: 400, height: 428)
    private static let inset: CGFloat = 20
    private static let rowInset: CGFloat = 18
    private static let cardFontSize: CGFloat = 15
    let model: MacSSHApprovalPanelModel
    var reduceMotionOverride: Bool? = nil
    var increasedContrastOverride: Bool? = nil
    @Environment(\.locale) private var locale
    @Environment(\.accessibilityReduceMotion) private var systemReduceMotion
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.colorScheme) private var colorScheme

    private var reduceMotion: Bool { reduceMotionOverride ?? systemReduceMotion }
    private var highContrast: Bool { increasedContrastOverride ?? (contrast == .increased) }
    private var opaque: Bool { highContrast || reduceTransparency }
    private var secondaryInk: Color {
        if highContrast { return .primary }
        // Keep secondary copy legible against either extreme of the glass backdrop.
        return colorScheme == .dark ? Color(white: 0.8) : Color(white: 0.28)
    }
    private var request: MacSSHAgentApproval { model.approval }
    private var appName: String { request.peer.appName ?? text("Unknown App") }
    private var command: String { request.peer.commandName ?? text("SSH Client") }

    var body: some View {
        surface
            .frame(width: Self.size.width, height: Self.size.height)
            .scaleEffect(model.isDismissing && !reduceMotion ? 0.96 : 1)
            .opacity(model.isDismissing ? 0 : 1)
            .animation(.easeOut(duration: reduceMotion ? 0.2 : 0.27), value: model.isDismissing)
            .allowsHitTesting(!model.isDismissing)
            .accessibilityHidden(model.isDismissing)
    }

    @ViewBuilder private var surface: some View {
        let shape = RoundedRectangle(cornerRadius: 30)
        if opaque {
            form.background(Color(nsColor: .windowBackgroundColor), in: shape)
                .overlay { shape.strokeBorder(Color(nsColor: .separatorColor)).allowsHitTesting(false) }
        } else {
            form.glassEffect(.regular, in: shape)
        }
    }

    private var form: some View {
        VStack(spacing: 0) {
            header.padding(.bottom, 16)
            details
            touchID.padding(.top, 20)
            credentialSlot
            Spacer(minLength: 0)
        }
        .padding(.horizontal, Self.inset).padding(.top, 20).padding(.bottom, 18)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var header: some View {
        HStack {
            Text("OpenVault").font(.system(size: 20, weight: .bold)).accessibilityAddTraits(.isHeader)
            Spacer(minLength: 0)
            Group {
                if opaque { cancelButton.buttonStyle(.bordered) }
                else { cancelButton.buttonStyle(.glass) }
            }
            .buttonBorderShape(.capsule)
            .disabled(model.isAuthorized)
        }
        .frame(height: 30)
    }

    private var cancelButton: some View {
        Button(action: model.deny) {
            Text(verbatim: text("Cancel"))
                .font(.system(size: 15, weight: .semibold))
                .padding(.horizontal, 4)
        }
        .accessibilityIdentifier("ssh-agent.cancel")
    }

    private var subtitle: String {
        if let host = request.destination.hostName {
            return macSSHAgentText("%@ is connecting to %@", command, host, locale: locale)
        }
        return macSSHAgentText("%@ is requesting a signature", command, locale: locale)
    }

    private var details: some View {
        let shape = RoundedRectangle(cornerRadius: 22)
        return VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 12) {
                requesterIcon
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: appName).lineLimit(1)
                    Text(verbatim: subtitle).lineLimit(1).truncationMode(.middle).help(subtitle)
                        .foregroundStyle(secondaryInk)
                        .accessibilityIdentifier("ssh-agent.requester")
                    Text(verbatim: text("Requests to use an SSH key")).foregroundStyle(secondaryInk).lineLimit(1)
                }
            }
            .padding(.horizontal, Self.rowInset).padding(.vertical, 16)
            divider
            VStack(alignment: .leading, spacing: 3) {
                Text(verbatim: "\(request.keyName) · \(request.keyAlgorithm)").bold().lineLimit(1)
                Text(verbatim: Self.wrapFingerprint(request.fingerprint))
                    .font(.system(size: Self.cardFontSize, design: .monospaced))
                    .foregroundStyle(secondaryInk)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityLabel(Text(verbatim: request.fingerprint))
                    .accessibilityIdentifier("ssh-agent.fingerprint")
            }
            .padding(.horizontal, Self.rowInset).padding(.vertical, 16)
            divider
            durationPicker.padding(.horizontal, Self.rowInset).padding(.vertical, 14)
        }
        .font(.system(size: Self.cardFontSize))
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(cardBackground, in: shape)
        .overlay {
            if opaque { shape.strokeBorder(Color(nsColor: .separatorColor)).allowsHitTesting(false) }
        }
        .privacySensitive()
    }

    static func wrapFingerprint(_ value: String) -> String {
        let width = size.width - 2 * (inset + rowInset) - 2
        let attributes: [NSAttributedString.Key: Any] = [.font: NSFont.monospacedSystemFont(ofSize: cardFontSize, weight: .regular)]
        var lines: [String] = []
        var line = ""
        for character in value {
            let next = line + String(character)
            if !line.isEmpty, (next as NSString).size(withAttributes: attributes).width > width {
                lines.append(line)
                line = String(character)
            } else {
                line = next
            }
        }
        lines.append(line)
        return lines.joined(separator: "\n")
    }

    private var cardBackground: Color {
        if opaque { return Color(nsColor: .controlBackgroundColor) }
        return colorScheme == .dark ? .black.opacity(0.5) : .white.opacity(0.72)
    }

    private var requesterIcon: some View {
        Group {
            if let pid = request.peer.appPID, let icon = NSRunningApplication(processIdentifier: pid)?.icon {
                Image(nsImage: icon).resizable().scaledToFit()
            } else {
                Image(systemName: "terminal.fill").font(.system(size: 24))
                    .foregroundStyle(secondaryInk)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(Color(nsColor: .quaternaryLabelColor))
            }
        }
        .frame(width: 44, height: 44)
        .clipShape(.rect(cornerRadius: 10))
        .accessibilityHidden(true)
    }

    private var divider: some View {
        Color(nsColor: .separatorColor).frame(height: 0.5)
            .padding(.horizontal, Self.rowInset)
            .accessibilityHidden(true)
    }

    private var durationPicker: some View {
        let scope = switch request.destination {
        case .local: text("Local apps can reuse approval for this key without a verified host binding.")
        case .host: text("Local apps can reuse approval for this key and the same verified host key.")
        }
        return HStack(spacing: 8) {
            Text(verbatim: text("Approval Duration"))
            Spacer(minLength: 0)
            Menu {
                Picker(text("Approval Duration"), selection: Bindable(model).duration) {
                    ForEach(MacSSHApprovalDuration.allCases, id: \.self) { duration in
                        Text(verbatim: text(duration.label)).tag(duration)
                    }
                }
            } label: {
                Text(verbatim: text(model.duration.label)).foregroundStyle(secondaryInk)
            }
            .fixedSize()
            .menuStyle(.borderlessButton)
            .disabled(model.isAuthorized)
            .help(scope).accessibilityHint(scope)
            .accessibilityLabel(text("Approval Duration"))
            .accessibilityValue(text(model.duration.label))
            .accessibilityIdentifier("ssh-agent.duration")
        }
    }

    private var touchID: some View {
        ZStack {
            if let request = model.touchIDRequest, request.isEmbedded {
                MacEmbeddedTouchID(request: request, controlSize: .regular, onReady: model.touchIDViewDidAttach)
                    .id(ObjectIdentifier(request)).allowsHitTesting(false).accessibilityHidden(true)
            } else if model.phase == .approved {
                Image(systemName: "checkmark.circle.fill").font(.system(size: 32)).foregroundStyle(Color.accentColor)
                    .accessibilityHidden(true)
            } else if model.phase == .touchID {
                ProgressView().accessibilityHidden(true)
            }
            if model.phase == .retryTouchID {
                Button(action: model.retryTouchID) {
                    if model.touchIDRequest == nil { Image(systemName: "touchid").font(.system(size: 32)).foregroundStyle(.pink) }
                    else { Color.clear.contentShape(Rectangle()) }
                }
                .buttonStyle(.plain)
                .accessibilityLabel(text("Try Again"))
                .accessibilityIdentifier("ssh-agent.touch-id")
            }
        }
        .frame(width: 40, height: 40)
    }

    private var credentialSlot: some View {
        MacCredentialSlot(password: Bindable(model).password, showsPassword: model.showsPassword,
                          acceptsPassword: model.canEnterPassword,
                          progress: model.phase == .checkingPassword || model.phase == .authorizing ? .checking : .idle,
                          prompt: text(request.locked ? "Master Password" : "Mac Login Password"),
                          submitLabel: text(request.locked ? "Unlock and Approve" : "Approve"),
                          status: text(status), passwordAffordance: model.phase == .needsPassword,
                          height: 36, reduceMotionOverride: reduceMotion, identifier: "ssh-agent", errorCount: model.errorCount,
                          onReveal: model.revealPassword, onHide: model.hidePassword, onSubmit: model.submitPassword)
            .font(.system(size: 15, weight: .medium))
            .overlay(alignment: .bottom) {
                if model.passwordRejected {
                    MacCredentialError(message: text(model.passwordFailureMessage), highContrast: highContrast,
                                       identifier: "ssh-agent.password-error")
                        .frame(height: 24).offset(y: 24)
                }
            }
    }

    private var status: String {
        switch model.phase {
        case .waiting: request.locked ? "Unlock and Approve with Touch ID" : "Approve with Touch ID"
        case .touchID, .checkingPassword, .authorizing: "Verifying…"
        case .retryTouchID: "Try Again"
        case .needsPassword: request.locked ? "Use Master Password" : "Use Mac Login Password"
        case .approved: "Approved"
        }
    }

    private func text(_ key: String) -> String { macSSHAgentText(key, locale: locale) }
}
