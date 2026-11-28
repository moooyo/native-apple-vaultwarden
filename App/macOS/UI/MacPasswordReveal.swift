import SwiftUI
import DesignSystem

struct MacPasswordPresence: Equatable {
    var hovered = false
    var focused = false

    var isEngaged: Bool { hovered || focused }
}

struct MacPasswordAnchor {
    let value: Anchor<CGRect>
    let isFocused: Bool
}

struct MacPasswordAnchorKey: PreferenceKey {
    static var defaultValue: MacPasswordAnchor? { nil }

    static func reduce(value: inout MacPasswordAnchor?, nextValue: () -> MacPasswordAnchor?) {
        if let next = nextValue() { value = next }
    }
}

struct MacPasswordValue: View {
    let password: String
    let presence: MacPasswordPresence
    var reduceMotionOverride: Bool? = nil
    @State private var overflows = false
    @State private var hoverRevealed = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var colorScheme

    static let hoverDelay: Duration = .milliseconds(450)
    static let fadeWidth: CGFloat = 40

    var body: some View {
        let wantsHoverReveal = overflows && presence.hovered
        let showsLargeType = overflows && (presence.focused || (presence.hovered && hoverRevealed))
        Group {
            if presence.isEngaged {
                let text = styledText
                // The first variant's ideal width is the untruncated, styled text's actual width.
                // The fallback keeps that same text on one line and lets the container clip it.
                ViewThatFits(in: .horizontal) {
                    text.fixedSize()
                        .onAppear { overflows = false }
                    GeometryReader { geometry in
                        Color.clear.overlay(alignment: .leading) { text.fixedSize() }
                            .clipped()
                            .mask(alignment: .trailing) {
                                HStack(spacing: 0) {
                                    Rectangle().fill(.black)
                                    LinearGradient(colors: [.black, .clear], startPoint: .leading, endPoint: .trailing)
                                        .frame(width: min(Self.fadeWidth, geometry.size.width))
                                }
                            }
                    }
                    .onAppear { overflows = true }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .modifier(MacPasswordEntrance(reduceMotion: reduceMotionOverride ?? reduceMotion, largeType: false))
                .transition(.identity)
            } else {
                Text(verbatim: "••••••••••••")
                    .fixedSize()
                    .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)
                    .clipped()
                    .onAppear { overflows = false }
                    .transition(.identity)
            }
        }
        .font(.system(size: 13, design: .monospaced))
        .lineLimit(1)
        .frame(height: 20)
        .accessibilityHidden(true)
        .privacySensitive()
        .anchorPreference(key: MacPasswordAnchorKey.self, value: .bounds) {
            showsLargeType ? MacPasswordAnchor(value: $0, isFocused: presence.focused) : nil
        }
        .task(id: wantsHoverReveal) { [reveal = $hoverRevealed] in
            reveal.wrappedValue = false
            guard wantsHoverReveal else { return }
            // The cancellable delay captures only the reveal binding, not the password.
            do { try await Task.sleep(for: Self.hoverDelay) } catch { return }
            guard !Task.isCancelled else { return }
            reveal.wrappedValue = true
        }
    }

    private var styledText: Text {
        var attributed = AttributedString()
        for character in password {
            var run = AttributedString(MacPasswordGlyph.display(character))
            run.foregroundColor = MacPasswordGlyph.color(character, in: colorScheme)
            attributed.append(run)
        }
        return Text(attributed)
    }
}

struct MacPasswordLargeType: View {
    let password: String
    let anchor: MacPasswordAnchor?
    let isAllowed: Bool
    var reduceMotionOverride: Bool? = nil
    @Environment(\.appearsActive) private var active
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast

    private static let characterWidth: CGFloat = 22
    private static let characterSpacing: CGFloat = 2
    private static let groupWidth = 4 * characterWidth + 3 * characterSpacing
    private static let groupSpacing: CGFloat = 12
    private static let rowHeight: CGFloat = 40
    private static let rowSpacing: CGFloat = 8
    private static let horizontalPadding: CGFloat = 14
    private static let verticalPadding: CGFloat = 12
    private static let viewportMargin: CGFloat = 8

    var body: some View {
        GeometryReader { geometry in
            if active, isAllowed, let anchor {
                let viewport = CGRect(origin: .zero, size: geometry.size)
                let value = geometry[anchor.value]
                let rowTop = value.midY - MacDetailCopyRowMetrics.height / 2
                let rowBottom = value.midY + MacDetailCopyRowMetrics.height / 2
                if rowTop >= viewport.minY, rowBottom <= viewport.maxY {
                    let side = min(value.minX, viewport.maxX - Self.groupWidth - 2 * Self.horizontalPadding - Self.viewportMargin)
                    let x = max(viewport.minX + Self.viewportMargin, side)
                    let width = viewport.maxX - x - Self.viewportMargin
                    let below = rowBottom + 4
                    let above = rowTop - 4
                    let usesBottomEdge = viewport.maxY - below >= 2 * Self.verticalPadding + Self.rowHeight
                        || viewport.maxY - below >= above
                    let height = (usesBottomEdge ? viewport.maxY - below : above) - Self.viewportMargin
                    if width >= Self.groupWidth + 2 * Self.horizontalPadding, height > 2 * Self.verticalPadding {
                        panel(width: width, height: height, focused: anchor.isFocused,
                              at: CGPoint(x: x, y: usesBottomEdge ? below : above), below: usesBottomEdge)
                            .transition(.identity)
                    }
                }
            }
        }
    }

    private func panel(width: CGFloat, height: CGFloat, focused: Bool, at origin: CGPoint, below: Bool) -> some View {
        let characters = Array(password)
        let groups = (characters.count + 3) / 4
        let columns = min(groups, 4, max(1, Int((width - 2 * Self.horizontalPadding + Self.groupSpacing) / (Self.groupWidth + Self.groupSpacing))))
        let rows = columns > 0 ? (groups + columns - 1) / columns : 0
        let panelWidth = CGFloat(columns) * (Self.groupWidth + Self.groupSpacing) - Self.groupSpacing + 2 * Self.horizontalPadding
        let panelHeight = CGFloat(rows) * (Self.rowHeight + Self.rowSpacing) - Self.rowSpacing + 2 * Self.verticalPadding
        let shape = RoundedRectangle(cornerRadius: 14)
        return ScrollView {
            LazyVGrid(columns: Array(repeating: GridItem(.fixed(Self.groupWidth), spacing: Self.groupSpacing, alignment: .leading), count: columns),
                      alignment: .leading, spacing: Self.rowSpacing) {
                ForEach(0..<groups, id: \.self) { group in
                    HStack(spacing: Self.characterSpacing) {
                        ForEach((group * 4)..<min(characters.count, group * 4 + 4), id: \.self) { index in
                            VStack(spacing: 2) {
                                let character = characters[index]
                                Text(verbatim: MacPasswordGlyph.display(character, markingSpaces: true))
                                    .font(.system(size: 20, weight: .semibold, design: .monospaced))
                                    .foregroundStyle(MacPasswordGlyph.color(character, in: colorScheme))
                                    .lineLimit(1).minimumScaleFactor(0.7)
                                Text(index + 1, format: .number.grouping(.never))
                                    .font(.system(size: 10).monospacedDigit())
                                    .lineLimit(1).minimumScaleFactor(0.6)
                                    .foregroundStyle(.secondary)
                            }
                            .frame(width: Self.characterWidth, height: Self.rowHeight)
                        }
                    }
                    .frame(width: Self.groupWidth, alignment: .leading)
                }
            }
            .padding(.horizontal, Self.horizontalPadding)
            .padding(.vertical, Self.verticalPadding)
        }
        .scrollBounceBehavior(.basedOnSize)
        .scrollIndicators(panelHeight > height && focused ? .visible : .hidden)
        .focusable(false)
        .frame(width: panelWidth, height: min(height, panelHeight))
        .environment(\.layoutDirection, .leftToRight)
        .background {
            if contrast == .increased || reduceTransparency {
                shape.fill(Palette.contentBackground)
            } else {
                shape.fill(.regularMaterial)
            }
        }
        .clipShape(shape)
        .overlay { shape.strokeBorder(Palette.separator, lineWidth: contrast == .increased ? 1 : 0.5) }
        .shadow(color: .black.opacity(0.18), radius: 14, y: 6)
        .allowsHitTesting(focused && panelHeight > height)
        .accessibilityElement(children: .ignore)
        .accessibilityAddTraits(.isStaticText)
        .accessibilityLabel("Password in large type")
        .accessibilityIdentifier("mac.detail.password-large-type")
        .privacySensitive()
        .modifier(MacPasswordEntrance(reduceMotion: reduceMotionOverride ?? reduceMotion, largeType: true))
        .offset(x: origin.x, y: below ? origin.y : origin.y - min(height, panelHeight))
    }
}

// Reveal-only animations are scoped to their visual modifiers. Moving away never leaves plaintext fading out.
private struct MacPasswordEntrance: ViewModifier {
    let reduceMotion: Bool
    let largeType: Bool
    @State private var entered = false

    func body(content: Content) -> some View {
        content
            .animation(reduceMotion ? .easeOut(duration: 0.2) : .smooth(duration: largeType ? 0.26 : 0.18)) { view in
                view.opacity(entered ? 1 : 0)
                    .scaleEffect(largeType && !reduceMotion && !entered ? 0.94 : 1, anchor: .topLeading)
                    .offset(y: largeType && !reduceMotion && !entered ? -6 : 0)
            }
            .onAppear { entered = true }
    }
}

private enum MacPasswordGlyph {
    static func display(_ character: Character, markingSpaces: Bool = false) -> String {
        if character.isNewline { return "↵" }
        if character == "\t" { return "⇥" }
        if markingSpaces && character == " " { return "␣" }
        return String(character)
    }

    static func color(_ character: Character, in scheme: ColorScheme) -> Color {
        if character.isNumber {
            return scheme == .dark ? Color(red: 0.73, green: 0.74, blue: 1) : Color(red: 0.25, green: 0.26, blue: 0.64)
        }
        if !character.isLetter && !character.isWhitespace {
            return scheme == .dark ? Color(red: 1, green: 0.65, blue: 0.81) : Color(red: 0.62, green: 0.16, blue: 0.4)
        }
        return .primary
    }
}
