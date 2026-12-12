import AppKit
import CoreGraphics
import Foundation
import SwiftUI

/// Appearance mode supported by the macOS offscreen renderer.
enum RenderAppearance: String, CaseIterable, Codable, Sendable {
    case light
    case dark
    case darkHighContrast = "dark-high-contrast"

    static let standardCases: [RenderAppearance] = [.light, .dark]

    var nsAppearanceName: NSAppearance.Name {
        switch self {
        case .light:
            return .aqua
        case .dark:
            return .darkAqua
        case .darkHighContrast:
            return .accessibilityHighContrastDarkAqua
        }
    }

    var colorScheme: ColorScheme {
        switch self {
        case .light:
            return .light
        case .dark, .darkHighContrast:
            return .dark
        }
    }
}

/// Captured image metrics recorded in the manifest and verified by the harness.
struct CapturedBoardMetrics: Codable, Sendable {
    let board: String
    let appearance: RenderAppearance
    let requestedWidth: Int
    let requestedHeight: Int
    let pixelWidth: Int
    let pixelHeight: Int
    let byteSize: Int
    let luminanceMean: Double
    let luminanceVariance: Double
    let nonTransparentRatio: Double
    let relativePath: String
}

/// Validation or rendering failure thrown by `OffscreenRenderer`.
enum OffscreenRenderError: Error, CustomStringConvertible, Sendable {
    case invalidAppearance(String)
    case bitmapAllocationFailed(board: String)
    case pngEncodingFailed(board: String)
    case emptyPNG(board: String)
    case invalidDimensions(board: String, expected: CGSize, actualWidth: Int, actualHeight: Int)
    case blankCapture(board: String, appearance: RenderAppearance, variance: Double, nonTransparentRatio: Double)

    var description: String {
        switch self {
        case .invalidAppearance(let name):
            return "Unable to construct NSAppearance(\(name))."
        case .bitmapAllocationFailed(let board):
            return "Failed to allocate offscreen bitmap for board '\(board)'."
        case .pngEncodingFailed(let board):
            return "Failed to encode PNG data for board '\(board)'."
        case .emptyPNG(let board):
            return "Encoded PNG for board '\(board)' is empty."
        case .invalidDimensions(let board, let expected, let actualWidth, let actualHeight):
            return "Board '\(board)' pixel size \(actualWidth)x\(actualHeight) is smaller than expected \(Int(expected.width))x\(Int(expected.height))."
        case .blankCapture(let board, let appearance, let variance, let nonTransparentRatio):
            return String(
                format: "Board '%@' (%@) appears blank or uniform (variance=%.3f, opaque=%.3f).",
                board,
                appearance.rawValue,
                variance,
                nonTransparentRatio
            )
        }
    }
}

/// Offscreen SwiftUI-to-PNG renderer that requires zero Screen Recording permission
/// and never steals desktop focus or appears in the Dock.
@MainActor
final class OffscreenRenderer {
    private let scaleFactor: Int
    private let settleDelay: Duration

    init(scaleFactor: Int = 2, settleDelay: Duration = .milliseconds(250)) {
        self.scaleFactor = max(1, scaleFactor)
        self.settleDelay = settleDelay
    }

    /// Configures `NSApplication.shared` for invisible, non-focus-stealing offscreen execution.
    static func configureHeadlessApplication() {
        NSApplication.shared.setActivationPolicy(.prohibited)
    }

    /// Renders `view` at exact point `size` in `appearance`, writes the PNG to `outputURL`,
    /// validates dimensions and pixel variance, and returns its recorded metrics.
    func capture<Content: View>(
        board: String,
        size: CGSize,
        appearance: RenderAppearance,
        outputURL: URL,
        relativePath: String,
        @ViewBuilder view: () -> Content
    ) async throws -> CapturedBoardMetrics {
        guard let nsAppearance = NSAppearance(named: appearance.nsAppearanceName) else {
            throw OffscreenRenderError.invalidAppearance(appearance.nsAppearanceName.rawValue)
        }

        let rect = NSRect(origin: .zero, size: size)
        let offscreenOrigin = NSPoint(x: -16_000, y: -16_000)

        let window = NSWindow(
            contentRect: NSRect(origin: offscreenOrigin, size: size),
            styleMask: [.borderless],
            backing: .buffered,
            defer: false
        )
        window.isReleasedWhenClosed = false
        window.hasShadow = false
        window.isOpaque = true
        window.alphaValue = 1.0
        window.collectionBehavior = [.transient, .ignoresCycle]
        window.appearance = nsAppearance
        window.backgroundColor = .windowBackgroundColor

        let rootView = ZStack {
            Color(nsColor: .windowBackgroundColor)
                .ignoresSafeArea()
            view()
                .frame(width: size.width, height: size.height)
        }
        .frame(width: size.width, height: size.height)
        .environment(\.colorScheme, appearance.colorScheme)

        let hostingView = NSHostingView(rootView: rootView)
        hostingView.frame = rect
        hostingView.appearance = nsAppearance
        hostingView.wantsLayer = true
        window.contentView = hostingView
        window.setContentSize(size)
        window.setFrameOrigin(offscreenOrigin)

        defer {
            window.orderOut(nil)
            window.contentView = nil
            window.close()
        }

        // Order behind all windows off-screen so WindowServer & SwiftUI commit layout
        // without activating the process or stealing keyboard/mouse focus.
        window.orderBack(nil)
        window.layoutIfNeeded()
        hostingView.layoutSubtreeIfNeeded()
        window.displayIfNeeded()

        // Allow SwiftUI async tasks, NavigationSplitView column sizing, and List rows to settle.
        try await Task.sleep(for: settleDelay)
        window.layoutIfNeeded()
        hostingView.layoutSubtreeIfNeeded()
        window.displayIfNeeded()

        // Second short tick after layout pass for deferred SwiftUI geometry/list updates.
        try await Task.sleep(for: .milliseconds(80))
        window.layoutIfNeeded()
        hostingView.layoutSubtreeIfNeeded()
        window.displayIfNeeded()

        let pixelWidth = Int(size.width) * scaleFactor
        let pixelHeight = Int(size.height) * scaleFactor

        guard let bitmapRep = NSBitmapImageRep(
            bitmapDataPlanes: nil,
            pixelsWide: pixelWidth,
            pixelsHigh: pixelHeight,
            bitsPerSample: 8,
            samplesPerPixel: 4,
            hasAlpha: true,
            isPlanar: false,
            colorSpaceName: .deviceRGB,
            bytesPerRow: 0,
            bitsPerPixel: 0
        ) else {
            throw OffscreenRenderError.bitmapAllocationFailed(board: board)
        }
        bitmapRep.size = size

        nsAppearance.performAsCurrentDrawingAppearance {
            hostingView.cacheDisplay(in: hostingView.bounds, to: bitmapRep)
        }

        guard let pngData = bitmapRep.representation(using: .png, properties: [:]) else {
            throw OffscreenRenderError.pngEncodingFailed(board: board)
        }
        guard !pngData.isEmpty else {
            throw OffscreenRenderError.emptyPNG(board: board)
        }

        let stats = try analyzeAndValidate(
            pngData: pngData,
            board: board,
            expectedSize: size,
            appearance: appearance
        )

        let parentDir = outputURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parentDir, withIntermediateDirectories: true)
        try pngData.write(to: outputURL, options: .atomic)

        return CapturedBoardMetrics(
            board: board,
            appearance: appearance,
            requestedWidth: Int(size.width),
            requestedHeight: Int(size.height),
            pixelWidth: stats.width,
            pixelHeight: stats.height,
            byteSize: pngData.count,
            luminanceMean: stats.luminanceMean,
            luminanceVariance: stats.luminanceVariance,
            nonTransparentRatio: stats.nonTransparentRatio,
            relativePath: relativePath
        )
    }

    // MARK: - PNG Verification

    private struct PixelStats {
        let width: Int
        let height: Int
        let luminanceMean: Double
        let luminanceVariance: Double
        let nonTransparentRatio: Double
    }

    private func analyzeAndValidate(
        pngData: Data,
        board: String,
        expectedSize: CGSize,
        appearance: RenderAppearance
    ) throws -> PixelStats {
        guard let provider = CGDataProvider(data: pngData as CFData),
              let cgImage = CGImage(
                  pngDataProviderSource: provider,
                  decode: nil,
                  shouldInterpolate: false,
                  intent: .defaultIntent
              ) else {
            throw OffscreenRenderError.pngEncodingFailed(board: board)
        }

        let width = cgImage.width
        let height = cgImage.height
        guard width >= Int(expectedSize.width), height >= Int(expectedSize.height) else {
            throw OffscreenRenderError.invalidDimensions(
                board: board,
                expected: expectedSize,
                actualWidth: width,
                actualHeight: height
            )
        }

        let bytesPerRow = width * 4
        var rgba = [UInt8](repeating: 0, count: bytesPerRow * height)
        let colorSpace = CGColorSpaceCreateDeviceRGB()
        let bitmapInfo = CGBitmapInfo.byteOrder32Big.rawValue | CGImageAlphaInfo.premultipliedLast.rawValue

        guard let context = CGContext(
            data: &rgba,
            width: width,
            height: height,
            bitsPerComponent: 8,
            bytesPerRow: bytesPerRow,
            space: colorSpace,
            bitmapInfo: bitmapInfo
        ) else {
            throw OffscreenRenderError.bitmapAllocationFailed(board: board)
        }

        context.draw(cgImage, in: CGRect(x: 0, y: 0, width: width, height: height))

        // Sample every 2nd pixel in each axis for fast, thorough luminance & alpha statistics.
        let strideStep = max(1, scaleFactor)
        var sampleCount: Int = 0
        var nonTransparentCount: Int = 0
        var sumLum: Double = 0
        var sumSqLum: Double = 0

        var y = 0
        while y < height {
            let rowOffset = y * bytesPerRow
            var x = 0
            while x < width {
                let offset = rowOffset + x * 4
                let r = Double(rgba[offset])
                let g = Double(rgba[offset + 1])
                let b = Double(rgba[offset + 2])
                let a = rgba[offset + 3]

                sampleCount += 1
                if a > 16 {
                    nonTransparentCount += 1
                }

                let lum = 0.2126 * r + 0.7152 * g + 0.0722 * b
                sumLum += lum
                sumSqLum += lum * lum
                x += strideStep
            }
            y += strideStep
        }

        let countDouble = Double(max(sampleCount, 1))
        let mean = sumLum / countDouble
        let variance = max(0, (sumSqLum / countDouble) - (mean * mean))
        let nonTransparentRatio = Double(nonTransparentCount) / countDouble

        // Reject all-white, all-black, all-transparent, or completely flat failed renders.
        guard nonTransparentRatio >= 0.5, variance >= 1.0 else {
            throw OffscreenRenderError.blankCapture(
                board: board,
                appearance: appearance,
                variance: variance,
                nonTransparentRatio: nonTransparentRatio
            )
        }

        return PixelStats(
            width: width,
            height: height,
            luminanceMean: mean,
            luminanceVariance: variance,
            nonTransparentRatio: nonTransparentRatio
        )
    }
}
