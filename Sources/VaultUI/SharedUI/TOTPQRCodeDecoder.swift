import CoreGraphics
import CoreImage
import Foundation
import ImageIO
import SwiftUI
import VaultBase
#if os(iOS)
import UIKit
import VisionKit
#endif

/// Errors produced when decoding or validating a TOTP QR code from a camera frame or image.
public enum TOTPQRCodeError: Error, Equatable, Sendable, LocalizedError {
    case imageTooLarge
    case invalidImage
    case noQRCodeFound
    case unsupportedQRPayload
    case invalidTOTPURI(String)

    public var errorDescription: String? {
        switch self {
        case .imageTooLarge:
            return "The selected image exceeds the 16 MiB size limit."
        case .invalidImage:
            return "Unable to read the selected image."
        case .noQRCodeFound:
            return "No QR code was found in the image."
        case .unsupportedQRPayload:
            return "The QR code does not contain an otpauth:// or steam:// authenticator key."
        case .invalidTOTPURI(let detail):
            return "Invalid authenticator QR code: \(detail)"
        }
    }
}

private final class SharedQRDetector: @unchecked Sendable {
    static let shared = SharedQRDetector()

    private let lock = NSLock()
    private let context: CIContext
    private let detector: CIDetector?

    private init() {
        let context = CIContext(options: [.cacheIntermediates: false])
        self.context = context
        self.detector = CIDetector(
            ofType: CIDetectorTypeQRCode,
            context: context,
            options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]
        )
    }

    func messageStrings(in ciImage: CIImage) -> [String]? {
        lock.lock()
        defer { lock.unlock() }
        guard let detector else { return nil }
        return detector.features(in: ciImage)
            .compactMap { $0 as? CIQRCodeFeature }
            .compactMap(\.messageString)
    }
}

/// Pure-local QR code decoder and strict `otpauth://` / `steam://` validator.
///
/// Decodes images with a bounded maximum pixel dimension (`maxPixelDimension`) so malformed
/// or oversized screenshots cannot trigger decompression bombs, and rejects any QR payload
/// that does not use an authenticated OTP URI scheme (`otpauth://` or `steam://`).
public enum TOTPQRCodeDecoder: Sendable {
    public static let maximumImageBytes: Int = 16 * 1024 * 1024
    public static let maximumPixelDimension: Int = 4096
    public static let maximumSourceDimension: Int = 16_384
    public static let maximumSourcePixels: Int64 = 64_000_000
    public static let maximumPayloadCharacters: Int = 2048

    /// Validates any user-entered or scanned TOTP seed (raw Base32 secret, `otpauth://` URI,
    /// or `steam://` URI) via `TOTP.parse(_:)`.
    ///
    /// Serves as the single TOTP parsing/validation seam inside `VaultUI`.
    public static func validateSeed(_ raw: String) throws -> TOTPConfiguration {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count <= maximumPayloadCharacters else {
            throw TOTPQRCodeError.invalidTOTPURI("Authenticator key is empty or too long.")
        }
        return try TOTP.parse(trimmed)
    }

    /// Validates a raw scanned QR payload string, requiring an `otpauth://` or `steam://` URI
    /// that parses cleanly via `TOTP.parse(_:)`.
    public static func validateScannedPayload(
        _ raw: String
    ) throws -> (uri: String, configuration: TOTPConfiguration) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count <= maximumPayloadCharacters else {
            throw TOTPQRCodeError.unsupportedQRPayload
        }

        let lower = trimmed.lowercased()
        guard lower.hasPrefix("otpauth://") || lower.hasPrefix("steam://") else {
            throw TOTPQRCodeError.unsupportedQRPayload
        }

        do {
            var configuration = try validateSeed(trimmed)
            configuration.eraseSecret()
            return (uri: trimmed, configuration: configuration)
        } catch {
            throw TOTPQRCodeError.invalidTOTPURI(error.localizedDescription)
        }
    }

    /// Detects QR code(s) in `imageData` (PNG, JPEG, TIFF, HEIC, etc.) and returns the first
    /// validated `otpauth://` or `steam://` URI string.
    public static func decodeOTPURI(from imageData: Data) throws -> String {
        guard !imageData.isEmpty else {
            throw TOTPQRCodeError.invalidImage
        }
        guard imageData.count <= maximumImageBytes else {
            throw TOTPQRCodeError.imageTooLarge
        }

        let sourceOptions: [CFString: Any] = [kCGImageSourceShouldCache: false]
        guard let source = CGImageSourceCreateWithData(imageData as CFData, sourceOptions as CFDictionary),
              CGImageSourceGetCount(source) > 0 else {
            throw TOTPQRCodeError.invalidImage
        }

        // Enforce strict pre-decode dimension and total-pixel ceilings to block PNG/TIFF/HEIF
        // decompression bombs before ImageIO allocates any full raster buffer.
        guard let properties = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
              let width = (properties[kCGImagePropertyPixelWidth] as? NSNumber)?.intValue,
              let height = (properties[kCGImagePropertyPixelHeight] as? NSNumber)?.intValue,
              width > 0, height > 0 else {
            throw TOTPQRCodeError.invalidImage
        }
        guard width <= maximumSourceDimension,
              height <= maximumSourceDimension,
              Int64(width) * Int64(height) <= maximumSourcePixels else {
            throw TOTPQRCodeError.imageTooLarge
        }

        let targetMaxPixel = min(max(width, height), maximumPixelDimension)
        let thumbnailOptions: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceThumbnailMaxPixelSize: targetMaxPixel,
            kCGImageSourceShouldCacheImmediately: true,
        ]
        guard let cgImage = CGImageSourceCreateThumbnailAtIndex(source, 0, thumbnailOptions as CFDictionary) else {
            throw TOTPQRCodeError.invalidImage
        }

        return try decodeOTPURI(from: cgImage)
    }

    /// Detects QR code(s) in `cgImage` and returns the first validated `otpauth://` or `steam://` URI.
    public static func decodeOTPURI(from cgImage: CGImage) throws -> String {
        let width = cgImage.width
        let height = cgImage.height
        guard width > 0, height > 0 else {
            throw TOTPQRCodeError.invalidImage
        }
        guard width <= maximumSourceDimension,
              height <= maximumSourceDimension,
              Int64(width) * Int64(height) <= maximumSourcePixels else {
            throw TOTPQRCodeError.imageTooLarge
        }

        let ciImage = CIImage(cgImage: cgImage)
        guard let features = SharedQRDetector.shared.messageStrings(in: ciImage),
              !features.isEmpty else {
            throw TOTPQRCodeError.noQRCodeFound
        }

        var firstValidationError: Error?
        for message in features {
            do {
                let (uri, _) = try validateScannedPayload(message)
                return uri
            } catch {
                if firstValidationError == nil {
                    firstValidationError = error
                }
            }
        }

        throw firstValidationError ?? TOTPQRCodeError.unsupportedQRPayload
    }

    @MainActor
    public static var isCameraQRScanningSupported: Bool {
        #if os(iOS)
        DataScannerViewController.isSupported && DataScannerViewController.isAvailable
        #else
        false
        #endif
    }
}

#if os(iOS)
/// Native VisionKit QR code scanner sheet for iOS/iPadOS `otpauth://` / `steam://` import.
struct TOTPQRCodeScannerSheet: UIViewControllerRepresentable {
    let onScanned: (String) -> Void
    let onError: (String) -> Void
    let onCancel: () -> Void

    func makeCoordinator() -> Coordinator { Coordinator(parent: self) }

    func makeUIViewController(context: Context) -> UINavigationController {
        let scanner = DataScannerViewController(
            recognizedDataTypes: [.barcode(symbologies: [.qr])],
            qualityLevel: .balanced,
            recognizesMultipleItems: false,
            isHighFrameRateTrackingEnabled: false,
            isPinchToZoomEnabled: true,
            isGuidanceEnabled: true,
            isHighlightingEnabled: true
        )
        scanner.delegate = context.coordinator
        scanner.title = String(localized: "Scan QR Code", bundle: .module)
        scanner.navigationItem.leftBarButtonItem = UIBarButtonItem(
            barButtonSystemItem: .cancel,
            target: context.coordinator,
            action: #selector(Coordinator.cancel)
        )
        let nav = UINavigationController(rootViewController: scanner)
        context.coordinator.scanner = scanner
        context.coordinator.startTask = Task { @MainActor in
            guard !Task.isCancelled else { return }
            do { try scanner.startScanning() }
            catch {
                guard !Task.isCancelled else { return }
                onError(error.localizedDescription)
            }
        }
        return nav
    }

    func updateUIViewController(_ uiViewController: UINavigationController, context: Context) {}

    static func dismantleUIViewController(_ uiViewController: UINavigationController, coordinator: Coordinator) {
        coordinator.stopScanner()
    }

    @MainActor
    final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        let parent: TOTPQRCodeScannerSheet
        weak var scanner: DataScannerViewController?
        var startTask: Task<Void, Never>?
        private var finished = false
        init(parent: TOTPQRCodeScannerSheet) { self.parent = parent }

        func stopScanner() {
            startTask?.cancel()
            startTask = nil
            scanner?.stopScanning()
        }

        @objc func cancel() {
            guard !finished else { return }
            finished = true
            stopScanner()
            parent.onCancel()
        }

        func dataScanner(_ dataScanner: DataScannerViewController, didAdd addedItems: [RecognizedItem], allItems _: [RecognizedItem]) {
            handle(addedItems, scanner: dataScanner)
        }

        func dataScanner(_ dataScanner: DataScannerViewController, didTapOn item: RecognizedItem) {
            handle([item], scanner: dataScanner)
        }

        private func handle(_ items: [RecognizedItem], scanner: DataScannerViewController) {
            guard !finished else { return }
            for item in items {
                guard case .barcode(let barcode) = item, let payload = barcode.payloadStringValue else { continue }
                if let validated = try? TOTPQRCodeDecoder.validateScannedPayload(payload) {
                    finished = true
                    scanner.stopScanning()
                    parent.onScanned(validated.uri)
                    return
                }
            }
        }
    }
}
#endif
