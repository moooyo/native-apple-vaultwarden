import CoreGraphics
import CoreImage
import Foundation
import ImageIO
import VaultPrimitives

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

/// Pure-local QR code decoder and strict `otpauth://` / `steam://` validator.
///
/// Decodes images with a bounded maximum pixel dimension (`maxPixelDimension`) so malformed
/// or oversized screenshots cannot trigger decompression bombs, and rejects any QR payload
/// that does not use an authenticated OTP URI scheme (`otpauth://` or `steam://`).
public enum TOTPQRCodeDecoder: Sendable {
    public static let maximumImageBytes: Int = 16 * 1024 * 1024
    public static let maximumPixelDimension: Int = 4096
    public static let maximumPayloadCharacters: Int = 2048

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
            let configuration = try TOTP.parse(trimmed)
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

        guard let source = CGImageSourceCreateWithData(imageData as CFData, nil) else {
            throw TOTPQRCodeError.invalidImage
        }

        let cgImage: CGImage
        let properties = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any]
        let width = properties?[kCGImagePropertyPixelWidth] as? Int ?? 0
        let height = properties?[kCGImagePropertyPixelHeight] as? Int ?? 0

        if max(width, height) > maximumPixelDimension {
            let options: [CFString: Any] = [
                kCGImageSourceCreateThumbnailFromImageAlways: true,
                kCGImageSourceCreateThumbnailWithTransform: true,
                kCGImageSourceThumbnailMaxPixelSize: maximumPixelDimension,
                kCGImageSourceShouldCacheImmediately: true,
            ]
            guard let downsampled = CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary) else {
                throw TOTPQRCodeError.invalidImage
            }
            cgImage = downsampled
        } else {
            let options: [CFString: Any] = [
                kCGImageSourceShouldCacheImmediately: true,
            ]
            guard let fullImage = CGImageSourceCreateImageAtIndex(source, 0, options as CFDictionary) else {
                throw TOTPQRCodeError.invalidImage
            }
            cgImage = fullImage
        }

        return try decodeOTPURI(from: cgImage)
    }

    /// Detects QR code(s) in `cgImage` and returns the first validated `otpauth://` or `steam://` URI.
    public static func decodeOTPURI(from cgImage: CGImage) throws -> String {
        let ciImage = CIImage(cgImage: cgImage)
        guard let detector = CIDetector(
            ofType: CIDetectorTypeQRCode,
            context: nil,
            options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]
        ) else {
            throw TOTPQRCodeError.noQRCodeFound
        }

        let features = detector.features(in: ciImage)
            .compactMap { $0 as? CIQRCodeFeature }
            .compactMap(\.messageString)

        guard !features.isEmpty else {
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
}
