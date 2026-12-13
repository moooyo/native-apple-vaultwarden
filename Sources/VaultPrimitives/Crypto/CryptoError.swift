import Foundation

public enum CryptoError: Error, Equatable, Sendable {
    case invalidEncString
    case unsupportedEncStringType(Int)
    case invalidKeyLength
    case keyErased
    case macMismatch
    case encryptionFailed
    case decryptionFailed
    case kdfFailed
    case insufficientKdfParameters
    case excessiveKdfParameters
    case unsupportedKdfType(Int)
    case randomGenerationFailed
    case invalidRSAKey
    case rsaOperationFailed
    case invalidExportFormat
}
