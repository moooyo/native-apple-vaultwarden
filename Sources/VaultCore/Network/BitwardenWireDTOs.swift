import Foundation
import VaultPrimitives

// MARK: - Additional API Wire DTOs

struct PasswordHintRequest: Encodable, Sendable {
    let email: String
}
