import CryptoKit
import Foundation
import VaultBase

/// Per-row AES-256-GCM codec for SQLite `item_index` sealing the unified `VaultItemIndex`.
public enum ItemIndexCodec {
    private static let sealHKDFInfo = "OpenVault.ItemIndex.v9"

    public static func deriveSealKey(from userKey: SymmetricCryptoKey) throws -> SymmetricKey {
        try userKey.withLiveCombinedBytes { bytes in
            HKDF<SHA256>.deriveKey(
                inputKeyMaterial: SymmetricKey(data: bytes),
                info: Data(sealHKDFInfo.utf8),
                outputByteCount: 32
            )
        }
    }

    public static func seal(_ item: VaultItemIndex, using sealKey: SymmetricKey) throws -> SealedItemIndexRow {
        let plaintext = try JSONEncoder().encode(item)
        let aad = Data("OpenVault.ItemIndex.v9:\(item.id)".utf8)
        let sealed = try AES.GCM.seal(plaintext, using: sealKey, authenticating: aad)
        guard let combined = sealed.combined else {
            throw SecurityBridgeError.invalidEnvelope
        }
        return SealedItemIndexRow(
            cipherID: item.id,
            kindFlags: item.kindFlags,
            sealedBlob: combined,
            updatedAt: Date()
        )
    }

    public static func open(_ row: SealedItemIndexRow, using sealKey: SymmetricKey) -> VaultItemIndex? {
        let aad = Data("OpenVault.ItemIndex.v9:\(row.cipherID)".utf8)
        guard let box = try? AES.GCM.SealedBox(combined: row.sealedBlob),
              let plaintext = try? AES.GCM.open(box, using: sealKey, authenticating: aad),
              let item = try? JSONDecoder().decode(VaultItemIndex.self, from: plaintext),
              item.id == row.cipherID else {
            return nil
        }
        return item
    }
}
