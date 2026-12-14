import Foundation
import VaultPrimitives
import VaultAutoFillEngine
import VaultCoreAPI

extension VaultContainer {
    public func generatorHistory(accountID: String) async throws -> [GeneratorHistoryItem] {
        try await requireUnlocked(accountID: accountID)

        let encryptedPayloads: [String]
        do {
            encryptedPayloads = try await database.encryptedGenerationHistory(accountID: accountID)
        } catch {
            throw VaultCoreError.map(error)
        }

        let decoder = BitwardenJSON.decoder()
        var items: [GeneratorHistoryItem] = []
        items.reserveCapacity(encryptedPayloads.count)

        for raw in encryptedPayloads {
            guard let encString = try? EncString(parsing: raw),
                  let json = try? await keyring.decryptString(encString, accountID: accountID),
                  let decoded = try? decoder.decode(GeneratorHistoryItem.self, from: Data(json.utf8)) else {
                continue
            }
            items.append(decoded)
        }
        return items
    }

    public func recordGeneratedSecret(accountID: String, value: String) async throws {
        try await requireUnlocked(accountID: accountID)
        guard !value.isEmpty else {
            throw VaultCoreError.invalidInput("Generated secret cannot be empty.")
        }

        let item = GeneratorHistoryItem(id: UUID(), value: value, createdAt: now())
        let encoded: String
        do {
            let data = try BitwardenJSON.encoder(sortedKeys: true).encode(item)
            encoded = String(decoding: data, as: UTF8.self)
        } catch {
            throw VaultCoreError.invalidInput("Unable to encode generator history item.")
        }

        let encrypted: EncString
        do {
            encrypted = try await keyring.encryptString(encoded, accountID: accountID)
        } catch {
            throw VaultCoreError.map(error)
        }

        do {
            try await database.insertGeneration(
                encrypted.stringValue,
                id: item.id,
                accountID: accountID,
                limit: configuration.generatorHistoryLimit
            )
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    public func clearGeneratorHistory(accountID: String) async throws {
        try await requireUnlocked(accountID: accountID)
        do {
            try await database.clearGenerationHistory(accountID: accountID)
        } catch {
            throw VaultCoreError.map(error)
        }
    }
}
