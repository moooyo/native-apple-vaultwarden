import AppIntents
import Foundation
import VaultCore
import VaultPrimitives

// MARK: - Main-Actor Bridge for AppIntents & Spotlight

/// Lightweight `@MainActor` registry connecting OS 26 `AppIntents` / Siri / Shortcuts / Spotlight
/// to the live `VaultStore` without duplicating session state or exposing secret fields.
@MainActor
public final class OpenVaultIntentsBridge {
    public static let shared = OpenVaultIntentsBridge()

    private weak var store: VaultStore?
    private var openItemHandler: (@MainActor (String) -> Void)?

    private init() {}

    public func attach(store: VaultStore) {
        self.store = store
    }

    public func registerOpenItemHandler(_ handler: @escaping @MainActor (String) -> Void) {
        self.openItemHandler = handler
    }

    public func activeStore() -> VaultStore? {
        store
    }

    public func requestOpenItem(id: String) {
        openItemHandler?(id)
    }

    public func nonSecretEntities(matching query: String? = nil, limit: Int = 25) -> [VaultItemAppEntity] {
        guard let store, store.isUnlocked else { return [] }
        let items: [CipherSummary]
        if let query, !query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            items = store.queryCiphers(filter: VaultFilter(searchQuery: query), sort: .recentlyUsed)
        } else {
            items = store.recentActiveSummaries
        }
        return items.prefix(limit).map(VaultItemAppEntity.init(summary:))
    }

    public func nonSecretEntities(identifiers: [String]) -> [VaultItemAppEntity] {
        guard let store, store.isUnlocked else { return [] }
        let wanted = Set(identifiers)
        return store.activeSummaries
            .filter { wanted.contains($0.id) }
            .map(VaultItemAppEntity.init(summary:))
    }
}

// MARK: - Zero-Secret Spotlight & Shortcuts Entity

/// Non-secret vault item metadata exposed to Spotlight (`IndexedEntity`) and Apple Shortcuts.
///
/// Security invariant: NEVER contains passwords, TOTP seeds, notes, card numbers, CVVs, SSNs,
/// or SSH/FIDO2 private keys, and returns empty results whenever the vault is locked.
public struct VaultItemAppEntity: AppEntity, IndexedEntity, Sendable {
    public static let typeDisplayRepresentation = TypeDisplayRepresentation(name: "Vault Item")
    public static let defaultQuery = VaultItemEntityQuery()

    public let id: String
    @Property(title: "Name")
    public var name: String
    @Property(title: "Subtitle")
    public var subtitle: String?
    @Property(title: "Category")
    public var category: String
    @Property(title: "Primary Domain")
    public var primaryDomain: String?

    public var displayRepresentation: DisplayRepresentation {
        DisplayRepresentation(
            title: "\(name)",
            subtitle: subtitle.map { "\($0)" },
            image: .init(systemName: symbolName(for: category))
        )
    }

    public init(id: String, name: String, subtitle: String?, category: String, primaryDomain: String?) {
        self.id = id
        self.name = name
        self.subtitle = subtitle
        self.category = category
        self.primaryDomain = primaryDomain
    }

    public init(summary: CipherSummary) {
        self.id = summary.id
        self.name = summary.name
        self.subtitle = summary.subtitle
        self.category = Self.categoryLabel(for: summary.type)
        self.primaryDomain = summary.domains.first
    }

    private static func categoryLabel(for type: CipherType) -> String {
        switch type {
        case .login: "Login"
        case .secureNote: "Secure Note"
        case .card: "Card"
        case .identity: "Identity"
        case .sshKey: "SSH Key"
        }
    }

    private func symbolName(for category: String) -> String {
        switch category {
        case "Login": "key.fill"
        case "Secure Note": "note.text"
        case "Card": "creditcard.fill"
        case "Identity": "person.text.rectangle.fill"
        case "SSH Key": "terminal.fill"
        default: "lock.shield.fill"
        }
    }
}

public struct VaultItemEntityQuery: EntityStringQuery, Sendable {
    public init() {}

    public func entities(for identifiers: [String]) async throws -> [VaultItemAppEntity] {
        await MainActor.run {
            OpenVaultIntentsBridge.shared.nonSecretEntities(identifiers: identifiers)
        }
    }

    public func entities(matching string: String) async throws -> [VaultItemAppEntity] {
        await MainActor.run {
            OpenVaultIntentsBridge.shared.nonSecretEntities(matching: string)
        }
    }

    public func suggestedEntities() async throws -> [VaultItemAppEntity] {
        await MainActor.run {
            OpenVaultIntentsBridge.shared.nonSecretEntities(limit: 12)
        }
    }
}

// MARK: - Personal OS 26 AppIntents

public struct LockVaultIntent: AppIntent {
    public static let title: LocalizedStringResource = "Lock OpenVault"
    public static let description = IntentDescription("Immediately locks OpenVault and wipes decrypted vault keys from memory.")
    public static let openAppWhenRun: Bool = false

    public init() {}

    @MainActor
    public func perform() async throws -> some IntentResult & ProvidesDialog {
        guard let store = OpenVaultIntentsBridge.shared.activeStore() else {
            return .result(dialog: "OpenVault is already locked.")
        }
        await store.lock()
        return .result(dialog: "OpenVault is now locked.")
    }
}

public struct SyncVaultIntent: AppIntent {
    public static let title: LocalizedStringResource = "Sync OpenVault"
    public static let description = IntentDescription("Synchronizes OpenVault with Vaultwarden and drains any pending offline edits.")
    public static let openAppWhenRun: Bool = false

    public init() {}

    @MainActor
    public func perform() async throws -> some IntentResult & ProvidesDialog {
        guard let store = OpenVaultIntentsBridge.shared.activeStore(), store.isUnlocked else {
            return .result(dialog: "Unlock OpenVault first to synchronize your vault.")
        }
        _ = try await store.sync(forceFullSync: false)
        return .result(dialog: "OpenVault is up to date.")
    }
}

public struct GeneratePasswordIntent: AppIntent {
    public static let title: LocalizedStringResource = "Generate Strong Password"
    public static let description = IntentDescription("Generates a cryptographically random password using OpenVault's local generator.")
    public static let openAppWhenRun: Bool = false

    @Parameter(title: "Length", default: 20, inclusiveRange: (8, 128))
    public var length: Int

    @Parameter(title: "Include Symbols", default: true)
    public var includeSymbols: Bool

    public init() {}

    public init(length: Int = 20, includeSymbols: Bool = true) {
        self.length = length
        self.includeSymbols = includeSymbols
    }

    public func perform() async throws -> some IntentResult & ReturnsValue<String> {
        let options = PasswordOptions(
            length: min(max(length, 8), 128),
            includeLowercase: true,
            includeUppercase: true,
            includeDigits: true,
            includeSymbols: includeSymbols,
            minDigits: 1,
            minSymbols: includeSymbols ? 1 : 0
        )
        let generated = try PasswordGenerator.generate(options: options)
        return .result(value: generated)
    }
}

public struct OpenVaultItemIntent: AppIntent {
    public static let title: LocalizedStringResource = "Open Vault Item"
    public static let description = IntentDescription("Opens a specific item inside OpenVault.")
    public static let openAppWhenRun: Bool = true

    @Parameter(title: "Item")
    public var item: VaultItemAppEntity

    public init() {}

    public init(item: VaultItemAppEntity) {
        self.item = item
    }

    @MainActor
    public func perform() async throws -> some IntentResult {
        OpenVaultIntentsBridge.shared.requestOpenItem(id: item.id)
        return .result()
    }
}

public struct OpenVaultShortcutsProvider: AppShortcutsProvider {
    public static var appShortcuts: [AppShortcut] {
        AppShortcut(
            intent: LockVaultIntent(),
            phrases: [
                "Lock \(.applicationName)",
                "Lock my \(.applicationName) vault",
            ],
            shortTitle: "Lock Vault",
            systemImageName: "lock.fill"
        )
        AppShortcut(
            intent: SyncVaultIntent(),
            phrases: [
                "Sync \(.applicationName)",
                "Sync my \(.applicationName) vault",
            ],
            shortTitle: "Sync Vault",
            systemImageName: "arrow.triangle.2.circlepath"
        )
        AppShortcut(
            intent: GeneratePasswordIntent(),
            phrases: [
                "Generate a password with \(.applicationName)",
                "Create a strong password in \(.applicationName)",
            ],
            shortTitle: "Generate Password",
            systemImageName: "key.badge.plus"
        )
    }
}
