import CoreGraphics
import Foundation
import ImageIO
import Observation
import SwiftUI
import VaultCoreAPI

/// Main-actor observable in-memory LRU cache of validated website icons fetched through
/// `VaultCoreServicing.fetchWebsiteIcon(accountID:domain:)`.
///
/// Keeps `OpenVault.app` completely zero-network: all HTTP downloads, SSRF domain filtering,
/// and untrusted image container decoding happen inside `VaultCore`, and only safe <=128px PNG
/// bytes cross into the UI process.
@MainActor
@Observable
public final class WebsiteIconCache {
    private enum Entry {
        case loaded(Image)
        case missing
    }

    private let core: (any VaultCoreServicing)?
    private let maxEntries: Int

    public private(set) var activeAccountID: String?
    public private(set) var isEnabled: Bool
    /// Changes whenever the active account or enabled state changes so `.task(id:)` modifiers
    /// re-evaluate cleanly after unlock, account switch, or toggling Website Icons in Settings.
    public private(set) var scopeToken: UInt64 = 0

    private var entries: [String: Entry] = [:]
    @ObservationIgnored private var lruOrder: [String] = []
    @ObservationIgnored private var inFlightDomains: Set<String> = []

    public init(
        core: (any VaultCoreServicing)?,
        isEnabled: Bool = false,
        maxEntries: Int = 256
    ) {
        self.core = core
        self.isEnabled = isEnabled
        self.maxEntries = max(16, maxEntries)
    }

    /// Updates the active account and privacy toggle, clearing cached icons on account switch,
    /// lock (`accountID == nil`), or when disabled.
    public func configure(accountID: String?, enabled: Bool) {
        let accountChanged = activeAccountID != accountID
        let enabledChanged = isEnabled != enabled
        guard accountChanged || enabledChanged else { return }

        activeAccountID = accountID
        isEnabled = enabled
        if accountChanged || !enabled || accountID == nil {
            entries.removeAll(keepingCapacity: false)
            lruOrder.removeAll(keepingCapacity: false)
            inFlightDomains.removeAll(keepingCapacity: false)
        }
        scopeToken &+= 1
    }

    /// Immediately wipes all cached icons and cancels logical ownership of in-flight loads
    /// (called on lock, sign-out, or `contentGeneration` rotation).
    public func clear() {
        activeAccountID = nil
        entries.removeAll(keepingCapacity: false)
        lruOrder.removeAll(keepingCapacity: false)
        inFlightDomains.removeAll(keepingCapacity: false)
        scopeToken &+= 1
    }

    /// Synchronously returns a cached `SwiftUI.Image` for `domain` if available and enabled.
    public func cachedImage(for domain: String?) -> Image? {
        guard isEnabled, activeAccountID != nil,
              let key = Self.normalizedKey(for: domain) else {
            return nil
        }
        if case .loaded(let image) = entries[key] {
            return image
        }
        return nil
    }

    /// Lazily fetches and decodes the validated PNG icon for `domain` through `VaultCore`.
    public func loadIcon(for domain: String) async {
        guard isEnabled,
              let core,
              let accountID = activeAccountID,
              let key = Self.normalizedKey(for: domain) else {
            return
        }
        if entries[key] != nil || inFlightDomains.contains(key) {
            return
        }

        let capturedScope = scopeToken
        inFlightDomains.insert(key)
        defer {
            if scopeToken == capturedScope {
                inFlightDomains.remove(key)
            }
        }

        let pngData: Data?
        do {
            pngData = try await core.fetchWebsiteIcon(accountID: accountID, domain: key)
        } catch {
            pngData = nil
        }

        guard !Task.isCancelled,
              scopeToken == capturedScope,
              activeAccountID == accountID,
              isEnabled else {
            return
        }

        if let pngData, let image = Self.decodeSafePNGImage(pngData) {
            store(.loaded(image), forKey: key)
        } else {
            store(.missing, forKey: key)
        }
    }

    private func store(_ entry: Entry, forKey key: String) {
        if entries[key] != nil {
            lruOrder.removeAll { $0 == key }
        } else if lruOrder.count >= maxEntries {
            let evicted = lruOrder.removeFirst()
            entries.removeValue(forKey: evicted)
        }
        entries[key] = entry
        lruOrder.append(key)
    }

    nonisolated static func normalizedKey(for raw: String?) -> String? {
        guard let raw else { return nil }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let host: String
        if trimmed.contains("://") {
            guard let url = URL(string: trimmed),
                  let scheme = url.scheme?.lowercased(),
                  scheme == "http" || scheme == "https",
                  let h = url.host,
                  !h.isEmpty else {
                return nil
            }
            host = h.lowercased()
        } else {
            let stripped = trimmed
                .split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
                .first
                .map(String.init) ?? trimmed
            host = stripped.split(separator: ":", maxSplits: 1).first.map(String.init)?.lowercased() ?? ""
        }
        guard !host.isEmpty, host.contains(".") else { return nil }
        return host
    }

    nonisolated private static func decodeSafePNGImage(_ data: Data) -> Image? {
        guard !data.isEmpty,
              let source = CGImageSourceCreateWithData(data as CFData, nil),
              let cgImage = CGImageSourceCreateImageAtIndex(source, 0, nil) else {
            return nil
        }
        return Image(decorative: cgImage, scale: 2.0)
    }
}

private struct WebsiteIconCacheKey: EnvironmentKey {
    static let defaultValue: WebsiteIconCache? = nil
}

public extension EnvironmentValues {
    var websiteIconCache: WebsiteIconCache? {
        get { self[WebsiteIconCacheKey.self] }
        set { self[WebsiteIconCacheKey.self] = newValue }
    }
}
