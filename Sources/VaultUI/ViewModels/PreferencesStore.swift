import Foundation
import os
import VaultPrimitives

/// Persistence abstraction for non-sensitive UI preferences, decoupling ViewModels
/// from `UserDefaults` so unit tests can run isolated in memory without polluting defaults suites.
public protocol PreferencesStoring: Sendable {
    func bool(forKey defaultName: String) -> Bool
    func integer(forKey defaultName: String) -> Int
    func string(forKey defaultName: String) -> String?
    func stringArray(forKey defaultName: String) -> [String]?
    func object(forKey defaultName: String) -> Any?
    func set(_ value: Any?, forKey defaultName: String)
    func removeObject(forKey defaultName: String)
}

/// `PreferencesStoring` implementation backed by `UserDefaults`.
public final class UserDefaultsPreferencesStore: PreferencesStoring, @unchecked Sendable {
    private let defaults: UserDefaults

    public init(defaults: UserDefaults = OpenVaultConstants.Preference.defaults) {
        self.defaults = defaults
    }

    public func bool(forKey defaultName: String) -> Bool {
        defaults.bool(forKey: defaultName)
    }

    public func integer(forKey defaultName: String) -> Int {
        defaults.integer(forKey: defaultName)
    }

    public func string(forKey defaultName: String) -> String? {
        defaults.string(forKey: defaultName)
    }

    public func stringArray(forKey defaultName: String) -> [String]? {
        defaults.stringArray(forKey: defaultName)
    }

    public func object(forKey defaultName: String) -> Any? {
        defaults.object(forKey: defaultName)
    }

    public func set(_ value: Any?, forKey defaultName: String) {
        if let value {
            defaults.set(value, forKey: defaultName)
        } else {
            defaults.removeObject(forKey: defaultName)
        }
    }

    public func removeObject(forKey defaultName: String) {
        defaults.removeObject(forKey: defaultName)
    }
}

/// Thread-safe, zero-I/O in-memory `PreferencesStoring` implementation for fast,
/// pollution-free ViewModel tests.
public final class InMemoryPreferencesStore: PreferencesStoring, Sendable {
    private struct StoredValue: @unchecked Sendable {
        let raw: Any
    }

    private let storage = OSAllocatedUnfairLock<[String: StoredValue]>(initialState: [:])

    public init() {}

    public func bool(forKey defaultName: String) -> Bool {
        storage.withLock { values in
            guard let raw = values[defaultName]?.raw else { return false }
            if let flag = raw as? Bool { return flag }
            if let number = raw as? NSNumber { return number.boolValue }
            if let text = raw as? String {
                switch text.lowercased() {
                case "true", "yes", "1":
                    return true
                default:
                    return false
                }
            }
            return false
        }
    }

    public func integer(forKey defaultName: String) -> Int {
        storage.withLock { values in
            guard let raw = values[defaultName]?.raw else { return 0 }
            if let number = raw as? Int { return number }
            if let number = raw as? NSNumber { return number.intValue }
            if let text = raw as? String, let parsed = Int(text) { return parsed }
            return 0
        }
    }

    public func string(forKey defaultName: String) -> String? {
        storage.withLock { values in
            guard let raw = values[defaultName]?.raw else { return nil }
            if let text = raw as? String { return text }
            if let number = raw as? NSNumber { return number.stringValue }
            return nil
        }
    }

    public func stringArray(forKey defaultName: String) -> [String]? {
        storage.withLock { values in
            values[defaultName]?.raw as? [String]
        }
    }

    public func object(forKey defaultName: String) -> Any? {
        storage.withLock { values in
            values[defaultName]
        }?.raw
    }

    public func set(_ value: Any?, forKey defaultName: String) {
        let boxed = value.map(StoredValue.init)
        storage.withLock { values in
            if let boxed {
                values[defaultName] = boxed
            } else {
                values.removeValue(forKey: defaultName)
            }
        }
    }

    public func removeObject(forKey defaultName: String) {
        storage.withLock { values in
            _ = values.removeValue(forKey: defaultName)
        }
    }
}
