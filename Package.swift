// swift-tools-version: 6.2
import CompilerPluginSupport
import PackageDescription

let package = Package(
    name: "OpenVault",
    defaultLocalization: "en",
    platforms: [.iOS("26.0"), .macOS("26.0")],
    products: [
        .library(name: "VaultPrimitives", targets: ["VaultPrimitives"]),
        .library(name: "VaultCoreAPI", targets: ["VaultCoreAPI"]),
        .library(name: "VaultAutoFillEngine", targets: ["VaultAutoFillEngine"]),
        .library(name: "VaultCore", targets: ["VaultCore"]),
        .library(name: "VaultUI", targets: ["VaultUI"]),
    ],
    dependencies: [
        .package(url: "https://github.com/sqlcipher/SQLCipher.swift.git", exact: "4.17.0"),
        .package(url: "https://github.com/swiftlang/swift-syntax.git", from: "602.0.0"),
    ],
    targets: [
        // MARK: - 1. CArgon2 (Internal C Argon2id engine)
        .target(
            name: "CArgon2",
            publicHeadersPath: "include",
            cSettings: [
                .define("OPENVAULT_ARGON2_PTHREADS", to: "1"),
            ]
        ),

        // MARK: - 2. VaultPrimitives (Pure Crypto, FIDO2, Generators, Protocol — zero I/O, zero SQLCipher)
        .target(
            name: "VaultPrimitives",
            dependencies: ["CArgon2"],
            resources: [.process("Resources")]
        ),
        .testTarget(
            name: "VaultCryptoTests",
            dependencies: ["VaultPrimitives"],
            exclude: ["Fixtures"]
        ),
        .testTarget(
            name: "VaultGeneratorsTests",
            dependencies: ["VaultPrimitives"]
        ),
        .testTarget(
            name: "VaultProtocolTests",
            dependencies: ["VaultPrimitives"],
            exclude: ["Fixtures"]
        ),
        .testTarget(
            name: "VaultFido2Tests",
            dependencies: ["VaultPrimitives"]
        ),

        // MARK: - 3. VaultCoreAPIMacros & VaultCoreAPI (Redacted IPC & SSH Wire Contract)
        // Build-time-only compiler plugin for `@CoreRPC` and `@RPCMethod` macro expansion.
        // `swift-syntax` is strictly confined to build time with zero shipped runtime dependency.
        .macro(
            name: "VaultCoreAPIMacros",
            dependencies: [
                .product(name: "SwiftSyntax", package: "swift-syntax"),
                .product(name: "SwiftSyntaxBuilder", package: "swift-syntax"),
                .product(name: "SwiftSyntaxMacros", package: "swift-syntax"),
                .product(name: "SwiftCompilerPlugin", package: "swift-syntax"),
            ]
        ),
        .target(
            name: "VaultCoreAPI",
            dependencies: [
                "VaultPrimitives",
                "VaultCoreAPIMacros",
            ]
        ),
        .testTarget(
            name: "VaultCoreAPIMacrosTests",
            dependencies: [
                "VaultCoreAPIMacros",
                "VaultCoreAPI",
                "VaultPrimitives",
                .product(name: "SwiftSyntaxMacrosTestSupport", package: "swift-syntax"),
            ]
        ),

        // MARK: - 4. VaultAutoFillEngine (Least-Privilege Keyring, SecurityBridge, Reader — zero SQLCipher / Network)
        .target(
            name: "VaultAutoFillEngine",
            dependencies: ["VaultPrimitives"]
        ),
        .testTarget(
            name: "VaultKeyringTests",
            dependencies: ["VaultAutoFillEngine", "VaultPrimitives"]
        ),
        .testTarget(
            name: "VaultSecurityBridgeTests",
            dependencies: ["VaultAutoFillEngine", "VaultPrimitives"]
        ),
        .testTarget(
            name: "VaultReaderTests",
            dependencies: ["VaultAutoFillEngine", "VaultPrimitives"]
        ),

        // MARK: - 5. VaultCore (Privileged Domain Engine: Storage, Network, Sync, Transfer, Audit, SSHAgent, Core)
        .target(
            name: "VaultCore",
            dependencies: [
                "VaultPrimitives",
                "VaultCoreAPI",
                "VaultAutoFillEngine",
                .product(name: "SQLCipher", package: "SQLCipher.swift"),
            ],
            cSettings: [
                .define("SQLITE_HAS_CODEC", to: "1"),
            ]
        ),
        .testTarget(
            name: "VaultStorageTests",
            dependencies: [
                "VaultCore",
                "VaultCoreAPI",
                "VaultPrimitives",
                .product(name: "SQLCipher", package: "SQLCipher.swift"),
            ],
            cSettings: [
                .define("SQLITE_HAS_CODEC", to: "1"),
            ]
        ),
        .testTarget(
            name: "VaultNetworkTests",
            dependencies: ["VaultCore", "VaultPrimitives"]
        ),
        .testTarget(
            name: "VaultSyncTests",
            dependencies: ["VaultCore", "VaultAutoFillEngine", "VaultPrimitives"]
        ),
        .testTarget(
            name: "VaultTransferTests",
            dependencies: ["VaultCore", "VaultPrimitives"]
        ),
        .testTarget(
            name: "VaultAuditTests",
            dependencies: ["VaultCore", "VaultAutoFillEngine", "VaultPrimitives"]
        ),
        .testTarget(
            name: "SSHAgentCoreTests",
            dependencies: ["VaultCore", "VaultAutoFillEngine", "VaultPrimitives"]
        ),
        .testTarget(
            name: "VaultCoreTests",
            dependencies: ["VaultCore", "VaultCoreAPI", "VaultAutoFillEngine", "VaultPrimitives"]
        ),

        // MARK: - 6. VaultUI (Zero-Privilege Presentation: DesignSystem, ViewModels, SharedUI)
        .target(
            name: "VaultUI",
            dependencies: [
                "VaultPrimitives",
                "VaultCoreAPI",
            ],
            resources: [.process("Resources")]
        ),
        .testTarget(
            name: "VaultDesignSystemTests",
            dependencies: ["VaultUI"]
        ),
        .testTarget(
            name: "VaultViewModelsTests",
            dependencies: ["VaultUI", "VaultCoreAPI", "VaultPrimitives"]
        ),
        .testTarget(
            name: "VaultUITests",
            dependencies: ["VaultUI", "VaultCoreAPI", "VaultPrimitives"]
        ),
    ]
)
