// swift-tools-version: 6.2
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
        .library(name: "VaultDesignSystem", targets: ["VaultDesignSystem"]),
        .library(name: "VaultUI", targets: ["VaultUI"]),
    ],
    dependencies: [
        .package(url: "https://github.com/sqlcipher/SQLCipher.swift.git", exact: "4.17.0"),
    ],
    targets: [
        // MARK: - 1. CArgon2 (Audited upstream phc-winner-argon2 20190702 with pthreads)
        .target(
            name: "CArgon2",
            exclude: [
                "upstream/LICENSE",
                "upstream/README.md",
            ],
            publicHeadersPath: "include",
            cSettings: [
                .headerSearchPath("upstream/include"),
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

        // MARK: - 3. VaultCoreAPI (Thin Redacted Domain Contract & Boundary Models)
        .target(
            name: "VaultCoreAPI",
            dependencies: [
                "VaultPrimitives",
            ]
        ),

        // MARK: - 3b. CDarwinIO (Tiny non-variadic wrapper for Darwin open_dprotected_np)
        .target(
            name: "CDarwinIO",
            publicHeadersPath: "include"
        ),

        // MARK: - 4. VaultAutoFillEngine (Least-Privilege Keyring, SecurityBridge, Reader — zero SQLCipher / Network)
        .target(
            name: "VaultAutoFillEngine",
            dependencies: ["VaultPrimitives", "CDarwinIO"]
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
            dependencies: ["VaultCore", "VaultCoreAPI", "VaultPrimitives"]
        ),
        .testTarget(
            name: "VaultSyncTests",
            dependencies: ["VaultCore", "VaultCoreAPI", "VaultAutoFillEngine", "VaultPrimitives"]
        ),
        .testTarget(
            name: "VaultTransferTests",
            dependencies: ["VaultCore", "VaultCoreAPI", "VaultPrimitives"]
        ),
        .testTarget(
            name: "SSHAgentCoreTests",
            dependencies: ["VaultCore", "VaultCoreAPI", "VaultAutoFillEngine", "VaultPrimitives"]
        ),
        .testTarget(
            name: "VaultCoreTests",
            dependencies: ["VaultCore", "VaultCoreAPI", "VaultAutoFillEngine", "VaultPrimitives"]
        ),

        // MARK: - 6. VaultDesignSystem (Zero-Dependency Pure SwiftUI Tokens, Motion & Components)
        .target(
            name: "VaultDesignSystem",
            dependencies: [],
            resources: [.process("Resources")]
        ),
        .testTarget(
            name: "VaultDesignSystemTests",
            dependencies: ["VaultDesignSystem"]
        ),

        // MARK: - 7. VaultUI (Zero-Privilege Host Presentation: ViewModels, SharedUI)
        .target(
            name: "VaultUI",
            dependencies: [
                "VaultDesignSystem",
                "VaultPrimitives",
                "VaultCoreAPI",
            ],
            resources: [.process("Resources")]
        ),
        .testTarget(
            name: "VaultViewModelsTests",
            dependencies: ["VaultUI", "VaultCoreAPI", "VaultPrimitives"]
        ),
        .testTarget(
            name: "VaultUITests",
            dependencies: ["VaultUI", "VaultDesignSystem", "VaultCoreAPI", "VaultPrimitives"]
        ),
    ]
)
