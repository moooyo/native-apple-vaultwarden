// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "OpenVault",
    defaultLocalization: "en",
    platforms: [.iOS("26.0"), .macOS("26.0")],
    products: [
        .library(name: "VaultPrimitives", targets: ["VaultPrimitives"]),
        .library(name: "VaultStorage", targets: ["VaultStorage"]),
        .library(name: "VaultAutoFillEngine", targets: ["VaultAutoFillEngine"]),
        .library(name: "VaultCore", targets: ["VaultCore"]),
        .library(name: "VaultSSHAgent", targets: ["VaultSSHAgent"]),
        .library(name: "VaultDesignSystem", targets: ["VaultDesignSystem"]),
        .library(name: "VaultUI", targets: ["VaultUI"]),
    ],
    dependencies: [],
    targets: [
        // MARK: - 1. CArgon2 (Audited upstream phc-winner-argon2 20190702 with ARM64 NEON + pthreads)
        .target(
            name: "CArgon2",
            exclude: [
                "upstream/LICENSE",
                "upstream/README.md",
                "upstream/src/argon2.c",
                "upstream/src/encoding.c",
                "upstream/src/encoding.h",
                "upstream/src/ref.c",
            ],
            publicHeadersPath: "include",
            cSettings: [
                .headerSearchPath("upstream/include"),
                .headerSearchPath("upstream/src"),
            ]
        ),

        // MARK: - 2. VaultPrimitives (Pure Crypto, FIDO2, Generators, Protocol — zero I/O)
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

        // MARK: - 2b. VaultStorage (Zero-Dep System libsqlite3 Shared Store + Offline Outbox)
        .target(
            name: "VaultStorage",
            dependencies: ["VaultPrimitives"]
        ),
        .testTarget(
            name: "VaultStorageTests",
            dependencies: ["VaultStorage", "VaultPrimitives"]
        ),

        // MARK: - Shared Test Support (not exported as a product)
        .target(
            name: "VaultTestSupport",
            dependencies: ["VaultAutoFillEngine", "VaultStorage", "VaultPrimitives"],
            path: "Tests/VaultTestSupport"
        ),

        // MARK: - 3. VaultAutoFillEngine (Least-Privilege Keyring, SecurityBridge, Reader — zero Network)
        .target(
            name: "VaultAutoFillEngine",
            dependencies: ["VaultPrimitives", "VaultStorage"]
        ),
        .testTarget(
            name: "VaultKeyringTests",
            dependencies: ["VaultAutoFillEngine", "VaultStorage", "VaultCore", "VaultPrimitives"]
        ),
        .testTarget(
            name: "VaultSecurityBridgeTests",
            dependencies: ["VaultAutoFillEngine", "VaultStorage", "VaultPrimitives", "VaultTestSupport"]
        ),
        .testTarget(
            name: "VaultReaderTests",
            dependencies: ["VaultAutoFillEngine", "VaultStorage", "VaultCore", "VaultPrimitives", "VaultTestSupport"]
        ),

        // MARK: - 4. VaultCore (Single-Active Session, Network, Sync, SSHAgent Seam)
        .target(
            name: "VaultCore",
            dependencies: [
                "VaultPrimitives",
                "VaultStorage",
                "VaultAutoFillEngine",
            ]
        ),
        .testTarget(
            name: "VaultNetworkTests",
            dependencies: ["VaultCore", "VaultStorage", "VaultPrimitives"]
        ),
        .testTarget(
            name: "VaultSyncTests",
            dependencies: ["VaultCore", "VaultStorage", "VaultAutoFillEngine", "VaultPrimitives"]
        ),
        // MARK: - 4b. VaultSSHAgent (macOS-only lightweight OpenSSH agent — never linked into iOS)
        .target(
            name: "VaultSSHAgent",
            dependencies: [
                "VaultPrimitives",
                "VaultStorage",
                "VaultAutoFillEngine",
                "VaultCore",
            ]
        ),
        .testTarget(
            name: "SSHAgentCoreTests",
            dependencies: ["VaultSSHAgent", "VaultCore", "VaultStorage", "VaultAutoFillEngine", "VaultPrimitives"]
        ),
        .testTarget(
            name: "VaultCoreTests",
            dependencies: ["VaultCore", "VaultStorage", "VaultAutoFillEngine", "VaultPrimitives", "VaultTestSupport"]
        ),

        // MARK: - 5. VaultDesignSystem (Zero-Dependency Pure SwiftUI Tokens, Motion & Components)
        .target(
            name: "VaultDesignSystem",
            dependencies: [],
            resources: [.process("Resources")]
        ),
        .testTarget(
            name: "VaultDesignSystemTests",
            dependencies: ["VaultDesignSystem"]
        ),

        // MARK: - 6. VaultUI (Host Presentation: VaultStore, ViewModels, SharedUI)
        .target(
            name: "VaultUI",
            dependencies: [
                "VaultDesignSystem",
                "VaultPrimitives",
                "VaultAutoFillEngine",
                "VaultCore",
            ],
            resources: [.process("Resources")]
        ),
        .testTarget(
            name: "VaultViewModelsTests",
            dependencies: ["VaultUI", "VaultCore", "VaultAutoFillEngine", "VaultPrimitives", "VaultTestSupport"]
        ),
        .testTarget(
            name: "VaultUITests",
            dependencies: ["VaultUI", "VaultDesignSystem", "VaultCore", "VaultAutoFillEngine", "VaultPrimitives", "VaultTestSupport"]
        ),
    ]
)
