// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "OpenVault",
    defaultLocalization: "en",
    platforms: [.iOS("26.0"), .macOS("26.0")],
    products: [
        .library(name: "VaultPrimitives", targets: ["VaultPrimitives"]),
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

        // MARK: - Shared Test Support (not exported as a product)
        .target(
            name: "VaultTestSupport",
            dependencies: ["VaultAutoFillEngine", "VaultPrimitives"],
            path: "Tests/VaultTestSupport"
        ),

        // MARK: - 3. VaultAutoFillEngine (Least-Privilege Keyring, SecurityBridge, Reader — zero Network / Host Storage)
        .target(
            name: "VaultAutoFillEngine",
            dependencies: ["VaultPrimitives"]
        ),
        .testTarget(
            name: "VaultKeyringTests",
            dependencies: ["VaultAutoFillEngine", "VaultCore", "VaultPrimitives"]
        ),
        .testTarget(
            name: "VaultSecurityBridgeTests",
            dependencies: ["VaultAutoFillEngine", "VaultPrimitives", "VaultTestSupport"]
        ),
        .testTarget(
            name: "VaultReaderTests",
            dependencies: ["VaultAutoFillEngine", "VaultCore", "VaultPrimitives", "VaultTestSupport"]
        ),

        // MARK: - 4. VaultCore (Single-Active Session, Atomic File Store, Network, Sync, SSHAgent)
        .target(
            name: "VaultCore",
            dependencies: [
                "VaultPrimitives",
                "VaultAutoFillEngine",
            ]
        ),
        .testTarget(
            name: "VaultStorageTests",
            dependencies: ["VaultCore", "VaultPrimitives"]
        ),
        .testTarget(
            name: "VaultNetworkTests",
            dependencies: ["VaultCore", "VaultPrimitives"]
        ),
        .testTarget(
            name: "VaultSyncTests",
            dependencies: ["VaultCore", "VaultAutoFillEngine", "VaultPrimitives"]
        ),
        // MARK: - 4b. VaultSSHAgent (macOS-only lightweight OpenSSH agent — never linked into iOS)
        .target(
            name: "VaultSSHAgent",
            dependencies: [
                "VaultPrimitives",
                "VaultAutoFillEngine",
                "VaultCore",
            ]
        ),
        .testTarget(
            name: "SSHAgentCoreTests",
            dependencies: ["VaultSSHAgent", "VaultCore", "VaultAutoFillEngine", "VaultPrimitives"]
        ),
        .testTarget(
            name: "VaultCoreTests",
            dependencies: ["VaultCore", "VaultAutoFillEngine", "VaultPrimitives", "VaultTestSupport"]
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
