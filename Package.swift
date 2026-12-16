// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "OpenVault",
    defaultLocalization: "en",
    platforms: [.iOS("26.0"), .macOS("26.0")],
    products: [
        .library(name: "VaultBase", targets: ["VaultBase"]),
        .library(name: "VaultCore", targets: ["VaultCore"]),
        .library(name: "VaultSSHAgent", targets: ["VaultSSHAgent"]),
        .library(name: "VaultUI", targets: ["VaultUI"]),
    ],
    dependencies: [
        .package(url: "https://github.com/groue/GRDB.swift.git", from: "7.12.1"),
    ],
    targets: [
        // MARK: - 1. CArgon2 (Audited upstream phc-winner-argon2 20190702 reference C + pthreads)
        .target(
            name: "CArgon2",
            exclude: [
                "upstream/LICENSE",
                "upstream/README.md",
                "upstream/src/argon2.c",
                "upstream/src/encoding.c",
                "upstream/src/encoding.h",
            ],
            publicHeadersPath: "include",
            cSettings: [
                .headerSearchPath("upstream/include"),
                .headerSearchPath("upstream/src"),
            ]
        ),

        // MARK: - 2. VaultBase (Pure Crypto, FIDO2, Generators, Protocol, VaultItemIndex — zero I/O)
        .target(
            name: "VaultBase",
            dependencies: ["CArgon2"],
            resources: [.process("Resources")]
        ),
        .target(
            name: "VaultBaseTestSupport",
            dependencies: ["VaultBase"],
            path: "Tests/VaultBaseTestSupport"
        ),
        .testTarget(
            name: "VaultCryptoTests",
            dependencies: ["VaultBase"],
            exclude: ["Fixtures"]
        ),
        .testTarget(
            name: "VaultGeneratorsTests",
            dependencies: ["VaultBase"]
        ),
        .testTarget(
            name: "VaultProtocolTests",
            dependencies: ["VaultBase"],
            exclude: ["Fixtures"]
        ),
        .testTarget(
            name: "VaultFido2Tests",
            dependencies: ["VaultBase", "VaultBaseTestSupport"]
        ),

        // MARK: - 3. VaultCore (GRDB Single-Account Storage, Keychain, Serialized VaultEngine, Network, Direct AutoFill)
        .target(
            name: "VaultCore",
            dependencies: [
                "VaultBase",
                .product(name: "GRDB", package: "GRDB.swift"),
            ]
        ),
        .target(
            name: "VaultTestSupport",
            dependencies: ["VaultCore", "VaultBase", "VaultBaseTestSupport"],
            path: "Tests/VaultTestSupport"
        ),
        .testTarget(
            name: "VaultStorageTests",
            dependencies: ["VaultCore", "VaultBase"]
        ),
        .testTarget(
            name: "VaultNetworkTests",
            dependencies: ["VaultCore", "VaultBase"]
        ),
        .testTarget(
            name: "VaultCoreTests",
            dependencies: ["VaultCore", "VaultBase", "VaultBaseTestSupport", "VaultTestSupport"]
        ),
        .testTarget(
            name: "VaultReaderTests",
            dependencies: ["VaultCore", "VaultBase", "VaultBaseTestSupport", "VaultTestSupport"]
        ),

        // MARK: - 4. VaultSSHAgent (macOS-only pure CryptoKit Ed25519 + ECDSA OpenSSH agent)
        .target(
            name: "VaultSSHAgent",
            dependencies: ["VaultBase", "VaultCore"]
        ),
        .testTarget(
            name: "SSHAgentCoreTests",
            dependencies: ["VaultSSHAgent", "VaultCore", "VaultBase"]
        ),

        // MARK: - 5. VaultUI (OS 26 DesignSystem + True Store-First VaultStore + Shared SwiftUI Screens)
        .target(
            name: "VaultUI",
            dependencies: ["VaultBase", "VaultCore"],
            resources: [.process("Resources")]
        ),
        .testTarget(
            name: "VaultUITests",
            dependencies: ["VaultUI", "VaultCore", "VaultBase", "VaultTestSupport"]
        ),
    ]
)
