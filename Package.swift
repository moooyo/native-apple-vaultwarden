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
        // 1. CArgon2 (Audited upstream phc-winner-argon2 20190702 reference C + pthreads)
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

        // 2. VaultBase (Pure Crypto, FIDO2, Generators, Protocol, VaultItemIndex — zero I/O)
        .target(
            name: "VaultBase",
            dependencies: ["CArgon2"],
            resources: [.process("Resources")]
        ),
        .testTarget(
            name: "VaultBaseTests",
            dependencies: ["VaultBase"],
            exclude: ["Crypto/Fixtures", "Protocol/Fixtures"]
        ),

        // 3. VaultCore (GRDB 3-Table Storage, Keychain, Serialized VaultEngine, Single-Origin Network, Direct AutoFill)
        .target(
            name: "VaultCore",
            dependencies: [
                "VaultBase",
                .product(name: "GRDB", package: "GRDB.swift"),
            ]
        ),
        .testTarget(
            name: "VaultCoreTests",
            dependencies: ["VaultCore", "VaultBase"]
        ),

        // 4. VaultSSHAgent (macOS-only pure CryptoKit Ed25519 + ECDSA OpenSSH agent)
        .target(
            name: "VaultSSHAgent",
            dependencies: ["VaultBase", "VaultCore"]
        ),
        .testTarget(
            name: "VaultSSHAgentTests",
            dependencies: ["VaultSSHAgent", "VaultCore", "VaultBase"]
        ),

        // 5. VaultUI (OS 26 DesignSystem + Store-First VaultStore + Shared SwiftUI Screens)
        .target(
            name: "VaultUI",
            dependencies: ["VaultBase", "VaultCore"],
            resources: [.process("Resources")]
        ),
        .testTarget(
            name: "VaultUITests",
            dependencies: ["VaultUI", "VaultCore", "VaultBase"]
        ),
    ]
)
