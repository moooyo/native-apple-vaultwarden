// swift-tools-version: 6.2
import CompilerPluginSupport
import PackageDescription

let package = Package(
    name: "OpenVault",
    defaultLocalization: "en",
    platforms: [.iOS("27.0"), .macOS("26.0")],
    products: [
        .library(name: "VaultCrypto", targets: ["VaultCrypto"]),
        .library(name: "VaultGenerators", targets: ["VaultGenerators"]),
        .library(name: "VaultProtocol", targets: ["VaultProtocol"]),
        .library(name: "VaultFido2", targets: ["VaultFido2"]),
        .library(name: "VaultKeyring", targets: ["VaultKeyring"]),
        .library(name: "VaultStorage", targets: ["VaultStorage"]),
        .library(name: "VaultSecurityBridge", targets: ["VaultSecurityBridge"]),
        .library(name: "VaultReader", targets: ["VaultReader"]),
        .library(name: "VaultNetwork", targets: ["VaultNetwork"]),
        .library(name: "VaultSync", targets: ["VaultSync"]),
        .library(name: "VaultTransfer", targets: ["VaultTransfer"]),
        .library(name: "VaultAudit", targets: ["VaultAudit"]),
        .library(name: "SSHAgentCore", targets: ["SSHAgentCore"]),
        .library(name: "VaultCoreAPI", targets: ["VaultCoreAPI"]),
        .library(name: "VaultCore", targets: ["VaultCore"]),
        .library(name: "VaultDesignSystem", targets: ["VaultDesignSystem"]),
        .library(name: "VaultViewModels", targets: ["VaultViewModels"]),
        .library(name: "VaultSharedUI", targets: ["VaultSharedUI"]),
    ],
    dependencies: [
        .package(url: "https://github.com/sqlcipher/SQLCipher.swift.git", exact: "4.17.0"),
        .package(url: "https://github.com/swiftlang/swift-syntax.git", from: "602.0.0"),
    ],
    targets: [
        // MARK: - L0: Pure Cryptography, Generators, Protocol, FIDO2
        .target(
            name: "CArgon2",
            publicHeadersPath: "include",
            cSettings: [
                .define("OPENVAULT_ARGON2_PTHREADS", to: "1"),
            ]
        ),
        .target(
            name: "VaultCrypto",
            dependencies: ["CArgon2"],
            resources: [.process("Resources")]
        ),
        .testTarget(
            name: "VaultCryptoTests",
            dependencies: ["VaultCrypto", "VaultProtocol", "VaultFido2"],
            exclude: ["Fixtures"]
        ),

        .target(
            name: "VaultGenerators",
            resources: [.process("Resources")]
        ),
        .testTarget(
            name: "VaultGeneratorsTests",
            dependencies: ["VaultGenerators"]
        ),

        .target(
            name: "VaultProtocol",
            dependencies: ["VaultCrypto"]
        ),
        .testTarget(
            name: "VaultProtocolTests",
            dependencies: ["VaultProtocol", "VaultCrypto"],
            exclude: ["Fixtures"]
        ),

        .target(
            name: "VaultFido2"
        ),
        .testTarget(
            name: "VaultFido2Tests",
            dependencies: ["VaultFido2"]
        ),

        // MARK: - L1: Local Engines (Keyring, Storage, SecurityBridge, AutoFill Reader)
        .target(
            name: "VaultKeyring",
            dependencies: ["VaultCrypto", "VaultProtocol"]
        ),
        .testTarget(
            name: "VaultKeyringTests",
            dependencies: ["VaultKeyring", "VaultCrypto", "VaultProtocol"]
        ),

        .target(
            name: "VaultStorage",
            dependencies: [
                "VaultCrypto",
                "VaultProtocol",
                .product(name: "SQLCipher", package: "SQLCipher.swift"),
            ],
            cSettings: [
                .define("SQLITE_HAS_CODEC", to: "1"),
            ]
        ),
        .testTarget(
            name: "VaultStorageTests",
            dependencies: [
                "VaultStorage",
                "VaultCrypto",
                "VaultProtocol",
                .product(name: "SQLCipher", package: "SQLCipher.swift"),
            ],
            cSettings: [
                .define("SQLITE_HAS_CODEC", to: "1"),
            ]
        ),

        .target(
            name: "VaultSecurityBridge",
            dependencies: ["VaultCrypto", "VaultProtocol", "VaultKeyring"]
        ),
        .testTarget(
            name: "VaultSecurityBridgeTests",
            dependencies: ["VaultSecurityBridge", "VaultCrypto", "VaultProtocol", "VaultKeyring"]
        ),

        // AutoFill extension least-privilege read facade (zero SQLCipher / VaultStorage).
        .target(
            name: "VaultReader",
            dependencies: [
                "VaultCrypto",
                "VaultProtocol",
                "VaultFido2",
                "VaultGenerators",
                "VaultKeyring",
                "VaultSecurityBridge",
            ]
        ),
        .testTarget(
            name: "VaultReaderTests",
            dependencies: [
                "VaultReader",
                "VaultCrypto",
                "VaultProtocol",
                "VaultFido2",
                "VaultGenerators",
                "VaultKeyring",
                "VaultSecurityBridge",
            ]
        ),

        // MARK: - L2: Domain Services
        .target(
            name: "VaultNetwork",
            dependencies: ["VaultCrypto", "VaultProtocol"]
        ),
        .testTarget(
            name: "VaultNetworkTests",
            dependencies: ["VaultNetwork", "VaultCrypto", "VaultProtocol"]
        ),

        .target(
            name: "VaultSync",
            dependencies: [
                "VaultCrypto",
                "VaultProtocol",
                "VaultKeyring",
                "VaultStorage",
                "VaultNetwork",
                "VaultGenerators",
                "VaultFido2",
            ]
        ),
        .testTarget(
            name: "VaultSyncTests",
            dependencies: [
                "VaultSync",
                "VaultCrypto",
                "VaultProtocol",
                "VaultKeyring",
                "VaultStorage",
                "VaultNetwork",
                "VaultGenerators",
                "VaultFido2",
            ]
        ),

        .target(
            name: "VaultTransfer",
            dependencies: ["VaultCrypto", "VaultProtocol"]
        ),
        .testTarget(
            name: "VaultTransferTests",
            dependencies: ["VaultTransfer", "VaultCrypto", "VaultProtocol"]
        ),

        .target(
            name: "VaultAudit",
            dependencies: ["VaultCrypto", "VaultProtocol", "VaultKeyring", "VaultStorage"]
        ),
        .testTarget(
            name: "VaultAuditTests",
            dependencies: ["VaultAudit", "VaultCrypto", "VaultProtocol", "VaultKeyring", "VaultStorage"]
        ),

        .target(
            name: "SSHAgentCore",
            dependencies: ["VaultCrypto", "VaultProtocol", "VaultKeyring", "VaultStorage"]
        ),
        .testTarget(
            name: "SSHAgentCoreTests",
            dependencies: ["SSHAgentCore", "VaultCrypto", "VaultProtocol", "VaultKeyring", "VaultStorage"]
        ),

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
        .testTarget(
            name: "VaultCoreAPIMacrosTests",
            dependencies: [
                "VaultCoreAPIMacros",
                "VaultCoreAPI",
                "VaultProtocol",
                .product(name: "SwiftSyntaxMacrosTestSupport", package: "swift-syntax"),
            ]
        ),

        // Pure-Swift protocol, DTO, and XPC wire contract with zero SQLCipher / networking / transfer deps.
        // macOS UI (`OpenVault.app`) and L3 layers depend ONLY on `VaultCoreAPI`, keeping
        // SQLCipher, VaultKeyring, VaultTransfer, and networking strictly inside `OpenVaultCore.xpc`.
        .target(
            name: "VaultCoreAPI",
            dependencies: [
                "VaultProtocol",
                "VaultCoreAPIMacros",
            ]
        ),

        .target(
            name: "VaultCore",
            dependencies: [
                "VaultCoreAPI",
                "VaultCrypto",
                "VaultProtocol",
                "VaultFido2",
                "VaultGenerators",
                "VaultKeyring",
                "VaultStorage",
                "VaultSecurityBridge",
                "VaultNetwork",
                "VaultSync",
                "VaultTransfer",
                "VaultAudit",
                "SSHAgentCore",
            ]
        ),
        .testTarget(
            name: "VaultCoreTests",
            dependencies: [
                "VaultCore",
                "VaultCoreAPI",
                "VaultCrypto",
                "VaultProtocol",
                "VaultFido2",
                "VaultGenerators",
                "VaultKeyring",
                "VaultStorage",
                "VaultSecurityBridge",
                "VaultNetwork",
                "VaultSync",
                "VaultTransfer",
                "VaultAudit",
                "SSHAgentCore",
            ]
        ),

        // MARK: - L3: Presentation
        .target(
            name: "VaultDesignSystem",
            resources: [.process("Resources")]
        ),
        .testTarget(
            name: "VaultDesignSystemTests",
            dependencies: ["VaultDesignSystem"]
        ),

        .target(
            name: "VaultViewModels",
            dependencies: [
                "VaultProtocol",
                "VaultGenerators",
                "VaultCoreAPI",
            ]
        ),
        .testTarget(
            name: "VaultViewModelsTests",
            dependencies: [
                "VaultViewModels",
                "VaultProtocol",
                "VaultGenerators",
                "VaultCoreAPI",
            ]
        ),

        .target(
            name: "VaultSharedUI",
            dependencies: [
                "VaultDesignSystem",
                "VaultViewModels",
                "VaultCoreAPI",
                "VaultProtocol",
                "VaultGenerators",
            ],
            resources: [.process("Resources")]
        ),
    ]
)
