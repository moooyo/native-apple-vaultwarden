// swift-tools-version: 6.2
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
    ],
    targets: [
        // MARK: - L0: Pure Cryptography, Generators, Protocol, FIDO2
        .target(
            name: "CArgon2",
            publicHeadersPath: "include"
        ),
        .target(
            name: "VaultCrypto",
            dependencies: ["CArgon2"]
        ),
        .testTarget(
            name: "VaultCryptoTests",
            dependencies: ["VaultCrypto"],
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

        // AutoFill extension least-privilege read facade (strictly <120 MB link graph).
        .target(
            name: "VaultReader",
            dependencies: [
                "VaultCrypto",
                "VaultProtocol",
                "VaultFido2",
                "VaultGenerators",
                "VaultKeyring",
                "VaultStorage",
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
                "VaultStorage",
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

        // Pure-Swift protocol, DTO, and XPC wire contract with zero SQLCipher / networking deps.
        // macOS UI (`OpenVault.app`) and L3 layers depend ONLY on `VaultCoreAPI`, keeping
        // SQLCipher, VaultKeyring, and networking strictly inside `OpenVaultCore.xpc`.
        .target(
            name: "VaultCoreAPI",
            dependencies: [
                "VaultProtocol",
                "VaultTransfer",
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
                "VaultTransfer",
            ]
        ),
        .testTarget(
            name: "VaultViewModelsTests",
            dependencies: [
                "VaultViewModels",
                "VaultProtocol",
                "VaultGenerators",
                "VaultCoreAPI",
                "VaultTransfer",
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
                "VaultTransfer",
            ],
            resources: [.process("Resources")]
        ),
    ]
)
