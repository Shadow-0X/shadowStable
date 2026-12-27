// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "shadowStable",
    defaultLocalization: "en",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .executable(
            name: "shadowStable",
            targets: ["ShadowStable"]
        )
    ],
    targets: [
        .executableTarget(
            name: "ShadowStable",
            path: "Sources/ShadowStable",
            resources: [.process("Resources")]
        ),
        .testTarget(
            name: "ShadowStableTests",
            dependencies: ["ShadowStable"],
            path: "Tests/ShadowStableTests"
        )
    ]
)
