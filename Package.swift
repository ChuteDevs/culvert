// swift-tools-version: 5.8

import PackageDescription

let package = Package(
    name: "Culvert",
    platforms: [.macOS(.v11), .iOS(.v13), .tvOS(.v13)],
    products: [
        .library(name: "Culvert", targets: ["Culvert"]),
    ],
    dependencies: [
        .package(url: "https://github.com/jedisct1/swift-sodium.git", from: "0.12.0"),
    ],
    targets: [
        .target(
            name: "Culvert",
            dependencies: [.product(name: "Clibsodium", package: "swift-sodium")]
        ),
        .testTarget(
            name: "CulvertTests",
            dependencies: ["Culvert"],
            cSettings: [.headerSearchPath("../../Sources/Culvert")]
        ),
    ]
)
