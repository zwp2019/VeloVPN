// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "VeloVPN",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .library(name: "VeloVPNProtocol", targets: ["VeloVPNProtocol"]),
        .executable(name: "velovpn-core", targets: ["velovpn-core"]),
        .executable(name: "VeloVPN", targets: ["VeloVPN"])
    ],
    targets: [
        .target(
            name: "VeloVPNProtocol",
            dependencies: []
        ),
        .executableTarget(
            name: "velovpn-core",
            dependencies: ["VeloVPNProtocol"]
        ),
        .executableTarget(
            name: "VeloVPN",
            dependencies: ["VeloVPNProtocol"]
        ),
        .testTarget(
            name: "VeloVPNProtocolTests",
            dependencies: ["VeloVPNProtocol"]
        )
    ]
)
