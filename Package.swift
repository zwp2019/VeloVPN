// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "UniVPNClient",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .library(name: "UniVPNProtocol", targets: ["UniVPNProtocol"]),
        .executable(name: "univpn-core", targets: ["univpn-core"]),
        .executable(name: "UniVPNApp", targets: ["UniVPNApp"])
    ],
    targets: [
        .target(
            name: "UniVPNProtocol",
            dependencies: []
        ),
        .executableTarget(
            name: "univpn-core",
            dependencies: ["UniVPNProtocol"]
        ),
        .executableTarget(
            name: "UniVPNApp",
            dependencies: ["UniVPNProtocol"]
        ),
        .testTarget(
            name: "UniVPNProtocolTests",
            dependencies: ["UniVPNProtocol"]
        )
    ]
)
