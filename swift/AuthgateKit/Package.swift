// swift-tools-version: 6.1
import PackageDescription

let package = Package(
    name: "AuthgateKit",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [.library(name: "AuthgateKit", targets: ["AuthgateKit"])],
    targets: [
        .target(name: "AuthgateKit"),
        .testTarget(name: "AuthgateKitTests", dependencies: ["AuthgateKit"]),
    ]
)
