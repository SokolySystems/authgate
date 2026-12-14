// swift-tools-version: 6.1
// At the repository root so apps can depend on this repo by URL; the sources live in swift/.
import PackageDescription

let package = Package(
    name: "authgate",
    platforms: [.iOS(.v17), .macOS(.v14), .visionOS(.v2)],
    products: [.library(name: "AuthgateKit", targets: ["AuthgateKit"])],
    targets: [
        .target(name: "AuthgateKit", path: "swift/AuthgateKit/Sources/AuthgateKit"),
        .testTarget(
            name: "AuthgateKitTests",
            dependencies: ["AuthgateKit"],
            path: "swift/AuthgateKit/Tests/AuthgateKitTests"
        ),
    ]
)
