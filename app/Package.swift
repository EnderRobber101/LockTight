// swift-tools-version: 6.0
import PackageDescription

// The LockTight Mac app: a thin SwiftUI client. All storage, crypto and Drive work happens in
// the bundled `locktight` command-line tool (Rust), which the app runs as a mount daemon and
// talks to over its control socket.
let swift5: [SwiftSetting] = [.swiftLanguageMode(.v5)]

let package = Package(
    name: "LockTight",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "LockTight", targets: ["LockTight"]),
    ],
    targets: [
        // Everything that can be tested without a window: models, the CLI runner, the
        // control-socket client, the mount daemon, quick unlock and the auto-lock rules.
        .target(name: "LockTightKit", swiftSettings: swift5),
        .executableTarget(name: "LockTight", dependencies: ["LockTightKit"], swiftSettings: swift5),
        .testTarget(name: "LockTightKitTests", dependencies: ["LockTightKit"], swiftSettings: swift5),
    ]
)
