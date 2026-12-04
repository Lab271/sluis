// swift-tools-version:5.9
// sluis-bar: the macOS menu bar app and service manager for `sluis proxy`.
// No third-party dependencies; not part of the sluis binary (the proxy starts
// no other programs). Build: `make bar-build`; test: `make bar-test`.
import PackageDescription

let package = Package(
    name: "SluisBar",
    platforms: [.macOS(.v12)],
    targets: [
        // Everything that can be tested without a screen: URLs, plists,
        // launchctl commands, install and uninstall.
        .target(name: "SluisBarCore"),
        // The command line and the AppKit menu.
        .executableTarget(name: "sluis-bar", dependencies: ["SluisBarCore"]),
        .testTarget(name: "SluisBarCoreTests", dependencies: ["SluisBarCore"]),
    ]
)
