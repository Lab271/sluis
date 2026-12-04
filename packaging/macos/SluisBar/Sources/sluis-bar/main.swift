import AppKit
import Foundation
import SluisBarCore

func fail(_ message: String, code: Int32 = 1) -> Never {
    FileHandle.standardError.write(Data("sluis-bar: \(message)\n".utf8))
    exit(code)
}

let environment = ProcessInfo.processInfo.environment

/// This binary's path as it was started, symlinks and all: with Homebrew that
/// is `/opt/homebrew/bin/sluis-bar`, which survives `brew upgrade`; the Cellar
/// path behind it does not.
func startedAs() -> String {
    let first = CommandLine.arguments[0]
    if first.contains("/") {
        return URL(fileURLWithPath: first).standardizedFileURL.path
    }
    let directories = (environment["PATH"] ?? "").split(separator: ":").map(String.init)
    return findExecutable(first, in: directories) ?? first
}

/// The sluis binary: `--sluis`, else the one next to this binary (the same
/// brew prefix), else the first on PATH.
func locateSluis(_ override: String?, bar: String) -> String {
    if let override { return override }
    let beside = (bar as NSString).deletingLastPathComponent
    let path = (environment["PATH"] ?? "").split(separator: ":").map(String.init)
    guard let found = findExecutable("sluis", in: [beside] + path) else {
        fail("cannot find sluis: put it next to sluis-bar or on PATH, or give --sluis PATH")
    }
    return found
}

func makeService(sluis override: String? = nil, dryRun: Bool = false) -> Service {
    let bar = startedAs()
    return Service(
        paths: Paths(home: environment["HOME"] ?? NSHomeDirectory()),
        sluis: locateSluis(override, bar: bar), bar: bar, runner: ProcessRunner(),
        environment: environment, uid: getuid(), dryRun: dryRun,
        say: { print($0) })
}

/// Prints the state of the service; true when the proxy is running.
func printStatus(_ service: Service) -> Bool {
    let proxy = service.proxyState()
    print("service:  \(service.installed ? "installed" : "not installed (sluis-bar install)")")
    switch proxy {
    case .notLoaded: print("proxy:    stopped")
    case .loaded(let pid?): print("proxy:    running (pid \(pid))")
    case .loaded(nil): print("proxy:    loaded, not running (see the log)")
    }
    print("menu bar: \(service.barState().running ? "running" : "not running")")
    if let enrollment = service.enrollment() {
        for line in enrollment.lines { print("  " + line) }
        print("server:   \(service.server() ?? "unknown")")
    } else {
        print("not enrolled: use \"Log in…\" in the menu bar icon, or `sluis login`")
    }
    print("log:      \(service.paths.proxyLog)")
    return proxy.running
}

/// launchd answers at once; the process is up a moment later.
func settle() { Thread.sleep(forTimeInterval: 1) }

guard let command = parseCommand(Array(CommandLine.arguments.dropFirst())) else {
    FileHandle.standardError.write(Data((usage + "\n").utf8))
    exit(2)
}

do {
    switch command {
    case .help:
        print(usage)
    case .version:
        print("sluis-bar \(version)")
    case .install(let setup, let bar, let sluis, let dryRun):
        let service = makeService(sluis: sluis, dryRun: dryRun)
        try service.install(setup: setup, bar: bar ? .start : .none)
        if !dryRun {
            settle()
            _ = printStatus(service)
        }
    case .uninstall(let undoSetup, let dryRun):
        try makeService(dryRun: dryRun).uninstall(undoSetup: undoSetup)
    case .start:
        let service = makeService()
        try service.start()
        settle()
        exit(printStatus(service) ? 0 : 1)
    case .stop:
        let service = makeService()
        try service.stop()
        exit(printStatus(service) ? 1 : 0)
    case .restart:
        let service = makeService()
        try service.restart()
        settle()
        exit(printStatus(service) ? 0 : 1)
    case .renew:
        for line in try makeService().renew() { print(line) }
    case .status:
        exit(printStatus(makeService()) ? 0 : 1)
    case .run:
        runBar(makeService())
    }
} catch {
    fail("\(error)")
}
