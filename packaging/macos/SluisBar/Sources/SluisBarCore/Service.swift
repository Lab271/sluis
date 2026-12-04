import Foundation

public struct ServiceError: Error, CustomStringConvertible {
    public let description: String
    public init(_ description: String) { self.description = description }
}

/// Where things live, relative to the user's home.
public struct Paths {
    public let home: String
    public init(home: String) { self.home = home }

    public var agents: String { home + "/Library/LaunchAgents" }
    public func plist(_ label: String) -> String { agents + "/\(label).plist" }
    public var logDir: String { home + "/Library/Logs/sluis" }
    public var proxyLog: String { logDir + "/proxy.log" }
    /// The plugin the SwiftBar-based `sluis-menubar` wrote.
    public var swiftBarPlugin: String {
        home + "/Library/Application Support/SwiftBar/Plugins/sluis.30s.sh"
    }
    /// The agent `brew services start sluis` writes.
    public func brewAgent(_ formula: String) -> String { plist("sh.brew.\(formula)") }
}

/// How the menu bar app is part of an install.
public enum BarMode {
    /// Service only: no icon.
    case none
    /// The agent is written, so the icon comes back at login, but not started:
    /// the app that asked for the install is already running.
    case register
    /// Written and started.
    case start
}

/// Install, remove and run the sluis proxy as a launchd agent, with the menu
/// bar app next to it.
public final class Service {
    public let paths: Paths
    public let sluis: String
    public let bar: String
    let launchd: Launchd
    let runner: Runner
    let environment: [String: String]
    let dryRun: Bool
    let say: (String) -> Void

    public init(
        paths: Paths, sluis: String, bar: String, runner: Runner,
        environment: [String: String], uid: UInt32, dryRun: Bool = false,
        say: @escaping (String) -> Void
    ) {
        self.paths = paths
        self.sluis = sluis
        self.bar = bar
        self.runner = runner
        self.environment = environment
        self.dryRun = dryRun
        self.say = say
        self.launchd = Launchd(runner: runner, uid: uid, dryRun: dryRun, say: say)
    }

    public var installed: Bool {
        FileManager.default.fileExists(atPath: paths.plist(Labels.proxy))
    }

    public func proxyState() -> JobState { launchd.state(Labels.proxy) }
    public func barState() -> JobState { launchd.state(Labels.bar) }

    /// This machine's enrollment, or `nil` when it has none.
    public func enrollment() -> Enrollment? {
        parseStatus(runner.run(sluis, ["status"], input: nil).text)
    }

    /// The `--server` the proxy plist carries, when it has one.
    public func serverOverride() -> String? {
        FileManager.default.contents(atPath: paths.plist(Labels.proxy))
            .flatMap { SluisBarCore.serverOverride(inPlist: $0) }
    }

    /// The server the proxy talks to: the override, else the enrolled control
    /// URL's host on the gate port.
    public func server() -> String? {
        serverOverride() ?? enrollment().flatMap { gateURL(control: $0.control) }
    }

    // MARK: install

    /// Write the agents, take the proxy over from `brew services` and the old
    /// SwiftBar plugin, point the package managers at the proxy (`setup`), and
    /// start what can start. Safe to run again.
    public func install(setup: Bool, bar mode: BarMode) throws {
        retireBrewServices()
        retireSwiftBar()
        try writeProxyPlist(server: serverOverride())
        if mode != .none {
            try write(
                try xml(barAgent(bar: bar, environment: carriedEnvironment(environment))),
                to: paths.plist(Labels.bar))
        }
        if enrollment() != nil {
            if setup { try runSetup(["setup"]) }
            launchd.start(label: Labels.proxy, plist: paths.plist(Labels.proxy))
            say("proxy: started")
        } else {
            // Without a certificate the proxy would fail and be restarted forever.
            launchd.change(["disable", "\(launchd.domain)/\(Labels.proxy)"])
            say("not enrolled yet: use \"Log in…\" in the menu bar icon, or `sluis login --code 'sluis-invite:...'` and then `sluis-bar install` again")
        }
        if mode == .start {
            launchd.start(label: Labels.bar, plist: paths.plist(Labels.bar))
        }
    }

    /// Stop and remove both agents, and put the package managers' config back.
    /// The menu bar app goes last: stopping it ends the process that may be
    /// running this.
    public func uninstall(undoSetup: Bool) throws {
        if undoSetup { try runSetup(["setup", "--undo"]) }
        launchd.remove(label: Labels.proxy)
        try remove(paths.plist(Labels.proxy))
        say("proxy: removed")
        try remove(paths.plist(Labels.bar))
        launchd.remove(label: Labels.bar)
        say("menu bar app: removed")
    }

    // MARK: run

    public func start() throws {
        try requireInstalled()
        launchd.start(label: Labels.proxy, plist: paths.plist(Labels.proxy))
    }

    public func stop() throws {
        try requireInstalled()
        launchd.stop(label: Labels.proxy)
    }

    public func restart() throws {
        try requireInstalled()
        launchd.restart(label: Labels.proxy, plist: paths.plist(Labels.proxy))
    }

    // MARK: certificate

    /// Renew the certificate now (`sluis renew`). The proxy reads its
    /// certificate at start, so a running one is restarted to use the new one.
    /// Returns the lines to show.
    public func renew() throws -> [String] {
        let out = runner.run(sluis, ["renew"], input: nil)
        guard out.status == 0 else {
            throw ServiceError(out.text.trimmingCharacters(in: .whitespacesAndNewlines))
        }
        var lines = out.text.split(whereSeparator: \.isNewline).map(String.init)
        if proxyState().running {
            launchd.change(["kickstart", "-k", "\(launchd.domain)/\(Labels.proxy)"])
            lines.append("proxy: restarted with the new certificate")
        }
        return lines
    }

    // MARK: login

    /// Enroll with an invitation, and aim the proxy at `server` (the invitation's
    /// host on the gate port when nil). Then point the package managers at the
    /// proxy and start it, when it is installed. Returns the lines to show.
    public func login(invitation: String, server: String?) throws -> [String] {
        guard let control = controlURL(invitation: invitation) else {
            throw ServiceError("not an invitation: sluis-invite:URL#FINGERPRINT:SECRET")
        }
        let derived = gateURL(control: control)
        if let server, !isValidServer(server) {
            throw ServiceError("not a server URL: \(server) (https://HOST:PORT)")
        }
        let out = runner.run(sluis, ["login", "--code", "-"], input: invitation)
        guard out.status == 0 else {
            throw ServiceError(out.text.trimmingCharacters(in: .whitespacesAndNewlines))
        }
        var lines = out.text.split(whereSeparator: \.isNewline).map(String.init)
        if installed {
            // The default needs no flag: the proxy reads it from the enrollment.
            let override = server == derived ? nil : server
            try writeProxyPlist(server: override)
            try runSetup(["setup"])
            launchd.start(label: Labels.proxy, plist: paths.plist(Labels.proxy))
            launchd.change(["kickstart", "-k", "\(launchd.domain)/\(Labels.proxy)"])
            lines.append("proxy: started, server \(server ?? derived ?? "?")")
        }
        return lines
    }

    // MARK: pieces

    func requireInstalled() throws {
        guard installed else { throw ServiceError("not installed: run `sluis-bar install`") }
    }

    func writeProxyPlist(server: String?) throws {
        if !dryRun {
            try FileManager.default.createDirectory(
                atPath: paths.logDir, withIntermediateDirectories: true)
        }
        let plist = proxyAgent(
            sluis: sluis, server: server, log: paths.proxyLog,
            environment: carriedEnvironment(environment))
        try write(try xml(plist), to: paths.plist(Labels.proxy))
    }

    func runSetup(_ arguments: [String]) throws {
        if dryRun {
            say("would run: \(sluis) \(arguments.joined(separator: " "))")
            return
        }
        let out = runner.run(sluis, arguments, input: nil)
        guard out.status == 0 else {
            throw ServiceError(
                "sluis \(arguments.joined(separator: " ")) failed: "
                    + out.text.trimmingCharacters(in: .whitespacesAndNewlines))
        }
    }

    /// `brew services` and sluis-bar would both want port 7271: stop the brew one.
    func retireBrewServices() {
        for formula in ["sluis", "sluis-source"]
        where FileManager.default.fileExists(atPath: paths.brewAgent(formula)) {
            say("stopping the brew service \(formula) (sluis-bar runs the proxy now)")
            if dryRun {
                say("would run: brew services stop \(formula)")
            } else if let brew = findExecutable("brew", in: ["/opt/homebrew/bin", "/usr/local/bin"]) {
                _ = runner.run(brew, ["services", "stop", formula], input: nil)
            } else {
                say("brew not found: run `brew services stop \(formula)` yourself")
            }
        }
    }

    /// The SwiftBar plugin the old `sluis-menubar` wrote. SwiftBar itself stays.
    func retireSwiftBar() {
        guard FileManager.default.fileExists(atPath: paths.swiftBarPlugin) else { return }
        say("removing the old SwiftBar plugin (SwiftBar itself stays installed)")
        try? remove(paths.swiftBarPlugin)
    }

    func write(_ data: Data, to path: String) throws {
        if dryRun {
            say("would write \(path):\n" + String(decoding: data, as: UTF8.self))
            return
        }
        try FileManager.default.createDirectory(
            atPath: (path as NSString).deletingLastPathComponent,
            withIntermediateDirectories: true)
        try data.write(to: URL(fileURLWithPath: path), options: .atomic)
    }

    func remove(_ path: String) throws {
        if dryRun {
            say("would remove \(path)")
        } else if FileManager.default.fileExists(atPath: path) {
            try FileManager.default.removeItem(atPath: path)
        }
    }
}
