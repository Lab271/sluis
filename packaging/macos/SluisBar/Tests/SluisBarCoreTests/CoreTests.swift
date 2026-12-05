import XCTest

@testable import SluisBarCore

private let invite =
    "sluis-invite:https://sluis.example.com:7273#"
    + String(repeating: "ab", count: 32) + ":" + String(repeating: "cd", count: 32)

final class GateTests: XCTestCase {
    func testControlURLComesOutOfTheInvitation() {
        XCTAssertEqual(controlURL(invitation: invite), "https://sluis.example.com:7273")
        XCTAssertEqual(controlURL(invitation: "  \(invite)\n"), "https://sluis.example.com:7273")
    }

    func testNotAnInvitation() {
        XCTAssertNil(controlURL(invitation: "https://sluis.example.com:7273"))
        XCTAssertNil(controlURL(invitation: "sluis-invite:no-hash"))
        XCTAssertNil(controlURL(invitation: "sluis-invite:ftp://host#a:b"))
    }

    func testTheServerIsTheControlHostOnTheGatePort() {
        XCTAssertEqual(
            gateURL(control: "https://sluis.example.com:7273"), "https://sluis.example.com:7272")
        XCTAssertEqual(gateURL(control: "https://sluis.example.com"), "https://sluis.example.com:7272")
        XCTAssertEqual(gateURL(control: "http://127.0.0.1:7273"), "http://127.0.0.1:7272")
        XCTAssertEqual(gateURL(control: "https://[::1]:7273"), "https://[::1]:7272")
        XCTAssertNil(gateURL(control: "ftp://host:7273"))
        XCTAssertNil(gateURL(control: "not a url"))
    }

    func testServerValidation() {
        XCTAssertTrue(isValidServer("https://sluis.example.com:7272"))
        XCTAssertTrue(isValidServer("http://127.0.0.1:7272"))
        XCTAssertFalse(isValidServer("http://sluis.example.com:7272"), "plain HTTP off this machine")
        XCTAssertFalse(isValidServer("https://sluis.example.com"), "no port")
        XCTAssertFalse(isValidServer("sluis.example.com:7272"))
    }
}

final class ParseTests: XCTestCase {
    func testEnrolledStatus() {
        let out = """
            enrolled as laptop with https://sluis.example.com:7273
            certificate expires 2026-12-10T10:00:00Z (in 120h)
            last renewal: none yet
            """
        let enrollment = parseStatus(out)
        XCTAssertEqual(enrollment?.name, "laptop")
        XCTAssertEqual(enrollment?.control, "https://sluis.example.com:7273")
        XCTAssertEqual(enrollment?.lines.count, 3)
    }

    func testMenuHasTwoLines() {
        let enrollment = parseStatus("""
            enrolled as laptop with https://sluis.example.com:7273
            certificate expires 2026-12-10T10:00:00Z (in 120h)
            last renewal: none yet
            """)!
        XCTAssertEqual(menuLines(enrollment, server: nil), [
            "enrolled as laptop with https://sluis.example.com:7272",
            "certificate expires 2026-12-10T10:00:00Z (in 120h) · last renewal: none yet",
        ])
        XCTAssertEqual(menuLines(enrollment, server: "https://other:7272")[0],
            "enrolled as laptop with https://sluis.example.com:7272 · server https://other:7272")
    }

    func testNotEnrolled() {
        XCTAssertNil(parseStatus("not enrolled (run `sluis login`)\n"))
        XCTAssertNil(parseStatus(""))
        XCTAssertNil(parseStatus("sluis: no such file"))
    }

    func testJobStates() {
        XCTAssertEqual(parseJob("gui/502/x = {\n\tstate = running\n\tpid = 4242\n}"), .loaded(pid: 4242))
        XCTAssertEqual(parseJob("gui/502/x = {\n\tstate = not running\n}"), .loaded(pid: nil))
        XCTAssertTrue(JobState.loaded(pid: 1).running)
        XCTAssertFalse(JobState.loaded(pid: nil).running)
        XCTAssertFalse(JobState.notLoaded.running)
    }

    func testControls() {
        // Running: Stop and Restart, no Start.
        XCTAssertEqual(
            controls(proxy: .loaded(pid: 7), enrolled: true),
            Controls(start: false, stop: true, restart: true))
        // Stopped, or loaded but not running: only Start.
        XCTAssertEqual(
            controls(proxy: .notLoaded, enrolled: true),
            Controls(start: true, stop: false, restart: false))
        XCTAssertEqual(
            controls(proxy: .loaded(pid: nil), enrolled: true),
            Controls(start: true, stop: false, restart: false))
        // Not enrolled: nothing to start.
        XCTAssertEqual(
            controls(proxy: .notLoaded, enrolled: false),
            Controls(start: false, stop: false, restart: false))
    }

    func testCommands() {
        XCTAssertEqual(parseCommand([]), .help)
        XCTAssertEqual(
            parseCommand(["install"]), .install(setup: true, bar: true, sluis: nil, dryRun: false))
        XCTAssertEqual(
            parseCommand(["install", "--no-setup", "--no-bar", "--dry-run", "--sluis", "/x/sluis"]),
            .install(setup: false, bar: false, sluis: "/x/sluis", dryRun: true))
        XCTAssertEqual(parseCommand(["uninstall", "--keep-setup"]), .uninstall(undoSetup: false, dryRun: false))
        XCTAssertEqual(parseCommand(["restart"]), .restart)
        XCTAssertEqual(parseCommand(["renew"]), .renew)
        XCTAssertEqual(parseCommand(["run"]), .run)
        for spelling in ["version", "--version", "-V"] {
            XCTAssertEqual(parseCommand([spelling]), .version, spelling)
        }
        XCTAssertNil(parseCommand(["version", "now"]))
        XCTAssertNil(parseCommand(["install", "--sluis"]))
        XCTAssertNil(parseCommand(["install", "--bogus"]))
        XCTAssertNil(parseCommand(["start", "now"]))
        XCTAssertNil(parseCommand(["frobnicate"]))
    }
}

final class PlistTests: XCTestCase {
    private func parsed(_ plist: [String: Any]) throws -> [String: Any] {
        try XCTUnwrap(
            PropertyListSerialization.propertyList(from: xml(plist), format: nil) as? [String: Any])
    }

    func testProxyAgent() throws {
        let plist = try parsed(
            proxyAgent(sluis: "/opt/homebrew/bin/sluis", server: nil, log: "/l/proxy.log", environment: [:]))
        XCTAssertEqual(plist["Label"] as? String, "io.lab271.sluis")
        XCTAssertEqual(plist["ProgramArguments"] as? [String], ["/opt/homebrew/bin/sluis", "proxy"])
        XCTAssertEqual(plist["KeepAlive"] as? Bool, true)
        XCTAssertEqual(plist["RunAtLoad"] as? Bool, true)
        XCTAssertEqual(plist["StandardOutPath"] as? String, "/l/proxy.log")
        XCTAssertNil(plist["EnvironmentVariables"])
    }

    func testProxyAgentWithAServer() throws {
        let data = try xml(
            proxyAgent(sluis: "/s", server: "https://h:9000", log: "/l", environment: ["XDG_DATA_HOME": "/d"]))
        XCTAssertEqual(serverOverride(inPlist: data), "https://h:9000")
        let plist = try parsed(proxyAgent(sluis: "/s", server: nil, log: "/l", environment: ["XDG_DATA_HOME": "/d"]))
        XCTAssertEqual((plist["EnvironmentVariables"] as? [String: String])?["XDG_DATA_HOME"], "/d")
        XCTAssertNil(serverOverride(inPlist: try xml(proxyAgent(sluis: "/s", server: nil, log: "/l", environment: [:]))))
    }

    func testBarAgentStaysQuitAfterQuit() throws {
        let plist = try parsed(barAgent(bar: "/opt/homebrew/bin/sluis-bar", environment: [:]))
        XCTAssertEqual(plist["Label"] as? String, "io.lab271.sluis-bar")
        XCTAssertEqual(plist["ProgramArguments"] as? [String], ["/opt/homebrew/bin/sluis-bar", "run"])
        XCTAssertEqual((plist["KeepAlive"] as? [String: Bool])?["SuccessfulExit"], false)
        XCTAssertEqual(plist["LimitLoadToSessionType"] as? String, "Aqua")
    }

    func testOnlyTheXDGVariablesAreCarried() {
        let carried = carriedEnvironment([
            "XDG_DATA_HOME": "/d", "XDG_STATE_HOME": "", "PATH": "/bin", "AWS_SECRET_ACCESS_KEY": "x",
        ])
        XCTAssertEqual(carried, ["XDG_DATA_HOME": "/d"])
    }
}

/// Records every command, answers `launchctl print` as "not loaded" and
/// `sluis status` as enrolled (or not).
private final class FakeRunner: Runner {
    var calls: [String] = []
    var inputs: [String] = []
    var enrolled = true
    var loginStatus: Int32 = 0
    var renewStatus: Int32 = 0
    /// The proxy's pid when launchd has it running.
    var proxyPid: Int?

    func run(_ executable: String, _ arguments: [String], input: String?) -> Output {
        calls.append(([executable] + arguments).joined(separator: " "))
        if let input { inputs.append(input) }
        switch (executable, arguments.first) {
        case ("/bin/launchctl", "print"):
            if let proxyPid { return Output(status: 0, text: "state = running\n\tpid = \(proxyPid)\n") }
            return Output(status: 113, text: "Could not find service")
        case (_, "renew"):
            return Output(
                status: renewStatus,
                text: renewStatus == 0 ? "renewed laptop, expires in 30 days\n" : "server unreachable\n")
        case (_, "status"):
            return Output(
                status: 0,
                text: enrolled
                    ? "enrolled as laptop with https://sluis.example.com:7273\ncertificate expires soon\n"
                    : "not enrolled (run `sluis login`)\n")
        case (_, "login"): return Output(status: loginStatus, text: loginStatus == 0 ? "enrolled as laptop\n" : "cannot reach host\n")
        default: return Output(status: 0, text: "")
        }
    }
}

final class ServiceTests: XCTestCase {
    private var home: String!
    private var runner: FakeRunner!
    private var said: [String]!

    override func setUpWithError() throws {
        home = NSTemporaryDirectory() + "sluis-bar-test-\(UUID().uuidString)"
        try FileManager.default.createDirectory(atPath: home, withIntermediateDirectories: true)
        runner = FakeRunner()
        said = []
    }

    override func tearDown() {
        try? FileManager.default.removeItem(atPath: home)
    }

    private func service(dryRun: Bool = false) -> Service {
        Service(
            paths: Paths(home: home), sluis: "/opt/homebrew/bin/sluis",
            bar: "/opt/homebrew/bin/sluis-bar", runner: runner,
            environment: ["XDG_DATA_HOME": "/d"], uid: 502, dryRun: dryRun,
            say: { [unowned self] in said.append($0) })
    }

    private func plistExists(_ label: String) -> Bool {
        FileManager.default.fileExists(atPath: Paths(home: home).plist(label))
    }

    func testRenewRestartsARunningProxyToUseTheNewCertificate() throws {
        runner.proxyPid = 4242
        let lines = try service().renew()
        XCTAssertTrue(runner.calls.contains("/opt/homebrew/bin/sluis renew"))
        XCTAssertTrue(runner.calls.contains("/bin/launchctl kickstart -k gui/502/io.lab271.sluis"))
        XCTAssertEqual(lines.first, "renewed laptop, expires in 30 days")
        XCTAssertEqual(lines.last, "proxy: restarted with the new certificate")
    }

    func testRenewLeavesAStoppedProxyStopped() throws {
        _ = try service().renew()
        XCTAssertTrue(runner.calls.contains("/opt/homebrew/bin/sluis renew"))
        XCTAssertFalse(runner.calls.contains { $0.contains("kickstart") })
    }

    func testRenewFailureIsReportedAndTheProxyIsLeftAlone() {
        runner.proxyPid = 4242
        runner.renewStatus = 1
        XCTAssertThrowsError(try service().renew()) { XCTAssertEqual("\($0)", "server unreachable") }
        XCTAssertFalse(runner.calls.contains { $0.contains("kickstart") })
    }

    func testInstallWhenEnrolled() throws {
        let service = service()
        try service.install(setup: true, bar: .start)
        XCTAssertTrue(plistExists(Labels.proxy))
        XCTAssertTrue(plistExists(Labels.bar))
        XCTAssertTrue(service.installed)
        XCTAssertTrue(runner.calls.contains("/opt/homebrew/bin/sluis setup"))
        XCTAssertTrue(runner.calls.contains("/bin/launchctl enable gui/502/io.lab271.sluis"))
        XCTAssertTrue(runner.calls.contains("/bin/launchctl bootstrap gui/502 \(home!)/Library/LaunchAgents/io.lab271.sluis.plist"))
        XCTAssertTrue(runner.calls.contains("/bin/launchctl bootstrap gui/502 \(home!)/Library/LaunchAgents/io.lab271.sluis-bar.plist"))
        XCTAssertNil(service.serverOverride(), "the proxy reads the server from the enrollment")
    }

    func testInstallWhenNotEnrolledLeavesTheProxyOffAndTheConfigAlone() throws {
        runner.enrolled = false
        try service().install(setup: true, bar: .start)
        XCTAssertFalse(runner.calls.contains("/opt/homebrew/bin/sluis setup"), "no proxy yet: do not point cargo at it")
        XCTAssertTrue(runner.calls.contains("/bin/launchctl disable gui/502/io.lab271.sluis"))
        XCTAssertFalse(runner.calls.contains { $0.contains("bootstrap gui/502") && $0.contains("io.lab271.sluis.plist") })
        XCTAssertTrue(said.contains { $0.contains("not enrolled") })
    }

    func testInstallWithoutTheBarWritesNoBarAgent() throws {
        try service().install(setup: false, bar: .none)
        XCTAssertFalse(plistExists(Labels.bar))
        XCTAssertFalse(runner.calls.contains("/opt/homebrew/bin/sluis setup"))
    }

    func testRegisteringTheBarDoesNotStartASecondCopy() throws {
        try service().install(setup: true, bar: .register)
        XCTAssertTrue(plistExists(Labels.bar))
        XCTAssertFalse(runner.calls.contains { $0.contains("bootstrap") && $0.contains("sluis-bar.plist") })
    }

    func testDryRunChangesNothing() throws {
        try service(dryRun: true).install(setup: true, bar: .start)
        XCTAssertFalse(plistExists(Labels.proxy))
        XCTAssertFalse(runner.calls.contains { $0.contains("bootstrap") || $0.hasSuffix("sluis setup") })
        XCTAssertTrue(said.contains { $0.hasPrefix("would write") })
    }

    func testInstallRetiresTheBrewServiceAndTheSwiftBarPlugin() throws {
        let paths = Paths(home: home)
        try FileManager.default.createDirectory(atPath: paths.agents, withIntermediateDirectories: true)
        FileManager.default.createFile(atPath: paths.brewAgent("sluis"), contents: Data())
        let plugins = (paths.swiftBarPlugin as NSString).deletingLastPathComponent
        try FileManager.default.createDirectory(atPath: plugins, withIntermediateDirectories: true)
        FileManager.default.createFile(atPath: paths.swiftBarPlugin, contents: Data())
        try service().install(setup: false, bar: .none)
        XCTAssertFalse(FileManager.default.fileExists(atPath: paths.swiftBarPlugin))
        XCTAssertTrue(said.contains { $0.contains("brew service sluis") })
    }

    func testStopDisablesSoItStaysStopped() throws {
        let service = service()
        try service.install(setup: false, bar: .none)
        runner.calls = []
        try service.stop()
        XCTAssertEqual(runner.calls.first, "/bin/launchctl disable gui/502/io.lab271.sluis")
    }

    func testStartBeforeInstallSaysSo() {
        XCTAssertThrowsError(try service().start()) {
            XCTAssertTrue("\($0)".contains("not installed"))
        }
    }

    func testUninstallUndoesSetupAndRemovesBothAgentsBarLast() throws {
        let service = service()
        try service.install(setup: true, bar: .start)
        runner.calls = []
        try service.uninstall(undoSetup: true)
        XCTAssertFalse(plistExists(Labels.proxy))
        XCTAssertFalse(plistExists(Labels.bar))
        XCTAssertEqual(runner.calls.first, "/opt/homebrew/bin/sluis setup --undo")
        let enables = runner.calls.filter { $0.contains(" enable ") }
        XCTAssertEqual(enables.last, "/bin/launchctl enable gui/502/io.lab271.sluis-bar")
    }

    func testLoginPassesTheInvitationOnStdinAndStartsTheProxy() throws {
        let service = service()
        try service.install(setup: false, bar: .none)
        runner.calls = []
        let lines = try service.login(invitation: invite, server: "https://sluis.example.com:7272")
        XCTAssertEqual(runner.inputs, [invite])
        XCTAssertTrue(runner.calls.contains("/opt/homebrew/bin/sluis login --code -"))
        XCTAssertFalse(runner.calls.contains { $0.contains(String(repeating: "cd", count: 32)) }, "the secret is never on a command line")
        XCTAssertNil(service.serverOverride(), "the derived server needs no flag")
        XCTAssertTrue(runner.calls.contains("/bin/launchctl kickstart -k gui/502/io.lab271.sluis"))
        XCTAssertTrue(lines.last?.contains("https://sluis.example.com:7272") == true)
    }

    func testLoginWithAnotherServerWritesItIntoThePlist() throws {
        let service = service()
        try service.install(setup: false, bar: .none)
        _ = try service.login(invitation: invite, server: "https://sluis.example.com:9000")
        XCTAssertEqual(service.serverOverride(), "https://sluis.example.com:9000")
    }

    func testLoginRefusesWhatIsNotAnInvitationOrServer() throws {
        let service = service()
        XCTAssertThrowsError(try service.login(invitation: "hello", server: nil))
        XCTAssertThrowsError(try service.login(invitation: invite, server: "http://example.com:7272"))
        XCTAssertTrue(runner.inputs.isEmpty, "nothing was sent to sluis")
    }

    func testLoginFailureCarriesSluisMessage() {
        runner.loginStatus = 1
        XCTAssertThrowsError(try service().login(invitation: invite, server: nil)) {
            XCTAssertEqual("\($0)", "cannot reach host")
        }
    }
}
