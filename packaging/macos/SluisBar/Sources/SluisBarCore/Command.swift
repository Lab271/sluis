import Foundation

/// A `sluis-bar` command line.
public enum Command: Equatable {
    case install(setup: Bool, bar: Bool, sluis: String?, dryRun: Bool)
    case uninstall(undoSetup: Bool, dryRun: Bool)
    case start, stop, restart, status
    /// Renew the certificate now.
    case renew
    /// The menu bar app; launchd starts it.
    case run
    /// Print the version.
    case version
    case help
}

public let usage = """
usage: sluis-bar install [--no-setup] [--no-bar] [--sluis PATH] [--dry-run]
       sluis-bar uninstall [--keep-setup] [--dry-run]
       sluis-bar start | stop | restart | status
       sluis-bar renew
       sluis-bar run
       sluis-bar version

  install     run the proxy as a launchd service at login, with the menu bar icon,
              and point cargo, npm, uv, pip and go at it (`sluis setup`)
  uninstall   remove both, and put the package managers' config back
  start, stop, restart, status   the proxy service
  renew       renew the certificate now (`sluis renew`) and restart the proxy
  run         the menu bar app (launchd starts it; you rarely need to)
  version     print the version (also --version, -V)

  --no-setup    leave the package managers alone
  --no-bar      the proxy service only, no menu bar icon
  --keep-setup  uninstall without `sluis setup --undo`
  --sluis PATH  the sluis binary (default: next to sluis-bar, else on PATH)
  --dry-run     print what would change and change nothing
"""

/// Parses the arguments after `sluis-bar`; `nil` is a usage error.
public func parseCommand(_ arguments: [String]) -> Command? {
    guard let verb = arguments.first else { return .help }
    var rest = Array(arguments.dropFirst())
    func flag(_ name: String) -> Bool {
        guard let at = rest.firstIndex(of: name) else { return false }
        rest.remove(at: at)
        return true
    }
    switch verb {
    case "install":
        let setup = !flag("--no-setup")
        let bar = !flag("--no-bar")
        let dryRun = flag("--dry-run")
        var sluis: String?
        if let at = rest.firstIndex(of: "--sluis") {
            guard rest.indices.contains(at + 1) else { return nil }
            sluis = rest[at + 1]
            rest.removeSubrange(at...(at + 1))
        }
        return rest.isEmpty ? .install(setup: setup, bar: bar, sluis: sluis, dryRun: dryRun) : nil
    case "uninstall":
        let undo = !flag("--keep-setup")
        let dryRun = flag("--dry-run")
        return rest.isEmpty ? .uninstall(undoSetup: undo, dryRun: dryRun) : nil
    case "start", "stop", "restart", "status", "renew", "run":
        guard rest.isEmpty else { return nil }
        return [
            "start": Command.start, "stop": .stop, "restart": .restart,
            "status": .status, "renew": .renew, "run": .run,
        ][verb]
    case "version", "--version", "-V":
        return rest.isEmpty ? .version : nil
    case "help", "--help", "-h":
        return .help
    default:
        return nil
    }
}
