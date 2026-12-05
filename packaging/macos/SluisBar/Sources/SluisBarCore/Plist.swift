import Foundation

/// The launchd labels sluis-bar manages.
public enum Labels {
    /// `sluis proxy`.
    public static let proxy = "io.lab271.sluis"
    /// The menu bar app itself.
    public static let bar = "io.lab271.sluis-bar"
}

/// The XDG variables sluis honours (`sluis_core::dirs`). A launchd agent does
/// not see the shell's environment, so the ones set at install time are
/// written into the plists: `sluis login` in a terminal and the proxy under
/// launchd must read the same credentials.
public func carriedEnvironment(_ environment: [String: String]) -> [String: String] {
    let names = ["XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME"]
    var carried: [String: String] = [:]
    for name in names {
        if let value = environment[name], !value.isEmpty { carried[name] = value }
    }
    return carried
}

/// The proxy's agent: `sluis proxy`, at login, restarted when it stops. With
/// no `server` it runs without `--server` and uses the one it enrolled with
/// (the control URL's host on the gate port).
public func proxyAgent(
    sluis: String, server: String?, log: String, environment: [String: String]
) -> [String: Any] {
    var arguments = [sluis, "proxy"]
    if let server { arguments += ["--server", server] }
    var plist: [String: Any] = [
        "Label": Labels.proxy,
        "ProgramArguments": arguments,
        "RunAtLoad": true,
        "KeepAlive": true,
        "StandardOutPath": log,
        "StandardErrorPath": log,
    ]
    if !environment.isEmpty { plist["EnvironmentVariables"] = environment }
    return plist
}

/// The menu bar app's agent: at login, restarted only if it crashes (Quit
/// exits 0 and stays quit).
public func barAgent(bar: String, environment: [String: String]) -> [String: Any] {
    var plist: [String: Any] = [
        "Label": Labels.bar,
        "ProgramArguments": [bar, "run"],
        "RunAtLoad": true,
        "KeepAlive": ["SuccessfulExit": false],
        "LimitLoadToSessionType": "Aqua",
        "ProcessType": "Interactive",
    ]
    if !environment.isEmpty { plist["EnvironmentVariables"] = environment }
    return plist
}

public func xml(_ plist: [String: Any]) throws -> Data {
    try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
}

/// The `--server` value of a proxy plist, if it has one.
public func serverOverride(inPlist data: Data) -> String? {
    guard let plist = try? PropertyListSerialization.propertyList(from: data, format: nil)
            as? [String: Any],
          let arguments = plist["ProgramArguments"] as? [String],
          let at = arguments.firstIndex(of: "--server"),
          arguments.indices.contains(at + 1)
    else { return nil }
    return arguments[at + 1]
}
