import Foundation

/// What `sluis status` says about an enrolled machine.
public struct Enrollment: Equatable {
    public let name: String
    public let control: String
    /// Every line `sluis status` printed, for the menu.
    public let lines: [String]

    public init(name: String, control: String, lines: [String]) {
        self.name = name
        self.control = control
        self.lines = lines
    }
}

/// Parses `sluis status`. The first line of an enrolled machine is
/// `enrolled as NAME with CONTROL_URL`; anything else (`not enrolled (run
/// `sluis login`)`) is `nil`.
public func parseStatus(_ output: String) -> Enrollment? {
    let lines = output.split(whereSeparator: \.isNewline)
        .map { $0.trimmingCharacters(in: .whitespaces) }
        .filter { !$0.isEmpty }
    let prefix = "enrolled as "
    guard let first = lines.first, first.hasPrefix(prefix) else { return nil }
    let rest = first.dropFirst(prefix.count)
    guard let range = rest.range(of: " with ", options: .backwards) else { return nil }
    return Enrollment(
        name: String(rest[..<range.lowerBound]),
        control: String(rest[range.upperBound...]),
        lines: lines)
}

/// The enrollment lines for the menu, two of them: who and which server (the
/// control URL's host on the gate port, so one URL; the override as well when
/// the proxy has one), and the certificate with its last renewal. Anything
/// else `sluis status` printed (a warning) follows.
public func menuLines(_ e: Enrollment, server: String?) -> [String] {
    let cert = e.lines.first { $0.hasPrefix("certificate ") }
    let renewal = e.lines.first { $0.hasPrefix("last renewal: ") }
    let rest = e.lines.dropFirst().filter { $0 != cert && $0 != renewal }
    let shown = gateURL(control: e.control)
    var who = "enrolled as \(e.name) with \(shown ?? e.control)"
    if let server, server != shown { who += " · server \(server)" }
    var lines = [who]
    let health = [cert, renewal].compactMap { $0 }
    if !health.isEmpty { lines.append(health.joined(separator: " · ")) }
    return lines + rest
}

/// A launchd job as `launchctl print gui/UID/LABEL` shows it.
public enum JobState: Equatable {
    case notLoaded
    case loaded(pid: Int?)

    public var running: Bool {
        if case .loaded(let pid) = self { return pid != nil }
        return false
    }
}

/// Which of Start, Stop and Restart the menu offers: Start while the proxy is
/// not running (and only once enrolled: it would fail without a certificate),
/// Stop and Restart while it runs.
public struct Controls: Equatable {
    public let start, stop, restart: Bool
}

public func controls(proxy: JobState, enrolled: Bool) -> Controls {
    Controls(start: !proxy.running && enrolled, stop: proxy.running, restart: proxy.running)
}

/// Parses the output of `launchctl print` for a job that is loaded: running
/// when it has a `pid = N` line.
public func parseJob(_ output: String) -> JobState {
    for raw in output.split(whereSeparator: \.isNewline) {
        let line = raw.trimmingCharacters(in: .whitespaces)
        if line.hasPrefix("pid = "), let pid = Int(line.dropFirst("pid = ".count)) {
            return .loaded(pid: pid)
        }
    }
    return .loaded(pid: nil)
}
