import Foundation

/// The port the gate (the data plane) listens on by default. The invitation
/// names the control plane, one port up (7273). Mirrors `gate_url` in
/// src/cli/proxy.rs.
public let gatePort = 7272

/// The control URL in an invitation, `sluis-invite:URL#FINGERPRINT:SECRET`:
/// everything between the prefix and the last `#`. `nil` when `text` is not one.
public func controlURL(invitation text: String) -> String? {
    let prefix = "sluis-invite:"
    let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
    guard trimmed.hasPrefix(prefix) else { return nil }
    let body = trimmed.dropFirst(prefix.count)
    guard let hash = body.lastIndex(of: "#") else { return nil }
    let url = String(body[..<hash])
    guard url.hasPrefix("https://") || url.hasPrefix("http://") else { return nil }
    return url
}

/// The server a control URL stands for: the same host on the gate port.
/// `https://sluis.example.com:7273` gives `https://sluis.example.com:7272`.
public func gateURL(control: String) -> String? {
    guard let parts = URLComponents(string: control),
          let scheme = parts.scheme?.lowercased(),
          scheme == "https" || scheme == "http",
          var host = parts.host, !host.isEmpty
    else { return nil }
    host = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
    if host.contains(":") { host = "[\(host)]" }
    return "\(scheme)://\(host):\(gatePort)"
}

/// A value for `sluis proxy --server`: `https://HOST:PORT`, or `http://` on
/// loopback only (the per-user token would travel in the clear). Mirrors
/// `parse_server` in src/cli/proxy.rs.
public func isValidServer(_ url: String) -> Bool {
    guard let parts = URLComponents(string: url),
          let scheme = parts.scheme?.lowercased(),
          let host = parts.host?.lowercased(), !host.isEmpty,
          parts.port != nil
    else { return false }
    switch scheme {
    case "https": return true
    case "http": return ["127.0.0.1", "localhost", "::1", "[::1]"].contains(host)
    default: return false
    }
}
