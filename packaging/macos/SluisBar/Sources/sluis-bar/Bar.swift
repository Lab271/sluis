import AppKit
import SluisBarCore

/// The menu bar icon: a lock, closed while the proxy runs. The menu shows
/// `sluis status` and the proxy's server, and starts, stops and restarts the
/// service, logs in, and installs or removes it.
final class Bar: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private let service: Service
    private let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    private let menu = NSMenu()
    private var timer: Timer?

    init(service: Service) {
        self.service = service
        super.init()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        menu.delegate = self
        // Otherwise AppKit enables every item that has an action, and
        // `isEnabled = false` (Start while running, Stop while stopped) is ignored.
        menu.autoenablesItems = false
        item.menu = menu
        refreshIcon()
        timer = Timer.scheduledTimer(withTimeInterval: 15, repeats: true) { [weak self] _ in
            self?.refreshIcon()
        }
    }

    private func refreshIcon() {
        let running = service.proxyState().running
        item.button?.image = sluisIcon(running: running)
        item.button?.toolTip = running ? "sluis proxy: running" : "sluis proxy: not running"
    }

    // MARK: menu

    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        let proxy = service.proxyState()
        let enrollment = service.enrollment()
        let installed = service.installed

        text(
            proxy.running ? "● sluis proxy: running" : "● sluis proxy: not running",
            bold: true, color: proxy.running ? .systemGreen : .systemRed)
        if let enrollment {
            for line in enrollment.lines { text(line, mono: true) }
            text("server " + (service.server() ?? "unknown"), mono: true)
        } else {
            text("not enrolled", mono: true)
        }
        menu.addItem(.separator())

        if enrollment == nil { action("Log in…", #selector(login)) }
        if installed {
            let offered = controls(proxy: proxy, enrolled: enrollment != nil)
            action("Start", #selector(start), enabled: offered.start)
            action("Stop", #selector(stop), enabled: offered.stop)
            action("Restart", #selector(restart), enabled: offered.restart)
        }
        menu.addItem(.separator())
        action("Open the log", #selector(openLog))
        if installed { action("Renew certificate", #selector(renew), enabled: enrollment != nil) }
        menu.addItem(.separator())
        action(installed ? "Uninstall service…" : "Install service",
               installed ? #selector(uninstall) : #selector(install))
        menu.addItem(.separator())
        // Qualified: NSObject has a `version` of its own.
        text("sluis-bar \(SluisBarCore.version)")
        action("Quit sluis bar", #selector(quit), key: "q")
    }

    private func text(_ title: String, bold: Bool = false, mono: Bool = false, color: NSColor? = nil) {
        let entry = NSMenuItem(title: title, action: nil, keyEquivalent: "")
        entry.isEnabled = false
        if bold || mono || color != nil {
            let font = mono
                ? NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
                : bold ? NSFont.boldSystemFont(ofSize: 13) : NSFont.menuFont(ofSize: 0)
            var attributes: [NSAttributedString.Key: Any] = [.font: font]
            // An explicit colour: a disabled item would otherwise be drawn grey.
            if let color { attributes[.foregroundColor] = color }
            entry.attributedTitle = NSAttributedString(string: title, attributes: attributes)
        }
        menu.addItem(entry)
    }

    private func action(_ title: String, _ selector: Selector, enabled: Bool = true, key: String = "") {
        let entry = NSMenuItem(title: title, action: selector, keyEquivalent: key)
        entry.target = self
        entry.isEnabled = enabled
        menu.addItem(entry)
    }

    // MARK: actions

    /// Run `work` off the main thread: launchctl and the control plane can take
    /// a moment. Show what went wrong; show `lines` when it worked.
    private func perform(_ title: String, _ work: @escaping () throws -> [String]) {
        DispatchQueue.global().async {
            let result = Result { try work() }
            DispatchQueue.main.async {
                switch result {
                case .failure(let error): self.show(title, "\(error)", warning: true)
                case .success(let lines): if !lines.isEmpty { self.show(title, lines.joined(separator: "\n")) }
                }
                self.refreshIcon()
                DispatchQueue.main.asyncAfter(deadline: .now() + 1) { self.refreshIcon() }
            }
        }
    }

    private func show(_ title: String, _ message: String, warning: Bool = false) {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        alert.alertStyle = warning ? .warning : .informational
        NSApp.activate(ignoringOtherApps: true)
        alert.runModal()
    }

    @objc private func start() { perform("Start") { try self.service.start(); return [] } }
    @objc private func stop() { perform("Stop") { try self.service.stop(); return [] } }
    @objc private func restart() { perform("Restart") { try self.service.restart(); return [] } }
    @objc private func renew() { perform("Renew certificate") { try self.service.renew() } }

    @objc private func install() {
        // Registered, not started: this app is the one the agent would start.
        perform("Install service") {
            try self.service.install(setup: true, bar: .register)
            return self.service.enrollment() == nil ? ["Installed. Log in from this menu to start the proxy."] : []
        }
    }

    @objc private func uninstall() {
        let alert = NSAlert()
        alert.messageText = "Remove the sluis service?"
        alert.informativeText = "Stops the proxy, removes both launch agents and this icon, and puts cargo, npm, uv, pip and go back as they were (sluis setup --undo)."
        alert.alertStyle = .warning
        alert.addButton(withTitle: "Remove")
        alert.addButton(withTitle: "Cancel")
        NSApp.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        perform("Remove service") {
            try self.service.uninstall(undoSetup: true)
            DispatchQueue.main.async { NSApp.terminate(nil) }
            return []
        }
    }

    @objc private func login() {
        let panel = LoginPanel()
        NSApp.activate(ignoringOtherApps: true)
        guard panel.run() else { return }
        let invitation = panel.invitationText
        let server = panel.serverText.isEmpty ? nil : panel.serverText
        perform("Log in") { try self.service.login(invitation: invitation, server: server) }
    }

    @objc private func openLog() {
        NSWorkspace.shared.open(URL(fileURLWithPath: service.paths.proxyLog))
    }

    @objc private func quit() { NSApp.terminate(nil) }
}

/// The login dialog: the invitation, and the server it stands for.
final class LoginPanel: NSObject, NSTextFieldDelegate {
    private let invitation = NSTextField(frame: NSRect(x: 0, y: 32, width: 440, height: 24))
    private let server = NSTextField(frame: NSRect(x: 0, y: 0, width: 440, height: 24))
    private var serverEdited = false

    var invitationText: String { invitation.stringValue.trimmingCharacters(in: .whitespacesAndNewlines) }
    var serverText: String { server.stringValue.trimmingCharacters(in: .whitespacesAndNewlines) }

    func run() -> Bool {
        invitation.placeholderString = "sluis-invite:https://HOST:7273#…"
        server.placeholderString = "server: https://HOST:7272 (filled in from the invitation)"
        invitation.delegate = self
        server.delegate = self
        let box = NSView(frame: NSRect(x: 0, y: 0, width: 440, height: 56))
        box.addSubview(invitation)
        box.addSubview(server)
        let alert = NSAlert()
        alert.messageText = "Log in to a sluis server"
        alert.informativeText = "Paste the invitation from your sluis operator. The server is the invitation's host on the gate port, 7272; change it only if yours listens elsewhere."
        alert.accessoryView = box
        alert.addButton(withTitle: "Log in")
        alert.addButton(withTitle: "Cancel")
        alert.window.initialFirstResponder = invitation
        return alert.runModal() == .alertFirstButtonReturn
    }

    func controlTextDidChange(_ notification: Notification) {
        guard let field = notification.object as? NSTextField else { return }
        if field === server {
            serverEdited = true
        } else if !serverEdited {
            server.stringValue = controlURL(invitation: invitation.stringValue)
                .flatMap { gateURL(control: $0) } ?? ""
        }
    }
}

private var bar: Bar?
private var instanceLock: Int32 = -1

/// Run the menu bar app until it is quit. A second copy exits at once.
func runBar(_ service: Service) -> Never {
    instanceLock = open(NSTemporaryDirectory() + "io.lab271.sluis-bar.lock", O_CREAT | O_RDWR, 0o600)
    guard instanceLock >= 0, flock(instanceLock, LOCK_EX | LOCK_NB) == 0 else {
        fail("already running", code: 0)
    }
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    bar = Bar(service: service)
    app.delegate = bar
    app.run()
    exit(0)
}
