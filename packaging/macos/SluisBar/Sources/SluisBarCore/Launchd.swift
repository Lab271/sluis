import Foundation

public struct Output {
    public let status: Int32
    /// Standard output and standard error, together.
    public let text: String

    public init(status: Int32, text: String) {
        self.status = status
        self.text = text
    }
}

/// Runs a program. A protocol so tests can record the commands instead.
public protocol Runner {
    func run(_ executable: String, _ arguments: [String], input: String?) -> Output
}

public struct ProcessRunner: Runner {
    public init() {}

    public func run(_ executable: String, _ arguments: [String], input: String?) -> Output {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        let output = Pipe()
        process.standardOutput = output
        process.standardError = output
        let stdin = Pipe()
        process.standardInput = input == nil ? FileHandle.nullDevice : stdin
        do { try process.run() } catch {
            return Output(status: 127, text: "\(executable): \(error.localizedDescription)")
        }
        if let input {
            stdin.fileHandleForWriting.write(Data(input.utf8))
            try? stdin.fileHandleForWriting.close()
        }
        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return Output(status: process.terminationStatus, text: String(decoding: data, as: UTF8.self))
    }
}

/// `launchctl`, for the current user's GUI domain. Reads always run; changes
/// are only printed under `dryRun`.
public struct Launchd {
    let runner: Runner
    let uid: UInt32
    let dryRun: Bool
    let say: (String) -> Void
    static let launchctl = "/bin/launchctl"

    public init(runner: Runner, uid: UInt32, dryRun: Bool, say: @escaping (String) -> Void) {
        self.runner = runner
        self.uid = uid
        self.dryRun = dryRun
        self.say = say
    }

    var domain: String { "gui/\(uid)" }

    @discardableResult
    func change(_ arguments: [String]) -> Output {
        if dryRun {
            say("would run: launchctl \(arguments.joined(separator: " "))")
            return Output(status: 0, text: "")
        }
        return runner.run(Launchd.launchctl, arguments, input: nil)
    }

    public func state(_ label: String) -> JobState {
        let out = runner.run(Launchd.launchctl, ["print", "\(domain)/\(label)"], input: nil)
        return out.status == 0 ? parseJob(out.text) : .notLoaded
    }

    /// Run the job now and from now on at login. Loads it if it is not loaded;
    /// `enable` first, because `stop` disabled it.
    public func start(label: String, plist: String) {
        change(["enable", "\(domain)/\(label)"])
        if state(label) == .notLoaded {
            change(["bootstrap", domain, plist])
        }
        change(["kickstart", "\(domain)/\(label)"])
    }

    /// Stop the job and keep it stopped, also after the next login: with
    /// `KeepAlive` a plain `launchctl stop` would only restart it.
    public func stop(label: String) {
        change(["disable", "\(domain)/\(label)"])
        if state(label) != .notLoaded {
            change(["bootout", "\(domain)/\(label)"])
        }
    }

    public func restart(label: String, plist: String) {
        if state(label) == .notLoaded {
            start(label: label, plist: plist)
        } else {
            change(["kickstart", "-k", "\(domain)/\(label)"])
        }
    }

    /// Stop the job, and clear the `disable` override a stop leaves behind.
    public func remove(label: String) {
        if state(label) != .notLoaded {
            change(["bootout", "\(domain)/\(label)"])
        }
        change(["enable", "\(domain)/\(label)"])
    }
}

/// The first executable called `name` in `directories`.
public func findExecutable(_ name: String, in directories: [String]) -> String? {
    for directory in directories where !directory.isEmpty {
        let path = directory + "/" + name
        if FileManager.default.isExecutableFile(atPath: path) { return path }
    }
    return nil
}
