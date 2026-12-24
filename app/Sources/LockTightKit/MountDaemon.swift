import Foundation

public struct MountOptions: Equatable, Sendable {
    public var mode: InternetMode = .normal
    /// SSD cache size, as the CLI parses it ("10GiB").
    public var ssdCache = "10GiB"
    public var ramCache = "1GiB"
    public var zipFolders = true
    /// Hide the volume from Finder's sidebar (tests).
    public var nobrowse = false

    public init(mode: InternetMode = .normal, ssdCache: String = "10GiB", ramCache: String = "1GiB",
                zipFolders: Bool = true, nobrowse: Bool = false)
    {
        self.mode = mode
        self.ssdCache = ssdCache
        self.ramCache = ramCache
        self.zipFolders = zipFolders
        self.nobrowse = nobrowse
    }

    func arguments(mountpoint: URL) -> [String] {
        var a = ["mount", "--app", "--at", mountpoint.path,
                 "--ssd-cache", ssdCache, "--ram-cache", ramCache, "--mode", mode.rawValue]
        if !zipFolders { a.append("--no-zip-folders") }
        if nobrowse { a.append("--nobrowse") }
        return a
    }
}

/// What the mount daemon reports (one JSON object per stdout line), plus its exit.
public enum MountEvent: Equatable, Sendable {
    case mounted(mountpoint: String, socket: String, pid: Int32)
    case unmountRetry(String)
    case error(String)
    case unmounted(reason: String, stagedItems: Int)
    /// The vault is closed and its process ends, but macOS still lists the empty volume.
    case volumeLeft(mountpoint: String, why: String)
    /// The process ended. `message` is its error, if it failed.
    case exited(status: Int32, message: String?)

    static func parse(_ line: Substring) -> MountEvent? {
        guard let v = try? JSONDecoder().decode(JSONValue.self, from: Data(line.utf8)),
              case .string(let kind)? = v["event"]
        else { return nil }
        func s(_ k: String) -> String {
            if case .string(let x)? = v[k] { return x }
            return ""
        }
        func n(_ k: String) -> Int {
            if case .number(let x)? = v[k] { return Int(x) }
            return 0
        }
        switch kind {
        case "mounted":
            return .mounted(mountpoint: s("mountpoint"), socket: s("socket"), pid: Int32(n("pid")))
        case "unmount_retry": return .unmountRetry(s("error"))
        case "error": return .error(s("error"))
        case "volume_left": return .volumeLeft(mountpoint: s("mountpoint"), why: s("error"))
        case "unmounted": return .unmounted(reason: s("reason"), stagedItems: n("staged_items"))
        default: return nil
        }
    }
}

/// The unlocked vault: `locktight --stdin-secrets mount --app`, run as a child process.
///
/// The unlock secret is written to its stdin, and stdin then stays open: closing it (lock, or
/// the app quitting or crashing) makes the daemon unmount and exit, so the vault never stays
/// unlocked without the app.
public final class MountDaemon: @unchecked Sendable {
    public let cli: CLI
    public let vault: String
    public let mountpoint: URL
    public let options: MountOptions

    private let process = Process()
    private let stdin = Pipe()
    private let lock = NSLock()
    private var stdinOpen = false
    private var ended = false
    private var killed = false
    private let onEvent: @Sendable (MountEvent) -> Void

    public init(cli: CLI, vault: String, mountpoint: URL, options: MountOptions,
                onEvent: @escaping @Sendable (MountEvent) -> Void)
    {
        self.cli = cli
        self.vault = vault
        self.mountpoint = mountpoint
        self.options = options
        self.onEvent = onEvent
    }

    public var pid: Int32 { process.processIdentifier }
    public var isRunning: Bool { process.isRunning }

    /// Start the daemon with one unlock secret (`PASSPHRASE` or `QUICK_KEY`).
    public func start(secrets: [String: String]) throws {
        process.executableURL = cli.binary
        process.arguments = cli.arguments(options.arguments(mountpoint: mountpoint),
                                          vault: vault, json: false, secrets: true)
        process.environment = CLI.childEnvironment()
        let out = Pipe()
        let err = Pipe()
        process.standardOutput = out
        process.standardError = err
        process.standardInput = stdin
        // `waitUntilExit` only notices the exit through the run loop of the thread that
        // launched the process; the termination handler works from any thread.
        let exited = DispatchSemaphore(value: 0)
        process.terminationHandler = { [weak self] _ in
            self?.lock.withLock { self?.ended = true }
            exited.signal()
        }
        try process.run()
        lock.withLock { stdinOpen = true }
        do {
            try stdin.fileHandleForWriting.write(contentsOf: CLI.secretBlock(secrets))
        } catch {
            // The daemon exited already; its stderr says why (reported with `.exited`).
        }

        let onEvent = self.onEvent
        let p = process
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            var stderrText = ""
            let g = DispatchGroup()
            DispatchQueue.global().async(group: g) {
                let d = err.fileHandleForReading.readDataToEndOfFile()
                stderrText = String(decoding: d.suffix(64 * 1024), as: UTF8.self)
            }
            var buf = Data()
            let h = out.fileHandleForReading
            while true {
                let chunk = h.availableData
                if chunk.isEmpty { break }
                buf.append(chunk)
                while let nl = buf.firstIndex(of: UInt8(ascii: "\n")) {
                    let line = String(decoding: buf[buf.startIndex..<nl], as: UTF8.self)
                    buf.removeSubrange(buf.startIndex...nl)
                    if let ev = MountEvent.parse(Substring(line)) { onEvent(ev) }
                }
            }
            g.wait()
            exited.wait()
            self?.closeStdin()
            let killed = self?.lock.withLock { self?.killed ?? false } ?? false
            let status = killed ? MountDaemon.endedToLockStatus : p.terminationStatus
            let message = status == 0 ? nil
                : CLIResult.errorMessage(stderr: stderrText, status: status)
            onEvent(.exited(status: status, message: message))
        }
    }

    /// Lock: the daemon unmounts (forcing it after a short wait if Finder is busy) and exits.
    public func closeStdin() {
        let wasOpen = lock.withLock { () -> Bool in
            let o = stdinOpen
            stdinOpen = false
            return o
        }
        if wasOpen { try? stdin.fileHandleForWriting.close() }
    }

    /// The exit status of a daemon that had to be ended to lock the vault. Finder edits it had not
    /// saved yet are held back at the next unlock.
    public static let endedToLockStatus: Int32 = 6

    /// Lock whatever the daemon is doing, and wait until its process has ended, at most `limit`
    /// seconds. For the moment before the Mac sleeps. False if it still runs. Says nothing about
    /// the volume (see `VaultVolume`). `socketPath` is nil while the vault is still being unlocked.
    public func lockAtOnce(socketPath: String?, within limit: TimeInterval) -> Bool {
        let asked = socketPath.flatMap { ControlClient(socketPath: $0).ask(.unmount(now: true)) }
        if asked == nil { closeStdin() }
        if withExtendedLifetime(asked, { waitForEnd(max(limit - 2, 0)) }) { return true }
        endNow()
        return waitForEnd(2)
    }

    private func waitForEnd(_ limit: TimeInterval) -> Bool {
        let until = Date().addingTimeInterval(limit)
        while !lock.withLock({ ended }) {
            if Date() >= until { return false }
            usleep(50_000)
        }
        return true
    }

    /// Last resort if the daemon does not exit when asked. macOS ends it even if it hangs, and its
    /// keys are gone with it. A volume it leaves behind is removed at the next unlock.
    public func endNow() {
        lock.withLock { killed = killed || !ended }
        if process.isRunning { kill(process.processIdentifier, SIGKILL) }
    }
}
