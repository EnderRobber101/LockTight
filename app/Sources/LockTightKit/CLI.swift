import Foundation
import Security

public enum LTError: LocalizedError, Equatable {
    /// The CLI exited with an error; the message is its `error:` line.
    case cli(String)
    /// The mount's control socket refused or failed a request.
    case control(String)
    case notFound(String)
    case invalid(String)
    /// Google no longer accepts this Mac's sign-in; the app's sign-in card fixes it.
    case signedOut(String)
    /// The backup key file has a passphrase of its own, which was not given.
    case keyPassphraseNeeded(String)

    public var errorDescription: String? {
        switch self {
        case .cli(let m), .control(let m), .notFound(let m), .invalid(let m), .signedOut(let m),
             .keyPassphraseNeeded(let m): return m
        }
    }
}

public struct CLIResult: Sendable {
    public let status: Int32
    public let stdout: Data
    public let stderr: String

    /// The CLI exits with this status when Google no longer accepts this Mac's sign-in.
    public static let signedOutStatus: Int32 = 3
    public var isSignedOut: Bool { status == CLIResult.signedOutStatus }
    /// The CLI exits with this status when Drive lost the vault's newest file list, or went back
    /// to an older one.
    public static let fileListLostStatus: Int32 = 4

    /// The CLI exits with this status when Delete Vault or Remove from This Mac found something
    /// that is nowhere else.
    public static let onlyHereStatus: Int32 = 7

    /// The CLI exits with this status when a passphrase is needed and none was given: a backup key
    /// file has one, or Remove from This Mac cannot go on without the vault's.
    public static let passphraseStatus: Int32 = 8

    /// The CLI exits with this status when the folder with the vault's files is not there, such as
    /// with a disk that is not connected.
    public static let storageGoneStatus: Int32 = 9

    /// The CLI exits with this status when the vault's storage has no file of it any more.
    public static let vaultGoneStatus: Int32 = 10

    /// Why the command failed.
    public var failure: LTError {
        switch status {
        case CLIResult.signedOutStatus: .signedOut(errorMessage)
        case CLIResult.passphraseStatus: .keyPassphraseNeeded(errorMessage)
        default: .cli(errorMessage)
        }
    }

    /// What `--json` printed, whatever the command's status is. It is the last line that is JSON.
    func decoded<T: Decodable>(_ type: T.Type) -> T? {
        let text = String(decoding: stdout, as: UTF8.self)
        guard let line = text.split(separator: "\n").last(where: { $0.hasPrefix("{") }) else { return nil }
        return try? LT.decoder.decode(T.self, from: Data(line.utf8))
    }

    /// The CLI's own error message (its `error: …` lines), or the last stderr line.
    public var errorMessage: String { CLIResult.errorMessage(stderr: stderr, status: status) }

    static func errorMessage(stderr: String, status: Int32) -> String {
        let lines = stderr.split(separator: "\n").map(String.init)
        if let i = lines.lastIndex(where: { $0.hasPrefix("error: ") }) {
            // The error line and any hint lines after it.
            var parts = [String(lines[i].dropFirst(7))]
            parts += lines[(i + 1)...].map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
            return parts.joined(separator: "\n")
        }
        if let last = lines.last(where: { !$0.trimmingCharacters(in: .whitespaces).isEmpty }) {
            return last
        }
        return "locktight exited with status \(status)"
    }
}

/// Runs the bundled `locktight` command-line tool.
///
/// Secrets (passphrase, recovery words, quick-unlock key) go through a stdin pipe
/// (`--stdin-secrets`), never through arguments, the environment or files.
public struct CLI: Sendable {
    public let binary: URL
    /// `--home` (application data folder); nil uses the CLI's default
    /// (~/Library/Application Support/LockTight or $LOCKTIGHT_HOME).
    public let home: URL?

    public init(binary: URL, home: URL? = nil) {
        self.binary = binary
        self.home = home
        CLI.ignoreSigpipe()
    }

    /// Writing secrets to a CLI that already exited must not kill the app.
    public static func ignoreSigpipe() {
        signal(SIGPIPE, SIG_IGN)
    }

    /// Where the CLI is. The helper receives unlock secrets, so a release build uses only the
    /// helper inside its own bundle (Contents/Helpers), and only when it is a regular file (not
    /// a link) covered by the app's valid code signature. Development builds also honor
    /// `$LOCKTIGHT_CLI` and a Cargo build next to this source tree.
    public static func locate(bundle: Bundle = .main,
                              environment: [String: String] = ProcessInfo.processInfo.environment)
        -> URL?
    {
        let fm = FileManager.default
        #if DEBUG
        if let p = environment["LOCKTIGHT_CLI"], fm.isExecutableFile(atPath: p) {
            return URL(fileURLWithPath: p)
        }
        #endif
        let bundled = bundle.bundleURL.appendingPathComponent("Contents/Helpers/locktight")
        if fm.isExecutableFile(atPath: bundled.path) {
            #if DEBUG
            return bundled
            #else
            return trustedHelper(bundled, in: bundle.bundleURL) ? bundled : nil
            #endif
        }
        #if DEBUG
        // Development: walk up from the executable (app/.build/<config>/LockTight) to the
        // workspace root and use target/release or target/debug.
        var dir = bundle.executableURL?.deletingLastPathComponent()
        for _ in 0..<8 {
            guard let d = dir else { break }
            for cfg in ["release", "debug"] {
                let c = d.appendingPathComponent("target/\(cfg)/locktight")
                if fm.isExecutableFile(atPath: c.path) { return c }
            }
            dir = d.deletingLastPathComponent()
        }
        #endif
        return nil
    }

    /// The bundled helper is a regular file inside the bundle (no link anywhere on the way) and
    /// the bundle's code signature, nested code included, is valid.
    public static func trustedHelper(_ helper: URL, in bundleURL: URL) -> Bool {
        var st = stat()
        guard lstat(helper.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else { return false }
        let real = helper.resolvingSymlinksInPath().path
        guard real == helper.standardizedFileURL.path,
              real.hasPrefix(bundleURL.resolvingSymlinksInPath().path + "/")
        else { return false }
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(bundleURL as CFURL, [], &code) == errSecSuccess, let code else {
            return false
        }
        let flags = SecCSFlags(rawValue: kSecCSCheckNestedCode | kSecCSStrictValidate | kSecCSCheckAllArchitectures)
        guard SecStaticCodeCheckValidity(code, flags, nil) == errSecSuccess else { return false }
        // The helper's own signature too (it is nested code, but check it directly as well).
        var helperCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(helper as CFURL, [], &helperCode) == errSecSuccess, let helperCode else {
            return false
        }
        return SecStaticCodeCheckValidity(helperCode, SecCSFlags(rawValue: kSecCSStrictValidate), nil) == errSecSuccess
    }

    /// The environment the helper runs with: a fixed PATH and the user's HOME and TMPDIR. Test
    /// overrides (`LOCKTIGHT_*`) pass through only in development builds; the helper ignores
    /// its endpoint and token-store overrides in release builds anyway. `LOCKTIGHT_HOME` (which
    /// data folder on this Mac) and `LOCKTIGHT_LOG` pass in every build: neither sends anything
    /// anywhere.
    public static func childEnvironment(_ env: [String: String] = ProcessInfo.processInfo.environment)
        -> [String: String]
    {
        var out: [String: String] = [
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME": env["HOME"] ?? NSHomeDirectory(),
            "TMPDIR": env["TMPDIR"] ?? NSTemporaryDirectory(),
            "LANG": "en_US.UTF-8",
        ]
        if let u = env["USER"] { out["USER"] = u }
        #if DEBUG
        for (k, v) in env where k.hasPrefix("LOCKTIGHT_") { out[k] = v }
        #else
        for k in ["LOCKTIGHT_HOME", "LOCKTIGHT_LOG"] { if let v = env[k] { out[k] = v } }
        #endif
        return out
    }

    func arguments(_ args: [String], vault: String?, json: Bool, secrets: Bool) -> [String] {
        var a: [String] = []
        if let home { a += ["--home", home.path] }
        if let vault { a += ["--vault", vault] }
        if json { a.append("--json") }
        if secrets { a.append("--stdin-secrets") }
        return a + args
    }

    /// The `--stdin-secrets` block: `NAME=value` lines and an empty line.
    static func secretBlock(_ secrets: [String: String]) throws -> Data {
        var s = ""
        for (k, v) in secrets.sorted(by: { $0.key < $1.key }) {
            guard !v.contains("\n"), !v.contains("\r") else {
                throw LTError.invalid("\(k) must be a single line")
            }
            s += "\(k)=\(v)\n"
        }
        s += "\n"
        return Data(s.utf8)
    }

    /// Run a command to completion.
    public func run(_ args: [String], vault: String? = nil, json: Bool = false,
                    secrets: [String: String] = [:]) async throws -> CLIResult
    {
        let full = arguments(args, vault: vault, json: json, secrets: !secrets.isEmpty)
        let input = secrets.isEmpty ? nil : try CLI.secretBlock(secrets)
        let binary = self.binary
        return try await withCheckedThrowingContinuation { cont in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    cont.resume(returning: try CLI.runBlocking(binary, full, input: input))
                } catch {
                    cont.resume(throwing: error)
                }
            }
        }
    }

    static func runBlocking(_ binary: URL, _ args: [String], input: Data?) throws -> CLIResult {
        let p = Process()
        p.executableURL = binary
        p.arguments = args
        p.environment = CLI.childEnvironment()
        let out = Pipe()
        let err = Pipe()
        let inp = Pipe()
        p.standardOutput = out
        p.standardError = err
        p.standardInput = inp
        let exited = DispatchSemaphore(value: 0)
        p.terminationHandler = { _ in exited.signal() }
        try p.run()
        let w = inp.fileHandleForWriting
        if let input {
            try? w.write(contentsOf: input)
        }
        try? w.close()
        var o = Data()
        var e = Data()
        let g = DispatchGroup()
        DispatchQueue.global().async(group: g) {
            o = out.fileHandleForReading.readDataToEndOfFile()
        }
        DispatchQueue.global().async(group: g) {
            e = err.fileHandleForReading.readDataToEndOfFile()
        }
        g.wait()
        exited.wait()
        return CLIResult(status: p.terminationStatus, stdout: o,
                         stderr: String(decoding: e, as: UTF8.self))
    }

    /// Run a command with `--json` and decode its stdout.
    public func json<T: Decodable>(_ type: T.Type, _ args: [String], vault: String? = nil,
                                   secrets: [String: String] = [:]) async throws -> T
    {
        let r = try await run(args, vault: vault, json: true, secrets: secrets)
        guard r.status == 0 else { throw r.failure }
        // The JSON object is the last non-empty stdout line.
        let text = String(decoding: r.stdout, as: UTF8.self)
        guard let line = text.split(separator: "\n").last(where: { $0.hasPrefix("{") }) else {
            throw LTError.cli("locktight printed no JSON")
        }
        do {
            return try LT.decoder.decode(T.self, from: Data(line.utf8))
        } catch {
            throw LTError.cli("could not read locktight's reply: \(error)")
        }
    }

    /// Run a command and fail with the CLI's error message if it fails.
    @discardableResult
    public func check(_ args: [String], vault: String? = nil,
                      secrets: [String: String] = [:]) async throws -> String
    {
        let r = try await run(args, vault: vault, secrets: secrets)
        guard r.status == 0 else { throw r.failure }
        return String(decoding: r.stdout, as: UTF8.self)
    }
}

/// A CLI command that runs until it finishes or is cancelled (Google sign-in waits for the
/// browser).
public final class CLITask: @unchecked Sendable {
    private let process = Process()
    /// The person cancelled it: its error message is then no news.
    public private(set) var cancelled = false

    public init(cli: CLI, args: [String]) {
        process.executableURL = cli.binary
        process.arguments = cli.arguments(args, vault: nil, json: false, secrets: false)
        process.environment = CLI.childEnvironment()
    }

    public func run() async throws -> CLIResult {
        let out = Pipe()
        let err = Pipe()
        process.standardOutput = out
        process.standardError = err
        process.standardInput = FileHandle.nullDevice
        let exited = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in exited.signal() }
        try process.run()
        let p = process
        return await withCheckedContinuation { cont in
            DispatchQueue.global().async {
                var o = Data()
                var e = Data()
                let g = DispatchGroup()
                DispatchQueue.global().async(group: g) {
                    o = out.fileHandleForReading.readDataToEndOfFile()
                }
                DispatchQueue.global().async(group: g) {
                    e = err.fileHandleForReading.readDataToEndOfFile()
                }
                g.wait()
                exited.wait()
                cont.resume(returning: CLIResult(status: p.terminationStatus, stdout: o,
                                                 stderr: String(decoding: e, as: UTF8.self)))
            }
        }
    }

    public func cancel() {
        cancelled = true
        if process.isRunning { process.terminate() }
    }
}
