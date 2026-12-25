import Foundation
import IOKit.ps

// MARK: Replies from `locktight --json backup …` (snake_case on the wire, see `LT.decoder`).

public struct BackupSets: Codable, Sendable {
    public let sets: [String]
}

public struct BackupRunSummary: Codable, Equatable, Sendable {
    public let startedAt: Int64
    public let finishedAt: Int64
    public let ok: Bool
    public let message: String
    public let version: UInt64?
    /// The person stopped it (older records do not say).
    public let stopped: Bool?
}

public struct BackupVersion: Codable, Equatable, Sendable, Identifiable {
    public let version: UInt64
    public let createdAt: Int64
    public let files: UInt64
    public let bytes: UInt64
    public let pinned: Bool
    public var id: UInt64 { version }
}

public struct BackupStatus: Codable, Equatable, Sendable {
    public let set: String
    public let backupId: String
    public let target: String
    public let folders: [String]
    public let excludes: [String]
    public let schedule: String
    public let versions: [BackupVersion]
    public let blobs: Int
    public let storedBytes: UInt64
    public let lastRun: BackupRunSummary?
    public let lastSuccessAt: Int64?
    public let keySavedPath: String?
    public let keyVerifiedAt: Int64?
    public let needsKeyCheck: Bool
    public let keyCheckDue: Bool
    public let keyCopyInDownloads: String?
    public let targetProblem: String?
    public let deletePending: Bool?
    /// What the newest version could not read.
    public let unread: [BackupUnread]?
    /// Backups made with earlier keys that are still kept.
    public let oldBackups: [OldBackup]?
    /// Versions that this Mac did not make, and how long they stay.
    public let unknownVersions: [UInt64]?
    public let unknownUntil: Int64?

    /// Something that the last backup could not read is there again, so the next one need not wait
    /// for its time.
    public func readableAgain(_ fm: FileManager = .default) -> Bool {
        (unread ?? []).contains { u in
            switch u.why {
            case "it is not there": fm.fileExists(atPath: u.place)
            case let w where w.hasPrefix("it is empty"):
                (try? fm.contentsOfDirectory(atPath: u.place).contains { !$0.hasPrefix(".") }) ?? false
            default: false
            }
        }
    }

    /// What keeps the backup from running where it is.
    public enum PlaceProblem: Equatable, Sendable {
        /// An older version saved a path that can mean another folder each time.
        case uncertain
        case missing
        /// The place is there, but nothing of this backup is in it.
        case empty
    }

    public var placeProblem: PlaceProblem? {
        switch targetProblem {
        case nil: return nil
        case "relative": return .uncertain
        case "missing": return .missing
        default: return .empty
        }
    }

    /// A delete was begun and is not finished: the backup does not run until it is.
    public var isHalfDeleted: Bool { deletePending == true }

    /// Why a scheduled backup would only fail, if it would. Google Drive is asked each time:
    /// after a new sign-in the files can be there again.
    public var cannotRunReason: String? {
        if isHalfDeleted { return "deleting this backup is not finished" }
        switch placeProblem {
        case .uncertain: return "LockTight has to know which folder this backup is in"
        case .missing: return "its folder isn't there, maybe because the disk isn't connected"
        case .empty: return isDriveTarget ? nil : "its folder holds none of this backup's files"
        case nil: return nil
        }
    }

    /// The last time a scheduled backup was dealt with: it succeeded, or the person stopped it.
    /// A stopped one waits for its next time instead of starting again an hour later.
    public var handledAt: Date? {
        let stopped = lastRun.flatMap { $0.stopped == true ? $0.startedAt : nil }
        let now = Date()
        return [lastSuccessAt, stopped]
            .compactMap { $0.flatMap { Date(timeIntervalSince1970: TimeInterval($0)).ifPast(now) } }.max()
    }

    public var isDriveTarget: Bool { target == "drive" }
    /// The folder a `local:` target points at.
    public var localTargetPath: String? {
        target.hasPrefix("local:") ? String(target.dropFirst("local:".count)) : nil
    }
    public var targetLabel: String {
        if isDriveTarget { return "Google Drive (My Drive/LockTight)" }
        return localTargetPath ?? target
    }
}

/// A folder or file that a backup could not read.
public struct BackupUnread: Codable, Equatable, Sendable, Identifiable {
    public let place: String
    public let why: String
    /// When the copy that the backup keeps of it was made. None: it is not in the backup.
    public let copyFrom: Int64?
    public var id: String { place }

    public var text: String {
        let kept = copyFrom.map { "Its copy from \(Fmt.date($0)) is kept." }
            ?? "It is not in the newest backup."
        return "\(place): \(why). \(kept)"
    }
}

/// The backup made with an earlier key, which is kept until the new one has everything.
public struct OldBackup: Codable, Equatable, Sendable, Identifiable {
    public let backupId: String?
    /// Number and date of each version.
    public let versions: [[Int64]]
    /// How many files are only in it, if this Mac knows.
    public let onlyThere: UInt64?
    /// How many of them were deleted on this Mac.
    public let deleted: UInt64?
    public let examples: [String]
    /// Its version that the person keeps.
    public let pinned: UInt64?
    public let why: String
    public var id: String { backupId ?? why }

    /// What is lost when it is given up.
    public var loss: String {
        var s: String
        switch onlyThere {
        case nil: s = "This Mac has no list of its files, so nobody can say what only it has."
        case 0: s = "The new backup has every file of it."
        case let n?:
            s = "\(n) file\(n == 1 ? " is" : "s are") only in it: \(examples.prefix(5).joined(separator: ", "))"
                + (n > 5 && examples.count >= 5 ? ", and \(n - 5) more." : ".")
            if let d = deleted, d > 0 {
                s += d < n ? " \(d) of them \(d == 1 ? "was" : "were") deleted on this Mac."
                    : n == 1 ? " It was deleted on this Mac." : " All of them were deleted on this Mac."
            }
        }
        if let pinned { s += " It also has version \(pinned), which you chose to keep." }
        return s
    }
}

public struct BackupRunReport: Codable, Equatable, Sendable {
    public let version: UInt64
    public let filesTotal: UInt64
    public let filesUploaded: UInt64
    public let filesUnchanged: UInt64
    public let filesDeduplicated: UInt64
    public let filesRepacked: UInt64
    public let bytesRead: UInt64
    public let bytesStored: UInt64
    public let blobsWritten: UInt64
    public let blobsChecked: UInt64
    public let damagedBlobs: [String]
    public let filesRewrittenAfterDamage: UInt64
    public let unfixable: [String]
    public let versionsKept: [UInt64]
    public let versionsRemoved: UInt64
    public let blobsDeleted: UInt64
    public let warnings: [String]
    public let filesCompared: UInt64?
    public let filesNotCompared: UInt64?
    /// Files that could not be read now, whose last copy was kept.
    public let filesCarried: UInt64?
    public let oldBackups: [OldBackup]?
    public let oldFilesTrashed: UInt64?

    public var summary: String {
        var s = "Version \(version): \(filesTotal) files, \(filesUploaded) changed or new"
        if filesDeduplicated > 0 { s += ", \(filesDeduplicated) moved or copied" }
        if filesRepacked > 0 { s += ", \(filesRepacked) unchanged but stored again to free space" }
        s += " (\(Fmt.bytes(bytesStored)) uploaded)"
        if let n = filesCompared, n > 0 { s += ". \(n) file\(n == 1 ? "" : "s") read and compared" }
        if let n = filesNotCompared, n > 0 {
            s += ". \(n) file\(n == 1 ? " is" : "s are") only in iCloud and kept by size and date"
        }
        if let n = filesCarried, n > 0 {
            s += ". \(n) file\(n == 1 ? "" : "s") could not be read, so the last copy was kept"
        }
        s += ". Spot check: \(blobsChecked) blob\(blobsChecked == 1 ? "" : "s") compared"
        s += damagedBlobs.isEmpty
            ? ", no damage."
            : ", \(damagedBlobs.count) damaged; \(filesRewrittenAfterDamage) file(s) written again from this Mac."
        return s
    }
}

public struct BackupInitReply: Codable, Equatable, Sendable {
    public let set: String
    public let backupId: String
    public let keyFile: String?
    public let verified: Bool
}

public struct BackupVerifyReply: Codable, Equatable, Sendable {
    public let backupId: String
    public let verifiedAt: Int64
    public let keyCopyInDownloads: String?
    public let trashed: String?
    /// Why the key file should not stay where it is.
    public let warnings: [String]?
}

public struct BackupVersionInfo: Codable, Equatable, Sendable, Identifiable {
    public let version: UInt64
    public let createdAt: Int64?
    public let files: UInt64
    public let bytes: UInt64
    public let roots: [String]
    public let problem: String?
    public var id: UInt64 { version }
}

public struct BackupVersionsReply: Codable, Equatable, Sendable {
    public let backupId: String
    /// Newest first.
    public let versions: [BackupVersionInfo]
    /// The last version that this Mac made there, if it is not in the list.
    public let missingNewest: UInt64?
    /// The last version that this Mac made there, by its own record.
    public let lastMade: UInt64?
    /// Data files that belong to none of the versions.
    public let looseData: UInt64?

    /// The version a restore starts with: the newest, if it can be opened. An older one is never
    /// put in its place; that is for the person to choose.
    public var preselected: UInt64? {
        guard missingNewest == nil else { return nil }
        return versions.first.flatMap { $0.problem == nil ? $0.version : nil }
    }

    /// What a person must know before `version` replaces files on this Mac.
    public func beforeReplacing(with version: UInt64) -> String {
        let made = versions.first { $0.version == version }?.createdAt.map { ", made \(Fmt.date($0))," } ?? ""
        let what = "Version \(version)\(made) replaces files that have the same names."
        if let l = lastMade, l == version { return "\(what) It is the last backup of this Mac." }
        if versions.first?.version != version || missingNewest != nil {
            return "\(what) It is not the newest one, so newer work in these files is lost."
        }
        return "\(what) It is the newest one in the list. Nothing on this Mac proves that it is the last backup, so check the date."
    }

    /// The versions that cannot be opened and are newer than `version`, or than every one that
    /// can be opened if none is chosen.
    public func unreadable(newerThan version: UInt64?) -> [BackupVersionInfo] {
        let limit = version ?? versions.first { $0.problem == nil }?.version ?? 0
        return versions.filter { $0.problem != nil && $0.version > limit }
    }

    /// What to know before a restore, if newer versions than `version` cannot be opened.
    public func warning(for version: UInt64?) -> String? {
        if let m = missingNewest {
            return "Version \(m), the last backup that this Mac made there, is not in the list. "
                + (versions.isEmpty ? "No other version is there." : "To restore older files instead, choose a version below.")
        }
        let bad = unreadable(newerThan: version).map { String($0.version) }
        guard !bad.isEmpty else { return nil }
        let which = bad.count == 1
            ? "Version \(bad[0]) is newer, but it can't be opened."
            : "Versions \(bad.joined(separator: ", ")) are newer, but they can't be opened."
        if let v = version { return "\(which) A restore from version \(v) brings back older files." }
        if versions.allSatisfy({ $0.problem != nil }) { return "No version of this backup can be opened." }
        return "\(which) To restore older files instead, choose a version below."
    }
}

/// `backup delete`: what went to the trash.
public struct BackupDeleteReply: Codable, Equatable, Sendable {
    /// The files made with one key.
    public struct Generation: Codable, Equatable, Sendable {
        public let backupId: String?
        public let current: Bool
        public let files: UInt64
        public let bytes: UInt64
    }

    public let files: UInt64
    public let bytes: UInt64
    public let failed: UInt64
    public let generations: [Generation]?
    /// Files that were left because they are not proven to be this backup's.
    public let notes: [String]?

    public var filesOfEarlierKeys: UInt64 {
        (generations ?? []).filter { !$0.current }.reduce(0) { $0 + $1.files }
    }
}

/// `backup set-target`: where the backup is from now on.
public struct BackupTargetReply: Codable, Equatable, Sendable {
    public let target: String
    public let startedAgain: Bool
    public let versions: [UInt64]
    public let versionsMissing: [UInt64]
}

public struct BackupRestoreReply: Codable, Equatable, Sendable {
    public let version: UInt64
    public let createdAt: Int64
    public let filesRestored: UInt64
    public let bytesRestored: UInt64
    public let foldersCreated: UInt64
    public let skippedExisting: [String]
    public let problems: [String]
    /// Files restored under another name, because the disk treats the two names as one.
    public let renamed: [Rename]?
    /// Paths that were asked for and are not in that version.
    public let missing: [String]?
}

/// A `{"event":"progress",…}` line printed while a backup or restore runs.
public struct BackupProgress: Codable, Equatable, Sendable {
    public let event: String
    public let phase: String
    public let bytesRead: UInt64
    public let totalBytes: UInt64
    public let bytesUploaded: UInt64
    public let bytesDownloaded: UInt64
    public let filesDone: UInt64
    public let totalFiles: UInt64
    public let canPause: Bool?
    public let pausing: Bool?
    public let paused: Bool?
    public let stopping: Bool?
    /// Waiting for a lost Internet connection, since this Unix time.
    public let offlineSince: Int64?
    /// Waiting for someone to sign in with Google again.
    public let needsSignIn: Bool?

    public var wait: TransferWait? { TransferWait(offlineSince: offlineSince, needsSignIn: needsSignIn) }

    public var transferState: TransferState {
        TransferState(canPause: canPause ?? false, pausing: pausing ?? false,
                      paused: paused ?? false, stopping: stopping ?? false)
    }

    public var fraction: Double? {
        guard totalBytes > 0 else { return nil }
        return min(1, Double(bytesRead) / Double(totalBytes))
    }

    public var detail: String {
        var parts = [phase]
        if totalFiles > 0 { parts.append("\(filesDone)/\(totalFiles) files") }
        if totalBytes > 0 { parts.append("\(Fmt.bytes(bytesRead)) of \(Fmt.bytes(totalBytes))") }
        if bytesUploaded > 0 { parts.append("↑ \(Fmt.bytes(bytesUploaded))") }
        if bytesDownloaded > 0 { parts.append("↓ \(Fmt.bytes(bytesDownloaded))") }
        return parts.filter { !$0.isEmpty }.joined(separator: " · ")
    }

    /// Parse one stdout line; nil unless it is a progress event.
    public static func parse(_ line: String) -> BackupProgress? {
        // The fields come in no fixed order.
        guard line.hasPrefix("{"), line.contains("\"event\":\"progress\"") else { return nil }
        return try? LT.decoder.decode(BackupProgress.self, from: Data(line.utf8))
    }
}

// MARK: Running long commands with live output

/// A CLI command whose stdout is handed over line by line while it runs (backup and restore
/// progress), and which can be stopped.
public final class CLIStream: @unchecked Sendable {
    /// A line a running backup understands.
    public enum Command: String, Sendable {
        case pause, resume, stop
    }

    private let process = Process()
    private let input: Data?
    /// The command's stdin stays open for `send`.
    private let takesCommands: Bool
    private let lock = NSLock()
    private var commands: FileHandle?

    public init(cli: CLI, args: [String], json: Bool = true, secrets: [String: String] = [:],
                takesCommands: Bool = false) throws
    {
        self.takesCommands = takesCommands
        process.executableURL = cli.binary
        process.arguments = cli.arguments(args, vault: nil, json: json, secrets: !secrets.isEmpty)
        process.environment = CLI.childEnvironment()
        input = secrets.isEmpty ? nil : try CLI.secretBlock(secrets)
    }

    public func run(onLine: @escaping @Sendable (String) -> Void) async throws -> CLIResult {
        let out = Pipe()
        let err = Pipe()
        let inp = Pipe()
        process.standardOutput = out
        process.standardError = err
        process.standardInput = inp
        let exited = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in exited.signal() }
        try process.run()
        let w = inp.fileHandleForWriting
        if let input { try? w.write(contentsOf: input) }
        if takesCommands {
            // A command sent as the backup ends must not take the app down with it.
            _ = fcntl(w.fileDescriptor, F_SETNOSIGPIPE, 1)
            lock.withLock { commands = w }
        } else {
            try? w.close()
        }
        defer {
            lock.withLock {
                try? commands?.close()
                commands = nil
            }
        }
        let p = process
        return await withCheckedContinuation { cont in
            DispatchQueue.global().async {
                var all = Data()
                var pending = Data()
                var e = Data()
                let g = DispatchGroup()
                DispatchQueue.global().async(group: g) {
                    e = err.fileHandleForReading.readDataToEndOfFile()
                }
                let h = out.fileHandleForReading
                while true {
                    let chunk = h.availableData
                    if chunk.isEmpty { break }
                    all.append(chunk)
                    pending.append(chunk)
                    while let nl = pending.firstIndex(of: 0x0A) {
                        let line = String(decoding: pending[pending.startIndex..<nl], as: UTF8.self)
                        pending.removeSubrange(pending.startIndex...nl)
                        onLine(line)
                    }
                }
                g.wait()
                exited.wait()
                cont.resume(returning: CLIResult(status: p.terminationStatus, stdout: all,
                                                 stderr: String(decoding: e, as: UTF8.self)))
            }
        }
    }

    /// Tell the running command to pause, continue or stop. False if it has ended.
    @discardableResult
    public func send(_ c: Command) -> Bool {
        lock.withLock {
            guard let commands, process.isRunning else { return false }
            return (try? commands.write(contentsOf: Data((c.rawValue + "\n").utf8))) != nil
        }
    }

    /// Stop it. An interrupted backup leaves nothing half-done: the next run removes what it
    /// uploaded.
    public func cancel() {
        if process.isRunning { process.terminate() }
    }
}

extension CLIResult {
    /// The backup was stopped with `stop` (it then exits normally, without a report).
    public var wasStopped: Bool {
        status == 0 && String(decoding: stdout, as: UTF8.self).split(separator: "\n")
            .contains { $0.hasPrefix("{\"event\":\"stopped\"") }
    }

    /// The last JSON object printed (the command's result), decoded.
    public func lastJSON<T: Decodable>(_ type: T.Type) throws -> T {
        guard status == 0 else { throw failure }
        let text = String(decoding: stdout, as: UTF8.self)
        guard let line = text.split(separator: "\n").last(where: {
            $0.hasPrefix("{") && !$0.contains("\"event\":")
        }) else {
            throw LTError.cli("locktight printed no result")
        }
        do {
            return try LT.decoder.decode(T.self, from: Data(line.utf8))
        } catch {
            throw LTError.cli("could not read locktight's reply: \(error)")
        }
    }
}

// MARK: The backup commands

/// Where the key for `versions` and `restore` comes from.
public enum BackupKeySource: Sendable, Equatable {
    case file(URL)
    /// The 24 words or the key characters, typed in.
    case typed(String)
}

/// Settings only tests use: small blobs so a backup takes a moment, not minutes.
public struct BackupTestGeometry: Sendable {
    public var blobSize = "2MiB"
    public var pieceSize = "512KiB"
    public var zstdLevel = 3
    public init() {}
}

public struct BackupClient: Sendable {
    public let cli: CLI

    public init(cli: CLI) {
        self.cli = cli
    }

    func base(_ set: String?) -> [String] {
        var a = ["backup"]
        if let set { a += ["--set", set] }
        return a
    }

    static func keySecrets(_ passphrase: String?) -> [String: String] {
        guard let p = passphrase, !p.isEmpty else { return [:] }
        return ["KEY_PASSPHRASE": p]
    }

    public func sets() async throws -> [String] {
        try await cli.json(BackupSets.self, ["backup", "list"]).sets
    }

    public func status(set: String?) async throws -> BackupStatus {
        try await cli.json(BackupStatus.self, base(set) + ["status"])
    }

    public func initBackup(set: String, folders: [URL], target: String, keyFolder: URL?,
                           extraExcludes: [String] = [], useKey: URL? = nil,
                           allowSynced: Bool = false, keyPassphrase: String? = nil,
                           testing: BackupTestGeometry? = nil) async throws -> BackupInitReply
    {
        var a = base(set) + ["init", "--target", target]
        for f in folders { a += ["--folder", f.path] }
        if let k = keyFolder { a += ["--key-folder", k.path] }
        if let u = useKey { a += ["--use-key", u.path] }
        for e in extraExcludes { a += ["--exclude", e] }
        if allowSynced { a.append("--allow-synced") }
        if keyPassphrase?.isEmpty == false { a.append("--with-passphrase") }
        if let t = testing {
            a += ["--blob-size", t.blobSize, "--piece-size", t.pieceSize,
                  "--zstd-level", String(t.zstdLevel)]
        }
        return try await cli.json(BackupInitReply.self, a, secrets: Self.keySecrets(keyPassphrase))
    }

    public func verifyKey(set: String?, file: URL, trashDownloadsCopy: Bool,
                          keyPassphrase: String? = nil) async throws -> BackupVerifyReply
    {
        var a = base(set) + ["verify-key", file.path]
        if trashDownloadsCopy { a.append("--trash-downloads-copy") }
        return try await cli.json(BackupVerifyReply.self, a, secrets: Self.keySecrets(keyPassphrase))
    }

    /// `backup run`, to be started with `run(onLine:)` and decoded with `lastJSON`.
    public func runTask(set: String?, compareContents: Bool = false) throws -> CLIStream {
        let how = compareContents ? ["--compare-contents"] : []
        return try CLIStream(cli: cli, args: base(set) + ["run"] + how, takesCommands: true)
    }

    /// Say where the backup is now, or begin a new one there. The command checks the place first.
    public func setTarget(set: String?, target: String, startAgain: Bool) async throws -> BackupTargetReply {
        let how = startAgain ? ["--start-again", "--yes"] : []
        return try await cli.json(BackupTargetReply.self, base(set) + ["set-target", target] + how)
    }

    public func config(set: String?, addFolders: [URL] = [], removeFolders: [String] = [],
                       addExcludes: [String] = [], removeExcludes: [String] = [],
                       schedule: String? = nil) async throws -> BackupStatus
    {
        var a = base(set) + ["config"]
        for f in addFolders { a += ["--add-folder", f.path] }
        for f in removeFolders { a += ["--remove-folder", f] }
        for e in addExcludes { a += ["--add-exclude", e] }
        for e in removeExcludes { a += ["--remove-exclude", e] }
        if let s = schedule { a += ["--schedule", s] }
        return try await cli.json(BackupStatus.self, a)
    }

    public func pin(set: String?, version: UInt64?) async throws {
        let a = base(set) + (version.map { ["pin", String($0)] } ?? ["unpin"])
        try await cli.check(a)
    }

    func keyArgs(_ key: BackupKeySource, target: String?, passphrase: String?)
        -> ([String], [String: String])
    {
        var a: [String] = []
        var secrets = Self.keySecrets(passphrase)
        switch key {
        case .file(let u): a += ["--key-file", u.path]
        case .typed(let t):
            a += ["--key-file", "-"]
            secrets["BACKUP_KEY"] = t.split(whereSeparator: \.isNewline).joined(separator: " ")
        }
        if let target { a += ["--target", target] }
        return (a, secrets)
    }

    public func versions(key: BackupKeySource, target: String?, set: String? = nil,
                         keyPassphrase: String? = nil) async throws -> BackupVersionsReply
    {
        let (k, secrets) = keyArgs(key, target: target, passphrase: keyPassphrase)
        return try await cli.json(BackupVersionsReply.self, base(set) + ["versions"] + k,
                                  secrets: secrets)
    }

    public func restoreTask(key: BackupKeySource, target: String?, version: String, to: URL,
                            overwrite: Bool, paths: [String] = [], set: String? = nil,
                            keyPassphrase: String? = nil) throws -> CLIStream
    {
        let (k, secrets) = keyArgs(key, target: target, passphrase: keyPassphrase)
        var a = base(set) + ["restore"] + k + ["--version", version, "--to", to.path]
        if overwrite { a.append("--overwrite") }
        a += paths
        return try CLIStream(cli: cli, args: a, secrets: secrets)
    }

    public func newKey(set: String?, keyFolder: URL?, allowSynced: Bool = false,
                       keyPassphrase: String? = nil) async throws -> BackupInitReply
    {
        var a = base(set) + ["new-key", "--yes"]
        if let k = keyFolder { a += ["--key-folder", k.path] }
        if allowSynced { a.append("--allow-synced") }
        if keyPassphrase?.isEmpty == false { a.append("--with-passphrase") }
        return try await cli.json(BackupInitReply.self, a, secrets: Self.keySecrets(keyPassphrase))
    }

    /// Move the backup made with an earlier key to the trash, with whatever only it has.
    public func deleteOld(set: String?) async throws {
        try await cli.check(base(set) + ["delete-old", "--yes"])
    }

    public func forget(set: String?) async throws {
        try await cli.check(base(set) + ["forget", "--yes"])
    }

    /// Move the backup's files on its target to the trash and forget it on this Mac.
    public func delete(set: String?) async throws -> BackupDeleteReply {
        try await cli.json(BackupDeleteReply.self, base(set) + ["delete", "--yes"])
    }
}

// MARK: When scheduled backups run

public enum BackupSchedule {
    public static let hour = 3

    /// The latest scheduled time at or before `now`: 03:00 every day, or 03:00 on Sundays.
    public static func lastSlot(_ schedule: String, now: Date, calendar: Calendar = .current) -> Date {
        let today = calendar.date(bySettingHour: hour, minute: 0, second: 0, of: now) ?? now
        var slot = today <= now ? today : calendar.date(byAdding: .day, value: -1, to: today)!
        if schedule == "weekly" {
            // Sunday is weekday 1 in the Gregorian calendar.
            while calendar.component(.weekday, from: slot) != 1 {
                slot = calendar.date(byAdding: .day, value: -1, to: slot)!
            }
        }
        return calendar.date(bySettingHour: hour, minute: 0, second: 0, of: slot) ?? slot
    }

    /// Whole days since the last good backup, once that is so long ago that the person should hear
    /// of it: 3 days with a daily backup, 14 with a weekly one.
    public static func overdueDays(_ schedule: String, lastSuccess: Date?, now: Date = Date()) -> Int? {
        guard let days = lastSuccess?.age(at: now).map({ Int($0 / 86_400) }) else { return nil }
        return days >= (schedule == "weekly" ? 14 : 3) ? days : nil
    }

    /// The next scheduled time after `now`.
    public static func nextSlot(_ schedule: String, after now: Date, calendar: Calendar = .current) -> Date {
        let step = schedule == "weekly" ? 7 : 1
        let last = lastSlot(schedule, now: now, calendar: calendar)
        let next = calendar.date(byAdding: .day, value: step, to: last)!
        return calendar.date(bySettingHour: hour, minute: 0, second: 0, of: next) ?? next
    }

    /// Whether a scheduled backup should run now. A slot missed while the Mac was asleep or
    /// off runs at the next chance; after a failure it waits `retryAfter` before trying again.
    public static func isDue(_ schedule: String, lastSuccess: Date?, lastAttempt: Date?,
                             now: Date, retryAfter: TimeInterval = 3600,
                             calendar: Calendar = .current) -> Bool
    {
        let success = lastSuccess?.ifPast(now)
        if let a = lastAttempt?.ifPast(now), now.timeIntervalSince(a) < retryAfter, a > (success ?? .distantPast) {
            return false
        }
        guard let s = success else { return true }
        return s < lastSlot(schedule, now: now, calendar: calendar)
    }
}

/// What a scheduled backup waits for.
public enum BackupRunPolicy {
    public enum Decision: Equatable, Sendable {
        case run
        case wait(String)
    }

    public static func scheduled(network: NetworkState, onACPower: Bool, driveTarget: Bool,
                                 targetAvailable: Bool) -> Decision
    {
        if !targetAvailable { return .wait("the backup disk isn't connected") }
        if !onACPower { return .wait("this Mac is on battery") }
        if driveTarget {
            if !network.online { return .wait("this Mac is offline") }
            if network.metered { return .wait("this Mac is on \(network.description)") }
        }
        return .run
    }
}

public enum PowerSource {
    /// Whether the Mac runs on mains power (desktops always do).
    public static func onACPower() -> Bool {
        guard let info = IOPSCopyPowerSourcesInfo()?.takeRetainedValue(),
              let type = IOPSGetProvidingPowerSourceType(info)?.takeUnretainedValue()
        else { return true }
        return (type as String) == kIOPMACPowerKey
    }
}
