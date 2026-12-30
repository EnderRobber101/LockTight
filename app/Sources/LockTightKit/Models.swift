import Foundation

// JSON shapes produced by the `locktight` CLI (`--json`) and by the mount's control socket.
// Keys are snake_case on the wire; `LT.decoder` converts them to camelCase. Collections that
// the Rust side always sends still decode leniently (missing → empty), so an older or newer
// CLI degrades instead of failing.

public enum LT {
    public static var decoder: JSONDecoder {
        let d = JSONDecoder()
        d.keyDecodingStrategy = .convertFromSnakeCase
        return d
    }

    public static var encoder: JSONEncoder {
        let e = JSONEncoder()
        e.keyEncodingStrategy = .convertToSnakeCase
        e.outputFormatting = [.sortedKeys]
        return e
    }
}

extension KeyedDecodingContainer {
    func list<T: Decodable>(_ key: Key) throws -> [T] {
        try decodeIfPresent([T].self, forKey: key) ?? []
    }
}

// MARK: - Arbitrary JSON

/// Any JSON value (used for job results, whose shape depends on the job).
public enum JSONValue: Codable, Equatable, Sendable {
    case null
    case bool(Bool)
    case number(Double)
    case string(String)
    case array([JSONValue])
    case object([String: JSONValue])

    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() {
            self = .null
        } else if let b = try? c.decode(Bool.self) {
            self = .bool(b)
        } else if let n = try? c.decode(Double.self) {
            self = .number(n)
        } else if let s = try? c.decode(String.self) {
            self = .string(s)
        } else if let a = try? c.decode([JSONValue].self) {
            self = .array(a)
        } else {
            self = .object(try c.decode([String: JSONValue].self))
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .null: try c.encodeNil()
        case .bool(let b): try c.encode(b)
        case .number(let n): try c.encode(n)
        case .string(let s): try c.encode(s)
        case .array(let a): try c.encode(a)
        case .object(let o): try c.encode(o)
        }
    }

    /// Re-decode this value as a concrete type.
    public func decode<T: Decodable>(_ type: T.Type) -> T? {
        guard let data = try? JSONEncoder().encode(self) else { return nil }
        return try? LT.decoder.decode(T.self, from: data)
    }

    public subscript(key: String) -> JSONValue? {
        if case .object(let o) = self { return o[key] }
        return nil
    }
}

// MARK: - CLI replies

public struct MountInfo: Codable, Equatable, Sendable {
    public var pid: Int32
    public var mountpoint: String
    public var socket: String
    public var port: Int
    public var started: Int64
}

/// Whether someone showed on this Mac that they have a vault's 24 recovery words. The vault takes
/// no files before that.
public enum KitState: String, Codable, Equatable, Sendable {
    case confirmed
    /// Its setup, or a change of its words, stopped before the words were confirmed.
    case unfinished
    /// An older version of LockTight did not note it down. The vault opens, and asks for the words.
    case unknown
}

public struct VaultEntry: Codable, Equatable, Identifiable, Sendable {
    public var id: String
    public var backend: String
    public var createdAt: Int64
    public var isDefault: Bool
    public var dir: String
    public var quickUnlock: Bool
    public var mounted: MountInfo?
    /// The name the person gave it, if any.
    public var name: String?
    /// What this Mac knows about its recovery kit.
    public var kit: KitState?

    enum CodingKeys: String, CodingKey {
        case id, backend, createdAt, dir, quickUnlock, mounted, name, kit
        case isDefault = "default"
    }

    public init(id: String, backend: String, createdAt: Int64, isDefault: Bool, dir: String,
                quickUnlock: Bool, mounted: MountInfo?, name: String? = nil, kit: KitState? = nil) {
        self.name = name
        self.kit = kit
        self.id = id
        self.backend = backend
        self.createdAt = createdAt
        self.isDefault = isDefault
        self.dir = dir
        self.quickUnlock = quickUnlock
        self.mounted = mounted
    }

    /// The first 8 hex digits, as shown to people.
    public var shortId: String { String(id.prefix(8)) }

    /// The name, or "Vault 0b9e92e5" for one without.
    public var title: String { name ?? "Vault \(shortId)" }

    /// The title with the ID as well, where two vaults may have the same name.
    public var titleWithId: String { name.map { "\($0) (\(shortId))" } ?? "Vault \(shortId)" }

    /// Names are one line of at most 40 characters (the CLI checks this too).
    public static let maxName = 40

    /// Where the vault's files are, within a sentence.
    public var place: String { backend.hasPrefix("local:") ? "the folder \(backend.dropFirst(6))" : backendLabel }

    /// The folder that holds the vault's files, within a sentence.
    public var filesFolder: String { backend == "drive" ? "My Drive/LockTight" : "its folder" }

    /// "Google Drive" or the stand-in folder for a local backend.
    public var backendLabel: String {
        if backend == "drive" { return "Google Drive" }
        if backend.hasPrefix("local:") { return "Folder " + backend.dropFirst(6) }
        return backend
    }
}

/// The trash of the place where a vault or a backup is: `drive`, or `local:` and a folder.
public struct TrashPlace: Sendable {
    /// Nobody but the person empties the one on a disk.
    let folder: String?

    public init(of place: String) {
        folder = place.hasPrefix("local:") ? String(place.dropFirst("local:".count)) + "/LockTight/Trash" : nil
    }

    /// Its name within a sentence.
    public var name: String { folder == nil ? "the Drive trash" : "the folder LockTight/Trash" }

    /// What happens to the files in it, as sentences.
    public var about: String {
        guard let folder else { return "Google Drive empties its trash after 30 days." }
        return "On a disk, the trash is the folder \(folder). It takes up space until you delete it."
    }
}

public struct VaultsReply: Codable, Sendable {
    public var vaults: [VaultEntry]
}

public struct InitReply: Codable, Sendable {
    public var vaultId: String
    /// The 24 recovery words, separated by spaces.
    public var words: String
    /// The recovery kit as a text file's contents (the words with instructions), for "Save as
    /// Text File…". Written by the CLI so the app and `init --save-kit` make the same file.
    public var kitText: String?
    public var version: UInt64

    public var wordList: [String] { words.split(separator: " ").map(String.init) }
}

public struct RecoverReply: Codable, Sendable {
    public var vaultId: String
    public var version: UInt64
}

public struct DriveStatus: Codable, Equatable, Sendable {
    public var configured: Bool
    public var signedIn: Bool
    /// The Google Cloud project works, but the Drive API is not turned on in it. Known only after
    /// asking Google (`drive status --verify`).
    public var apiOff: Bool?
    /// A sign-in is saved, but macOS did not hand it over (somebody clicked Deny, say): why, and
    /// what to do. Google did not sign LockTight out.
    public var kept: String?

    public init(configured: Bool, signedIn: Bool, apiOff: Bool? = nil, kept: String? = nil) {
        self.configured = configured
        self.signedIn = signedIn
        self.apiOff = apiOff
        self.kept = kept
    }
}

public struct QuickKeyReply: Codable, Sendable {
    public var quickKey: String
}

// MARK: - Mount status

public struct RamStats: Codable, Equatable, Sendable {
    public var bytes: UInt64
    public var cap: UInt64
    public var entries: Int
    public var hits: UInt64
    public var misses: UInt64
}

public struct PageStats: Codable, Equatable, Sendable {
    public var bytes: UInt64
    public var cap: UInt64
    public var pages: UInt64
    public var pinnedPages: UInt64
    public var pinnedBytes: UInt64
    public var hits: UInt64
    public var misses: UInt64
    /// Free space on the disk that holds the cache (kept-offline files have no cap of their own).
    public var diskFree: UInt64?
}

public struct DataStats: Codable, Equatable, Sendable {
    public var bytesDownloaded: UInt64
    public var requests: UInt64
    public var prefetchedPages: UInt64
}

/// What an upload or backup allows right now, and whether it is held.
public enum TransferState: Equatable, Sendable {
    /// Running, with nothing to pause (another kind of job, or almost done).
    case fixed
    case running, pausing, paused, stopping

    public init(canPause: Bool, pausing: Bool, paused: Bool, stopping: Bool) {
        if stopping {
            self = .stopping
        } else if !canPause {
            self = pausing ? .pausing : .fixed
        } else if paused {
            self = .paused
        } else {
            self = pausing ? .pausing : .running
        }
    }

    /// Next to the job's title.
    public var label: String? {
        switch self {
        case .fixed, .running: return nil
        case .pausing: return "Pausing…"
        case .paused: return "Paused"
        case .stopping: return "Stopping…"
        }
    }
}

/// What a running upload, check or backup waits for before it carries on by itself.
public enum TransferWait: Equatable, Sendable {
    case internet(since: Date)
    case signIn

    /// A lost sign-in comes first: signing in needs the connection too, and the person can act.
    public init?(offlineSince: Int64?, needsSignIn: Bool?) {
        if needsSignIn == true {
            self = .signIn
        } else if let t = offlineSince {
            self = .internet(since: Date(timeIntervalSince1970: TimeInterval(t)))
        } else {
            return nil
        }
    }
}

/// The vault job running now (commit, upload, check or repair).
public struct JobView: Codable, Equatable, Sendable {
    public var kind: String
    public var started: Int64
    public var phase: String
    public var bytesRead: UInt64
    public var bytesUploaded: UInt64
    public var bytesDownloaded: UInt64
    public var totalBytes: UInt64
    public var filesDone: UInt64
    public var totalFiles: UInt64
    public var pausing: Bool
    /// An upload that can be paused and stopped right now (until it records its files).
    public var canPause: Bool?
    /// Paused: nothing is being sent.
    public var paused: Bool?
    /// Stopping: removing what was not finished.
    public var stopping: Bool?
    /// The job is waiting for a lost Internet connection, since this Unix time.
    public var offlineSince: Int64?
    /// The job is waiting for someone to sign in with Google again.
    public var needsSignIn: Bool?

    public var wait: TransferWait? { TransferWait(offlineSince: offlineSince, needsSignIn: needsSignIn) }

    /// How far a pause or stop has got.
    public var transferState: TransferState {
        TransferState(canPause: canPause ?? false, pausing: pausing, paused: paused ?? false,
                      stopping: stopping ?? false)
    }

    /// 0…1, or nil when the total is not known yet.
    public var fraction: Double? {
        guard totalBytes > 0 else { return nil }
        let done: UInt64
        switch kind {
        case "check", "repair": done = max(bytesDownloaded, bytesRead)
        default: done = bytesRead
        }
        return min(1, Double(done) / Double(totalBytes))
    }

    public var title: String { JobView.title(kind) }

    public static func title(_ kind: String) -> String {
        switch kind {
        case "commit": return "Uploading Finder changes"
        case "resume": return "Resuming the upload"
        case "takeover": return "Making this Mac the writer"
        case "catalog-recovery": return "Publishing this Mac's catalog"
        case "upload": return "Uploading files"
        case "check": return "Full Check"
        case "repair": return "Repair"
        case "cleanup": return "Clean Up"
        default: return kind.capitalized
        }
    }
}

/// How the last job ended.
public struct JobResult: Codable, Equatable, Sendable {
    public var kind: String
    public var ok: Bool
    public var message: String
    public var finished: Int64
    public var data: JSONValue
    /// The person stopped it: `ok` is false, but nothing went wrong.
    public var stopped: Bool?

    /// The newest change that an upload of Finder changes looked at (`MountStatus.lastChange`).
    public var lastChange: UInt64? {
        guard case .number(let n)? = data["last_change"] ?? data["lastChange"], n >= 0 else { return nil }
        return UInt64(n)
    }

    /// What a scheduled upload left for later.
    public var leftForLater: LeftForLater {
        // `data` keeps the names that LockTight sent.
        var out = LeftForLater()
        if case .number(let n)? = data["being_saved"] ?? data["beingSaved"] { out.beingSaved = Int(n) }
        if case .array(let l)? = data["waiting"] {
            out.waiting = l.compactMap { w in
                guard case .string(let path)? = w["path"], case .string(let reason)? = w["reason"] else { return nil }
                return LeftOut(path: path, reason: reason)
            }
        }
        return out
    }
}

public struct MountStatus: Codable, Equatable, Sendable {
    public var mountpoint: String
    public var mode: String
    public var zipFolders: Bool
    public var vaultVersion: UInt64
    public var stagedItems: Int
    public var stagedBytes: UInt64
    /// The number of the newest of these changes; every later one has a higher number (older mounts
    /// do not report it).
    public var lastChange: UInt64?
    /// Finder edits that are held back: they are not uploaded until someone looks at them.
    public var incompleteItems: Int?
    public var localOnlyItems: Int
    public var committing: Bool
    public var job: JobView?
    public var lastJob: JobResult?
    public var ram: RamStats
    public var ssd: PageStats
    public var transfer: DataStats
    /// Work an interruption left; it waits for Resume Upload or Repair.
    public var pending: PendingWork?
    /// False when another Mac is the vault's writer (this one can only read).
    public var thisMacWrites: Bool?
    /// Google refuses this Mac's sign-in since this Unix time.
    public var signedOutSince: Int64?
    /// Room on this Mac for changes that are not uploaded yet.
    public var disk: DiskRoom?
    /// The vault takes no files until its recovery kit is confirmed.
    public var kit: KitState?
    /// What happened to waiting Finder changes that the person did not do.
    public var notes: [String]?
    /// Why what is kept offline is not all on this Mac.
    public var offlineProblem: String?
    /// What apps do in the folder (older mounts do not report it).
    public var inUse: FolderUse?
    /// Local sharing (older mounts do not have it).
    public var sharing: SharingSummary?

    /// What the mode allows at once (older mounts do not report it).
    public var downloadsAtOnce: Int?
    public var uploadsAtOnce: Int?

    public var isSlow: Bool { mode == "slow" }
    public var internetMode: InternetMode { InternetMode(status: mode) }
    public var hasPending: Bool { !(pending?.isEmpty ?? true) }
    public var readOnly: Bool { thisMacWrites == false }
    /// The vault waits for its recovery words before it takes files from this Mac.
    public var needsKit: Bool { kit != nil && kit != .confirmed }
    /// Something the person must do first stands in the way of every upload.
    public var takesNoFiles: Bool { readOnly || hasPending || needsKit }
}

/// What apps do in the LockTight folder, and what is being downloaded for it. Locking takes the
/// folder away from them.
public struct FolderUse: Codable, Equatable, Sendable {
    /// Seconds since an app last read a file there, and since one last changed something.
    public var readAgo: UInt64?
    public var writtenAgo: UInt64?
    /// Bytes of the offline files that are still being downloaded, and seconds since the last
    /// piece of them came.
    public var offlineLeft: UInt64?
    public var offlineAgo: UInt64?

    public init(readAgo: UInt64? = nil, writtenAgo: UInt64? = nil, offlineLeft: UInt64? = nil, offlineAgo: UInt64? = nil) {
        self.readAgo = readAgo
        self.writtenAgo = writtenAgo
        self.offlineLeft = offlineLeft
        self.offlineAgo = offlineAgo
    }

    /// An app that copies many files makes short pauses between them.
    public static let quiet: UInt64 = 60
    /// Somebody who locks by hand should not have to wait as long.
    public static let quietByHand: UInt64 = 10
    /// A piece of an offline file can take minutes on a slow connection.
    public static let quietDownload: UInt64 = 300

    /// Whether an app read or changed files there in the last seconds: it copies something, or
    /// plays a film.
    public func copying(within seconds: UInt64 = quiet) -> Bool {
        [readAgo, writtenAgo].contains { $0.map { $0 < seconds } ?? false }
    }

    /// The same, so many seconds later and without any news.
    public func later(by seconds: TimeInterval) -> FolderUse {
        func add(_ ago: UInt64?) -> UInt64? { ago.map { $0 + UInt64(max(0, seconds)) } }
        return FolderUse(readAgo: add(readAgo), writtenAgo: add(writtenAgo), offlineLeft: offlineLeft, offlineAgo: add(offlineAgo))
    }

    public var downloading: Bool { offlineLeft != nil && (offlineAgo ?? 0) < FolderUse.quietDownload }
}

/// Room on this Mac for changes that wait in the LockTight folder.
public struct DiskRoom: Codable, Equatable, Sendable {
    public var free: UInt64
    /// Free space that copies into the LockTight folder never use.
    public var reserve: UInt64
    /// "ok", "low" (changes wait and little room is left for more) or "full" (large files are refused).
    public var level: String
    /// When a file was last refused for lack of room.
    public var refusedAt: Int64?

    public var isFull: Bool { level == "full" }
    public var needsAttention: Bool { level != "ok" }

    public var title: String {
        isFull ? "This Mac's disk is almost full" : "This Mac's disk is getting full"
    }

    /// What it means, and what helps. `staged` is what an upload would free.
    public func advice(staged: UInt64, items: Int) -> String {
        let keep = Fmt.bytes(reserve)
        let state = isFull
            ? "\(Fmt.bytes(free)) is free. LockTight takes no large files now, because it leaves \(keep) free for macOS. Small files can still be saved."
            : "\(Fmt.bytes(free)) is free. LockTight stops taking large files when \(keep) is left."
        let help = items > 0
            ? " Upload your changes to free up to \(Fmt.bytes(staged)) on this Mac."
            : " Empty the Trash, or delete files you do not need on this Mac."
        return state + help
    }
}

public struct PendingWork: Codable, Equatable, Sendable {
    public var publishVersion: UInt64?
    public var cleanupObjects: Int
    public var repairInterrupted: Bool

    public var isEmpty: Bool { publishVersion == nil && cleanupObjects == 0 && !repairInterrupted }

    /// Only an upload or clean-up: Resume Upload finishes it (an interrupted repair needs Repair).
    public var resumable: Bool { publishVersion != nil || cleanupObjects > 0 }

    public var summary: String {
        var parts: [String] = []
        if publishVersion != nil { parts.append("an upload was not published") }
        if cleanupObjects > 0 { parts.append("\(cleanupObjects) old object\(cleanupObjects == 1 ? "" : "s") still to remove") }
        if repairInterrupted { parts.append("a repair was interrupted") }
        return parts.joined(separator: ", ")
    }
}

public struct ResumePlanReply: Codable, Equatable, Sendable {
    public var token: UInt64
    public var empty: Bool
    public var publishVersion: UInt64?
    public var remoteVersion: UInt64
    public var removals: Int
    public var removalBytes: UInt64
    public var summary: String
    public var diff: String
    public var changes: ChangeSet
}

public struct TakeoverPlanReply: Codable, Equatable, Sendable {
    public var thisMacWrites: Bool
    public var writerRecorded: Bool
    /// Another Mac's lease is live until this time: it is working now.
    public var otherBusyUntil: Int64?
    public var version: UInt64
    public var token: UInt64
}

public struct CatalogRecoveryPlanReply: Codable, Equatable, Sendable {
    public var localVersion: UInt64
    public var localCreated: Int64?
    public var remoteVersions: [UInt64]
    public var remoteCopyDamaged: Bool
    /// The signed file as this Mac last published it; otherwise its working copy, signed again.
    public var signedCopy: Bool
    public var missingBlobs: Int
    /// The files that need a missing blob.
    public var affectedFiles: [String]
    public var missingParity: Int
    public var allowed: Bool
    public var reason: String
    public var token: UInt64
}

// MARK: - Pre-Flight Diff

public struct FileChange: Codable, Equatable, Sendable, Identifiable {
    public var path: String
    public var size: UInt64
    public var sha512: String?
    public var id: String { path }
}

public struct Overwrite: Codable, Equatable, Sendable, Identifiable {
    public var path: String
    public var oldSize: UInt64
    public var newSize: UInt64
    public var oldSha512: String?
    public var newSha512: String?
    public var id: String { path }
}

public struct Rename: Codable, Equatable, Sendable, Identifiable {
    public var from: String
    public var to: String
    public var id: String { from + "\u{0}" + to }
}

public struct BlobChange: Codable, Equatable, Sendable, Identifiable {
    public var blob: String
    public var liveBytes: UInt64
    public var detail: String
    public var id: String { blob }
}

/// A file on this Mac that is not uploaded, and why.
public struct LeftOut: Codable, Equatable, Sendable, Identifiable {
    public var path: String
    public var reason: String
    public var id: String { path }

    /// An app is not done with it, so it is worth another try later.
    public var isBeingSaved: Bool {
        reason == "it is still being saved" || reason.hasSuffix("still has it open and may not be done with it")
    }

    /// Nothing of a held Finder edit is missing. LockTight only does not know where it belongs, or
    /// whether it may replace what the vault has there.
    public var isWhole: Bool {
        isRecovered || ["older version of LockTight", "different version of", "something other than LockTight"].contains { reason.contains($0) }
    }

    /// A folder with files that LockTight found on this Mac and that it knows no names for.
    public var isRecovered: Bool { reason.contains("without their names") }

    /// The vault has something else in its place, so keeping this one replaces that one.
    public var replacesAnother: Bool { reason.contains("different version of") }

    /// "report.pdf (permission denied) and 2 more"
    public static func summary(_ list: [LeftOut]) -> String? {
        guard let first = list.first else { return nil }
        let name = (first.path as NSString).lastPathComponent
        let rest = list.count > 1 ? " and \(list.count - 1) more" : ""
        return "\(name) (\(first.reason))\(rest)"
    }
}

/// Something that an upload passes over because of its name or kind.
public struct SkippedItem: Codable, Equatable, Sendable, Identifiable {
    public var path: String
    /// A folder, with everything in it.
    public var folder: Bool
    public var reason: String
    public var id: String { path }
    public var detail: String { folder ? "whole folder: \(reason)" : reason }
}

/// Permissions or a date that change while the contents stay the same.
public struct MetaChange: Codable, Equatable, Sendable, Identifiable {
    public var path: String
    public var folder: Bool
    public var oldMode: UInt32
    public var newMode: UInt32
    public var oldMtime: Int64
    public var newMtime: Int64
    public var id: String { path }

    /// "permissions 644 → 755, date Sep 13, 2020 → Jan 7, 2021"
    public var detail: String {
        var parts: [String] = []
        if oldMode != newMode {
            parts.append("permissions \(String(oldMode, radix: 8)) → \(String(newMode, radix: 8))")
        }
        if oldMtime != newMtime {
            let day = { (t: Int64) in
                Date(timeIntervalSince1970: TimeInterval(t)).formatted(date: .abbreviated, time: .omitted)
            }
            let (old, new) = (day(oldMtime), day(newMtime))
            parts.append(old == new ? "another time on the same day" : "date \(old) → \(new)")
        }
        return parts.joined(separator: ", ")
    }
}

public struct ChangeSet: Codable, Equatable, Sendable {
    public var operation: String
    public var renamed: [Rename]
    public var added: [FileChange]
    public var overwritten: [Overwrite]
    public var deleted: [FileChange]
    public var purged: [FileChange]
    public var unchanged: [String]
    public var dirsCreated: [String]
    public var blobsDeleted: [BlobChange]
    public var blobsRewritten: [BlobChange]
    public var notes: [String]
    /// Items whose Finder tags or other extra attributes change.
    public var attrsChanged: [String]
    /// Files that are not uploaded (they can't be read).
    public var leftOut: [LeftOut]
    /// Finder edits that were cut off, so part of the file is missing on this Mac. They are not
    /// uploaded, and the vault keeps the version it has.
    public var incomplete: [LeftOut]
    /// Folders that are deleted (restorable) and folders that are removed for good. Their files
    /// are in `deleted` and `purged`.
    public var dirsDeleted: [String]
    public var dirsPurged: [String]
    /// Files and folders that come back.
    public var restored: [FileChange]
    public var dirsRestored: [String]
    public var metaChanged: [MetaChange]
    /// What an upload passes over because of its name or kind. Nothing changes for these.
    public var skipped: [SkippedItem]

    public init(operation: String = "", renamed: [Rename] = [], added: [FileChange] = [],
                overwritten: [Overwrite] = [], deleted: [FileChange] = [], purged: [FileChange] = [],
                unchanged: [String] = [], dirsCreated: [String] = [], blobsDeleted: [BlobChange] = [],
                blobsRewritten: [BlobChange] = [], notes: [String] = [],
                attrsChanged: [String] = [], leftOut: [LeftOut] = [], incomplete: [LeftOut] = [],
                dirsDeleted: [String] = [], dirsPurged: [String] = [], restored: [FileChange] = [],
                dirsRestored: [String] = [], metaChanged: [MetaChange] = [],
                skipped: [SkippedItem] = []) {
        self.operation = operation
        self.renamed = renamed
        self.added = added
        self.overwritten = overwritten
        self.deleted = deleted
        self.purged = purged
        self.unchanged = unchanged
        self.dirsCreated = dirsCreated
        self.blobsDeleted = blobsDeleted
        self.blobsRewritten = blobsRewritten
        self.notes = notes
        self.attrsChanged = attrsChanged
        self.leftOut = leftOut
        self.incomplete = incomplete
        self.dirsDeleted = dirsDeleted
        self.dirsPurged = dirsPurged
        self.restored = restored
        self.dirsRestored = dirsRestored
        self.metaChanged = metaChanged
        self.skipped = skipped
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        operation = try c.decodeIfPresent(String.self, forKey: .operation) ?? ""
        renamed = try c.list(.renamed)
        added = try c.list(.added)
        overwritten = try c.list(.overwritten)
        deleted = try c.list(.deleted)
        purged = try c.list(.purged)
        unchanged = try c.list(.unchanged)
        dirsCreated = try c.list(.dirsCreated)
        blobsDeleted = try c.list(.blobsDeleted)
        blobsRewritten = try c.list(.blobsRewritten)
        notes = try c.list(.notes)
        attrsChanged = try c.list(.attrsChanged)
        leftOut = try c.list(.leftOut)
        incomplete = try c.list(.incomplete)
        dirsDeleted = try c.list(.dirsDeleted)
        dirsPurged = try c.list(.dirsPurged)
        restored = try c.list(.restored)
        dirsRestored = try c.list(.dirsRestored)
        metaChanged = try c.list(.metaChanged)
        skipped = try c.list(.skipped)
    }

    /// Nothing would change.
    public var isEmpty: Bool {
        renamed.isEmpty && added.isEmpty && overwritten.isEmpty && deleted.isEmpty
            && purged.isEmpty && dirsCreated.isEmpty && blobsDeleted.isEmpty
            && blobsRewritten.isEmpty && attrsChanged.isEmpty && dirsDeleted.isEmpty
            && dirsPurged.isEmpty && restored.isEmpty && dirsRestored.isEmpty && metaChanged.isEmpty
    }

    /// Files whose data on Drive is lost (overwrites, deletions, permanent removals). Folders are
    /// not counted, as in the limit for scheduled uploads.
    public var destructiveCount: Int { overwritten.count + deleted.count + purged.count }

    public var bytesAdded: UInt64 { added.reduce(0) { $0 + $1.size } }
}

/// The reply to `changes` and `upload_plan`: a Pre-Flight Diff and the token that commits
/// exactly what was previewed.
/// What a scheduled upload left for later, from its result.
public struct LeftForLater: Codable, Equatable, Sendable {
    /// How many of them were being saved just then: worth another try soon.
    public var beingSaved: Int?
    public var waiting: [LeftOut]?

    public init(beingSaved: Int? = nil, waiting: [LeftOut]? = nil) {
        self.beingSaved = beingSaved
        self.waiting = waiting
    }

    /// The ones that only the person can decide about.
    public var needsPerson: [LeftOut] { (waiting ?? []).filter { !$0.isBeingSaved } }
}

public struct PlanReply: Codable, Equatable, Sendable {
    public var beingSaved: Int?
    public var waiting: [LeftOut]?
    /// The newest change that the plan knows of (`MountStatus.lastChange`).
    public var lastChange: UInt64?
    public var token: UInt64
    public var empty: Bool
    public var summary: String
    public var diff: String
    public var changes: ChangeSet
}

public struct Unrepairable: Codable, Equatable, Sendable, Identifiable {
    public var object: String
    public var reason: String
    public var files: [String]
    public var id: String { object }

    /// One line for the person. The name of a blob is long and says nothing, so its beginning is enough.
    public var line: String {
        let name = UUID(uuidString: object) == nil ? object : object.prefix(12) + "…"
        let count = files.isEmpty ? "" : " (\(files.count) file\(files.count == 1 ? "" : "s"))"
        return "Can't repair \(name): \(reason)\(count)"
    }
}

public struct RepairPlanReply: Codable, Equatable, Sendable {
    public var token: UInt64
    public var empty: Bool
    public var summary: String
    public var diff: String
    public var downloadBytes: UInt64
    public var uploadBytes: UInt64
    public var unrepairable: [Unrepairable]
}

// MARK: - Full Check

public struct CheckPlanReply: Codable, Equatable, Sendable {
    public var notice: String
    public var resuming: Bool
    public var objectsTotal: UInt64
    public var objectsRemaining: UInt64
    public var bytesRemaining: UInt64
    /// Nil until a download speed has been measured.
    public var estSecs: Double?
    /// How many objects a paused check has already looked at that this one does not continue.
    public var discards: UInt64?
}

public struct BlobDamage: Codable, Equatable, Sendable, Identifiable {
    public var blob: String
    public var missing: Bool
    public var badHeader: Bool
    public var badFrames: [UInt64]
    public var id: String { blob }

    public var description: String {
        if missing { return "missing" }
        if badHeader { return "damaged header" }
        return "\(badFrames.count) damaged section\(badFrames.count == 1 ? "" : "s")"
    }
}

public struct ParityDamage: Codable, Equatable, Sendable, Identifiable {
    public var stripeId: Int64
    public var idx: UInt8
    public var object: String
    public var missing: Bool
    public var badHash: Bool
    public var id: String { object }
}

public struct CheckReport: Codable, Equatable, Sendable {
    public var complete: Bool
    public var sample: Double?
    public var catalogVersion: UInt64
    public var objectsChecked: UInt64
    public var bytesDownloaded: UInt64
    public var damagedBlobs: [BlobDamage]
    public var damagedParity: [ParityDamage]
    public var filesVerified: UInt64
    public var filesBad: [String]
    public var filesAffected: [String]
    public var filesUnverified: UInt64
    public var stripesCompared: UInt64
    public var notes: [String]
    public var controlProblems: [String]

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        complete = try c.decode(Bool.self, forKey: .complete)
        sample = try c.decodeIfPresent(Double.self, forKey: .sample)
        catalogVersion = try c.decode(UInt64.self, forKey: .catalogVersion)
        objectsChecked = try c.decode(UInt64.self, forKey: .objectsChecked)
        bytesDownloaded = try c.decode(UInt64.self, forKey: .bytesDownloaded)
        damagedBlobs = try c.list(.damagedBlobs)
        damagedParity = try c.list(.damagedParity)
        filesVerified = try c.decode(UInt64.self, forKey: .filesVerified)
        filesBad = try c.list(.filesBad)
        filesAffected = try c.list(.filesAffected)
        filesUnverified = try c.decodeIfPresent(UInt64.self, forKey: .filesUnverified) ?? 0
        stripesCompared = try c.decodeIfPresent(UInt64.self, forKey: .stripesCompared) ?? 0
        notes = try c.list(.notes)
        controlProblems = try c.list(.controlProblems)
    }

    public var isClean: Bool {
        controlProblems.isEmpty && damagedBlobs.isEmpty && damagedParity.isEmpty
            && filesBad.isEmpty && filesAffected.isEmpty
    }
}

/// `last_job.data` of a check.
public struct CheckJobData: Codable, Equatable, Sendable {
    public var finished: Bool
    public var clean: Bool
    public var report: CheckReport
}

/// `last_job.data` of an upload.
public struct UploadJobData: Codable, Equatable, Sendable {
    /// Files that could not be read, or kept changing: not uploaded.
    public var leftOut: [LeftOut]?
    public var files: UInt64
    public var bytesIn: UInt64
    public var bytesStored: UInt64
    public var blobsWritten: Int
    public var version: UInt64
}

/// `last_job.data` of a commit.
public struct CommitJobData: Codable, Equatable, Sendable {
    public var version: UInt64
    public var filesUploaded: UInt64
    public var bytesStored: UInt64
    public var blobsWritten: Int
}

public struct PinsReply: Codable, Sendable {
    public var pins: [String]
}

// MARK: - Formatting

public enum Fmt {
    /// Binary units, as the CLI prints them ("4.77 MiB").
    public static func bytes(_ n: UInt64) -> String {
        let units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"]
        var v = Double(n)
        var i = 0
        while v >= 1024, i + 1 < units.count {
            v /= 1024
            i += 1
        }
        return i == 0 ? "\(n) B" : String(format: "%.2f %@", v, units[i])
    }

    /// "about 3 min", "about 2 h 10 min".
    public static func duration(_ secs: Double) -> String {
        let s = max(0, Int(secs.rounded()))
        if s < 60 { return "under a minute" }
        let m = (s + 30) / 60
        if m < 60 { return "about \(m) min" }
        let h = m / 60
        let rem = m % 60
        return rem == 0 ? "about \(h) h" : "about \(h) h \(rem) min"
    }

    /// "2 days ago", "in 5 hours".
    public static func relative(_ d: Date, now: Date = Date()) -> String {
        if abs(d.timeIntervalSince(now)) < 60 { return "just now" }
        let f = RelativeDateTimeFormatter()
        f.unitsStyle = .full
        return f.localizedString(for: d, relativeTo: now)
    }

    /// A Unix time as a short local date and time.
    public static func date(_ unix: Int64) -> String {
        date(Date(timeIntervalSince1970: TimeInterval(unix)))
    }

    public static func date(_ d: Date) -> String {
        let f = DateFormatter()
        f.dateStyle = .medium
        f.timeStyle = .short
        return f.string(from: d)
    }
}

// MARK: - Storage overview

/// `locktight storage` / the mount's `storage` request.
public struct StorageReply: Codable, Equatable, Sendable {
    public var space: StorageSpace?
    public var spaceError: String?
    public var vaultBytes: UInt64
    public var blobBytes: UInt64
    public var parityBytes: UInt64
    public var otherBytes: UInt64
    public var files: UInt64
    public var fileBytes: UInt64
    public var wastedBytes: UInt64
    public var deletedFiles: UInt64
    public var deletedBytes: UInt64
    public var pendingUploadBytes: UInt64
    public var lastCheck: LastCheckInfo?
    public var warning: SpaceWarning?
}

public struct StorageSpace: Codable, Equatable, Sendable {
    /// "Google Drive", or "The disk" for a local folder.
    public var service: String
    /// Nil when Google reports no limit.
    public var total: UInt64?
    /// Everything in the account (Drive, Gmail, Photos) or on the disk.
    public var used: UInt64
    public var free: UInt64?
    /// In the Drive trash, or in the folder LockTight/Trash of a disk (counts until emptied).
    public var trash: UInt64?
}

public struct LastCheckInfo: Codable, Equatable, Sendable {
    public var at: Int64
    public var finished: Bool
    public var clean: Bool
    public var sample: Double?
    public var date: Date { Date(timeIntervalSince1970: TimeInterval(at)) }
}

public struct SpaceWarning: Codable, Equatable, Sendable {
    /// "low" or "critical".
    public var level: String
    public var message: String
    public var isCritical: Bool { level == "critical" }
}

// MARK: - Clean Up, Recently Deleted, What Google Sees, parity

/// What Clean Up would repack (rewrite) after removing deleted files.
public struct RepackInfo: Codable, Equatable, Sendable {
    public var blobs: Int
    public var bytes: UInt64
    public var freed: Int
    /// How many of `blobs` are full enough, but have no parity yet.
    public var uncovered: Int?
    public var summary: String

    /// What is repacked and why: "3 blobs (1 of them because it has no parity yet)".
    public var what: String {
        let bare = uncovered ?? 0
        let all = "\(blobs) blob\(blobs == 1 ? "" : "s")"
        guard bare > 0 else { return all }
        return "\(all) (\(bare) of them because \(bare == 1 ? "it has" : "they have") no parity yet)"
    }
}

/// The reply to `cleanup_plan`: what is removed for good (a Pre-Flight Diff) and the token.
public struct CleanupPlanReply: Codable, Equatable, Sendable {
    public var token: UInt64
    public var empty: Bool
    public var summary: String
    public var diff: String
    public var changes: ChangeSet
    public var purgeItems: Int
    public var blobsFreed: Int
    public var parityDownloadBytes: UInt64
    public var repack: RepackInfo?
    /// Whole uploads nothing records (deleted; counted in `blobsFreed`). Nil from an older mount.
    public var orphans: Int?
    /// Other unused leftovers of this vault, moved to the trash.
    public var strays: Int?
    public var strayBytes: UInt64?
    /// Files in the folder that aren't this vault's: never touched.
    public var foreign: Int?
}

/// What a finished repair did.
public struct RepairJobData: Codable, Equatable, Sendable {
    public var blobsRebuilt: Int
    public var parityRebuilt: Int
    /// What it could not rebuild, and why.
    public var failed: [Unrepairable]
}

/// What a finished Clean Up did.
public struct CleanupJobData: Codable, Equatable, Sendable {
    public var purged: Int
    public var blobsDeleted: Int
    public var blobsWritten: Int
    public var bytesMoved: UInt64
    public var filesVerified: Int
    /// Stray files moved to the trash. Nil from an older mount.
    public var straysTrashed: Int?
    /// The repacking was not done, because it would have been other work than the preview showed.
    public var repackLeftOut: Bool?
}

/// A deleted file or folder that can still be restored.
public struct DeletedItem: Codable, Equatable, Sendable, Identifiable {
    public var path: String
    public var folder: Bool
    public var files: UInt64
    public var bytes: UInt64
    public var deletedAt: Int64
    /// Names this one item together with `deletedAt`: several can have been deleted at one path.
    /// Nil from an older mount.
    public var uid: Int64?
    /// The item was in a folder that is deleted too, and this is that folder.
    public var restoreFirst: RestoreFirst?
    public var id: String { "\(uid.map(String.init) ?? path)@\(deletedAt)" }
    public var date: Date { Date(timeIntervalSince1970: TimeInterval(deletedAt)) }
    public var name: String { path.split(separator: "/").last.map(String.init) ?? path }
    public var folderPath: String {
        let parts = path.split(separator: "/").dropLast()
        return "/" + parts.joined(separator: "/")
    }

    /// What to say when it is back.
    public func said(restoredAt at: String, toTop: Bool) -> String {
        if at == (toTop ? "/" + name : path) {
            return toTop ? "Restored \(name) into the top folder." : "Restored \(name)."
        }
        return "Restored as \(at): something else now has the old name."
    }
}

/// The deleted folder that has to come back before the item in it can.
public struct RestoreFirst: Codable, Equatable, Sendable {
    public var path: String
    public var uid: Int64
    public var deletedAt: Int64
    public var date: Date { Date(timeIntervalSince1970: TimeInterval(deletedAt)) }
}

public struct DeletedReply: Codable, Equatable, Sendable {
    public var items: [DeletedItem]
}

public struct RestoreReply: Codable, Equatable, Sendable {
    public var restored: String
}

/// The answer to confirmed recovery words.
public struct KitConfirmation: Codable, Equatable, Sendable {
    public var confirmed: Bool
    /// What became of earlier words: none, stopped or unconfirmed. Nil from an older mount.
    public var earlierWords: String?

    /// It is known that no other words open the vault.
    public var onlyTheseWords: Bool { earlierWords == "none" || earlierWords == "stopped" }

    /// What to say about earlier words, if there is something to say.
    public var aboutEarlierWords: String? {
        switch earlierWords {
        case "none": nil
        case "stopped": "Earlier recovery words no longer open this vault."
        default: "If this vault had other recovery words before, LockTight cannot confirm that they stopped working. Keep any copy of them as safe as the new ones."
        }
    }
}

/// One file in the LockTight folder as Google sees it, and what it is (decoded on this Mac).
public struct InspectItem: Codable, Equatable, Sendable, Identifiable {
    public var name: String
    public var size: UInt64
    /// What the file is, decoded on this Mac. Nil from an older mount for a file of another vault.
    public var what: String?
    /// False for a file this vault's keys can't decode (another vault in the same folder).
    public var ours: Bool?
    /// blob, tail, parity, catalog, lease, config, recovery, orphan, stray, queued or other.
    /// The fields from here on are nil from an older mount.
    public var kind: String?
    /// What the file is responsible for, in a sentence or two.
    public var role: String?
    /// Paths of (up to 50) files with data in this blob, and how many there are in all.
    public var files: [String]?
    public var fileCount: Int?
    public var deletedCount: Int?
    public var liveBytes: UInt64?
    /// For parity: the blobs it protects. For a blob: the parity files protecting it.
    public var protects: [String]?
    public var group: Int?

    public var id: String { name }
    public var isOurs: Bool { ours ?? (what != nil) }
    public var label: String { isOurs ? (what ?? "") : "Another vault's file" }

    /// The kind, from the mount or (older mounts) worked out from the label.
    public var kindKey: String {
        if let kind { return kind }
        guard isOurs, let w = what else { return "other" }
        if w.hasPrefix("parity") { return w.contains("orphan") ? "orphan" : "parity" }
        if w.hasPrefix("catalog") { return "catalog" }
        if w.contains("active tail") { return "tail" }
        if w.contains("orphan") { return "orphan" }
        if w.hasPrefix("blob") { return "blob" }
        if w == "lease" { return "lease" }
        if w.contains("recovery") { return "recovery" }
        return "config"
    }

    /// A few words for the table: "group 1 · slot 3 · 12 files · 70% full".
    public var brief: String {
        let w = label
        switch kindKey {
        case "blob", "tail":
            var parts: [String] = []
            if let g = group, let slot = w.range(of: #"slot \d+"#, options: .regularExpression) {
                parts.append("group \(g) · \(w[slot])")
            }
            if let n = fileCount { parts.append(n == 1 ? "1 file" : "\(n) files") }
            if let live = liveBytes, size > 0 {
                parts.append("\(Int((Double(live) / Double(size) * 100).rounded()))% full")
            }
            if kindKey == "tail" { parts.append("not in parity yet") }
            return parts.isEmpty ? w : parts.joined(separator: " · ")
        case "parity":
            let n = protects?.count ?? 0
            let letter = w.split(separator: " ").dropFirst().first.map(String.init) ?? ""
            return n > 0 ? "\(letter) of group \(group ?? 0) · protects \(n) blob\(n == 1 ? "" : "s")" : w
        case "catalog":
            let v = w.replacingOccurrences(of: "catalog snapshot ", with: "")
            if let r = role, r.contains("copy in use") { return "\(v), in use" }
            if let r = role, r.contains("newer") { return "\(v), from another Mac" }
            return "\(v), earlier copy"
        case "lease": return "one Mac writes at a time"
        case "recovery": return "opens only with your recovery kit"
        case "orphan", "stray": return "unused; Clean Up removes it"
        case "queued": return "removed with the next upload"
        case "other": return "left alone"
        default:
            return ""
        }
    }
}

public struct InspectReply: Codable, Equatable, Sendable {
    public var service: String
    public var items: [InspectItem]
}

public struct ParityReply: Codable, Equatable, Sendable {
    public var k: Int
    public var m: Int
    public var stripes: Int
    public var protectedBlobs: UInt64
    public var parityObjects: UInt64
    public var unprotectedSealed: UInt64

    /// "40+2", or "off".
    public var setting: String { m == 0 ? "off" : "\(k)+\(m)" }
}

public struct SyncReply: Codable, Equatable, Sendable {
    public var outcome: String
    public var notes: [String]
    /// Whether a newer catalog (changes from another Mac) was downloaded.
    public var downloaded: Bool { outcome.hasPrefix("Downloaded") }
}
