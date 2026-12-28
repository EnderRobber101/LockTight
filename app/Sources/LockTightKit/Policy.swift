import CoreImage
import CoreImage.CIFilterBuiltins
import Foundation

/// When an unlocked vault locks itself.
///
/// The timer runs from the moment of unlocking (not from the last use), as in the plan's
/// "re-authentication timeout". A running job (upload, check, repair) postpones the lock until
/// it ends, because locking stops the job. So does an app that copies files: locking takes the
/// folder away from it, in the middle of a file.
public struct AutoLockPolicy: Equatable, Sendable {
    /// Minutes after unlocking; nil = never.
    public var minutes: Int?

    public static let choices: [Int?] = [15, 30, 60, 240, 720, 1440, nil]

    public init(minutes: Int?) { self.minutes = minutes }

    public static func label(_ minutes: Int?) -> String {
        guard let m = minutes else { return "Never" }
        if m < 60 { return "\(m) minutes" }
        let h = m / 60
        return h == 1 ? "1 hour" : "\(h) hours"
    }

    public func deadline(unlockedAt: Date) -> Date? {
        minutes.map { unlockedAt.addingTimeInterval(TimeInterval($0 * 60)) }
    }

    /// What the timer says now.
    public enum Step: Equatable, Sendable {
        case open
        /// Only a few minutes are left. The person is told, and can put it off.
        case soon
        /// The time is over, and this finishes first.
        case wait(Reason)
        case lock
    }

    public enum Reason: Equatable, Sendable { case job, copy, download }

    /// How long before the lock the person is told. An app with changes that are not saved yet
    /// cannot save them in the folder afterwards, and LockTight cannot see that there are any.
    public static let notice: TimeInterval = 5 * 60
    /// Copies and downloads put the lock off for so long at most. An app that reads in the folder
    /// all the time must not keep the vault open for days.
    public static let longestWait: TimeInterval = 12 * 3600
    /// If the vault gives no answer for so long, it hangs, and so does its job.
    public static let longestSilence: TimeInterval = 10 * 60

    /// `openFor`: seconds since the unlock, by a `Stopwatch`. `use`: what the vault said last.
    /// `silentFor`: seconds without an answer from it since then.
    public func step(openFor: TimeInterval, jobRunning: Bool, use: FolderUse?, silentFor: TimeInterval = 0) -> Step {
        guard let m = minutes else { return .open }
        let over = openFor - TimeInterval(m * 60)
        if over < -AutoLockPolicy.notice { return .open }
        if over < 0 { return .soon }
        if jobRunning, silentFor < AutoLockPolicy.longestSilence { return .wait(.job) }
        if let use = use?.later(by: silentFor), over < AutoLockPolicy.longestWait {
            if use.copying() { return .wait(.copy) }
            if use.downloading { return .wait(.download) }
        }
        return .lock
    }

    /// "for another hour", as the button that puts the lock off promises it.
    public var another: String {
        guard let m = minutes else { return "" }
        if m == 60 { return "for another hour" }
        return "for another \(AutoLockPolicy.label(m))"
    }
}

/// The time since a moment. It goes on while the Mac sleeps, and does not change when somebody
/// sets the Mac's clock.
public struct Stopwatch: Sendable {
    private let start: ContinuousClock.Instant

    /// `ago`: it began this many seconds ago.
    public init(ago: TimeInterval = 0) { start = ContinuousClock.now - .seconds(ago) }

    public var elapsed: TimeInterval {
        let d = start.duration(to: .now).components
        return TimeInterval(d.seconds) + TimeInterval(d.attoseconds) / 1e18
    }
}

/// The time since a moment, without the time that the Mac slept.
public struct AwakeStopwatch: Sendable {
    private let start = SuspendingClock.now

    public init() {}

    public var elapsed: TimeInterval {
        let d = start.duration(to: .now).components
        return TimeInterval(d.seconds) + TimeInterval(d.attoseconds) / 1e18
    }
}

extension Date {
    /// Seconds since this time. Nil for a time that is still to come: this Mac's clock was wrong
    /// when it was noted, so it says nothing, and must not hold anything up until it comes.
    public func age(at now: Date = Date()) -> TimeInterval? {
        let s = now.timeIntervalSince(self)
        return s < -60 ? nil : max(0, s)
    }

    /// This time, unless it is still to come.
    func ifPast(_ now: Date) -> Date? { age(at: now) == nil ? nil : self }
}

/// What happens to an unlocked vault when the Mac goes to sleep.
public enum SleepLock: String, CaseIterable, Identifiable, Sendable {
    /// Lock before the Mac sleeps. A running upload, check or repair stops.
    case now
    /// Lock before the Mac sleeps, unless a job runs or files are being copied: then the vault
    /// stays open through the sleep, and locks when that has finished after waking up.
    case afterJob
    case never

    public var id: String { rawValue }

    public var label: String {
        switch self {
        case .now: return "Lock, and stop what is running"
        case .afterJob: return "Lock, but let what is running finish first"
        case .never: return "Stay unlocked"
        }
    }

    public var explanation: String {
        switch self {
        case .now:
            return "macOS waits up to 15 seconds while LockTight locks. A running upload stops and starts over after you unlock; nothing half-uploaded gets into the vault. Files that an app is copying in the LockTight folder are cut off. If LockTight cannot confirm the lock in that time, it says so and tries again when the Mac wakes."
        case .afterJob:
            return "If an upload, check or repair is running or paused, or an app is copying files in the LockTight folder, the vault stays unlocked while the Mac sleeps, and its keys stay in memory. It locks when that has finished after waking up. Otherwise it locks before the Mac sleeps."
        case .never:
            return "Only the timer above and the Lock button lock the vault."
        }
    }

    public enum Action: Equatable, Sendable { case lock, lockWhenIdle, nothing }

    /// `busy`: a job runs, or an app copies files in the folder.
    public func action(busy: Bool) -> Action {
        switch self {
        case .now: return .lock
        case .afterJob: return busy ? .lockWhenIdle : .lock
        case .never: return .nothing
        }
    }
}

/// Cache size choices for the settings menus.
public enum CacheChoices {
    public static let ssd: [UInt64] = [1, 5, 10, 25, 50, 100].map { $0 << 30 }
    public static let ram: [UInt64] = [256 << 20, 512 << 20, 1 << 30, 2 << 30, 4 << 30]

    /// As the CLI's size parser reads it ("10GiB", "512MiB").
    public static func cliSize(_ bytes: UInt64) -> String {
        if bytes % (1 << 30) == 0 { return "\(bytes >> 30)GiB" }
        return "\(bytes >> 20)MiB"
    }

    public static func label(_ bytes: UInt64) -> String {
        if bytes % (1 << 30) == 0 { return "\(bytes >> 30) GB" }
        return "\(bytes >> 20) MB"
    }
}

/// The recovery kit: confirming the words were written down, and its QR code.
public enum RecoveryKit {
    /// Which word positions (0-based) to ask for, in order.
    public static func confirmationPositions(count: Int = 24, asking n: Int = 3) -> [Int] {
        Array(Array(0..<count).shuffled().prefix(n)).sorted()
    }

    public static func normalize(_ s: String) -> String {
        s.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    /// The typed words, in the given positions, match.
    public static func confirm(words: [String], positions: [Int], answers: [String]) -> Bool {
        guard positions.count == answers.count else { return false }
        return zip(positions, answers).allSatisfy { p, a in
            p < words.count && normalize(words[p]) == normalize(a)
        }
    }

    /// Clean up pasted or typed recovery words: lower case, single spaces, numbering removed
    /// ("1. apple 2. banana" → "apple banana").
    public static func cleanWords(_ s: String) -> [String] {
        s.lowercased()
            .components(separatedBy: CharacterSet.alphanumerics.inverted)
            .filter { !$0.isEmpty && Int($0) == nil }
    }

    /// Save the kit as a text file that only this user can read and that Time Machine skips.
    ///
    /// It is written to a private file next to `url` first, read back, and only then takes the
    /// name `url` in one step. If anything fails, what was at `url` before is still there and no
    /// part of the kit is left behind.
    public static func save(_ text: String, to url: URL) throws {
        let part = url.deletingLastPathComponent()
            .appendingPathComponent(".LockTight-\(UUID().uuidString).part")
        let data = Data(text.utf8)
        let fd = open(part.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        do {
            let f = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            // The mark comes before the words. A disk that cannot hold it is not one that Time
            // Machine copies.
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            var marked = part
            try? marked.setResourceValues(values)
            try f.write(contentsOf: data)
            try f.synchronize()
            try f.close()
            guard try Data(contentsOf: part) == data else { throw CocoaError(.fileWriteUnknown) }
            guard rename(part.path, url.path) == 0 else {
                throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            }
        } catch {
            unlink(part.path)
            throw error
        }
    }

    /// A QR code of the words (black on white), scaled to whole pixels.
    public static func qrImage(_ text: String, scale: CGFloat = 8) -> CGImage? {
        let f = CIFilter.qrCodeGenerator()
        f.message = Data(text.utf8)
        f.correctionLevel = "M"
        guard let img = f.outputImage?.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
        else { return nil }
        return CIContext().createCGImage(img, from: img.extent)
    }
}

/// The rule every new passphrase must meet, the same as the CLI's (`locktight_core::passphrase`):
/// at least 8 characters, a capital letter and a symbol. Counted in Unicode scalars, like Rust's
/// `char`, so both sides agree on every string.
public enum PassphraseRule {
    public static let minChars = 8

    public struct Check: Identifiable, Equatable, Sendable {
        public let id: Int
        public let label: String
        public let met: Bool
    }

    /// A symbol: not a letter, a digit or white space.
    public static func isSymbol(_ s: Unicode.Scalar) -> Bool {
        !(s.properties.isAlphabetic || s.properties.numericType != nil || s.properties.isWhitespace)
    }

    public static func checks(_ p: String) -> [Check] {
        let scalars = p.unicodeScalars
        return [
            Check(id: 0, label: "At least 8 characters", met: scalars.count >= minChars),
            Check(id: 1, label: "A capital letter", met: scalars.contains { $0.properties.isUppercase }),
            Check(id: 2, label: "A symbol, such as ! ? # or -", met: scalars.contains(where: isSymbol)),
        ]
    }

    /// What is wrong with a new passphrase, or nil if it meets the rule.
    public static func problem(_ p: String) -> String? {
        let c = checks(p)
        if !c[0].met { return "Use at least 8 characters." }
        if !c[1].met { return "Add a capital letter." }
        if !c[2].met { return "Add a symbol, such as ! ? # or -." }
        return nil
    }
}

/// Reading a recovery kit text file: the same rules as the CLI (`locktight_core::kit`). The words
/// are checked against their checksum when the CLI recovers with them.
public enum KitFileError: LocalizedError, Equatable {
    case backupKey
    case missing(found: Int)
    case conflict(Int)
    case notFound

    public var errorDescription: String? {
        switch self {
        case .backupKey: return "That's a backup key file, not the vault's recovery kit."
        case .missing(let n): return "That file has \(n) of the 24 numbered words."
        case .conflict(let n): return "Word \(n) appears twice with different words in that file."
        case .notFound: return "No recovery kit found in that file: it needs the 24 words, numbered 1 to 24."
        }
    }
}

extension RecoveryKit {
    static func isWord(_ t: Substring) -> Bool {
        (3...8).contains(t.count) && t.allSatisfy { $0.isASCII && $0.isLowercase }
    }

    /// The 24 words from a kit file, from text that numbers them ("1. word"), or from text that
    /// is just the 24 words.
    public static func wordsFromKitText(_ text: String) throws -> [String] {
        if text.contains("LockTight Backup Key") { throw KitFileError.backupKey }
        let toks = text.split(whereSeparator: { $0.isWhitespace })
        var slots = [Substring?](repeating: nil, count: 24)
        var found = 0
        if toks.count >= 2 {
            for i in 0..<(toks.count - 1) {
                let a = toks[i], w = toks[i + 1]
                guard a.hasSuffix("."), let n = Int(a.dropLast()), (1...24).contains(n), isWord(w) else { continue }
                if let prev = slots[n - 1] {
                    if prev != w { throw KitFileError.conflict(n) }
                } else {
                    slots[n - 1] = w
                    found += 1
                }
            }
        }
        if found > 0 {
            guard found == 24 else { throw KitFileError.missing(found: found) }
            return slots.map { String($0!) }
        }
        let all = toks.filter(isWord)
        guard all.count == 24 else { throw KitFileError.notFound }
        return all.map(String.init)
    }
}

/// Whether a folder syncs to a cloud service (a recovery kit saved there would go online). The
/// same checks as the CLI's `synced_location`.
public enum SyncedFolder {
    public static func service(for dir: URL) -> String? {
        let s = dir.resolvingSymlinksInPath().path + "/"
        if s.contains("/Library/Mobile Documents/") { return "iCloud Drive" }
        if s.contains("/Library/CloudStorage/GoogleDrive") || s.contains("/Google Drive/") { return "Google Drive" }
        if s.contains("/Library/CloudStorage/Dropbox") || s.contains("/Dropbox/") { return "Dropbox" }
        if s.contains("/Library/CloudStorage/OneDrive") || s.contains("/OneDrive") { return "OneDrive" }
        if s.contains("/Library/CloudStorage/") { return "a cloud-synced folder" }
        return nil
    }
}

/// Where a chosen folder really is, if a link stands somewhere in its path; `nil` if the path
/// means what it says. The folder need not exist yet. The same as the CLI's `behind_link`.
public enum RealLocation {
    public static func behindLink(_ folder: URL) -> String? {
        let full = folder.path  // As given: "standardized" would drop a leading /private.
        var there = full, rest: [String] = []
        var info = stat()
        while lstat(there, &info) != 0 {
            guard there != "/", !there.isEmpty else { return nil }
            rest.insert((there as NSString).lastPathComponent, at: 0)
            there = (there as NSString).deletingLastPathComponent
        }
        var real: String
        if let p = realpath(there, nil) {
            real = String(cString: p)
            free(p)
        } else if let target = try? FileManager.default.destinationOfSymbolicLink(atPath: there) {
            real = target  // A link that leads nowhere: name what it points at.
        } else {
            return nil
        }
        for part in rest { real = (real as NSString).appendingPathComponent(part) }
        return real == full ? nil : real
    }
}
