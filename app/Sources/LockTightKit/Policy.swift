import CoreImage
import CoreImage.CIFilterBuiltins
import Foundation

/// When an unlocked vault locks itself.
///
/// The timer runs from the moment of unlocking (not from the last use), as in the plan's
/// "re-authentication timeout". A running job (upload, check, repair) postpones the lock until
/// it ends, because locking stops the job.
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

    public func shouldLock(now: Date, unlockedAt: Date, jobRunning: Bool) -> Bool {
        guard let d = deadline(unlockedAt: unlockedAt) else { return false }
        return now >= d && !jobRunning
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
