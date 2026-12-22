import Foundation

/// How hard LockTight uses the connection: parallel downloads and uploads, and read-ahead.
/// The numbers match the mount's `Speed` (crates/locktight-mount/src/speed.rs).
public enum InternetMode: String, CaseIterable, Identifiable, Sendable {
    case slow, normal, fast

    public var id: String { rawValue }

    /// From the mount's status (`standard` is the older name of Normal).
    public init(status: String) {
        self = InternetMode(rawValue: status == "standard" ? "normal" : status) ?? .normal
    }

    public var title: String {
        switch self {
        case .slow: return "Slow Internet"
        case .normal: return "Normal"
        case .fast: return "Fast"
        }
    }

    public var shortTitle: String {
        switch self {
        case .slow: return "Slow"
        case .normal: return "Normal"
        case .fast: return "Fast"
        }
    }

    public var symbol: String {
        switch self {
        case .slow: return "tortoise.fill"
        case .normal: return "figure.walk"
        case .fast: return "hare.fill"
        }
    }

    public var downloads: Int {
        switch self {
        case .slow: return 2
        case .normal: return 4
        case .fast: return 16
        }
    }

    public var uploads: Int {
        switch self {
        case .slow: return 1
        case .normal: return 2
        case .fast: return 8
        }
    }

    public var bestFor: String {
        switch self {
        case .slow: return "A phone hotspot, a metered plan or a weak connection."
        case .normal: return "Everyday use on home or office Wi-Fi."
        case .fast: return "A fast line of about 500 Mbps or more, such as 1 Gbps fiber."
        }
    }

    public var details: [String] {
        switch self {
        case .slow:
            return [
                "Downloads only the parts of a file you open. Nothing is fetched ahead.",
                "2 downloads and 1 upload at a time, so other apps keep working.",
                "Uploads go straight from memory, with no spool on this Mac.",
                "Cached data stays until the cache is full, so files you opened stay quick.",
            ]
        case .normal:
            return [
                "Fetches ahead while you read a file, from 16 MB up to 64 MB.",
                "4 downloads and 2 uploads at a time.",
                "Uploads wait in a small encrypted spool on this Mac (up to about 0.8 GB).",
                "Cached data you have not used for 7 days is removed.",
            ]
        case .fast:
            return [
                "Fetches ahead up to 256 MB, so one large file uses many connections at once.",
                "16 downloads and 8 uploads at a time, to fill a 1 Gbps line.",
                "Uploads wait in an encrypted spool on this Mac (up to about 2.4 GB).",
                "Uses more memory while transferring, up to about 0.5 GB.",
                "Google allows each account 750 GB of uploads a day.",
            ]
        }
    }

    /// One line for tooltips.
    public var summary: String {
        "\(title): \(downloads) downloads and \(uploads) upload\(uploads == 1 ? "" : "s") at a time"
    }
}
