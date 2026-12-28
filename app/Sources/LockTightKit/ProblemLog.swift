import Foundation

/// When and where in its code LockTight had a problem on this Mac. The `locktight` tool writes the
/// lines (crates/locktight-cli/src/problems.rs). They have no text of messages, because that can
/// have names of files in it.
public struct ProblemLog: Sendable {
    let folder: URL

    public init(folder: URL) { self.folder = folder }

    private func lines(of name: String) -> [String] {
        guard let d = try? Data(contentsOf: folder.appendingPathComponent(name)) else { return [] }
        return String(decoding: d, as: UTF8.self).split(separator: "\n").map(String.init)
    }

    /// The newest lines, oldest first.
    public func lines(limit: Int = 1500) -> [String] {
        Array((lines(of: "problems.old") + lines(of: "problems.log")).suffix(limit))
    }

    /// Note which LockTight has the places in the lines that follow, once for each version.
    public func begin(_ version: String, now: Date = Date()) {
        let last = lines(limit: .max).last { $0.contains("Z LockTight ") }
        if let last, last.hasSuffix("Z " + version) { return }
        let fd = open(folder.appendingPathComponent("problems.log").path, O_WRONLY | O_APPEND | O_CREAT, 0o600)
        guard fd >= 0 else { return }
        let line = Data("\(now.ISO8601Format()) \(version)\n".utf8)
        _ = line.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
        close(fd)
    }
}

/// A text file for whoever looks for the cause of a problem.
public struct ProblemReport: Sendable {
    /// What is known, in order: a name, and numbers or fixed words. Never a name of a file, a vault,
    /// a folder or an account.
    public var facts: [(String, String)] = []
    public var problems: [String] = []

    public init() {}

    public mutating func add(_ name: String, _ value: String?) {
        if let value { facts.append((name, value)) }
    }

    public func text(now: Date = Date()) -> String {
        let width = (facts.map(\.0.count).max() ?? 0) + 2
        return """
        LockTight problem report, \(now.ISO8601Format())

        It has no names of files, folders, vaults or accounts, no passphrases and no keys.

        \(facts.map { $0.0.padding(toLength: width, withPad: " ", startingAt: 0) + $0.1 }.joined(separator: "\n"))

        Problems: when (UTC), how serious, where in LockTight's code, and what kind.
        \(problems.isEmpty ? "None noted." : problems.joined(separator: "\n"))

        """
    }
}

/// How many crash reports macOS has kept, and when the newest was made.
public func crashReports(in folder: URL) -> (count: Int, newest: Date?) {
    let all = (try? FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: [.contentModificationDateKey])) ?? []
    let ours = all.filter { $0.lastPathComponent.lowercased().hasPrefix("locktight") }
    return (ours.count, ours.compactMap { try? $0.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate }.max())
}
