import Foundation

/// The firewall of macOS. It can keep every other device out of Local Sharing without a word: the
/// device only hears that nobody answers, and LockTight hears nothing at all.
public enum Firewall {
    static let tool = URL(fileURLWithPath: "/usr/libexec/ApplicationFirewall/socketfilterfw")

    /// The page of System Settings where it is changed.
    public static let settings = URL(string: "x-apple.systempreferences:com.apple.Network-Settings.extension?Firewall")!

    /// Whether the firewall is on and turns away everyone who connects to `program`. Nil if it does not say.
    public static func blocks(_ program: URL) async -> Bool? {
        guard let state = await answer(["--getglobalstate"]),
              let all = await answer(["--getblockall"]),
              let rule = await answer(["--getappblocked", program.path])
        else { return nil }
        return blocks(state: state, all: all, rule: rule)
    }

    /// What its answers mean. Only a "blocked" is sure: the firewall also calls a program "permitted" that it
    /// has never heard of, and asks the person about it when the first device connects.
    static func blocks(state: String, all: String, rule: String) -> Bool? {
        func says(_ text: String, _ pattern: String) -> Bool {
            text.range(of: pattern, options: [.regularExpression, .caseInsensitive]) != nil
        }
        if says(state, #"\(State = 0\)"#) { return false }
        guard says(state, #"\(State = [12]\)"#) else { return nil }
        if says(state, #"\(State = 2\)"#) || says(all, #"block all state set to enabled"#) { return true }
        // The path of the program is in the answer as well, so only its end counts.
        if says(rule, #"\bis blocked\W*$"#) { return true }
        return says(rule, #"\bis permitted\W*$"#) ? false : nil
    }

    private static func answer(_ args: [String]) async -> String? {
        await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .utility).async {
                let r = try? CLI.runBlocking(tool, args, input: nil)
                cont.resume(returning: r.flatMap { $0.status == 0 ? String(decoding: $0.stdout, as: UTF8.self) : nil })
            }
        }
    }
}
