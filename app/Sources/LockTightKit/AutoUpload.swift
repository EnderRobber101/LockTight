import Foundation

/// What Finder changes go by when they upload by themselves, so nothing waits on this Mac
/// (unencrypted) because someone forgot to press Upload.
public enum AutoUploadWhen: String, CaseIterable, Identifiable, Sendable {
    /// At fixed times (`AutoUploadSchedule`).
    case times
    /// Some time after the last change (`ChangeWatch`).
    case changes

    public var id: String { rawValue }

    public var label: String {
        switch self {
        case .times: return "At set times"
        case .changes: return "After changes"
        }
    }
}

/// Uploads happen at fixed times of day: a start time, then every N minutes, hours or days from
/// it ("12:00 PM, then every 6 hours" → 6:00 PM, 12:00 AM, 6:00 AM, 12:00 PM). Minute and hour
/// steps divide a day evenly, so the times are the same every day and stay on the clock across
/// daylight-saving changes. Day steps count calendar days from the day the schedule was set.
public struct AutoUploadSchedule: Equatable, Sendable {
    public enum Unit: String, CaseIterable, Sendable {
        case minutes, hours, days
    }

    public var enabled: Bool
    public var every: Int
    public var unit: Unit
    /// The start time, local.
    public var hour: Int
    public var minute: Int
    /// Day steps count from this day (local).
    public var anchorDay: Date

    public init(enabled: Bool = true, every: Int = 1, unit: Unit = .days, hour: Int = 12,
                minute: Int = 0, anchorDay: Date = Date())
    {
        self.enabled = enabled
        self.every = max(1, every)
        self.unit = unit
        self.hour = min(max(hour, 0), 23)
        self.minute = min(max(minute, 0), 59)
        self.anchorDay = anchorDay
    }

    /// The intervals offered: each minute and hour step divides a day evenly.
    public struct Choice: Hashable, Sendable, Identifiable {
        public let every: Int
        public let unit: Unit
        public var id: String { "\(every)\(unit.rawValue)" }

        public init(every: Int, unit: Unit) {
            self.every = max(1, every)
            self.unit = unit
        }

        public var label: String {
            switch unit {
            case .minutes: return "\(every) minutes"
            case .hours: return every == 1 ? "hour" : "\(every) hours"
            case .days:
                if every == 1 { return "day" }
                if every == 7 { return "week" }
                if every == 14 { return "2 weeks" }
                return "\(every) days"
            }
        }
    }

    public static let choices: [Choice] =
        [15, 30].map { Choice(every: $0, unit: .minutes) }
        + [1, 2, 3, 4, 6, 8, 12].map { Choice(every: $0, unit: .hours) }
        + [1, 2, 3, 7, 14].map { Choice(every: $0, unit: .days) }

    public var choice: Choice { Choice(every: every, unit: unit) }

    /// Length of one step in minutes, for minute and hour steps.
    var stepMinutes: Int? {
        switch unit {
        case .minutes: return every
        case .hours: return every * 60
        case .days: return nil
        }
    }

    // MARK: Times

    /// The upload times on the local day containing `day`, in order.
    public func times(on day: Date, calendar: Calendar = .current) -> [Date] {
        let start = hour * 60 + minute
        let at = { (m: Int) in
            calendar.date(bySettingHour: m / 60, minute: m % 60, second: 0, of: day)
        }
        if let step = stepMinutes {
            let step = min(step, 1440)
            var m = start % step
            var out: [Date] = []
            while m < 1440 {
                if let d = at(m) { out.append(d) }
                m += step
            }
            // A time that doesn't exist (skipped by daylight saving) moves later; keep the order.
            return Array(Set(out)).sorted()
        }
        let from = calendar.startOfDay(for: anchorDay)
        let to = calendar.startOfDay(for: day)
        let days = calendar.dateComponents([.day], from: from, to: to).day ?? 0
        let n = max(1, every)
        guard ((days % n) + n) % n == 0, let d = at(start) else { return [] }
        return [d]
    }

    /// The latest upload time at or before `now`.
    public func lastSlot(atOrBefore now: Date, calendar: Calendar = .current) -> Date? {
        for back in 0...31 {
            guard let day = calendar.date(byAdding: .day, value: -back, to: now) else { continue }
            if let t = times(on: day, calendar: calendar).last(where: { $0 <= now }) { return t }
        }
        return nil
    }

    /// The next upload time after `now`.
    public func nextSlot(after now: Date, calendar: Calendar = .current) -> Date? {
        for ahead in 0...31 {
            guard let day = calendar.date(byAdding: .day, value: ahead, to: now) else { continue }
            if let t = times(on: day, calendar: calendar).first(where: { $0 > now }) { return t }
        }
        return nil
    }

    /// Whether an upload time has passed that hasn't been handled yet. `handledThrough` is the
    /// last time an upload ran, found nothing to do, or was held for review; `configuredAt` is
    /// when the schedule was last changed, so a new schedule starts at its next time instead of
    /// at once. After a failed try it waits `retryAfter` before trying again.
    public func isDue(handledThrough: Date?, configuredAt: Date, lastAttempt: Date?, now: Date,
                      retryAfter: TimeInterval = 15 * 60, calendar: Calendar = .current) -> Bool
    {
        guard enabled, let slot = lastSlot(atOrBefore: now, calendar: calendar) else { return false }
        let since = max(handledThrough?.ifPast(now) ?? .distantPast, configuredAt.ifPast(now) ?? .distantPast)
        guard slot > since else { return false }
        if let a = lastAttempt?.ifPast(now), a > since, now.timeIntervalSince(a) < retryAfter { return false }
        return true
    }

    // MARK: Wording

    /// "every day at 12:00 PM", "every 6 hours from 12:00 PM", "every 30 minutes".
    public func summary(calendar: Calendar = .current, locale: Locale = .current) -> String {
        guard enabled else { return "off" }
        let time = Self.timeText(hour: hour, minute: minute, calendar: calendar, locale: locale)
        switch unit {
        case .minutes: return "every \(choice.label)"
        case .hours: return every == 1 && minute == 0 ? "every hour" : "every \(choice.label) from \(time)"
        case .days: return "every \(choice.label) at \(time)"
        }
    }

    /// The day's upload times as text, for the settings caption: "12:00 AM, 6:00 AM, 12:00 PM
    /// and 6:00 PM". Nil for minute steps (too many to list) and day steps (one time).
    public func dailyTimesText(calendar: Calendar = .current, locale: Locale = .current) -> String? {
        guard unit == .hours, every > 1 else { return nil }
        let f = DateFormatter()
        f.locale = locale
        f.calendar = calendar
        f.timeZone = calendar.timeZone
        f.timeStyle = .short
        f.dateStyle = .none
        let times = self.times(on: Date(), calendar: calendar).map { f.string(from: $0) }
        guard times.count > 1 else { return times.first }
        return times.dropLast().joined(separator: ", ") + " and " + times.last!
    }

    public static func timeText(hour: Int, minute: Int, calendar: Calendar = .current,
                                locale: Locale = .current) -> String
    {
        let f = DateFormatter()
        f.locale = locale
        f.calendar = calendar
        f.timeZone = calendar.timeZone
        f.timeStyle = .short
        f.dateStyle = .none
        let d = calendar.date(bySettingHour: hour, minute: minute, second: 0, of: Date()) ?? Date()
        return f.string(from: d)
    }

    /// "today at 12:00 PM", "tomorrow at 6:00 AM", "Fri, Dec 25 at 12:00 PM".
    public static func whenText(_ d: Date, now: Date = Date(), calendar: Calendar = .current,
                                locale: Locale = .current) -> String
    {
        let f = DateFormatter()
        f.locale = locale
        f.calendar = calendar
        f.timeZone = calendar.timeZone
        f.timeStyle = .short
        f.dateStyle = .none
        let time = f.string(from: d)
        if calendar.isDate(d, inSameDayAs: now) { return "today at \(time)" }
        if let t = calendar.date(byAdding: .day, value: 1, to: now), calendar.isDate(d, inSameDayAs: t) {
            return "tomorrow at \(time)"
        }
        if let y = calendar.date(byAdding: .day, value: -1, to: now), calendar.isDate(d, inSameDayAs: y) {
            return "yesterday at \(time)"
        }
        f.setLocalizedDateFormatFromTemplate("EEE MMM d")
        return "\(f.string(from: d)) at \(time)"
    }
}

/// When an upload that goes by changes is due: some time after the last change in the LockTight
/// folder. Every change starts the wait again, so a file that is saved several times goes up once,
/// and together with everything else that changed meanwhile.
///
/// The vault numbers its changes (`MountStatus.lastChange`), and only what an upload would take has
/// a number. Times are seconds of a clock that nobody can set and that goes on while the Mac
/// sleeps (`Stopwatch`).
public struct ChangeWatch: Equatable, Sendable {
    public typealias Seconds = TimeInterval

    /// Changes were there when the vault said for the first time what waits: they had their wait
    /// before the vault was locked.
    private var atOnce = false
    private var begun = false
    /// Something waits, and the number of the newest change among it now. That number can be lower
    /// than `newest`, when a change was taken back.
    private var waits = false
    private var now: UInt64 = 0
    private var newest: UInt64 = 0
    /// Uploads have looked at everything up to this number.
    private var dealtWith: UInt64?
    /// When the last change came, and the first one that no upload has looked at.
    private var last: Seconds = 0
    private var first: Seconds?
    /// An upload left files out because they were being saved. It is time to look again then.
    private var again: Seconds?
    /// An upload failed, and this is when it is tried again.
    private var blocked: Seconds?
    private var counted: [UInt64] = []

    public init() {}

    /// The waits offered, in minutes.
    public static let choices = [2, 5, 10, 15, 30, 60, 120, 240]
    public static let retry: Seconds = 15 * 60

    /// Changes that never stop go up after this time all the same.
    public static func longest(_ wait: Seconds) -> Seconds { max(3600, 4 * wait) }

    /// What the vault said at `t`. A mount that does not number the changes (an older one) has a new
    /// one whenever it counts other items or bytes.
    public mutating func saw(items: Int, bytes: UInt64, lastChange: UInt64?, at t: Seconds) {
        let count = [UInt64(items), bytes]
        now = lastChange ?? (count == counted ? newest : newest + 1)
        counted = count
        let begins = !begun
        begun = true
        waits = items > 0
        guard waits else {
            (first, again, atOnce) = (nil, nil, false)
            return
        }
        guard begins || now > newest else { return }
        newest = now
        guard isWaiting else { return }
        last = t
        atOnce = begins
        if first == nil { first = t }
    }

    /// An upload has looked at every change up to `n` (nil: up to the newest one). What is left is
    /// not tried again before something changes.
    public mutating func dealt(with n: UInt64?) {
        dealtWith = max(dealtWith ?? 0, n ?? newest)
        (again, blocked, atOnce) = (nil, nil, false)
        // Of the changes that came while it ran, only the time of the last one is known.
        first = isWaiting ? last : nil
    }

    /// It left files out that were being saved at `t`.
    public mutating func lookAgain(at t: Seconds, wait: Seconds) { again = t + min(Self.retry, wait) }

    public mutating func failed(at t: Seconds) { blocked = t + Self.retry }

    /// What it failed for is mended.
    public mutating func mended() { blocked = nil }

    /// The person chose something else: everything that waits counts again, and the wait begins now.
    public mutating func restart(at t: Seconds) {
        (dealtWith, again, blocked, atOnce) = (nil, nil, nil, false)
        last = t
        first = waits ? t : nil
    }

    /// Changes wait that no upload has looked at.
    public var isWaiting: Bool { waits && (dealtWith.map { now > $0 } ?? true) }

    /// Between two tries of the same upload.
    public var triesAgain: Bool { waits && (blocked != nil || (!isWaiting && again != nil)) }

    /// When the next upload is due if nothing changes until then. Nil: nothing waits for one.
    public func due(wait: Seconds) -> Seconds? {
        guard waits else { return nil }
        if let blocked { return blocked }
        guard isWaiting else { return again }
        return atOnce ? last : min(last + wait, (first ?? last) + Self.longest(wait))
    }
}

/// A break in automatic uploads: the schedule stays as it is, and nothing starts by itself until
/// the break ends or the person ends it. An upload time missed meanwhile runs at the end.
public enum AutoUploadPause: CaseIterable, Sendable, Identifiable {
    case hour, tomorrow, untilResumed

    public var id: Self { self }

    public var label: String {
        switch self {
        case .hour: return "For 1 Hour"
        case .tomorrow: return "Until Tomorrow Morning"
        case .untilResumed: return "Until I Resume"
        }
    }

    /// When it ends; `.distantFuture` when only the person ends it.
    public func end(from now: Date, calendar: Calendar = .current) -> Date {
        switch self {
        case .hour:
            return now.addingTimeInterval(3600)
        case .tomorrow:
            let day = calendar.date(byAdding: .day, value: 1, to: now) ?? now.addingTimeInterval(86_400)
            return calendar.date(bySettingHour: 6, minute: 0, second: 0, of: day) ?? day
        case .untilResumed:
            return .distantFuture
        }
    }

    /// Whether a break has ended. One that would go on for longer than any of them can began while
    /// this Mac's clock was wrong.
    public static func isOver(_ end: Date, now: Date) -> Bool {
        end <= now || (!isForever(end) && end > now.addingTimeInterval(2 * 86_400))
    }

    /// Compared with a margin: a date kept in preferences comes back slightly rounded.
    private static func isForever(_ end: Date) -> Bool { end > Date.distantFuture.addingTimeInterval(-86_400) }

    /// "until tomorrow at 6:00 AM", "until you resume them".
    public static func untilText(_ end: Date, now: Date = Date(), calendar: Calendar = .current,
                                 locale: Locale = .current) -> String
    {
        if isForever(end) { return "until you resume them" }
        return "until " + AutoUploadSchedule.whenText(end, now: now, calendar: calendar, locale: locale)
    }
}

/// What a due auto upload does right now.
public enum AutoUploadPolicy {
    public enum Decision: Equatable, Sendable {
        case run
        /// No Finder changes: the time counts as handled.
        case nothingToDo
        case wait(String)
    }

    public static func decide(unlocked: Bool, staged: Int, jobRunning: Bool, network: NetworkState,
                              allowMetered: Bool, pendingResume: Bool = false,
                              readOnly: Bool = false, needsKit: Bool = false) -> Decision
    {
        if !unlocked { return .wait("LockTight is locked; it uploads when you unlock") }
        if staged == 0 { return .nothingToDo }
        if readOnly { return .wait("this Mac can only read this vault; another Mac is its writer") }
        if needsKit { return .wait("the vault takes no files until you show LockTight its recovery words") }
        if pendingResume {
            return .wait("an earlier upload did not finish; review it with Resume Upload first")
        }
        if jobRunning { return .wait("another job is running") }
        if !network.online { return .wait("this Mac is offline") }
        if network.metered && !allowMetered { return .wait("this Mac is on \(network.description)") }
        return .run
    }

    /// Whether these changes need a look first: they'd delete or replace more files than the
    /// user allows without asking (nil = never ask).
    public static func needsReview(_ changes: ChangeSet, askAbove: Int?) -> Bool {
        guard let limit = askAbove else { return false }
        return changes.overwritten.count + changes.deleted.count > limit
    }

    /// The "ask first above" choices; nil = never ask.
    public static let askChoices: [Int?] = [10, 50, 200, nil]

    public static func askLabel(_ n: Int?) -> String {
        n.map { "More than \($0) files" } ?? "Never ask"
    }
}
